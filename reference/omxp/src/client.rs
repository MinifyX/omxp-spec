//! Delivery API sender (01 §4): routing, create delivery, upload message and
//! missing blobs, commit or fast path, receipt verification. Retry scheduling
//! is left to the caller (see `error::backoff`, `Error::retryable`).

use crate::discovery::{Discovery, Route};
use crate::hopsig;
use crate::keys::{KeyPair, Purpose};
use crate::model::{BlobRef, Envelope, Message, Receipt, domain_of};
use crate::receipt::verify_receipt;
use crate::server::multipart_build;
use crate::{Code, Error, FAST_PATH_LIMIT, Result, hex, now, random_bytes, sha256_id};
use reqwest::Method;
use serde_json::Value;
use std::sync::Arc;

pub struct Client {
    pub domain: String,
    pub hop_key: KeyPair,
    pub discovery: Arc<Discovery>,
}

/// A signed message ready to deliver to recipients of one domain.
pub struct Outgoing<'a> {
    pub message: &'a [u8],
    /// `OMXP-Signature` value.
    pub signature: &'a str,
    pub rcpt: &'a [String],
    /// Every blob the message references.
    pub blobs: &'a [Vec<u8>],
}

#[derive(Debug)]
pub struct Delivered {
    /// Per-recipient status of the create response (empty on the fast path).
    pub recipients: Value,
    pub receipts: Vec<Receipt>,
}

/// A raw response.
#[derive(Debug)]
pub struct Raw {
    pub status: u16,
    pub headers: reqwest::header::HeaderMap,
    pub body: Vec<u8>,
}

impl Raw {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    /// Turns a non-2xx response into an error with the problem's `omxp` code.
    pub fn ok(self) -> Result<Raw> {
        if (200..300).contains(&self.status) {
            return Ok(self);
        }
        let p = self.json();
        let code = p["omxp"]
            .as_str()
            .and_then(Code::parse)
            .unwrap_or(Code::Http);
        let mut e = Error::new(code, p["detail"].as_str().unwrap_or("").to_string());
        e.status = Some(self.status);
        Err(e)
    }
}

impl Client {
    pub fn new(hop_key: KeyPair, discovery: Arc<Discovery>) -> Client {
        Client {
            domain: hop_key.domain.clone(),
            hop_key,
            discovery,
        }
    }

    /// Sends a request hop-signed with `key` at `created` (tests use other keys
    /// and times to provoke failures). `headers` may carry `content-type` and
    /// `idempotency-key`; both are covered by the signature.
    pub async fn send_signed(
        &self,
        method: Method,
        url: &str,
        body: Vec<u8>,
        headers: &[(&str, &str)],
        key: &KeyPair,
        created: i64,
    ) -> Result<Raw> {
        let s = sign_request(&method, url, &body, headers, key, created);
        self.send_with(method, url, body, headers, &s).await
    }

    /// Sends a request with already computed hop signature headers, so
    /// callers (the conformance suite) can alter or replay them.
    pub async fn send_with(
        &self,
        method: Method,
        url: &str,
        body: Vec<u8>,
        headers: &[(&str, &str)],
        s: &hopsig::SignedHeaders,
    ) -> Result<Raw> {
        let mut req = self
            .discovery
            .http_for(url)
            .await?
            .request(method, url)
            .header("signature-input", &s.signature_input)
            .header("signature", &s.signature);
        if !s.content_digest.is_empty() {
            req = req.header("content-digest", &s.content_digest);
        }
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        self.send(req.body(body)).await
    }

    pub async fn send(&self, req: reqwest::RequestBuilder) -> Result<Raw> {
        let resp = req
            .send()
            .await
            .map_err(|e| Error::new(Code::Http, e.to_string()))?;
        let (status, headers) = (resp.status().as_u16(), resp.headers().clone());
        let body = resp
            .bytes()
            .await
            .map_err(|e| Error::new(Code::Http, e.to_string()))?
            .to_vec();
        Ok(Raw {
            status,
            headers,
            body,
        })
    }

    async fn call(
        &self,
        method: Method,
        url: &str,
        body: Vec<u8>,
        headers: &[(&str, &str)],
    ) -> Result<Raw> {
        self.send_signed(method, url, body, headers, &self.hop_key, now())
            .await?
            .ok()
    }

    /// Fetches a peer's tree heads (12 §7, extension `log-gossip`) and
    /// records them in the discovery's witness. Returns the forks they
    /// reveal; consistency with other sizes is left to
    /// [`Discovery::check_logs`].
    pub async fn gossip(&self, domain: &str) -> Result<Vec<crate::transparency::Fork>> {
        use crate::transparency::{LOG_GOSSIP, TreeHead};
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields, rename_all = "camelCase")]
        struct Body {
            tree_heads: Vec<TreeHead>,
        }
        let t = now();
        let p = self.discovery.policy_for(domain, None, t).await?;
        if !p.extensions.iter().flatten().any(|x| x == LOG_GOSSIP) {
            return Err(Error::new(
                Code::UnsupportedExtension,
                format!("{domain} does not offer {LOG_GOSSIP}"),
            ));
        }
        let url = format!("{}/tree-heads", p.endpoint.trim_end_matches('/'));
        let raw = self.call(Method::GET, &url, vec![], &[]).await?;
        let b: Body = crate::ijson::parse(&raw.body, crate::MAX_POLICY_SIZE)?;
        Ok(b.tree_heads
            .iter()
            .take(64)
            .filter_map(|th| self.discovery.observe_head(th, t))
            .collect())
    }

    /// Envelope for a message (01 §4.2).
    pub fn envelope(msg: &Message, bytes: &[u8], rcpt: &[String], blobs: &[Vec<u8>]) -> Envelope {
        Envelope {
            message: sha256_id(bytes),
            from: msg.from.address.clone(),
            rcpt: rcpt.to_vec(),
            class: Some(msg.class),
            message_size: bytes.len() as u64,
            blobs: blobs
                .iter()
                .map(|b| BlobRef {
                    id: sha256_id(b),
                    size: b.len() as u64,
                })
                .collect(),
            evidence: None,
            tunnels: None,
            sealed: None,
        }
    }

    /// Delivers to recipients of one domain and returns verified receipts.
    pub async fn deliver(&self, out: &Outgoing<'_>) -> Result<Delivered> {
        let msg = Message::parse(out.message)?;
        let env = Self::envelope(&msg, out.message, out.rcpt, out.blobs);
        self.deliver_env(out, env, "application/omxp-message+json", None)
            .await
    }

    /// Delivers a sealed outer object (13 §5.2) with its `sealed` envelope
    /// member. `epochs`: the epoch the sender's record has per recipient;
    /// another epoch in the create response stops before upload (13 §5.5
    /// rule 7), so sealed messages never take the fast path.
    pub async fn deliver_sealed(
        &self,
        outer: &[u8],
        signature: &str,
        rcpt: &[String],
        blobs: &[Vec<u8>],
        sealed: crate::model::SealedEnvelope,
        epochs: &std::collections::BTreeMap<String, u64>,
    ) -> Result<Delivered> {
        let o = crate::e2ee::Outer::parse(outer)?;
        let mut env = Self::envelope_raw(&o.from, outer, rcpt, blobs);
        env.sealed = Some(sealed);
        let out = Outgoing {
            message: outer,
            signature,
            rcpt,
            blobs,
        };
        self.deliver_env(&out, env, crate::e2ee::SEALED_TYPE, Some(epochs))
            .await
    }

    fn envelope_raw(from: &str, bytes: &[u8], rcpt: &[String], blobs: &[Vec<u8>]) -> Envelope {
        Envelope {
            message: sha256_id(bytes),
            from: from.into(),
            rcpt: rcpt.to_vec(),
            class: None,
            message_size: bytes.len() as u64,
            blobs: blobs
                .iter()
                .map(|b| BlobRef {
                    id: sha256_id(b),
                    size: b.len() as u64,
                })
                .collect(),
            evidence: None,
            tunnels: None,
            sealed: None,
        }
    }

    async fn deliver_env(
        &self,
        out: &Outgoing<'_>,
        env: Envelope,
        content_type: &str,
        epochs: Option<&std::collections::BTreeMap<String, u64>>,
    ) -> Result<Delivered> {
        let domain = out
            .rcpt
            .first()
            .map(|r| domain_of(r))
            .unwrap_or_default()
            .to_string();
        if out.rcpt.iter().any(|r| domain_of(r) != domain) {
            return Err(Error::new(
                Code::Schema,
                "deliver() takes recipients of one domain",
            ));
        }
        let policy = match self.discovery.route(&domain, now()).await {
            Route::Omxp(p) => p,
            Route::Smtp => return Err(Error::new(Code::NoOmxp, format!("{domain}: use SMTP"))),
            Route::Retry(e) => return Err(e),
        };
        // 01 §8.1: a policy's `critical` extensions must all be implemented.
        crate::model::check_critical(policy.critical.as_deref())?;
        // 01 §3.5: a `pq-sig` critical receiver needs an ML-DSA-65 hop signature.
        if crate::keys::pq_critical(&policy) && self.hop_key.pq.is_none() {
            return Err(Error::new(
                Code::UnsupportedExtension,
                format!("{domain} requires pq-sig; no ML-DSA-65 hop key"),
            ));
        }
        let env_bytes = serde_json::to_vec(&env).expect("serializable");
        let idem = format!("\"{}\"", hex(&random_bytes::<12>()));
        let base = policy.endpoint.trim_end_matches('/');

        let (recipients, receipts) =
            if epochs.is_none() && out.blobs.is_empty() && out.message.len() < FAST_PATH_LIMIT {
                let (body, ct) = fast_path_body(&env_bytes, out.message, out.signature);
                let r = self
                    .call(
                        Method::POST,
                        &format!("{base}/deliveries?commit=1"),
                        body,
                        &[("content-type", &ct), ("idempotency-key", &idem)],
                    )
                    .await?;
                (Value::Null, r.json()["receipts"].clone())
            } else {
                let created = self
                    .call(
                        Method::POST,
                        &format!("{base}/deliveries"),
                        env_bytes,
                        &[
                            ("content-type", "application/json"),
                            ("idempotency-key", &idem),
                        ],
                    )
                    .await?
                    .json();
                for (r, want) in epochs.into_iter().flatten() {
                    let st = &created["recipients"][r.as_str()];
                    if st["status"] == "ok" && st["epoch"].as_u64().is_some_and(|e| e != *want) {
                        // The delivery expires unused.
                        return Err(Error::new(
                            Code::KeyChange,
                            format!("{r} is at another epoch: new owner or key change"),
                        ));
                    }
                }
                let id = created["delivery"].as_str().unwrap_or_default().to_string();
                let url = format!("{base}/deliveries/{id}");
                self.call(
                    Method::PUT,
                    &format!("{url}/message"),
                    out.message.to_vec(),
                    &[
                        ("content-type", content_type),
                        ("omxp-signature", out.signature),
                    ],
                )
                .await?;
                for want in created["missingBlobs"].as_array().into_iter().flatten() {
                    let want = want.as_str().unwrap_or_default();
                    let blob =
                        out.blobs
                            .iter()
                            .find(|b| sha256_id(b) == want)
                            .ok_or_else(|| {
                                Error::new(
                                    Code::UndeclaredBlob,
                                    format!("receiver wants unknown blob {want}"),
                                )
                            })?;
                    self.call(
                        Method::PUT,
                        &format!("{url}/blobs/{want}"),
                        blob.clone(),
                        &[("content-type", "application/octet-stream")],
                    )
                    .await?;
                }
                let r = self
                    .call(Method::POST, &format!("{url}/commit"), Vec::new(), &[])
                    .await?;
                (created["recipients"].clone(), r.json()["receipts"].clone())
            };

        let msg_id = sha256_id(out.message);
        let mut verified = Vec::new();
        for v in receipts.as_array().into_iter().flatten() {
            let r = verify_receipt(v, &policy, Purpose::Current)?;
            if r.message != msg_id || !out.rcpt.contains(&r.rcpt) {
                return Err(Error::new(
                    Code::Mismatch,
                    "receipt for another message or recipient",
                ));
            }
            verified.push(r);
        }
        Ok(Delivered {
            recipients,
            receipts: verified,
        })
    }
}

/// Hop signature headers for a request (01 §3.2) with a fresh nonce.
pub fn sign_request(
    method: &Method,
    url: &str,
    body: &[u8],
    headers: &[(&str, &str)],
    key: &KeyPair,
    created: i64,
) -> hopsig::SignedHeaders {
    let get = |n: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(n))
            .map(|(_, v)| *v)
    };
    let r = hopsig::Request {
        body,
        content_type: get("content-type"),
        idempotency_key: get("idempotency-key"),
        nonce: None,
    };
    hopsig::sign(method.as_str(), url, r, key, created)
}

/// Fast path body (01 §4.5): envelope and signed message as
/// `multipart/mixed`. Returns the body and its `Content-Type`.
pub fn fast_path_body(envelope: &[u8], message: &[u8], signature: &str) -> (Vec<u8>, String) {
    let boundary = format!("omxp-{}", hex(&random_bytes::<12>()));
    let body = multipart_build(
        &boundary,
        &[
            (vec![("Content-Type", "application/json")], envelope),
            (
                vec![
                    ("Content-Type", "application/omxp-message+json"),
                    ("OMXP-Signature", signature),
                ],
                message,
            ),
        ],
    );
    (body, format!("multipart/mixed; boundary={boundary}"))
}
