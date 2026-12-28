//! Conformance checks against a live OMXP receiver (01 §2–§4, §8).
//!
//! Each check talks to the target over the network as a sending domain and
//! returns pass, fail or skip with a reason. The target must be able to fetch
//! (or have pinned) the sender's policy; see `conformance/README.md`.
//! Checks that succeed deliver real test messages to `rcpt`.

use crate::client::{Client, Outgoing, Raw, fast_path_body, sign_request};
use crate::discovery::{BoxFuture, Route};
use crate::hopsig::SignedHeaders;
use crate::keys::{KeyPair, sign_policy};
use crate::model::{Attachment, KeyUse, Message, Policy, ReceiptStatus};
use crate::testing::message;
use crate::{Result, b64, hex, now, random_bytes, sha256_id};
use reqwest::Method;
use serde_json::json;
use std::sync::Arc;

/// What the checks need: the target and a client that signs as the sender.
pub struct Context {
    /// Signs hops and messages as `client.domain` (key with `message` and `hop`).
    pub client: Client,
    /// Domain under test.
    pub target: String,
    /// An existing mailbox at `target`.
    pub rcpt: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Pass(String),
    Fail(String),
    Skip(String),
}

pub struct Check {
    pub name: &'static str,
    /// Spec section, e.g. `01 §3.2`.
    pub section: &'static str,
    pub run: for<'a> fn(&'a Context) -> BoxFuture<'a, Outcome>,
}

type R = std::result::Result<Outcome, String>;

macro_rules! check {
    ($name:literal, $section:literal, $f:ident) => {
        Check {
            name: $name,
            section: $section,
            run: |c| Box::pin(async move { $f(c).await.unwrap_or_else(Outcome::Fail) }),
        }
    };
}

/// All checks in run order.
pub fn checks() -> Vec<Check> {
    vec![
        check!("policy", "01 §2.2, §2.5, §3.4", policy),
        check!("delivery-fast-path", "01 §4.5, §4.6", delivery_fast),
        check!("delivery-with-blob", "01 §4.2–§4.6", delivery_blob),
        check!("missing-signature", "01 §3.2, §4.7", missing_signature),
        check!("missing-nonce", "01 §3.2", missing_nonce),
        check!("bad-signature", "01 §3.2, §4.7", bad_signature),
        check!("unknown-key", "01 §3.1, §4.7", unknown_key),
        check!("hop-clock-skew", "01 §3.2", clock_skew),
        check!("hop-replay", "01 §3.2", replay),
        check!("digest-mismatch", "01 §3.2, §4.7", digest_mismatch),
        check!("stale", "01 §3.7 rule 3", stale),
        check!("size", "01 §4.2, §5.1", size),
        check!(
            "message-id-mismatch",
            "01 §3.7 rule 2, §4.3",
            message_id_mismatch
        ),
        check!("unsupported-extension", "01 §8.1", unsupported_extension),
        check!("problem-details", "01 §4.7", problem_details),
        check!("omxp-supports", "01 §8.2", omxp_supports),
    ]
}

/// Runs every check in order. Without the target's policy (the first check)
/// the others are skipped.
pub async fn run(c: &Context) -> Vec<(Check, Outcome)> {
    let mut out: Vec<(Check, Outcome)> = Vec::new();
    for check in checks() {
        let o = if out
            .first()
            .is_some_and(|(_, o)| matches!(o, Outcome::Fail(_)))
        {
            Outcome::Skip("no target policy".into())
        } else {
            (check.run)(c).await
        };
        out.push((check, o));
    }
    out
}

/// A sender policy at stage `testing` with one `message`+`hop` key, served
/// at `https://omxp.<domain>/.well-known/omxp`.
pub fn sender_policy(key: &KeyPair) -> Result<Policy> {
    let d = &key.domain;
    let mut p: Policy = serde_json::from_value(json!({
        "omxp": 1,
        "domain": d,
        "endpoint": format!("https://omxp.{d}/omxp/v1"),
        "stage": "testing",
        "maxAge": 3600,
        "issued": crate::format_time(crate::now()),
        "keys": [key.policy_key(&[KeyUse::Message, KeyUse::Hop])],
        "signatures": [],
    }))
    .expect("valid policy");
    sign_policy(&mut p, &[key])?;
    p.validate(d)?;
    Ok(p)
}

// ---------------------------------------------------------------- helpers

fn s(e: impl std::fmt::Display) -> String {
    e.to_string()
}

impl Context {
    async fn target_policy(&self) -> std::result::Result<Arc<Policy>, String> {
        match self.client.discovery.route(&self.target, now()).await {
            Route::Omxp(p) => Ok(p),
            Route::Smtp => Err(format!("{}: no OMXP policy (SMTP)", self.target)),
            Route::Retry(e) => Err(s(e)),
        }
    }

    async fn url(&self, path: &str) -> std::result::Result<String, String> {
        let p = self.target_policy().await?;
        Ok(format!("{}{path}", p.endpoint.trim_end_matches('/')))
    }

    /// A fresh message from the sender to `rcpt`, dated `date`.
    fn message(&self, date: i64) -> Message {
        message(
            &format!("conformance@{}", self.client.domain),
            &self.rcpt,
            date,
        )
    }

    fn sign(&self, m: &Message) -> (Vec<u8>, String) {
        let bytes = m.to_bytes();
        let sig = crate::msgsig::sign(&bytes, &[&self.client.hop_key]);
        (bytes, sig)
    }

    fn envelope(&self, m: &Message, bytes: &[u8]) -> crate::model::Envelope {
        Client::envelope(m, bytes, std::slice::from_ref(&self.rcpt), &[])
    }

    /// `POST /deliveries` with a valid envelope for a fresh message: the
    /// request every hop check alters.
    async fn create_request(&self) -> std::result::Result<(String, Vec<u8>), String> {
        let m = self.message(now());
        let env = self.envelope(&m, &m.to_bytes());
        Ok((
            self.url("/deliveries").await?,
            serde_json::to_vec(&env).expect("serializable"),
        ))
    }

    /// Sends `POST /deliveries?commit=1` (01 §4.5), hop-signed as the sender.
    async fn fast_path(
        &self,
        env: &crate::model::Envelope,
        bytes: &[u8],
        sig: &str,
    ) -> std::result::Result<Raw, String> {
        let env = serde_json::to_vec(env).expect("serializable");
        let (body, ct) = fast_path_body(&env, bytes, sig);
        let url = self.url("/deliveries?commit=1").await?;
        let idem = idem_key();
        self.client
            .send_signed(
                Method::POST,
                &url,
                body,
                &[("content-type", &ct), ("idempotency-key", &idem)],
                &self.client.hop_key,
                now(),
            )
            .await
            .map_err(s)
    }
}

fn idem_key() -> String {
    format!("\"{}\"", hex(&random_bytes::<12>()))
}

const JSON: &str = "application/json";

/// Expects an `application/problem+json` response (01 §4.7) with `status`
/// and `omxp` member `code`.
fn problem(r: &Raw, status: u16, code: &str) -> R {
    let ct = r
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let got = r.json()["omxp"].as_str().map(str::to_string);
    if r.status != status || got.as_deref() != Some(code) {
        return Err(format!(
            "expected {status} {code}, got {} {}",
            r.status,
            got.unwrap_or_else(|| "(no omxp member)".into())
        ));
    }
    if !ct.starts_with("application/problem+json") {
        return Err(format!("{status} {code} with Content-Type {ct:?}"));
    }
    Ok(Outcome::Pass(format!("{status} {code}")))
}

/// Removes `nonce` from signature parameters and re-signs the base, so the
/// signature itself stays valid.
fn without_nonce(mut sh: SignedHeaders, key: &KeyPair) -> SignedHeaders {
    let start = sh
        .signature_input
        .find(";nonce=\"")
        .expect("signed with nonce");
    let len = sh.signature_input[start + 8..].find('"').expect("closed") + 9;
    let param = sh.signature_input[start..start + len].to_string();
    sh.signature_input = sh.signature_input.replace(&param, "");
    sh.bases[0] = sh.bases[0].replace(&param, "");
    sh.signature = format!("sig1=:{}:", b64(&key.sign(sh.bases[0].as_bytes())));
    sh
}

/// Sends the create request signed with `key` at `created`, expecting a problem.
async fn hop_with(c: &Context, key: &KeyPair, created: i64, status: u16, code: &str) -> R {
    let (url, body) = c.create_request().await?;
    let idem = idem_key();
    let r = c
        .client
        .send_signed(
            Method::POST,
            &url,
            body,
            &[("content-type", JSON), ("idempotency-key", &idem)],
            key,
            created,
        )
        .await
        .map_err(s)?;
    problem(&r, status, code)
}

// ---------------------------------------------------------------- checks

async fn policy(c: &Context) -> R {
    let p = c.target_policy().await?;
    Ok(Outcome::Pass(format!(
        "signed policy, stage {:?}, endpoint {}",
        p.stage, p.endpoint
    )))
}

async fn deliver(c: &Context, blobs: &[Vec<u8>], m: &Message) -> R {
    let (bytes, sig) = c.sign(m);
    let d = c
        .client
        .deliver(&Outgoing {
            message: &bytes,
            signature: &sig,
            rcpt: std::slice::from_ref(&c.rcpt),
            blobs,
        })
        .await
        .map_err(s)?;
    // `deliver` already verified each receipt's signature and binding.
    match d.receipts.as_slice() {
        [r] if r.status == ReceiptStatus::Delivered
            && r.by.starts_with(&format!("{}#", c.target)) =>
        {
            Ok(Outcome::Pass(format!("signed receipt by {}", r.by)))
        }
        rs => Err(format!("expected one delivered receipt, got {rs:?}")),
    }
}

async fn delivery_fast(c: &Context) -> R {
    deliver(c, &[], &c.message(now())).await
}

async fn delivery_blob(c: &Context) -> R {
    let blob = random_bytes::<1024>().to_vec();
    let mut m = c.message(now());
    m.attachments = Some(vec![Attachment {
        blob: sha256_id(&blob),
        size: blob.len() as u64,
        type_: "application/octet-stream".into(),
        name: Some("conformance.bin".into()),
        disposition: None,
        key: None,
    }]);
    deliver(c, &[blob], &m).await
}

async fn missing_signature(c: &Context) -> R {
    let (url, body) = c.create_request().await?;
    let req = c
        .client
        .discovery
        .http()
        .post(url)
        .header("content-type", JSON)
        .header("idempotency-key", idem_key())
        .body(body);
    let r = c.client.send(req).await.map_err(s)?;
    problem(&r, 401, "missing-signature")
}

async fn missing_nonce(c: &Context) -> R {
    let (url, body) = c.create_request().await?;
    let idem = idem_key();
    let h = [("content-type", JSON), ("idempotency-key", idem.as_str())];
    let key = &c.client.hop_key;
    let sh = without_nonce(
        sign_request(&Method::POST, &url, &body, &h, key, now()),
        key,
    );
    let r = c
        .client
        .send_with(Method::POST, &url, body, &h, &sh)
        .await
        .map_err(s)?;
    problem(&r, 401, "missing-signature")
}

async fn bad_signature(c: &Context) -> R {
    // Same keyid, other private key.
    let key = KeyPair::generate(&c.client.domain, &c.client.hop_key.kid);
    hop_with(c, &key, now(), 401, "bad-signature").await
}

async fn unknown_key(c: &Context) -> R {
    let key = KeyPair::generate(&c.client.domain, "conformance-unknown");
    hop_with(c, &key, now(), 401, "unknown-key").await
}

async fn clock_skew(c: &Context) -> R {
    hop_with(c, &c.client.hop_key, now() - 3600, 401, "hop-clock-skew").await
}

async fn replay(c: &Context) -> R {
    let (url, body) = c.create_request().await?;
    let idem = idem_key();
    let h = [("content-type", JSON), ("idempotency-key", idem.as_str())];
    let sh = sign_request(&Method::POST, &url, &body, &h, &c.client.hop_key, now());
    let first = c
        .client
        .send_with(Method::POST, &url, body.clone(), &h, &sh)
        .await
        .map_err(s)?;
    if first.status != 201 {
        return Err(format!("first request not accepted: {}", first.status));
    }
    let again = c
        .client
        .send_with(Method::POST, &url, body, &h, &sh)
        .await
        .map_err(s)?;
    problem(&again, 401, "hop-replay")
}

async fn digest_mismatch(c: &Context) -> R {
    let (url, body) = c.create_request().await?;
    let idem = idem_key();
    let h = [("content-type", JSON), ("idempotency-key", idem.as_str())];
    // Signed over `body`'s digest, but a different body is sent.
    let sh = sign_request(&Method::POST, &url, &body, &h, &c.client.hop_key, now());
    let (_, other) = c.create_request().await?;
    let r = c
        .client
        .send_with(Method::POST, &url, other, &h, &sh)
        .await
        .map_err(s)?;
    problem(&r, 401, "digest-mismatch")
}

async fn stale(c: &Context) -> R {
    let m = c.message(now() - 8 * 86400);
    let (bytes, sig) = c.sign(&m);
    let r = c.fast_path(&c.envelope(&m, &bytes), &bytes, &sig).await?;
    problem(&r, 422, "stale")
}

async fn size(c: &Context) -> R {
    // Declared message size above the core 1 MiB limit: rejected before any
    // content, either as a problem or per recipient.
    let m = c.message(now());
    let mut env = c.envelope(&m, &m.to_bytes());
    env.message_size = crate::MAX_MESSAGE_SIZE as u64 + 1;
    let url = c.url("/deliveries").await?;
    let idem = idem_key();
    let r = c
        .client
        .send_signed(
            Method::POST,
            &url,
            serde_json::to_vec(&env).expect("serializable"),
            &[("content-type", JSON), ("idempotency-key", &idem)],
            &c.client.hop_key,
            now(),
        )
        .await
        .map_err(s)?;
    let v = r.json();
    let reason = &v["recipients"][&c.rcpt]["reason"];
    match r.status {
        413 if v["omxp"] == "too-large" => problem(&r, 413, "too-large"),
        413 => problem(&r, 413, "size"),
        201 | 422 if reason == "size" => Ok(Outcome::Pass(format!(
            "{}, recipient rejected with reason size",
            r.status
        ))),
        st => Err(format!(
            "expected 413 or recipient reason size, got {st} {v}"
        )),
    }
}

async fn message_id_mismatch(c: &Context) -> R {
    let m = c.message(now());
    let (bytes, sig) = c.sign(&m);
    let mut env = c.envelope(&m, &bytes);
    env.message = sha256_id(b"another message");
    let r = c.fast_path(&env, &bytes, &sig).await?;
    problem(&r, 422, "message-id-mismatch")
}

async fn unsupported_extension(c: &Context) -> R {
    let mut m = c.message(now());
    m.critical = Some(vec!["x-conformance-unimplemented".into()]);
    let (bytes, sig) = c.sign(&m);
    let r = c.fast_path(&c.envelope(&m, &bytes), &bytes, &sig).await?;
    problem(&r, 422, "unsupported-extension")
}

/// Commit of a delivery that does not exist.
async fn missing_delivery(c: &Context) -> std::result::Result<Raw, String> {
    let url = c.url("/deliveries/d_conformance_missing/commit").await?;
    c.client
        .send_signed(
            Method::POST,
            &url,
            Vec::new(),
            &[],
            &c.client.hop_key,
            now(),
        )
        .await
        .map_err(s)
}

async fn problem_details(c: &Context) -> R {
    // Every negative check above also requires problem+json with `omxp`.
    problem(&missing_delivery(c).await?, 404, "not-found")
}

async fn omxp_supports(c: &Context) -> R {
    let r = missing_delivery(c).await?;
    let Some(v) = r.headers.get("omxp-supports") else {
        return Ok(Outcome::Skip("absent (SHOULD send)".into()));
    };
    let v = v.to_str().map_err(s)?;
    let list: sfv::List = sfv::Parser::new(v)
        .parse()
        .map_err(|e| format!("{v:?} is not an RFC 8941 List: {e}"))?;
    if list.len() > 1 && v.split(',').any(|t| t.trim() == "none") {
        return Err(format!("{v:?}: `none` must stand alone"));
    }
    for m in &list {
        match m {
            sfv::ListEntry::Item(i) if i.bare_item.as_token().is_some() => {}
            _ => return Err(format!("{v:?}: members must be tokens")),
        }
    }
    Ok(Outcome::Pass(format!("OMXP-Supports: {v}")))
}
