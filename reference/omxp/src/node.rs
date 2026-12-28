//! A standalone domain server (bin `omxp-server`): configuration from a TOML
//! file, start-up of `Server` with status task, automatic logging and a
//! saved policy, and a local admin API that stands in for a submission API
//! (JMAP, 05): send, mailbox, read, agree, end a round, read status and key
//! rotation. Feature `dns`. See implementations/omxp-ref.md.

use crate::discovery::{Discovery, HttpConfig, Mode};
use crate::dns::DnsResolver;
use crate::dns::hickory_resolver::proto::dnssec::TrustAnchors;
use crate::keys::{KeyPair, load_or_create_seed};
use crate::log::Logger;
use crate::model::{KeyUse, Message, Policy, Stage};
use crate::read_receipt::ReadState;
use crate::server::{ApiError, Server, serve, tls_config};
use crate::transparency::{LogInfo, LogList};
use crate::{Code, Error, Result, now, sha256_id};
use axum::Json;
use axum::extract::{DefaultBodyLimit, Path as UrlPath, Request, State};
use axum::http::HeaderMap;
use axum::middleware::Next;
use axum::response::Response;
use axum::routing::{get, post};
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// `omxp-server` configuration (TOML, see reference/demo/).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub domain: String,
    /// Public `endpoint`; default `https://mx.<domain>/omxp/v1`.
    pub endpoint: Option<String>,
    /// Delivery API listener, e.g. `0.0.0.0:443`.
    pub listen: SocketAddr,
    /// TLS certificate chain (PEM) for the endpoint host and `omxp.<domain>`.
    pub cert: PathBuf,
    /// Its PKCS#8 private key (PEM).
    pub key: PathBuf,
    /// Directory of the key seeds (`<kid>.key`, created if missing) and the
    /// published policy (`policy.json`).
    pub keys: PathBuf,
    /// SQLite file for read-receipt and status-update state.
    pub store: PathBuf,
    /// Admin API listener; loopback addresses only.
    pub admin: SocketAddr,
    /// Admin token file (created if missing, mode 0600).
    pub admin_token: PathBuf,
    /// Local parts of the mailboxes.
    #[serde(default)]
    pub users: Vec<String>,
    #[serde(default = "coexist")]
    pub stage: Stage,
    /// `off`, `audit` or `enforce` (12 §10).
    #[serde(default = "off")]
    pub transparency: String,
    /// Log list entries (12 §6), one JSON file each as `omxp-log --info`
    /// writes them.
    #[serde(default)]
    pub logs: Vec<PathBuf>,
    /// Seconds between rounds of logging and monitoring.
    #[serde(default = "sixty")]
    pub log_every: u64,
    /// Upstream DNS servers; empty: the system configuration.
    #[serde(default)]
    pub dns: Vec<SocketAddr>,
    /// DNSKEY records (zone file format) replacing the root trust anchors.
    pub trust_anchor: Option<PathBuf>,
    /// Test CA (PEM) replacing the web PKI roots. TEST ONLY.
    pub test_ca: Option<PathBuf>,
    /// Non-global addresses that may be contacted (01 §2.5).
    #[serde(default)]
    pub allow_ips: Vec<IpAddr>,
}

fn coexist() -> Stage {
    Stage::Coexist
}
fn off() -> String {
    "off".into()
}
fn sixty() -> u64 {
    60
}

fn io(path: &Path) -> impl Fn(std::io::Error) -> Error + '_ {
    move |e| Error::new(Code::Schema, format!("{}: {e}", path.display()))
}

fn read(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).map_err(io(path))
}

impl Config {
    pub fn parse(text: &str) -> Result<Config> {
        let c: Config =
            toml::from_str(text).map_err(|e| Error::new(Code::Schema, e.to_string()))?;
        if !c.admin.ip().is_loopback() {
            return Err(Error::new(Code::Schema, "admin must be a loopback address"));
        }
        Ok(c)
    }

    pub fn load(path: &Path) -> Result<Config> {
        Config::parse(&read(path)?)
    }

    pub fn endpoint(&self) -> String {
        self.endpoint
            .clone()
            .unwrap_or_else(|| format!("https://mx.{}/omxp/v1", self.domain))
    }

    fn mode(&self) -> Result<Mode> {
        match self.transparency.as_str() {
            "off" => Ok(Mode::Off),
            "audit" => Ok(Mode::Audit),
            "enforce" => Ok(Mode::Enforce),
            m => Err(Error::new(Code::Schema, format!("transparency {m:?}"))),
        }
    }
}

/// Discovery over the DNSSEC-validating resolver, shared by `omxp-server`
/// and `omxp-log`.
pub fn discovery(
    dns: &[SocketAddr],
    trust_anchor: Option<&Path>,
    test_ca: Option<&Path>,
    allow_ips: Vec<IpAddr>,
) -> Result<Arc<Discovery>> {
    let anchors = match trust_anchor {
        Some(p) => Some(
            TrustAnchors::from_file(p)
                .map_err(|e| Error::new(Code::Schema, format!("{}: {e}", p.display())))?,
        ),
        None => None,
    };
    let test_roots = match test_ca {
        Some(p) => crate::pem_to_der(&read(p)?)?,
        None => vec![],
    };
    let resolver = DnsResolver::new(dns, anchors)?;
    Ok(Arc::new(Discovery::new(
        Arc::new(resolver),
        &HttpConfig {
            test_roots,
            allow_ips,
        },
    )))
}

/// The key `<dir>/<kid>.key`, which must exist.
fn existing_key(dir: &Path, domain: &str, kid: &str) -> Result<KeyPair> {
    let path = dir.join(format!("{kid}.key"));
    if !path.exists() {
        return Err(Error::new(
            Code::Schema,
            format!("{}: missing key of the saved policy", path.display()),
        ));
    }
    Ok(KeyPair::from_seed(domain, kid, load_or_create_seed(&path)?))
}

/// The policy to publish and the private keys of its active `message` keys:
/// the saved `policy.json` with its keys, else a new one with key `k1`.
/// Config values (endpoint, stage) win; it is re-signed with a later
/// `issued`.
fn own_policy(cfg: &Config, rcpt: &KeyPair) -> Result<(Policy, Vec<KeyPair>)> {
    let saved = cfg.keys.join("policy.json");
    let (mut p, held) = if saved.exists() {
        let p = Policy::parse(read(&saved)?.as_bytes(), &cfg.domain)?;
        let held = p
            .keys
            .iter()
            .filter(|k| k.use_.contains(&KeyUse::Message))
            .map(|k| {
                let kp = existing_key(&cfg.keys, &cfg.domain, &k.kid)?;
                if kp.pub_b64() != k.pub_ {
                    return Err(Error::new(
                        Code::Schema,
                        format!("{}.key does not match", k.kid),
                    ));
                }
                Ok(kp)
            })
            .collect::<Result<Vec<_>>>()?;
        (p, held)
    } else {
        let k1 = KeyPair::from_seed(
            &cfg.domain,
            "k1",
            load_or_create_seed(&cfg.keys.join("k1.key"))?,
        );
        let keys = [
            k1.policy_key(&[KeyUse::Message, KeyUse::Hop]),
            rcpt.policy_key(&[KeyUse::Receipt]),
        ];
        let p = Policy::new(&cfg.domain, &cfg.endpoint(), cfg.stage, keys.to_vec());
        (p, vec![k1])
    };
    if !p
        .keys
        .iter()
        .any(|k| k.kid == rcpt.kid && k.pub_ == rcpt.pub_b64())
    {
        return Err(Error::new(
            Code::Schema,
            "rcpt1.key does not match the saved policy",
        ));
    }
    p.endpoint = cfg.endpoint();
    p.stage = cfg.stage;
    p.issued = crate::format_time(now().max(crate::parse_time(&p.issued)? + 1));
    crate::keys::sign_policy(&mut p, &held.iter().collect::<Vec<_>>())?;
    p.validate(&cfg.domain)?;
    Ok((p, held))
}

/// Writes `policy.json` (via a temporary file and rename).
fn save_policy(dir: &Path, p: &Policy) -> Result<()> {
    let tmp = dir.join("policy.json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(p).expect("serializable")).map_err(io(&tmp))?;
    std::fs::rename(&tmp, dir.join("policy.json")).map_err(io(dir))
}

/// Saves the policy `server` publishes now, then deletes the seed files of
/// its retired keys (01 §3.4: destroy the retired private key). One caller
/// at a time, so an older snapshot never overwrites a newer policy and the
/// temporary file is not written twice. Returns the saved `issued`.
fn persist(server: &Server, dir: &Path) -> Result<String> {
    static SAVING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = SAVING.lock().unwrap_or_else(|e| e.into_inner());
    let p = server.policy();
    save_policy(dir, &p)?;
    for k in &p.retired {
        let path = dir.join(format!("{}.key", k.kid));
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(io(&path)(e)),
            _ => {}
        }
    }
    Ok(p.issued)
}

/// A started server; dropping it stops every task.
pub struct Running {
    pub server: Arc<Server>,
    pub admin: Arc<Admin>,
    /// Bound addresses (useful with port 0).
    pub listen: SocketAddr,
    pub admin_listen: SocketAddr,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// Starts the server of `cfg`: delivery API over TLS, status task, logger
/// (with a log list), a task that saves the policy when it changes, and
/// the admin API.
pub async fn start(cfg: &Config) -> Result<Running> {
    std::fs::create_dir_all(&cfg.keys).map_err(io(&cfg.keys))?;
    let rcpt = KeyPair::from_seed(
        &cfg.domain,
        "rcpt1",
        load_or_create_seed(&cfg.keys.join("rcpt1.key"))?,
    );
    let (policy, held) = own_policy(cfg, &rcpt)?;
    save_policy(&cfg.keys, &policy)?;
    let logs = LogList {
        updated: None,
        logs: cfg
            .logs
            .iter()
            .map(|p| crate::ijson::parse::<LogInfo>(read(p)?.as_bytes(), 64 * 1024))
            .collect::<Result<_>>()?,
    };
    let d = discovery(
        &cfg.dns,
        cfg.trust_anchor.as_deref(),
        cfg.test_ca.as_deref(),
        cfg.allow_ips.clone(),
    )?;
    d.set_mode(cfg.mode()?, logs.clone());
    let server = Arc::new(Server::open(policy, held[0].clone(), rcpt, d, &cfg.store)?);
    server.set_own_keys(held);
    for u in &cfg.users {
        server.add_mailbox(&format!("{u}@{}", cfg.domain));
    }

    let certs = crate::pem_to_der(&read(&cfg.cert)?)?;
    let key = crate::pem_to_der(&read(&cfg.key)?)?
        .into_iter()
        .next()
        .ok_or_else(|| Error::new(Code::Schema, "key: no PEM block"))?;
    let listener = tokio::net::TcpListener::bind(cfg.listen)
        .await
        .map_err(|e| Error::new(Code::Schema, format!("listen {}: {e}", cfg.listen)))?;
    let listen = listener.local_addr().expect("addr");
    let mut tasks = vec![
        tokio::spawn(serve(
            listener,
            tls_config(certs, key),
            server.clone().router(),
        )),
        server.spawn_status_task(std::time::Duration::from_secs(5)),
    ];
    if !logs.logs.is_empty() {
        let logger = Arc::new(Logger::new(logs, vec![]));
        tasks.push(logger.spawn(
            server.clone(),
            std::time::Duration::from_secs(cfg.log_every),
        ));
    }
    // shortcut: a logger republish in the last 2 s before a crash is not
    // saved (the next round logs again); save on every change if that matters.
    let (s, dir) = (server.clone(), cfg.keys.clone());
    tasks.push(tokio::spawn(async move {
        let mut saved = s.policy().issued;
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
        loop {
            tick.tick().await;
            if s.policy().issued != saved {
                match persist(&s, &dir) {
                    Ok(issued) => saved = issued,
                    Err(e) => eprintln!("omxp: saving the policy: {e}"),
                }
            }
        }
    }));

    let admin = Arc::new(Admin {
        server: server.clone(),
        users: cfg
            .users
            .iter()
            .map(|u| format!("{u}@{}", cfg.domain))
            .collect(),
        keys: cfg.keys.clone(),
        token: crate::hex(&load_or_create_seed(&cfg.admin_token)?),
    });
    let l = tokio::net::TcpListener::bind(cfg.admin)
        .await
        .map_err(|e| Error::new(Code::Schema, format!("admin {}: {e}", cfg.admin)))?;
    let admin_listen = l.local_addr().expect("addr");
    let router = admin.clone().router();
    tasks.push(tokio::spawn(async move {
        let _ = axum::serve(l, router).await;
    }));
    Ok(Running {
        server,
        admin,
        listen,
        admin_listen,
        tasks,
    })
}

// ---------------------------------------------------------------- admin API

/// The admin API: plain HTTP on a loopback address, every request with
/// `Authorization: Bearer <token>`. The token holder acts for every local
/// user, like a submission server that has authenticated them.
pub struct Admin {
    pub server: Arc<Server>,
    /// Full addresses of the local mailboxes.
    pub users: Vec<String>,
    /// Key directory (new keys are created here, retired ones deleted).
    pub keys: PathBuf,
    pub token: String,
}

type AdminResult = std::result::Result<Json<Value>, ApiError>;

/// Constant-time comparison (the length is not secret).
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

async fn auth(
    State(a): State<Arc<Admin>>,
    headers: HeaderMap,
    req: Request,
    next: Next,
) -> std::result::Result<Response, ApiError> {
    let got = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if !same(got.as_bytes(), a.token.as_bytes()) {
        return Err(Error::new(Code::Unauthorized, "admin token").into());
    }
    Ok(next.run(req).await)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SendReq {
    from: String,
    #[serde(default)]
    to: Vec<String>,
    subject: Option<String>,
    text: String,
    #[serde(default)]
    attachments: Vec<AttachReq>,
    #[serde(default)]
    read_receipt: bool,
    /// Answer message N (1-based) of the sender's mailbox in its thread.
    reply_to: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachReq {
    name: String,
    #[serde(rename = "type")]
    type_: String,
    /// Standard base64.
    data: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetireReq {
    kid: String,
}

impl Admin {
    pub fn router(self: Arc<Self>) -> axum::Router {
        axum::Router::new()
            .route("/send", post(send))
            .route("/mailbox/{user}", get(mailbox))
            .route("/mailbox/{user}/{n}/{action}", post(act))
            .route("/sent/{user}/{id}", get(sent))
            .route("/policy", get(policy))
            .route("/keys/rotate", post(rotate))
            .route("/keys/retire", post(retire))
            .layer(axum::middleware::from_fn_with_state(self.clone(), auth))
            .layer(DefaultBodyLimit::max(16 << 20))
            .with_state(self)
    }

    fn user(&self, user: &str) -> Result<()> {
        if self.users.iter().any(|u| u == user) {
            Ok(())
        } else {
            Err(Error::new(Code::NotFound, format!("no mailbox {user}")))
        }
    }

    /// Message `n` (1-based) of `user`'s mailbox.
    fn stored(&self, user: &str, n: usize) -> Result<crate::server::Stored> {
        self.user(user)?;
        self.server
            .mailbox(user)
            .get(n.wrapping_sub(1))
            .cloned()
            .ok_or_else(|| Error::new(Code::NotFound, format!("{user} has no message {n}")))
    }

    /// The policy with the kid that signs now.
    fn keys_view(&self) -> Value {
        let p = self.server.policy();
        json!({
            "current": self.server.hop_key().kid,
            "keys": p.keys.iter().map(|k| &k.kid).collect::<Vec<_>>(),
            "retired": p.retired.iter().map(|k| &k.kid).collect::<Vec<_>>(),
            "logProofs": p.transparency.len(),
            "pending": self.server.pending().is_some(),
        })
    }
}

fn bad(m: impl Into<String>) -> ApiError {
    Error::new(Code::Schema, m).into()
}

async fn send(State(a): State<Arc<Admin>>, Json(r): Json<SendReq>) -> AdminResult {
    a.user(&r.from)?;
    let mut to = r.to;
    let (mut thread, mut in_reply_to) = (
        format!("t_{}", crate::hex(&crate::random_bytes::<16>())),
        None,
    );
    if let Some(n) = r.reply_to {
        let s = a.stored(&r.from, n)?;
        let orig = Message::parse(&s.bytes)?;
        if to.is_empty() {
            to.push(orig.from.address);
        }
        thread = orig.thread;
        in_reply_to = Some(vec![s.id]);
    }
    let mut blobs = vec![];
    let mut attachments = vec![];
    for at in &r.attachments {
        use base64::Engine;
        let data = base64::engine::general_purpose::STANDARD
            .decode(&at.data)
            .map_err(|_| bad("attachment data is not base64"))?;
        attachments.push(json!({
            "blob": sha256_id(&data),
            "size": data.len(),
            "type": at.type_,
            "name": at.name,
            "disposition": "attachment",
        }));
        blobs.push(data);
    }
    let mut m = json!({
        "omxp": 1,
        "class": "personal",
        "from": { "address": r.from },
        "to": to.iter().map(|a| json!({ "address": a })).collect::<Vec<_>>(),
        "date": crate::format_time(now()),
        "nonce": crate::hex(&crate::random_bytes::<12>()),
        "thread": thread,
        "body": [{ "type": "text/plain", "content": r.text }],
    });
    if let Some(s) = r.subject {
        m["subject"] = json!(s);
    }
    if let Some(v) = in_reply_to {
        m["inReplyTo"] = json!(v);
    }
    if !attachments.is_empty() {
        m["attachments"] = json!(attachments);
    }
    if r.read_receipt {
        m["readReceipt"] = json!("requested");
    }
    let m: Message = serde_json::from_value(m).map_err(|e| bad(e.to_string()))?;
    m.validate()?;
    let (id, delivered) = a.server.send_with_blobs(m, &blobs).await?;
    let receipts: Vec<_> = delivered.iter().flat_map(|d| &d.receipts).collect();
    Ok(Json(json!({ "id": id, "receipts": receipts })))
}

async fn mailbox(State(a): State<Arc<Admin>>, UrlPath(user): UrlPath<String>) -> AdminResult {
    a.user(&user)?;
    let mut out = vec![];
    for (i, s) in a.server.mailbox(&user).iter().enumerate() {
        let m = Message::parse(&s.bytes)?;
        out.push(json!({
            "n": i + 1,
            "id": s.id,
            "from": m.from.address,
            "via": s.delivering,
            "subject": m.subject,
            "text": m.body.first().and_then(|b| b.content.clone()),
            "thread": m.thread,
            "readReceiptRequested": m.read_receipt.is_some(),
            "logConfirmed": s.log_confirmed,
            "attachments": m.attachments.iter().flatten().map(|at| json!({
                "name": at.name, "type": at.type_, "size": at.size,
                "stored": a.server.blob(&at.blob).is_some(),
            })).collect::<Vec<_>>(),
            "wrappedLayers": s.layers.len(),
        }));
    }
    Ok(Json(json!(out)))
}

/// `read` (the user displays it: answers mutual requests and automatic
/// agreement), `agree` (to its read-receipt request), `end` (the mutual
/// round of its thread).
async fn act(
    State(a): State<Arc<Admin>>,
    UrlPath((user, n, action)): UrlPath<(String, usize, String)>,
) -> AdminResult {
    let s = a.stored(&user, n)?;
    let t = now();
    let sent = |r: Option<crate::model::Receipt>| json!(r.map(|r| r.status));
    match action.as_str() {
        "read" => {
            let r = a.server.display(&s.id, &user, t).await?;
            let msg: Value = serde_json::from_slice(&s.bytes).map_err(|e| bad(e.to_string()))?;
            Ok(Json(json!({ "message": msg, "sent": sent(r) })))
        }
        "agree" => {
            let r = a.server.agree_read_receipt(&s.id, &user, t).await?;
            Ok(Json(json!({ "sent": sent(Some(r)) })))
        }
        "end" => {
            let thread = Message::parse(&s.bytes)?.thread;
            a.server.end_mutual(&user, &thread, t).await?;
            Ok(Json(json!({ "ended": thread })))
        }
        _ => Err(Error::new(Code::NotFound, format!("no action {action}")).into()),
    }
}

/// Read status of a sent message: the state of each request and "read by".
async fn sent(
    State(a): State<Arc<Admin>>,
    UrlPath((user, id)): UrlPath<(String, String)>,
) -> AdminResult {
    a.user(&user)?;
    let t = now();
    let m = a.server.state.lock().unwrap().book.message(&user, &id);
    let m = m.ok_or_else(|| Error::new(Code::NotFound, format!("{user} sent no {id}")))?;
    let mut requests = serde_json::Map::new();
    for rcpt in m.visible_recipients() {
        let v = match a.server.read_state(&user, &id, rcpt, t) {
            None => Value::Null,
            Some(ReadState::Requested) => json!("requested"),
            Some(ReadState::Displayed(at)) => {
                json!(format!("displayed {}", crate::format_time(at)))
            }
            Some(ReadState::Declined) => json!("declined"),
        };
        requests.insert(rcpt.into(), v);
    }
    let read_by: Vec<_> = a
        .server
        .read_by(&user, &id)
        .into_iter()
        .map(|(who, at)| json!({ "who": who, "at": crate::format_time(at) }))
        .collect();
    Ok(Json(json!({ "requests": requests, "readBy": read_by })))
}

async fn policy(State(a): State<Arc<Admin>>) -> AdminResult {
    let mut v = a.keys_view();
    v["policy"] = serde_json::to_value(a.server.policy()).expect("serializable");
    Ok(Json(v))
}

/// A new key `k<N>` (seed file created), published endorsed once its key set
/// is logged (at once without a log list); it signs from then on (see
/// `Server::hop_key`).
async fn rotate(State(a): State<Arc<Admin>>) -> AdminResult {
    let p = a.server.policy();
    let taken = |kid: &str| {
        p.keys
            .iter()
            .chain(&p.retired)
            .chain(&p.revoked)
            .any(|k| k.kid == kid)
            || a.keys.join(format!("{kid}.key")).exists()
    };
    let kid = (2..)
        .map(|n| format!("k{n}"))
        .find(|k| !taken(k))
        .expect("free kid");
    let seed = load_or_create_seed(&a.keys.join(format!("{kid}.key")))?;
    a.server
        .rotate_key(KeyPair::from_seed(&a.server.domain, &kid, seed), now())?;
    persist(&a.server, &a.keys)?;
    Ok(Json(a.keys_view()))
}

/// Retires an own key: `validFrom` is when its seed file was written; the
/// file is deleted once the retirement is published and saved.
async fn retire(State(a): State<Arc<Admin>>, Json(r): Json<RetireReq>) -> AdminResult {
    if r.kid.contains(['/', '\\', '.']) {
        return Err(bad("invalid kid"));
    }
    let path = a.keys.join(format!("{}.key", r.kid));
    let from = std::fs::metadata(&path)
        .and_then(|m| m.modified())
        .map_err(io(&path))?
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    a.server.retire_key(&r.kid, from, now())?;
    persist(&a.server, &a.keys)?;
    Ok(Json(a.keys_view()))
}

/// Calls the admin API of the server configured in `cfg` (the CLI side).
pub async fn admin_call(
    cfg: &Config,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> Result<Value> {
    let token = read(&cfg.admin_token)?;
    let url = format!("http://{}{path}", cfg.admin);
    let http = reqwest::Client::new();
    let mut req = match method {
        "GET" => http.get(&url),
        _ => http.post(&url),
    }
    .bearer_auth(token.trim());
    if let Some(b) = body {
        req = req
            .header("content-type", "application/json")
            .body(b.to_string());
    }
    let resp = req
        .send()
        .await
        .map_err(|e| Error::new(Code::Http, e.to_string()))?;
    let ok = resp.status().is_success();
    let body = resp
        .bytes()
        .await
        .map_err(|e| Error::new(Code::Http, e.to_string()))?;
    let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    if ok {
        Ok(v)
    } else {
        Err(Error::new(
            Code::Http,
            v["detail"]
                .as_str()
                .unwrap_or("admin API error")
                .to_string(),
        ))
    }
}
