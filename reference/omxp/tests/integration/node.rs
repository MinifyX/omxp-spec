//! `omxp-server` in-process: configuration, keys and policy across restarts,
//! key rotation and the admin API (`omxp::node`).

use omxp::node::{Admin, Config, start};
use omxp::testing::{Net, Node};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;

async fn call(
    addr: SocketAddr,
    token: &str,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (u16, Value) {
    let url = format!("http://{addr}{path}");
    let http = reqwest::Client::new();
    let mut req = if method == "GET" {
        http.get(&url)
    } else {
        http.post(&url)
    }
    .bearer_auth(token);
    if let Some(b) = body {
        req = req
            .header("content-type", "application/json")
            .body(b.to_string());
    }
    let resp = req.send().await.unwrap();
    let status = resp.status().as_u16();
    let bytes = resp.bytes().await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn config(dir: &std::path::Path) -> Config {
    let cert = rcgen::generate_simple_self_signed(vec!["mx.a.example".into()]).unwrap();
    std::fs::write(dir.join("tls.pem"), cert.cert.pem()).unwrap();
    std::fs::write(dir.join("tls.key"), cert.signing_key.serialize_pem()).unwrap();
    let d = dir.display();
    Config::parse(&format!(
        r#"
domain = "a.example"
listen = "127.0.0.1:0"
cert = "{d}/tls.pem"
key = "{d}/tls.key"
keys = "{d}/keys"
store = "{d}/state.sqlite"
admin = "127.0.0.1:0"
admin_token = "{d}/admin.token"
users = ["alice"]
# Nothing is looked up; no dependence on the host's resolver.
dns = ["127.0.0.1:9"]
"#
    ))
    .unwrap()
}

#[tokio::test]
async fn server_from_config_keeps_keys_and_rotates() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let cfg = config(dir.path());
    assert!(
        Config::parse(
            "domain = \"a.example\"\nlisten = \"0.0.0.0:443\"\ncert = \"c\"\nkey = \"k\"\nkeys = \"d\"\nstore = \"s\"\nadmin = \"0.0.0.0:8025\"\nadmin_token = \"t\""
        )
        .is_err(),
        "the admin API stays on loopback"
    );

    let r = start(&cfg).await.unwrap();
    let token = r.admin.token.clone();
    let k1 = r.server.policy().keys[0].pub_.clone();
    let (status, _) = call(r.admin_listen, "wrong", "GET", "/policy", None).await;
    assert_eq!(status, 403);
    let (status, v) = call(r.admin_listen, &token, "GET", "/policy", None).await;
    assert_eq!((status, v["current"].as_str()), (200, Some("k1")));

    // Without a log list the new key signs at once.
    let (status, v) = call(r.admin_listen, &token, "POST", "/keys/rotate", None).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["current"], "k2");
    let issued = r.server.policy().issued;
    drop(r);

    // Restart: same keys, same token, a later `issued`, k2 still signs.
    let r = start(&cfg).await.unwrap();
    assert_eq!(r.admin.token, token);
    let p = r.server.policy();
    assert_eq!(p.keys[0].pub_, k1);
    assert!(p.issued > issued);
    assert_eq!(r.server.hop_key().kid, "k2");
    let (status, _) = call(
        r.admin_listen,
        &token,
        "POST",
        "/keys/retire",
        Some(json!({ "kid": "k2" })),
    )
    .await;
    assert_eq!(status, 409, "the key in use stays");
    let (status, v) = call(
        r.admin_listen,
        &token,
        "POST",
        "/keys/retire",
        Some(json!({ "kid": "k1" })),
    )
    .await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(
        (v["keys"].clone(), v["retired"].clone()),
        (json!(["rcpt1", "k2"]), json!(["k1"]))
    );
    assert!(
        !dir.path().join("keys/k1.key").exists(),
        "retired key destroyed"
    );
    drop(r);

    let r = start(&cfg).await.unwrap();
    assert_eq!(r.server.policy().retired[0].kid, "k1");
    assert_eq!(r.server.hop_key().kid, "k2");
}

/// The admin API of two harness nodes: send with an attachment and a
/// read-receipt request, mailbox, agree, read status, reply, read, end.
#[tokio::test]
async fn admin_api_mail_flow() {
    let net = Net::new();
    let a = net.node("a.example").await;
    let b = net.node("b.example").await;
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let serve = |n: &Node| {
        let admin = Arc::new(Admin {
            server: n.server.clone(),
            users: ["alice", "bob"]
                .map(|u| format!("{u}@{}", n.domain))
                .to_vec(),
            keys: dir.path().into(),
            token: "secret".into(),
        });
        async move {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(l, admin.router()).await });
            addr
        }
    };
    let (aa, ba) = (serve(&a).await, serve(&b).await);
    let api = |addr, m, p: String, body| async move { call(addr, "secret", m, &p, body).await };

    let (s, sent) = api(
        aa,
        "POST",
        "/send".into(),
        Some(json!({
            "from": "alice@a.example", "to": ["bob@b.example"], "subject": "Photos",
            "text": "Hi Bob", "readReceipt": true,
            "attachments": [{ "name": "a.txt", "type": "text/plain", "data": omxp::b64(b"hello") }],
        })),
    )
    .await;
    assert_eq!(s, 200, "{sent}");
    assert_eq!(sent["receipts"][0]["status"], "delivered");
    let id = sent["id"].as_str().unwrap().to_string();

    let (_, inbox) = api(ba, "GET", "/mailbox/bob@b.example".into(), None).await;
    let m = &inbox[0];
    assert_eq!(
        (m["id"].as_str(), m["readReceiptRequested"].as_bool()),
        (Some(id.as_str()), Some(true))
    );
    assert_eq!(
        m["attachments"][0],
        json!({ "name": "a.txt", "type": "text/plain", "size": 5, "stored": true })
    );

    let (_, v) = api(ba, "POST", "/mailbox/bob@b.example/1/agree".into(), None).await;
    assert_eq!(v["sent"], "displayed");
    let (_, v) = api(aa, "GET", format!("/sent/alice@a.example/{id}"), None).await;
    assert!(
        v["requests"]["bob@b.example"]
            .as_str()
            .unwrap()
            .starts_with("displayed"),
        "{v}"
    );
    assert_eq!(v["readBy"][0]["who"], "bob@b.example");

    // Bob answers in the mutual round; Alice's first display answers him.
    let (s, v) = api(
        ba,
        "POST",
        "/send".into(),
        Some(json!({ "from": "bob@b.example", "text": "Thanks", "replyTo": 1 })),
    )
    .await;
    assert_eq!(s, 200, "{v}");
    let (_, v) = api(aa, "POST", "/mailbox/alice@a.example/1/read".into(), None).await;
    assert_eq!(
        (v["sent"].as_str(), v["message"]["inReplyTo"][0].as_str()),
        (Some("displayed"), Some(id.as_str()))
    );
    let (_, v) = api(ba, "POST", "/mailbox/bob@b.example/1/end".into(), None).await;
    assert!(v["ended"].as_str().unwrap().starts_with("t_"), "{v}");

    let (s, _) = api(aa, "GET", "/mailbox/erin@a.example".into(), None).await;
    assert_eq!(s, 404, "only configured users");
    let (s, _) = call(aa, "", "GET", "/mailbox/alice@a.example", None).await;
    assert_eq!(s, 403);
}
