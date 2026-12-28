//! I-JSON profile, JCS and model validation, against the repository examples.

use omxp::model::{Envelope, Message, Policy, Receipt, Tunnel, check_address, typed};
use omxp::{Code, ijson, jcs};
use serde_json::{Value, json};
use std::path::PathBuf;

fn code<T: std::fmt::Debug>(r: omxp::Result<T>) -> Code {
    r.expect_err("expected an error").code
}

fn example(name: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples")
        .join(name);
    std::fs::read(p).unwrap()
}

#[test]
fn ijson_profile() {
    let ok = |s: &str| ijson::check(s.as_bytes(), 1 << 20);
    ok(r#"{"a":[1,-9007199254740991,true,null,"x"]}"#).unwrap();
    assert_eq!(code(ok(r#"{"a":1,"a":2}"#)), Code::DuplicateKey);
    assert_eq!(code(ok(r#"{"a":1.5}"#)), Code::InvalidNumber);
    assert_eq!(code(ok(r#"{"a":1e3}"#)), Code::InvalidNumber);
    assert_eq!(code(ok(r#"{"a":9007199254740992}"#)), Code::InvalidNumber);
    assert_eq!(code(ok(r#"{"a":"\u0000"}"#)), Code::InvalidString);
    assert_eq!(code(ok("{\"a\":\"\u{FFFE}\"}")), Code::InvalidString);
    assert_eq!(code(ok(r#"{"a":"\ud800"}"#)), Code::InvalidJson);
    assert_eq!(code(ok("\u{FEFF}{}")), Code::InvalidJson);
    assert_eq!(code(ijson::check(b"[1,2,3]", 4)), Code::TooLarge);
    let nest = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
    ok(&nest(32)).unwrap();
    assert_eq!(code(ok(&nest(33))), Code::TooDeep);
}

#[test]
fn jcs_rfc8785() {
    // RFC 8785 §3.2.3 sorting example (UTF-16 code unit order).
    let v: Value = serde_json::from_str(r#"{"€":"Euro Sign","\r":"Carriage Return","דּ":"Hebrew Letter Dalet With Dagesh","1":"One","😀":"Emoji: Grinning Face","\u0080":"Control","ö":"Latin Small Letter O With Diaeresis"}"#).unwrap();
    let want = "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u{80}\":\"Control\",\"\u{f6}\":\"Latin Small Letter O With Diaeresis\",\"\u{20ac}\":\"Euro Sign\",\"\u{1f600}\":\"Emoji: Grinning Face\",\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}";
    assert_eq!(jcs::canonicalize(&v).unwrap(), want);
    // RFC 8785 §3.2.2.2 string example.
    let s: Value = serde_json::from_str(r#""€$\u000F\u000aA'\u0042\u0022\u005c\\\"\/""#).unwrap();
    assert_eq!(
        jcs::canonicalize(&s).unwrap(),
        r#""€$\u000f\nA'B\"\\\\\"/""#
    );
    assert_eq!(
        jcs::canonicalize(&json!({"b":[1,{"z":null,"a":false}],"a":-3})).unwrap(),
        r#"{"a":-3,"b":[1,{"a":false,"z":null}]}"#
    );
    assert_eq!(code(jcs::canonicalize(&json!(1.5))), Code::InvalidNumber);
}

#[test]
fn repository_examples_parse() {
    for m in [
        "message.json",
        "verification-message.json",
        "forwarded-message.json",
        "invoice-message.json",
        "event-message.json",
        "shipment-message.json",
        "delegated-message.json",
    ] {
        Message::parse(&example(m)).unwrap_or_else(|e| panic!("{m}: {e}"));
    }
    for e in ["envelope.json", "envelope-bridge.json"] {
        Envelope::parse(&example(e)).unwrap_or_else(|x| panic!("{e}: {x}"));
    }
    for r in [
        "receipt.json",
        "receipt-evidence.json",
        "receipt-relayed.json",
    ] {
        typed::<Receipt>(serde_json::from_slice(&example(r)).unwrap())
            .unwrap_or_else(|x| panic!("{r}: {x}"));
    }
    typed::<Tunnel>(serde_json::from_slice(&example("tunnel.json")).unwrap()).unwrap();
    for (p, d) in [("policy.json", "example.com"), ("policy-smtp-off.json", "")] {
        let v: Value = serde_json::from_slice(&example(p)).unwrap();
        let domain = if d.is_empty() {
            v["domain"].as_str().unwrap().to_string()
        } else {
            d.into()
        };
        let pol: Policy = typed(v).unwrap();
        pol.validate(&domain).unwrap_or_else(|x| panic!("{p}: {x}"));
    }
}

fn msg_with(edit: impl FnOnce(&mut Value)) -> omxp::Result<Message> {
    let mut v: Value = serde_json::from_slice(&example("message.json")).unwrap();
    edit(&mut v);
    Message::parse(&serde_json::to_vec(&v).unwrap())
}

#[test]
fn message_rules() {
    msg_with(|v| v["from"]["x-test:note"] = json!(1)).unwrap();
    assert_eq!(
        code(msg_with(|v| v["from"]["note"] = json!(1))),
        Code::Schema
    );
    assert_eq!(code(msg_with(|v| v["unknown"] = json!(1))), Code::Schema);
    assert_eq!(
        code(msg_with(
            |v| v["attachments"][0]["name"] = json!("invoice\u{202e}fdp.exe")
        )),
        Code::InvalidFileName
    );
    assert_eq!(
        code(msg_with(|v| v["attachments"][0]["name"] = json!(".hidden"))),
        Code::InvalidFileName
    );
    assert_eq!(
        code(msg_with(|v| v["from"]["name"] = json!("Ali\u{200b}ce"))),
        Code::InvalidDisplayString
    );
    assert_eq!(
        code(msg_with(|v| v["subject"] = json!("tag\u{e0041}"))),
        Code::InvalidDisplayString
    );
    assert_eq!(
        code(msg_with(|v| v["subject"] = json!("e\u{301}"))),
        Code::InvalidDisplayString
    );
    msg_with(|v| v["from"]["name"] = json!("👩\u{200d}💻")).unwrap();
    assert_eq!(
        code(msg_with(
            |v| v["from"]["address"] = json!("alice@Example.com")
        )),
        Code::InvalidAddress
    );
    assert_eq!(
        code(msg_with(|v| v["auto"] = json!("generated"))),
        Code::Schema
    );
    assert_eq!(code(msg_with(|v| v["list"] = Value::Null)), Code::Schema);
    assert_eq!(
        code(msg_with(|v| v["verification"] = json!({"code": "1"}))),
        Code::Schema
    );
    assert_eq!(
        code(msg_with(
            |v| v["body"][1]["content"] = json!("<img src=\"cid:sha256:00\">")
        )),
        Code::DanglingCid
    );
    assert_eq!(
        code(msg_with(
            |v| v["actor"] =
                json!([{"type": "agent", "id": "agent:x", "onBehalfOf": "sam@example.com"}])
        )),
        Code::Schema
    );
    let actors = json!([{"type": "human", "address": "sam@example.com", "onBehalfOf": "alice@example.com"}, {"type": "agent", "id": "agent:x", "onBehalfOf": "sam@example.com"}]);
    // Only the owner asks or consents (01 §4.6.1): no readReceipt with actor.
    assert_eq!(
        code(msg_with(|v| v["actor"] = actors.clone())),
        Code::Schema
    );
    msg_with(|v| {
        let o = v.as_object_mut().unwrap();
        o.remove("readReceipt");
        o.remove("readConsents");
        o.insert("actor".into(), actors.clone());
    })
    .unwrap();
}

#[test]
fn address_rules() {
    for ok in [
        "alice@example.com",
        "a.b+c@example.com",
        "jörg@example.com",
        "o'neil@example.org",
    ] {
        check_address(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
    }
    for bad in [
        ".a@example.com",
        "a.@example.com",
        "a..b@example.com",
        "a b@example.com",
        "\"q\"@example.com",
        "a\u{200b}b@example.com",
        "a\u{e0041}@example.com",
        "a@example",
        "a@exa_mple.com",
        &format!("{}@example.com", "x".repeat(65)),
    ] {
        assert_eq!(code(check_address(bad)), Code::InvalidAddress, "{bad}");
    }
}
