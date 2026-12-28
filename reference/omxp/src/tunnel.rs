//! Tunnelled OMXP over SMTP (06 §5): build the RFC 5322 message with the
//! tunnel part, parse it back, and verify binding and message (06 §5.4).
//! No SMTP server: these are the conversion functions only. The legacy view
//! is a minimal subset of 06 §4 (addresses, subject, date, IDs, text/html
//! bodies, blobs); list, actor, verification and content headers are not
//! generated.

use crate::authz::{check_fresh, may_deliver};
use crate::keys::{KeyPair, Purpose};
use crate::model::{KeyUse, Mailbox, Message, Policy, Tunnel, domain_of};
use crate::receipt::{sign_object, verify_object};
use crate::{
    Code, Context, Error, MAX_MESSAGE_SIZE, Result, b64, format_time, ijson, msgsig, sha256_id,
};
use base64::Engine;
use mail_parser::{MessageParser, MimeHeaders};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

pub const MAX_BINDING: usize = 32 * 1024;
pub const MAX_BINDING_RCPT: usize = 25;

/// Creates and signs a binding with a `hop` key of an authorised delivering domain.
pub fn create_binding(
    msg_bytes: &[u8],
    msg: &Message,
    signature: &str,
    rcpt: &[String],
    created: i64,
    key: &KeyPair,
) -> Result<Tunnel> {
    let mut v = json!({
        "omxpTunnel": 1,
        "message": sha256_id(msg_bytes),
        "signature": signature,
        "from": msg.from.address,
        "rcpt": rcpt,
        "class": msg.class,
        "created": format_time(created),
    });
    sign_object(&mut v, Context::TunnelBinding, key)?;
    Ok(serde_json::from_value(v).expect("round trip"))
}

fn b64_lines(data: &[u8]) -> String {
    let s = b64(data);
    let mut out = String::new();
    for chunk in s.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(chunk).expect("ascii"));
        out.push_str("\r\n");
    }
    out
}

/// RFC 2047 B-encoding for non-ASCII header text, folded into encoded words
/// of at most 45 input bytes.
fn encode_header_text(s: &str) -> String {
    if s.is_ascii() {
        return s.to_string();
    }
    let mut words = Vec::new();
    let mut cur = String::new();
    for c in s.chars() {
        if cur.len() + c.len_utf8() > 45 {
            words.push(std::mem::take(&mut cur));
        }
        cur.push(c);
    }
    words.push(cur);
    words
        .iter()
        .map(|w| format!("=?UTF-8?B?{}?=", b64(w.as_bytes())))
        .collect::<Vec<_>>()
        .join("\r\n ")
}

fn mailbox_header(m: &Mailbox) -> String {
    match &m.name {
        Some(n) if n.is_ascii() => format!(
            "\"{}\" <{}>",
            n.replace('\\', "\\\\").replace('"', "\\\""),
            m.address
        ),
        Some(n) => format!("{} <{}>", encode_header_text(n), m.address),
        None => format!("<{}>", m.address),
    }
}

fn part(out: &mut String, boundary: &str, headers: &[String], body: &str) {
    out.push_str(&format!("--{boundary}\r\n"));
    for h in headers {
        out.push_str(h);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    out.push_str(body);
}

/// Builds the RFC 5322 message of 06 §5.1. `blobs` holds the bytes of every
/// blob the message references. Output is deterministic (boundaries derive
/// from the message ID), so it can serve as a test vector.
pub fn build_mime(
    msg_bytes: &[u8],
    msg: &Message,
    binding: &Tunnel,
    blobs: &[Vec<u8>],
) -> Result<Vec<u8>> {
    let id = sha256_id(msg_bytes);
    let hex = &id[7..];
    let b = |n: u8| format!("=_omxp_{n}_{}", &hex[..16]);
    let by_id: HashMap<String, &Vec<u8>> = blobs.iter().map(|x| (sha256_id(x), x)).collect();

    let date = time::OffsetDateTime::from_unix_timestamp(crate::parse_time(&msg.date)?)
        .expect("range")
        .format(&time::format_description::well_known::Rfc2822)
        .expect("formattable");
    let mut out = String::new();
    out.push_str(&format!(
        "From: {}\r\n",
        mailbox_header(&Mailbox {
            address: msg.from.address.clone(),
            name: msg.from.name.clone()
        })
    ));
    for (name, list) in [
        ("To", &msg.to),
        ("Cc", &msg.cc),
        ("Reply-To", &msg.reply_to),
    ] {
        let l: Vec<String> = list.iter().flatten().map(mailbox_header).collect();
        if !l.is_empty() {
            out.push_str(&format!("{name}: {}\r\n", l.join(",\r\n ")));
        }
    }
    if let Some(s) = &msg.subject {
        out.push_str(&format!("Subject: {}\r\n", encode_header_text(s)));
    }
    out.push_str(&format!("Date: {date}\r\n"));
    out.push_str(&format!("Message-ID: <{hex}@omxp.invalid>\r\n"));
    out.push_str(&format!("OMXP-Message-ID: {id}\r\n"));
    out.push_str(&format!("OMXP-Class: {}\r\n", msg.class.as_str()));
    out.push_str("MIME-Version: 1.0\r\n");
    out.push_str(&format!(
        "Content-Type: multipart/mixed; boundary=\"{}\"\r\n\r\n",
        b(1)
    ));

    // Legacy view: inline text alternatives.
    let mut alt = String::new();
    for p in msg.body.iter().filter(|p| p.content.is_some()) {
        part(
            &mut alt,
            &b(2),
            &[
                format!("Content-Type: {}; charset=utf-8", p.type_),
                "Content-Transfer-Encoding: base64".into(),
            ],
            &b64_lines(legacy_body(p).as_bytes()),
        );
    }
    alt.push_str(&format!("--{}--\r\n", b(2)));
    part(
        &mut out,
        &b(1),
        &[format!(
            "Content-Type: multipart/alternative; boundary=\"{}\"",
            b(2)
        )],
        &alt,
    );

    // Every referenced blob exactly once.
    let mut meta: BTreeMap<String, (String, Option<String>, &str)> = BTreeMap::new();
    for a in msg.attachments.iter().flatten() {
        let disp = match a.disposition {
            Some(crate::model::Disposition::Inline) => "inline",
            _ => "attachment",
        };
        meta.entry(a.blob.clone())
            .or_insert((a.type_.clone(), a.name.clone(), disp));
    }
    for p in &msg.body {
        if let Some(bl) = &p.blob {
            meta.entry(bl.clone())
                .or_insert((p.type_.clone(), None, "inline"));
        }
    }
    if let Some(f) = &msg.forwarded {
        meta.entry(f.original.clone()).or_insert((
            "application/omxp-message+json".into(),
            None,
            "attachment",
        ));
    }
    for (bid, (ctype, name, disp)) in &meta {
        let data = by_id
            .get(bid)
            .ok_or_else(|| Error::new(Code::Incomplete, format!("blob {bid} not supplied")))?;
        let disposition = match name {
            Some(n) if n.is_ascii() => format!(
                "Content-Disposition: {disp}; filename=\"{}\"",
                n.replace('"', "")
            ),
            Some(n) => format!("Content-Disposition: {disp}; filename*=utf-8''{}", pct(n)),
            None => format!("Content-Disposition: {disp}"),
        };
        part(
            &mut out,
            &b(1),
            &[
                format!("Content-Type: {ctype}"),
                "Content-Transfer-Encoding: base64".into(),
                format!("Content-ID: <{}>", content_id(bid)),
                disposition,
            ],
            &b64_lines(data),
        );
    }

    // The tunnel, last part.
    let binding_bytes = serde_json::to_vec(binding).expect("serializable");
    let mut rel = String::new();
    part(
        &mut rel,
        &b(3),
        &[
            "Content-Type: application/omxp-tunnel+json".into(),
            "Content-Transfer-Encoding: base64".into(),
            "Content-Disposition: inline; filename=\"omxp-signature.json\"".into(),
        ],
        &b64_lines(&binding_bytes),
    );
    part(
        &mut rel,
        &b(3),
        &[
            "Content-Type: application/omxp-message+json".into(),
            "Content-Transfer-Encoding: base64".into(),
        ],
        &b64_lines(msg_bytes),
    );
    rel.push_str(&format!("--{}--\r\n", b(3)));
    part(
        &mut out,
        &b(1),
        &[format!(
            "Content-Type: multipart/related; type=\"application/omxp-tunnel+json\"; boundary=\"{}\"",
            b(3)
        )],
        &rel,
    );
    out.push_str(&format!("--{}--\r\n", b(1)));
    Ok(out.into_bytes())
}

/// MIME `Content-ID` (msg-id syntax) of blob `sha256:<hex>` (06 §4, §5.1).
fn content_id(bid: &str) -> String {
    format!("{}{BLOB_CID_SUFFIX}", bid.trim_start_matches("sha256:"))
}

const BLOB_CID_SUFFIX: &str = "@blob.omxp.invalid";

/// Legacy body text: HTML `cid:sha256:<hex>` becomes `cid:<hex>@blob.omxp.invalid` (06 §4).
fn legacy_body(p: &crate::model::BodyPart) -> String {
    let c = p.content.as_deref().unwrap_or("");
    if p.type_ != "text/html" {
        return c.to_string();
    }
    let mut out = String::with_capacity(c.len());
    let mut rest = c;
    while let Some(i) = rest.find("cid:sha256:") {
        let hex_len = rest[i + 11..]
            .bytes()
            .take_while(u8::is_ascii_hexdigit)
            .count();
        let hex = &rest[i + 11..i + 11 + hex_len];
        out.push_str(&rest[..i]);
        out.push_str(&format!("cid:{hex}{BLOB_CID_SUFFIX}"));
        rest = &rest[i + 11 + hex_len..];
    }
    out.push_str(rest);
    out
}

fn pct(s: &str) -> String {
    s.bytes()
        .map(|c| {
            if c.is_ascii_alphanumeric() || b".-_".contains(&c) {
                (c as char).to_string()
            } else {
                format!("%{c:02X}")
            }
        })
        .collect()
}

/// The parts of a tunnel, before verification.
#[derive(Debug, Clone)]
pub struct ParsedTunnel {
    pub binding: Tunnel,
    pub binding_value: Value,
    pub message_bytes: Vec<u8>,
    pub message: Message,
    /// Address of the RFC 5322 `From`.
    pub from_header: Option<String>,
    pub blobs: HashMap<String, Vec<u8>>,
}

impl ParsedTunnel {
    /// Domains whose policies `verify` needs (author, binding signer, message signers).
    pub fn domains(&self) -> Result<BTreeSet<String>> {
        let mut d = BTreeSet::from([self.message.author_domain().to_string()]);
        d.insert(crate::model::split_key_id(&self.binding.by)?.0.to_string());
        for s in msgsig::parse(&self.binding.signature)? {
            d.insert(s.domain);
        }
        Ok(d)
    }
}

/// Decoded body of a MIME part, with a size cap checked before decoding.
fn decoded(raw: &[u8], p: &mail_parser::MessagePart, limit: usize) -> Result<Vec<u8>> {
    let body = &raw[p.raw_body_offset() as usize..p.raw_end_offset() as usize];
    match p.encoding {
        mail_parser::Encoding::Base64 => {
            if body.len() > limit / 3 * 4 + limit / 38 + 16 {
                return Err(Error::new(Code::TooLarge, "tunnel part too large"));
            }
            let clean: Vec<u8> = body
                .iter()
                .copied()
                .filter(|c| !c.is_ascii_whitespace())
                .collect();
            base64::engine::general_purpose::STANDARD
                .decode(clean)
                .map_err(|_| Error::new(Code::TunnelInvalid, "bad base64"))
        }
        _ => {
            let c = p.contents();
            if c.len() > limit {
                return Err(Error::new(Code::TooLarge, "tunnel part too large"));
            }
            Ok(c.to_vec())
        }
    }
}

/// Extracts binding, message and blob parts (06 §5.4 step 1).
pub fn parse(raw: &[u8]) -> Result<ParsedTunnel> {
    let bad = |m: &str| Error::new(Code::TunnelInvalid, m.to_string());
    let m = MessageParser::default()
        .parse(raw)
        .ok_or_else(|| bad("not an RFC 5322 message"))?;
    let (mut binding, mut message, mut blobs) = (Vec::new(), Vec::new(), HashMap::new());
    for p in &m.parts {
        let ct = p
            .content_type()
            .map(|c| format!("{}/{}", c.ctype(), c.subtype().unwrap_or("")).to_ascii_lowercase());
        match ct.as_deref() {
            Some("application/omxp-tunnel+json") => binding.push(decoded(raw, p, MAX_BINDING)?),
            Some("application/omxp-message+json") if p.content_id().is_none() => {
                message.push(decoded(raw, p, MAX_MESSAGE_SIZE)?)
            }
            _ => {
                if let Some(hex) = p.content_id().and_then(|c| c.strip_suffix(BLOB_CID_SUFFIX)) {
                    blobs.insert(format!("sha256:{hex}"), decoded(raw, p, usize::MAX / 2)?);
                }
            }
        }
    }
    if binding.len() != 1 || message.len() != 1 {
        return Err(bad(
            "need exactly one tunnel binding and one tunnelled message",
        ));
    }
    let (binding_bytes, message_bytes) = (binding.remove(0), message.remove(0));
    ijson::check(&binding_bytes, MAX_BINDING)?;
    let binding_value: Value =
        serde_json::from_slice(&binding_bytes).map_err(|e| bad(&e.to_string()))?;
    let binding: Tunnel = crate::model::typed(binding_value.clone())?;
    let message = Message::parse(&message_bytes)?;
    let from_header = m
        .from()
        .and_then(|a| a.first())
        .and_then(|a| a.address())
        .map(str::to_string);
    Ok(ParsedTunnel {
        binding,
        binding_value,
        message_bytes,
        message,
        from_header,
        blobs,
    })
}

/// Result of a verified tunnel: which SMTP recipients get `omxp-tunnelled`.
#[derive(Debug, Clone)]
pub struct Verified {
    pub tunnelled: Vec<String>,
    /// `RCPT TO` addresses not in the binding: no `omxp-tunnelled` label.
    pub unbound: Vec<String>,
}

/// Verifies a parsed tunnel (06 §5.4 steps 2–6) for the SMTP transaction's
/// `RCPT TO` list (before alias expansion). Step 7 (dedup) is the caller's
/// storage concern. `policy` returns already fetched policies.
pub fn verify(
    t: &ParsedTunnel,
    rcpt_to: &[String],
    now: i64,
    policy: &dyn Fn(&str) -> Option<Arc<Policy>>,
) -> Result<Verified> {
    let b = &t.binding;
    let m = &t.message;
    let missing = |d: &str| Error::new(Code::UnknownKey, format!("no policy for {d}"));
    if b.omxp_tunnel != 1 {
        return Err(Error::new(Code::Schema, "omxpTunnel must be 1"));
    }
    // 2. Signatures. Keys retired after `created` still count (SMTP queues).
    if sha256_id(&t.message_bytes) != b.message {
        return Err(Error::new(
            Code::TunnelInvalid,
            "message hash differs from binding",
        ));
    }
    let created = crate::parse_time(&b.created)?;
    let purpose = Purpose::Stored { at: created };
    let signers = msgsig::verify_message(&t.message_bytes, &b.signature, m, now, purpose, policy)?;
    let author = policy(m.author_domain()).ok_or_else(|| missing(m.author_domain()))?;
    let (by_domain, _) = crate::model::split_key_id(&b.by)?;
    may_deliver(&author, by_domain, &m.from.address, m.class, now)?;
    // Rule 1: a delegate binds only messages it signed itself.
    if by_domain != author.domain
        && author.operator.as_deref() != Some(by_domain)
        && !signers.iter().any(|s| s == by_domain)
    {
        return Err(Error::new(
            Code::Unauthorized,
            "a delegate may only bind messages it signed",
        ));
    }
    let mut by_policy = (*policy(by_domain).ok_or_else(|| missing(by_domain))?).clone();
    // An author with critical `pq-sig` binds its operator and delegates too (01 §3.5).
    if crate::keys::pq_critical(&author) {
        by_policy
            .critical
            .get_or_insert_with(Vec::new)
            .push(crate::keys::PQ_SIG.into());
    }
    verify_object(
        &t.binding_value,
        Context::TunnelBinding,
        &by_policy,
        KeyUse::Hop,
        purpose,
    )?;
    // 3. Alignment.
    if b.from != m.from.address
        || t.from_header.as_deref() != Some(m.from.address.as_str())
        || b.class != m.class
    {
        return Err(Error::new(
            Code::Mismatch,
            "binding, message and From are not aligned",
        ));
    }
    // 4. Recipient binding: one recipient domain, no duplicates.
    let rd = b.rcpt.first().map(|r| domain_of(r)).unwrap_or("");
    if b.rcpt.is_empty()
        || b.rcpt.len() > MAX_BINDING_RCPT
        || b.rcpt.iter().any(|r| domain_of(r) != rd)
        || b.rcpt.iter().collect::<BTreeSet<_>>().len() != b.rcpt.len()
    {
        return Err(Error::new(
            Code::TunnelInvalid,
            "binding rcpt: 1 to 25 unique addresses of one domain",
        ));
    }
    let (tunnelled, unbound): (Vec<String>, Vec<String>) =
        rcpt_to.iter().cloned().partition(|r| b.rcpt.contains(r));
    if tunnelled.is_empty() {
        return Err(Error::new(
            Code::TunnelRecipient,
            "no RCPT TO is bound by the tunnel",
        ));
    }
    // 5. Freshness.
    check_fresh(&b.created, now)?;
    check_fresh(&m.date, now)?;
    // 6. Blobs.
    for id in m.referenced_blobs() {
        match t.blobs.get(&id) {
            Some(bytes) if sha256_id(bytes) == id => {}
            Some(_) => {
                return Err(Error::new(
                    Code::BlobMismatch,
                    format!("part {id} does not hash to its Content-ID"),
                ));
            }
            None => return Err(Error::new(Code::Incomplete, format!("blob {id} missing"))),
        }
    }
    Ok(Verified { tunnelled, unbound })
}

/// Receiver decision for SMTP mail claiming `From` in a domain at `stage`
/// (06 §8.1, last column), for a receiver that honours stages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmtpVerdict {
    Accept(crate::model::Provenance),
    /// `550 5.7.1`.
    Reject,
}

/// `tunnel_ok`: tunnel verified for this recipient; `dmarc_pass`: SMTP
/// authentication for the `From` domain; `trusted_forwarder`: the forwarder
/// exception conditions 1 and 2 hold.
pub fn smtp_verdict(
    stage: Option<crate::model::Stage>,
    tunnel_ok: bool,
    dmarc_pass: bool,
    trusted_forwarder: bool,
) -> SmtpVerdict {
    use crate::model::{Provenance::*, Stage};
    if tunnel_ok {
        return SmtpVerdict::Accept(OmxpTunnelled);
    }
    match stage {
        Some(Stage::SmtpOff) => SmtpVerdict::Reject,
        Some(Stage::Enforce) if !(trusted_forwarder && dmarc_pass) => SmtpVerdict::Reject,
        _ if dmarc_pass => SmtpVerdict::Accept(SmtpAuthenticated),
        _ => SmtpVerdict::Accept(SmtpUnauthenticated),
    }
}
