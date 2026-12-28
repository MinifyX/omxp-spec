//! End-to-end encryption (13): sealed messages with HPKE and X-Wing,
//! encrypted blobs (RFC 8188), Padmé padding, recovery keys, key backups and
//! archive copies. Records, pins and labels are in [`record`], the
//! device-mode client in [`device`], the server side in [`server`], MLS
//! commit ordering in [`home`] and MLS groups (feature `mls`) in [`mls`].
//!
//! Only established primitives: HPKE (crate `hpke`, RFC 9180) with the
//! X-Wing KEM `MLKEM768-X25519`, AES-GCM and HKDF from `ring`, ECVRF from
//! `vrf-rfc9381`, MLS from `openmls`.

pub mod device;
pub mod home;
#[cfg(feature = "mls")]
pub mod mls;
pub mod record;
pub mod server;
pub mod vectors;

use crate::{Code, Error, Result, b64u, b64u_decode, jcs, sha256_id};
use hpke::kem::XWing;
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
use ring::aead::{AES_128_GCM, AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Extension name (13 §13).
pub const E2EE: &str = "e2ee";
/// Media type of a sealed outer object (13 §5.2).
pub const SEALED_TYPE: &str = "application/omxp-sealed+json";
/// HPKE KEM ID of X-Wing (draft-ietf-hpke-pq; provisional, 13 §16).
pub const KEM_ID: u16 = 0x647a;
/// Length of an X-Wing encapsulation key.
pub const XWING_PUB_LEN: usize = 1216;
/// Length of an X-Wing ciphertext (`enc`).
pub const XWING_ENC_LEN: usize = 1120;
/// Minimum padded plaintext size (13 §5.1).
pub const MIN_PADDED: usize = 1024;
/// RFC 8188 record size for blobs (13 §5.4).
pub const BLOB_RECORD_SIZE: u32 = 65_536;

type Aead = hpke::aead::AesGcm256;
type Kdf = hpke::kdf::HkdfSha256;

fn crypto(m: &str) -> Error {
    Error::new(Code::SealedMismatch, m.to_string())
}

fn invalid(m: impl Into<String>) -> Error {
    Error::new(Code::SealedInvalid, m)
}

// ------------------------------------------------------------ randomness

/// The OS random source as an HPKE `CryptoRng`.
pub struct OsRng;

impl hpke::rand_core::TryRng for OsRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
        Ok(u32::from_le_bytes(crate::random_bytes()))
    }
    fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
        Ok(u64::from_le_bytes(crate::random_bytes()))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Self::Error> {
        getrandom::fill(dst).expect("OS random source");
        Ok(())
    }
}
impl hpke::rand_core::TryCryptoRng for OsRng {}

/// TEST ONLY: a deterministic byte stream, SHA-256(seed || counter), so
/// test vectors are reproducible. Never use it for real keys or messages.
pub struct TestRng {
    seed: Vec<u8>,
    counter: u64,
    buf: Vec<u8>,
}

impl TestRng {
    pub fn new(seed: &[u8]) -> TestRng {
        TestRng {
            seed: seed.to_vec(),
            counter: 0,
            buf: vec![],
        }
    }

    pub fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut b = [0u8; N];
        self.fill(&mut b);
        b
    }

    fn fill(&mut self, dst: &mut [u8]) {
        for d in dst {
            if self.buf.is_empty() {
                let mut h = Sha256::new();
                h.update(&self.seed);
                h.update(self.counter.to_be_bytes());
                self.counter += 1;
                self.buf = h.finalize().to_vec();
                self.buf.reverse();
            }
            *d = self.buf.pop().expect("refilled");
        }
    }
}

impl hpke::rand_core::TryRng for TestRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
        Ok(u32::from_le_bytes(self.bytes()))
    }
    fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
        Ok(u64::from_le_bytes(self.bytes()))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Self::Error> {
        self.fill(dst);
        Ok(())
    }
}
impl hpke::rand_core::TryCryptoRng for TestRng {}

/// Randomness for sealing: the OS, or a [`TestRng`] for vectors.
pub enum Rand<'a> {
    Os,
    Test(&'a mut TestRng),
}

impl Rand<'_> {
    pub fn bytes<const N: usize>(&mut self) -> [u8; N] {
        match self {
            Rand::Os => crate::random_bytes(),
            Rand::Test(r) => r.bytes(),
        }
    }
}

// ------------------------------------------------------------ X-Wing keys

/// A user encryption key (13 §4.1): X-Wing, the private key is the 32-byte
/// X-Wing seed.
#[derive(Clone)]
pub struct XWingKey {
    pub kid: String,
    seed: [u8; 32],
    sk: <XWing as hpke::Kem>::PrivateKey,
}

impl std::fmt::Debug for XWingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "XWingKey({})", self.kid)
    }
}

impl XWingKey {
    pub fn from_seed(kid: &str, seed: [u8; 32]) -> XWingKey {
        let sk = <XWing as hpke::Kem>::PrivateKey::from_bytes(&seed).expect("32-byte seed");
        XWingKey {
            kid: kid.into(),
            seed,
            sk,
        }
    }

    pub fn generate(kid: &str) -> XWingKey {
        XWingKey::from_seed(kid, crate::random_bytes())
    }

    pub fn seed(&self) -> [u8; 32] {
        self.seed
    }

    /// The 1216-byte encapsulation key.
    pub fn public(&self) -> Vec<u8> {
        XWing::sk_to_pk(&self.sk).to_bytes().to_vec()
    }

    pub fn pub_b64(&self) -> String {
        b64u(&self.public())
    }
}

/// One wrap of a content key (13 §5.3).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Wrap {
    pub kid: String,
    pub enc: String,
    pub ct: String,
}

/// `"OMXP/1 sealed-wrap" || 0x00 || JCS({message, rcpt})` (13 §5.3).
pub fn wrap_info(message: &str, rcpt: &str) -> Vec<u8> {
    let mut v = b"OMXP/1 sealed-wrap\0".to_vec();
    let j = jcs::canonicalize(&json!({ "message": message, "rcpt": rcpt })).expect("JCS");
    v.extend_from_slice(j.as_bytes());
    v
}

/// HPKE base mode `Seal` of `cek` to the X-Wing key `pub_` (13 §5.3).
pub fn wrap_cek(
    kid: &str,
    pub_: &[u8],
    cek: &[u8; 32],
    message: &str,
    rcpt: &str,
    rand: &mut Rand,
) -> Result<Wrap> {
    let pk = <XWing as hpke::Kem>::PublicKey::from_bytes(pub_)
        .map_err(|_| invalid("X-Wing public key is not 1216 bytes"))?;
    let info = wrap_info(message, rcpt);
    let r = match rand {
        Rand::Os => hpke::single_shot_seal_with_rng::<Aead, Kdf, XWing>(
            &OpModeS::Base,
            &pk,
            &info,
            cek,
            b"",
            &mut OsRng,
        ),
        Rand::Test(t) => hpke::single_shot_seal_with_rng::<Aead, Kdf, XWing>(
            &OpModeS::Base,
            &pk,
            &info,
            cek,
            b"",
            *t,
        ),
    };
    let (enc, ct) = r.map_err(|e| crypto(&format!("HPKE seal: {e}")))?;
    Ok(Wrap {
        kid: kid.into(),
        enc: b64u(&enc.to_bytes()),
        ct: b64u(&ct),
    })
}

/// HPKE base mode `Open` of a wrap; fails for another message or recipient.
pub fn unwrap_cek(key: &XWingKey, w: &Wrap, message: &str, rcpt: &str) -> Result<[u8; 32]> {
    let enc = <XWing as hpke::Kem>::EncappedKey::from_bytes(&b64u_decode(&w.enc)?)
        .map_err(|_| invalid("enc is not an X-Wing ciphertext"))?;
    let pt = hpke::single_shot_open::<Aead, Kdf, XWing>(
        &OpModeR::Base,
        &key.sk,
        &enc,
        &wrap_info(message, rcpt),
        &b64u_decode(&w.ct)?,
        b"",
    )
    .map_err(|_| crypto("wrap does not open with this key, message and recipient"))?;
    pt.try_into()
        .map_err(|_| crypto("wrapped content key is not 32 bytes"))
}

// ------------------------------------------------------------ AEAD, HKDF

struct Len(usize);
impl ring::hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-SHA256 (RFC 5869).
pub fn hkdf(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) {
    ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, salt)
        .extract(ikm)
        .expand(&[info], Len(out.len()))
        .and_then(|okm| okm.fill(out))
        .expect("HKDF output length");
}

fn aead_key(key: &[u8]) -> LessSafeKey {
    let alg = if key.len() == 16 {
        &AES_128_GCM
    } else {
        &AES_256_GCM
    };
    LessSafeKey::new(UnboundKey::new(alg, key).expect("AES key length"))
}

/// AES-GCM seal (key of 16 or 32 bytes); returns ciphertext with tag.
pub fn aead_seal(key: &[u8], nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    let mut buf = pt.to_vec();
    aead_key(key)
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(aad),
            &mut buf,
        )
        .expect("AES-GCM seal");
    buf
}

pub fn aead_open(key: &[u8], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    let mut buf = ct.to_vec();
    let n = aead_key(key)
        .open_in_place(
            Nonce::assume_unique_for_key(*nonce),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| crypto("AEAD tag does not verify"))?
        .len();
    buf.truncate(n);
    Ok(buf)
}

// ------------------------------------------------------------ plaintext

/// Padmé (Nikitin et al., PETS 2019): the padded length of `len`.
pub fn padme(len: usize) -> usize {
    if len < 2 {
        return len;
    }
    let e = usize::BITS - 1 - len.leading_zeros();
    let s = u32::BITS - e.leading_zeros();
    let mask = (1usize << (e - s)) - 1;
    (len + mask) & !mask
}

/// `uint32(len(sig)) || sig || uint32(len(msg)) || msg || zeros`, padded
/// to the Padmé size of at least 1024 bytes (13 §5.1).
pub fn frame(sig: &str, msg: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(8 + sig.len() + msg.len());
    v.extend_from_slice(&(sig.len() as u32).to_be_bytes());
    v.extend_from_slice(sig.as_bytes());
    v.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    v.extend_from_slice(msg);
    v.resize(padme(v.len().max(MIN_PADDED)), 0);
    v
}

/// Splits a plaintext into (signature, message); the padding must be zeros.
pub fn unframe(pt: &[u8]) -> Result<(String, Vec<u8>)> {
    let bad = || crypto("malformed sealed plaintext");
    let take = |at: usize| -> Result<(usize, usize)> {
        let n = pt.get(at..at + 4).ok_or_else(bad)?;
        let n = u32::from_be_bytes(n.try_into().expect("4 bytes")) as usize;
        let end = at
            .checked_add(4 + n)
            .filter(|e| *e <= pt.len())
            .ok_or_else(bad)?;
        Ok((at + 4, end))
    };
    let (s0, s1) = take(0)?;
    let (m0, m1) = take(s1)?;
    if pt[m1..].iter().any(|b| *b != 0) {
        return Err(crypto("padding is not all zero bytes"));
    }
    let sig = String::from_utf8(pt[s0..s1].to_vec()).map_err(|_| bad())?;
    Ok((sig, pt[m0..m1].to_vec()))
}

// ------------------------------------------------------------ outer object

/// The outer object of a sealed message (13 §5.2). Extension fields are not
/// allowed: they would be visible metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Outer {
    pub omxp: u8,
    pub sealed: String,
    pub from: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_epoch: Option<u64>,
    pub date: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aead: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    pub ct: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<Value>,
}

impl Outer {
    /// Strict parse: I-JSON, no unknown or extension members, field rules
    /// per kind.
    pub fn parse(bytes: &[u8]) -> Result<Outer> {
        let v = crate::model::parse_value(bytes, crate::MAX_MESSAGE_SIZE)?;
        if v.as_object()
            .is_some_and(|o| o.keys().any(|k| k.contains(':')))
        {
            return Err(invalid(
                "extension fields are not allowed in the outer object",
            ));
        }
        let o: Outer =
            serde_json::from_value(v).map_err(|e| invalid(format!("outer object: {e}")))?;
        crate::model::check_address(&o.from)?;
        crate::parse_time(&o.date)?;
        if o.omxp != 1 {
            return Err(invalid("omxp must be 1"));
        }
        let hpke = o.sealed == "hpke";
        let ok = match o.sealed.as_str() {
            "hpke" => {
                o.inner.is_some()
                    && o.aead.as_deref() == Some("AES-256-GCM")
                    && o.nonce.is_some()
                    && o.commit.is_none()
            }
            "mls" => {
                o.aead.is_none() && o.nonce.is_none() && (o.inner.is_some() != o.commit.is_some())
            }
            "mls-welcome" => {
                o.aead.is_none() && o.nonce.is_none() && o.inner.is_none() && o.commit.is_none()
            }
            _ => false,
        };
        if !ok {
            return Err(invalid(format!(
                "fields do not match sealed {:?}",
                o.sealed
            )));
        }
        if let Some(i) = &o.inner {
            crate::model::check_hash(i)?;
        }
        if hpke && b64u_decode(o.nonce.as_deref().unwrap_or(""))?.len() != 12 {
            return Err(invalid("nonce is not 12 bytes"));
        }
        Ok(o)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("serializable")
    }

    /// `aad`: JCS of the outer object without `ct` (13 §5.2).
    pub fn aad(&self) -> Vec<u8> {
        let mut v = serde_json::to_value(self).expect("serializable");
        v.as_object_mut().expect("object").remove("ct");
        jcs::canonicalize(&v).expect("JCS").into_bytes()
    }
}

/// Payload of the `sealed-inner` signature: JCS of `{from, message}` (13 §5.1).
pub fn inner_payload(from: &str, inner_id: &str) -> Vec<u8> {
    jcs::canonicalize(&json!({ "from": from, "message": inner_id }))
        .expect("JCS")
        .into_bytes()
}

/// Seals an inner message (bytes and its `sealed-inner` signature) into an
/// `hpke` outer object. Returns the outer object and the content key.
pub fn seal(
    inner: &[u8],
    inner_sig: &str,
    from: &str,
    from_epoch: Option<u64>,
    date: &str,
    rand: &mut Rand,
) -> (Outer, [u8; 32]) {
    let cek: [u8; 32] = rand.bytes();
    let nonce: [u8; 12] = rand.bytes();
    let mut o = Outer {
        omxp: 1,
        sealed: "hpke".into(),
        from: from.into(),
        from_epoch,
        date: date.into(),
        inner: Some(sha256_id(inner)),
        aead: Some("AES-256-GCM".into()),
        nonce: Some(b64u(&nonce)),
        ct: String::new(),
        commit: None,
    };
    let ct = aead_seal(&cek, &nonce, &o.aad(), &frame(inner_sig, inner));
    o.ct = b64u(&ct);
    (o, cek)
}

/// Decrypts an `hpke` outer object with its content key and checks that the
/// inner message hashes to `inner` (13 §5.6 rule 5, first part). Returns
/// (`sealed-inner` signature, inner message bytes).
pub fn open(o: &Outer, cek: &[u8; 32]) -> Result<(String, Vec<u8>)> {
    let nonce: [u8; 12] = b64u_decode(o.nonce.as_deref().unwrap_or(""))?
        .try_into()
        .map_err(|_| invalid("nonce is not 12 bytes"))?;
    let pt = aead_open(cek, &nonce, &o.aad(), &b64u_decode(&o.ct)?)?;
    let (sig, msg) = unframe(&pt)?;
    if Some(sha256_id(&msg)) != o.inner {
        return Err(crypto("inner message does not hash to inner"));
    }
    Ok((sig, msg))
}

/// 13 §5.6 rule 5 after decryption: the `sealed-inner` signature of the
/// author domain, the inner message's own checks (01 §5), its alignment
/// with the outer object, and blobs referenced exactly as `declared`, each
/// with `key`. Errors are `sealed-mismatch`.
pub fn verify_inner(
    o: &Outer,
    sig: &str,
    bytes: &[u8],
    author: &crate::model::Policy,
    declared: &[crate::model::BlobRef],
    purpose: crate::keys::Purpose,
) -> Result<crate::model::Message> {
    let fail = |m: String| Error::new(Code::SealedMismatch, m);
    if author.domain != crate::model::domain_of(&o.from) {
        return Err(fail("policy of another domain than the author's".into()));
    }
    crate::msgsig::verify_domain(
        crate::Context::SealedInner,
        &inner_payload(&o.from, &sha256_id(bytes)),
        sig,
        author,
        purpose,
    )
    .map_err(|e| fail(format!("sealed-inner signature: {}", e.detail)))?;
    let m = crate::model::Message::parse(bytes)
        .map_err(|e| fail(format!("inner message: {}", e.detail)))?;
    if m.from.address != o.from || m.from.epoch != o.from_epoch || m.date != o.date {
        return Err(fail(
            "inner from, epoch or date differ from the outer object".into(),
        ));
    }
    // The domain signed without seeing the content (13 §5.6 rule 5).
    if m.class == crate::model::Class::Verification || m.verification.is_some() {
        return Err(fail("verification messages are never sealed".into()));
    }
    if m.forwarded.is_some() {
        // shortcut: sealed forwarding (13 §10.3) is not implemented.
        return Err(fail("sealed wrapped originals are not supported".into()));
    }
    let referenced = m.referenced_blobs();
    let declared_ids: std::collections::BTreeSet<String> =
        declared.iter().map(|b| b.id.clone()).collect();
    let keyed =
        m.attachments.iter().flatten().all(|a| {
            a.key.is_some() && declared.iter().any(|b| b.id == a.blob && b.size == a.size)
        }) && m.body.iter().all(|p| p.blob.is_none() || p.key.is_some());
    if referenced != declared_ids || !keyed {
        return Err(fail(
            "inner blobs differ from the envelope or lack keys".into(),
        ));
    }
    Ok(m)
}

// ------------------------------------------------------------ blobs (RFC 8188)

/// Encodes `data` with the `aes128gcm` content coding of RFC 8188 under the
/// 16-byte input key `ikm`, salt `salt`, record size 65 536, padded with
/// zeros towards the Padmé size within the last record (13 §5.4).
/// shortcut: padding never adds records, so a blob whose last record is
/// nearly full is padded less than Padmé asks (a SHOULD).
pub fn blob_encrypt(data: &[u8], ikm: &[u8; 16], salt: &[u8; 16]) -> Vec<u8> {
    let rs = BLOB_RECORD_SIZE as usize;
    let (key, nonce) = blob_keys(ikm, salt);
    let mut out = salt.to_vec();
    out.extend_from_slice(&BLOB_RECORD_SIZE.to_be_bytes());
    out.push(0);
    let chunk = rs - 17;
    let n = data.len() / chunk + 1;
    let last_room = rs - 17 - (data.len() - (n - 1) * chunk);
    let pad = (padme(data.len()) - data.len()).min(last_room);
    for (i, part) in (0..n).map(|i| (i, &data[i * chunk..((i + 1) * chunk).min(data.len())])) {
        let mut pt = part.to_vec();
        if i + 1 < n {
            pt.push(1);
        } else {
            pt.push(2);
            pt.resize(pt.len() + pad, 0);
        }
        out.extend(aead_seal(&key, &record_nonce(&nonce, i as u64), b"", &pt));
    }
    out
}

/// Decodes an RFC 8188 blob; every record's tag and delimiter is checked,
/// and a blob that fails is rejected whole (13 §5.4).
pub fn blob_decrypt(enc: &[u8], ikm: &[u8; 16]) -> Result<Vec<u8>> {
    let bad = |m: &str| Error::new(Code::BlobMismatch, format!("encrypted blob: {m}"));
    if enc.len() < 21 {
        return Err(bad("too short"));
    }
    let salt: [u8; 16] = enc[..16].try_into().expect("16");
    let rs = u32::from_be_bytes(enc[16..20].try_into().expect("4")) as usize;
    let idlen = enc[20] as usize;
    if rs < 18 || enc.len() < 21 + idlen {
        return Err(bad("bad header"));
    }
    let (key, nonce) = blob_keys(ikm, &salt);
    let body = &enc[21 + idlen..];
    let records: Vec<&[u8]> = body.chunks(rs).collect();
    let mut out = Vec::new();
    for (i, r) in records.iter().enumerate() {
        let last = i + 1 == records.len();
        let mut pt = aead_open(&key, &record_nonce(&nonce, i as u64), b"", r)
            .map_err(|_| bad("record tag does not verify"))?;
        while pt.last() == Some(&0) {
            pt.pop();
        }
        match (pt.pop(), last) {
            (Some(2), true) | (Some(1), false) => {}
            _ => return Err(bad("bad record delimiter")),
        }
        out.extend(pt);
    }
    if records.is_empty() {
        return Err(bad("no records"));
    }
    Ok(out)
}

fn blob_keys(ikm: &[u8; 16], salt: &[u8; 16]) -> ([u8; 16], [u8; 12]) {
    let (mut key, mut nonce) = ([0u8; 16], [0u8; 12]);
    hkdf(ikm, salt, b"Content-Encoding: aes128gcm\0", &mut key);
    hkdf(ikm, salt, b"Content-Encoding: nonce\0", &mut nonce);
    (key, nonce)
}

fn record_nonce(base: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut n = *base;
    for (i, b) in seq.to_be_bytes().iter().enumerate() {
        n[4 + i] ^= b;
    }
    n
}

/// An encrypted blob ready to upload: the bytes, and the key that goes into
/// the attachment's `key`.
pub struct SealedBlob {
    pub bytes: Vec<u8>,
    pub key: String,
}

/// Encrypts a blob with a fresh random key and salt (keyed blob IDs).
pub fn seal_blob(data: &[u8], rand: &mut Rand) -> SealedBlob {
    let ikm: [u8; 16] = rand.bytes();
    let salt: [u8; 16] = rand.bytes();
    SealedBlob {
        bytes: blob_encrypt(data, &ikm, &salt),
        key: b64u(&ikm),
    }
}

pub fn open_blob(enc: &[u8], key: &str) -> Result<Vec<u8>> {
    let ikm: [u8; 16] = b64u_decode(key)?
        .try_into()
        .map_err(|_| invalid("blob key is not 16 bytes"))?;
    blob_decrypt(enc, &ikm)
}

// ------------------------------------------------------------ recovery (13 §9)

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// The 160-bit recovery key (13 §9.1).
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryKey(pub [u8; 20]);

impl std::fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryKey(..)")
    }
}

fn base32(bits: &[u8], chars: usize) -> String {
    (0..chars)
        .map(|i| {
            let v = (0..5).fold(0usize, |acc, j| {
                let bit = i * 5 + j;
                acc << 1 | ((bits[bit / 8] >> (7 - bit % 8)) & 1) as usize
            });
            CROCKFORD[v] as char
        })
        .collect()
}

impl RecoveryKey {
    pub fn generate() -> RecoveryKey {
        RecoveryKey(crate::random_bytes())
    }

    /// 32 Crockford base32 characters in groups of four, then four check
    /// characters (the first 20 bits of SHA-256 of the key).
    pub fn display(&self) -> String {
        let mut s = base32(&self.0, 32);
        s.push_str(&base32(&Sha256::digest(self.0), 4));
        s.as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).expect("ASCII"))
            .collect::<Vec<_>>()
            .join("-")
    }

    /// Parses what the user typed: case, `-` and spaces ignored, `I`/`L`
    /// read as `1` and `O` as `0`; the check characters must match.
    pub fn parse(s: &str) -> Result<RecoveryKey> {
        let bad = || Error::new(Code::Schema, "not a recovery key");
        let (mut bits, mut norm) = (Vec::new(), String::new());
        for c in s.chars().filter(|c| !matches!(c, '-' | ' ')) {
            let c = match c.to_ascii_uppercase() {
                'I' | 'L' => '1',
                'O' => '0',
                c => c,
            };
            let v = CROCKFORD
                .iter()
                .position(|x| *x as char == c)
                .ok_or_else(bad)?;
            norm.push(c);
            bits.extend((0..5).rev().map(|j| (v >> j) & 1));
        }
        if bits.len() != 36 * 5 {
            return Err(bad());
        }
        let mut key = [0u8; 20];
        for (i, b) in bits[..160].iter().enumerate() {
            key[i / 8] |= (*b as u8) << (7 - i % 8);
        }
        let k = RecoveryKey(key);
        if k.display().replace('-', "")[32..] != norm[32..] {
            return Err(Error::new(
                Code::Schema,
                "recovery key check characters differ",
            ));
        }
        Ok(k)
    }
}

/// The encrypted key backup (13 §9.2).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KeyBackup {
    pub omxp: u8,
    #[serde(rename = "type")]
    pub type_: String,
    pub address: String,
    pub epoch: u64,
    pub version: u64,
    pub updated: String,
    pub salt: String,
    pub aead: String,
    pub nonce: String,
    pub ct: String,
}

impl KeyBackup {
    fn aad(&self) -> Vec<u8> {
        let mut v = serde_json::to_value(self).expect("serializable");
        v.as_object_mut().expect("object").remove("ct");
        jcs::canonicalize(&v).expect("JCS").into_bytes()
    }

    /// `sha256:` of the exact bytes stored (the record's `backup.hash`).
    pub fn hash(bytes: &[u8]) -> String {
        sha256_id(bytes)
    }
}

fn backup_key(rk: &RecoveryKey, salt: &[u8], address: &str, epoch: u64) -> [u8; 32] {
    let info = format!("OMXP/1 key-backup\0{address}\0{epoch}");
    let mut k = [0u8; 32];
    hkdf(&rk.0, salt, info.as_bytes(), &mut k);
    k
}

/// Encrypts the backup plaintext (JSON, 13 §9.2) under the recovery key.
#[allow(clippy::too_many_arguments)]
pub fn seal_backup(
    rk: &RecoveryKey,
    address: &str,
    epoch: u64,
    version: u64,
    updated: &str,
    plaintext: &Value,
    rand: &mut Rand,
) -> Result<KeyBackup> {
    let salt: [u8; 32] = rand.bytes();
    let nonce: [u8; 12] = rand.bytes();
    let mut b = KeyBackup {
        omxp: 1,
        type_: "key-backup".into(),
        address: address.into(),
        epoch,
        version,
        updated: updated.into(),
        salt: b64u(&salt),
        aead: "AES-256-GCM".into(),
        nonce: b64u(&nonce),
        ct: String::new(),
    };
    let key = backup_key(rk, &salt, address, epoch);
    let pt = serde_json::to_vec(plaintext).expect("serializable");
    b.ct = b64u(&aead_seal(&key, &nonce, &b.aad(), &pt));
    if b.ct.len() > 1024 * 1024 {
        return Err(Error::new(Code::Size, "key backup larger than 1 MiB"));
    }
    Ok(b)
}

/// Decrypts a backup. `seen` is the highest version this device saw
/// (rollback protection); `named` is the record's `backup` (version, hash)
/// and `bytes` the exact stored bytes, for a recovering device.
pub fn open_backup(
    rk: &RecoveryKey,
    bytes: &[u8],
    seen: Option<u64>,
    named: Option<(u64, &str)>,
) -> Result<(KeyBackup, Value)> {
    let b: KeyBackup = crate::ijson::parse(bytes, 2 * 1024 * 1024)?;
    if b.omxp != 1 || b.type_ != "key-backup" || b.aead != "AES-256-GCM" {
        return Err(invalid("not a key backup"));
    }
    if seen.is_some_and(|s| b.version < s) {
        return Err(Error::new(
            Code::KeyChange,
            format!(
                "backup version {} older than {} (rollback)",
                b.version,
                seen.unwrap_or(0)
            ),
        ));
    }
    if let Some((v, hash)) = named
        && (b.version < v || (b.version == v && KeyBackup::hash(bytes) != hash))
    {
        return Err(Error::new(
            Code::KeyChange,
            "backup is older than, or differs from, the one the record names",
        ));
    }
    let nonce: [u8; 12] = b64u_decode(&b.nonce)?
        .try_into()
        .map_err(|_| invalid("nonce is not 12 bytes"))?;
    let key = backup_key(rk, &b64u_decode(&b.salt)?, &b.address, b.epoch);
    let pt = aead_open(&key, &nonce, &b.aad(), &b64u_decode(&b.ct)?)
        .map_err(|_| Error::new(Code::BadSignature, "wrong recovery key or damaged backup"))?;
    let v = serde_json::from_slice(&pt).map_err(|_| invalid("backup plaintext is not JSON"))?;
    Ok((b, v))
}

/// Archive copy of a decrypted group message (13 §9.3): `nonce || ct`.
pub fn archive_seal(
    archive_key: &[u8; 32],
    outer_id: &str,
    plaintext: &[u8],
    rand: &mut Rand,
) -> Vec<u8> {
    let nonce: [u8; 12] = rand.bytes();
    let mut out = nonce.to_vec();
    out.extend(aead_seal(
        &archive_subkey(archive_key, outer_id),
        &nonce,
        b"",
        plaintext,
    ));
    out
}

pub fn archive_open(archive_key: &[u8; 32], outer_id: &str, copy: &[u8]) -> Result<Vec<u8>> {
    let nonce: [u8; 12] = copy
        .get(..12)
        .and_then(|n| n.try_into().ok())
        .ok_or_else(|| crypto("archive copy too short"))?;
    aead_open(
        &archive_subkey(archive_key, outer_id),
        &nonce,
        b"",
        &copy[12..],
    )
}

fn archive_subkey(archive_key: &[u8; 32], outer_id: &str) -> [u8; 32] {
    let mut k = [0u8; 32];
    hkdf(
        archive_key,
        b"",
        format!("OMXP/1 archive\0{outer_id}").as_bytes(),
        &mut k,
    );
    k
}
