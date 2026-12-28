//! User key records (13 §4.3), their VRF labels and log entries (§4.4),
//! key pins and the record continuity rule (§4.6).

use crate::keys::{KeyPair, PubKey, active_message_key, check_algs, decode_pub, pq_critical};
use crate::model::{Alg, KeyUse, Policy, PolicySig};
use crate::transparency::{EntryProof, LogList, entry_confirmed};
use crate::{
    Code, Context, Error, Result, b64u, b64u_decode, jcs, parse_time, sha256_id, signed_bytes,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use vrf_rfc9381::ec::edwards25519::tai::{
    EdVrfEdwards25519TaiPublicKey as VrfPub, EdVrfEdwards25519TaiSecretKey as VrfSecret,
};
use vrf_rfc9381::{Proof as _, Prover as _, Verifier as _};

/// Longest record lifetime (13 §4.3).
pub const MAX_LIFETIME: i64 = 35 * 86_400;
/// How long a pin outlives the last record seen (13 §4.6).
pub const PIN_LIFETIME: i64 = 365 * 86_400;
/// How long after its `expires` a sender with a device-mode pin may still
/// seal to the pinned record when the directory answers `404` (13 §4.6).
pub const GRACE: i64 = 30 * 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// The user's server holds the private keys.
    Server,
    /// "Strictly private": only the user's devices do.
    Device,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EncKey {
    pub kid: String,
    pub alg: String,
    #[serde(rename = "pub")]
    pub pub_: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MlsClient {
    pub id: String,
    pub alg: Alg,
    #[serde(rename = "pub")]
    pub pub_: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AccountEndorsement {
    #[serde(rename = "pub")]
    pub pub_: String,
    pub sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Account {
    pub alg: Alg,
    #[serde(rename = "pub")]
    pub pub_: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endorsement: Option<AccountEndorsement>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BackupRef {
    pub version: u64,
    pub hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Manager {
    pub address: String,
    pub client: String,
    /// The client's Ed25519 leaf signature key (13 §6.4 `clientSig`).
    #[serde(rename = "pub")]
    pub pub_: String,
}

/// A user key record (13 §4.3).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UserKeys {
    pub omxp: u8,
    #[serde(rename = "type")]
    pub type_: String,
    pub address: String,
    pub epoch: u64,
    pub mode: Mode,
    pub issued: String,
    pub expires: String,
    pub keys: Vec<EncKey>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clients: Option<Vec<MlsClient>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<Account>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup: Option<BackupRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub managers: Option<Vec<Manager>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_sig: Option<String>,
    pub signatures: Vec<PolicySig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transparency: Vec<EntryProof>,
}

fn bad(m: impl Into<String>) -> Error {
    Error::new(Code::Schema, m)
}

fn id_ok(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

impl UserKeys {
    /// An unsigned record: the encryption keys (newest first), valid for
    /// `lifetime` seconds from `issued`.
    pub fn new(
        address: &str,
        epoch: u64,
        mode: Mode,
        issued: i64,
        lifetime: i64,
        keys: &[&super::XWingKey],
    ) -> UserKeys {
        UserKeys {
            omxp: 1,
            type_: "user-keys".into(),
            address: address.into(),
            epoch,
            mode,
            issued: crate::format_time(issued),
            expires: crate::format_time(issued + lifetime.min(MAX_LIFETIME)),
            keys: keys
                .iter()
                .map(|k| EncKey {
                    kid: k.kid.clone(),
                    alg: "X-Wing".into(),
                    pub_: k.pub_b64(),
                })
                .collect(),
            clients: None,
            account: None,
            backup: None,
            managers: None,
            account_sig: None,
            signatures: vec![],
            transparency: vec![],
        }
    }

    pub fn parse(v: &Value) -> Result<UserKeys> {
        let r: UserKeys =
            serde_json::from_value(v.clone()).map_err(|e| bad(format!("user key record: {e}")))?;
        r.validate()?;
        Ok(r)
    }

    /// Shape rules of 13 §4.3 that the type does not express.
    pub fn validate(&self) -> Result<()> {
        if self.omxp != 1 || self.type_ != "user-keys" || self.epoch == 0 {
            return Err(bad("not a user key record"));
        }
        crate::model::check_address(&self.address)?;
        let (issued, expires) = (parse_time(&self.issued)?, parse_time(&self.expires)?);
        if expires <= issued || expires - issued > MAX_LIFETIME {
            return Err(bad("expires must be within 35 days after issued"));
        }
        if !(1..=4).contains(&self.keys.len()) {
            return Err(bad("1 to 4 keys"));
        }
        let mut kids = std::collections::BTreeSet::new();
        for k in &self.keys {
            if !id_ok(&k.kid, 64) || !kids.insert(&k.kid) || k.alg != "X-Wing" {
                return Err(bad(format!("key {}: kid or alg", k.kid)));
            }
            if b64u_decode(&k.pub_)?.len() != super::XWING_PUB_LEN {
                return Err(bad(format!("key {}: not a 1216-byte X-Wing key", k.kid)));
            }
        }
        // One MLS client per address in both modes: in device mode the
        // devices emulate it, so nobody can count them (13 §4.3, §6.2).
        if self.clients.as_ref().is_some_and(|c| c.len() != 1)
            || self
                .clients
                .iter()
                .flatten()
                .any(|c| !id_ok(&c.id, 32) || c.alg != Alg::Ed25519 || decode_pub(&c.pub_).is_err())
        {
            return Err(bad("clients"));
        }
        // A device-mode mailbox or list has no client of its own: only its
        // managers change membership (13 §4.3, §6.6).
        if self.managers.is_some() && (self.mode != Mode::Device || self.clients.is_some()) {
            return Err(bad("managers only in device mode and without clients"));
        }
        if self.account.is_some() != self.account_sig.is_some() {
            return Err(bad("account and accountSig go together"));
        }
        if self.mode == Mode::Device && (self.account.is_none() || self.backup.is_none()) {
            return Err(bad("device mode needs account and backup"));
        }
        if let Some(a) = &self.account
            && a.alg != Alg::Ed25519
        {
            return Err(bad("account key must be Ed25519 (13 §4.1)"));
        }
        if self.signatures.is_empty() || self.signatures.len() > 4 || self.transparency.len() > 8 {
            return Err(bad("signatures or transparency count"));
        }
        Ok(())
    }

    /// JCS of the record without `accountSig`, `signatures` and
    /// `transparency`: what both signatures cover.
    pub fn payload(&self) -> Vec<u8> {
        let v = serde_json::to_value(self).expect("serializable");
        jcs::without(&v, &["accountSig", "signatures", "transparency"])
            .expect("JCS")
            .into_bytes()
    }

    /// The `record` member of the log entry (13 §4.4).
    pub fn record_hash(&self) -> String {
        sha256_id(&self.payload())
    }

    /// The account signs first (13 §4.3).
    pub fn sign_account(&mut self, account: &KeyPair) {
        if self
            .account
            .as_ref()
            .is_none_or(|a| a.pub_ != account.pub_b64())
        {
            self.account = Some(Account {
                alg: Alg::Ed25519,
                pub_: account.pub_b64(),
                endorsement: None,
            });
        }
        self.account_sig = None;
        self.account_sig = Some(b64u(
            &account.sign_ctx(Context::UserKeysAccount, &self.payload()),
        ));
    }

    /// A new account key endorsed by the previous one (13 §4.3, §4.7).
    pub fn rotate_account(&mut self, old: &KeyPair, new: &KeyPair) {
        let mut a = Account {
            alg: Alg::Ed25519,
            pub_: new.pub_b64(),
            endorsement: None,
        };
        let payload =
            jcs::canonicalize(&serde_json::to_value(&a).expect("serializable")).expect("JCS");
        a.endorsement = Some(AccountEndorsement {
            pub_: old.pub_b64(),
            sig: b64u(&old.sign_ctx(Context::AccountEndorsement, payload.as_bytes())),
        });
        self.account = Some(a);
        self.sign_account(new);
    }

    /// The domain signs with its active `message` keys (13 §4.3).
    pub fn sign_domain(&mut self, keys: &[&KeyPair]) {
        let payload = self.payload();
        self.signatures = keys
            .iter()
            .flat_map(|k| k.all())
            .map(|k| PolicySig {
                kid: k.kid.clone(),
                sig: b64u(&k.sign_ctx(Context::UserKeys, &payload)),
            })
            .collect();
    }

    /// 13 §4.3: shape, `expires`, the domain signatures (01 §3.5 rules) with
    /// `policy` and `accountSig`. Transparency and continuity are separate
    /// ([`UserKeys::log_confirmed`], [`check`]).
    pub fn verify(&self, policy: &Policy, now: i64) -> Result<()> {
        self.validate()?;
        if crate::model::domain_of(&self.address) != policy.domain {
            return Err(Error::new(Code::Unauthorized, "record of another domain"));
        }
        if parse_time(&self.expires)? <= now {
            return Err(Error::new(Code::Stale, "user key record expired"));
        }
        let payload = signed_bytes(Context::UserKeys, &self.payload());
        let mut verified = Vec::new();
        for s in &self.signatures {
            let k = active_message_key(policy, &s.kid).ok_or_else(|| {
                Error::new(
                    Code::UnknownKey,
                    format!("{} is no active message key", s.kid),
                )
            })?;
            k.verify(&payload, &b64u_decode(&s.sig)?)?;
            verified.push((policy.domain.clone(), k.alg()));
        }
        check_algs(&verified, |_| pq_critical(policy))?;
        if let (Some(a), Some(sig)) = (&self.account, &self.account_sig) {
            PubKey::Ed25519(decode_pub(&a.pub_)?).verify(
                &signed_bytes(Context::UserKeysAccount, &self.payload()),
                &b64u_decode(sig)?,
            )?;
        }
        Ok(())
    }

    /// The log entry of this record (13 §4.4).
    pub fn log_entry(&self, vrf_kid: &str, label: &[u8; 32]) -> Value {
        json!({
            "omxp": 1,
            "type": "user-keys",
            "domain": crate::model::domain_of(&self.address),
            "vrfKid": vrf_kid,
            "label": b64u(label),
            "record": self.record_hash(),
            "issued": self.issued,
        })
    }

    /// 13 §4.4: `vrfKid` is a `vrf` key of `policy` (validated), the proof
    /// gives the label, and `transparency` holds proofs of this record's
    /// entry from two operators. `Ok(false)`: not log-confirmed.
    pub fn log_confirmed(
        &self,
        policy: &Policy,
        vrf_kid: &str,
        vrf_proof: &[u8],
        list: &LogList,
        now: i64,
    ) -> Result<bool> {
        let label = verify_label(policy, vrf_kid, vrf_proof, &self.address, self.epoch)?;
        Ok(entry_confirmed(
            &self.transparency,
            &self.log_entry(vrf_kid, &label),
            list,
            now,
        ))
    }

    pub fn first_key(&self) -> &EncKey {
        &self.keys[0]
    }
}

/// Verifies an account key endorsement: `old` signed the new account in
/// context `account-endorsement` (13 §4.3).
pub fn endorsement_valid(a: &Account, old_pub: &str) -> bool {
    let Some(e) = &a.endorsement else {
        return false;
    };
    let mut bare = a.clone();
    bare.endorsement = None;
    let Ok(payload) = jcs::canonicalize(&serde_json::to_value(&bare).expect("serializable")) else {
        return false;
    };
    e.pub_ == old_pub
        && decode_pub(old_pub).is_ok_and(|k| {
            b64u_decode(&e.sig).is_ok_and(|sig| {
                PubKey::Ed25519(k)
                    .verify(
                        &signed_bytes(Context::AccountEndorsement, payload.as_bytes()),
                        &sig,
                    )
                    .is_ok()
            })
        })
}

// ------------------------------------------------------------ VRF labels

/// `alpha` of the label: `"OMXP/1 user-keys" || 0x00 || address || 0x00 ||
/// decimal(epoch)` (13 §4.4).
pub fn vrf_alpha(address: &str, epoch: u64) -> Vec<u8> {
    format!("OMXP/1 user-keys\0{address}\0{epoch}").into_bytes()
}

/// ECVRF-EDWARDS25519-SHA512-TAI public key of a 32-byte secret (the same
/// derivation as an Ed25519 key, RFC 9381 §5.5).
pub fn vrf_public(seed: &[u8; 32]) -> Vec<u8> {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
        .to_vec()
}

/// `(pi, beta)` for `alpha`.
pub fn vrf_prove_raw(seed: &[u8; 32], alpha: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let sk = VrfSecret::from_slice(seed).map_err(|e| bad(format!("VRF key: {e}")))?;
    let proof = sk
        .prove(alpha)
        .map_err(|e| bad(format!("VRF prove: {e}")))?;
    let beta = proof
        .proof_to_hash(vrf_rfc9381::Ciphersuite::ECVRF_EDWARDS25519_SHA512_TAI)
        .map_err(|e| bad(format!("VRF hash: {e}")))?;
    Ok((proof.encode_to_pi(), beta.to_vec()))
}

/// `ECVRF_verify`, which includes `ECVRF_validate_key` (RFC 9381 §5.4.5):
/// returns `beta`.
pub fn vrf_verify_raw(pub_: &[u8], alpha: &[u8], pi: &[u8]) -> Result<Vec<u8>> {
    let pk = VrfPub::from_slice(pub_)
        .map_err(|_| Error::new(Code::BadSignature, "vrf key fails ECVRF_validate_key"))?;
    let proof = vrf_rfc9381::ec::edwards25519::EdVrfProof::decode_pi(pi)
        .map_err(|_| Error::new(Code::BadSignature, "malformed VRF proof"))?;
    Ok(pk
        .verify(alpha, proof)
        .map_err(|_| Error::new(Code::BadSignature, "VRF proof does not verify"))?
        .to_vec())
}

/// The label and proof of `address` at `epoch` (the domain side).
pub fn vrf_label(seed: &[u8; 32], address: &str, epoch: u64) -> Result<([u8; 32], Vec<u8>)> {
    let (pi, beta) = vrf_prove_raw(seed, &vrf_alpha(address, epoch))?;
    Ok((beta[..32].try_into().expect("64-byte beta"), pi))
}

/// Checks `vrf_kid` is a `vrf` key of `policy` and the proof, and returns the
/// label: the first 32 bytes of `beta` (13 §4.4).
pub fn verify_label(
    policy: &Policy,
    vrf_kid: &str,
    pi: &[u8],
    address: &str,
    epoch: u64,
) -> Result<[u8; 32]> {
    let k = policy
        .keys
        .iter()
        .find(|k| k.kid == vrf_kid && k.use_ == [KeyUse::Vrf])
        .ok_or_else(|| Error::new(Code::UnknownKey, format!("{vrf_kid} is no vrf key")))?;
    let beta = vrf_verify_raw(&b64u_decode(&k.pub_)?, &vrf_alpha(address, epoch), pi)?;
    Ok(beta[..32].try_into().expect("64-byte beta"))
}

// ------------------------------------------------------------ pins (13 §4.6)

/// What a sender remembers about an address, separate from the record
/// cache (13 §4.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    pub epoch: u64,
    /// The account key `pub`, if any.
    pub account: Option<String>,
    pub mode: Mode,
    pub log_confirmed: bool,
    /// Highest `issued` seen (0 for a pin from `e2ee:account`).
    pub issued: i64,
    /// `expires` of the pinned record.
    pub expires: i64,
    /// When a record was last seen.
    pub seen: i64,
    /// Payload of the pinned record, for the same-`issued` rule.
    pub payload: Vec<u8>,
}

impl Pin {
    pub fn of(r: &UserKeys, log_confirmed: bool, now: i64) -> Result<Pin> {
        Ok(Pin {
            epoch: r.epoch,
            // A `server` record clears the account key (13 §4.6): the
            // server reissues it alone, and a later `device` record is a
            // higher mode.
            account: r
                .account
                .as_ref()
                .filter(|_| r.mode == Mode::Device)
                .map(|a| a.pub_.clone()),
            mode: r.mode,
            log_confirmed,
            issued: parse_time(&r.issued)?,
            expires: parse_time(&r.expires)?,
            seen: now,
            payload: r.payload(),
        })
    }

    /// A device-mode pin from the inner field `e2ee:account` of a decrypted
    /// message: no keys to seal to, not log-confirmed (13 §4.6).
    pub fn from_account(epoch: u64, account_pub: &str, now: i64) -> Pin {
        Pin {
            epoch,
            account: Some(account_pub.into()),
            mode: Mode::Device,
            log_confirmed: false,
            issued: 0,
            expires: now,
            seen: now,
            payload: vec![],
        }
    }

    /// What remains after the author confirmed a new owner at `epoch`
    /// (13 §4.6): only the epoch, so lower and higher epochs stay
    /// unconfirmed, while the confirmed one starts with trust on first use.
    pub fn confirmed_epoch(epoch: u64, now: i64) -> Pin {
        Pin {
            epoch,
            account: None,
            mode: Mode::Server,
            log_confirmed: false,
            issued: 0,
            // Long expired, so a `404` for the new owner is plaintext, not a lost key.
            expires: 0,
            seen: now,
            payload: vec![],
        }
    }

    pub fn live(&self, now: i64) -> bool {
        now <= self.seen + PIN_LIFETIME
    }
}

/// What the directory gave for an address.
pub enum Seen<'a> {
    /// A record that passed [`UserKeys::verify`], and whether it is
    /// log-confirmed.
    Record(&'a UserKeys, bool),
    /// `404` `no-keys`.
    NoKeys,
    /// The domain's policy no longer lists `e2ee`.
    Dropped,
}

/// The sender's verdict (13 §4.6, §5.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Seal to the record's first key. `pin` is the pin to store (`None`:
    /// keep the old one or none); `strict`: shown as strictly private.
    Seal { pin: Option<Pin>, strict: bool },
    /// No keys and nothing pinned: send unencrypted (request box for
    /// strangers, 13 §7).
    Plain,
    /// The pinned device-mode record expired and the directory answers
    /// `404`, within the grace period: seal to the pinned record, shown as
    /// "keys not confirmed for a while", never as strictly private.
    Grace,
    /// An unconfirmed key change: neither sealed to new keys nor sent
    /// unencrypted without the author's decision.
    Unconfirmed(String),
}

/// The record continuity rule and "after a pin, keys must stay" (13 §4.6).
/// `pin` is the sender's pin for the address (any epoch).
pub fn check(pin: Option<&Pin>, seen: Seen, now: i64) -> Verdict {
    let unconfirmed = |m: &str| Verdict::Unconfirmed(m.to_string());
    // A higher epoch is never taken silently, however old the pin: the
    // author confirms the new owner first (13 §4.6, 01 §5.6.1).
    // The epoch is remembered longer than the pin, so a lower one is
    // never used either (01 §5.6.1).
    if let (Some(p), Seen::Record(r, _)) = (pin, &seen) {
        if r.epoch > p.epoch {
            return unconfirmed("address now belongs to someone else");
        }
        if r.epoch < p.epoch {
            return unconfirmed("lower epoch than pinned");
        }
    }
    let pin = pin.filter(|p| p.live(now));
    let no_keys = matches!(seen, Seen::NoKeys);
    let Seen::Record(r, confirmed) = seen else {
        return match pin {
            None => Verdict::Plain,
            // Only a pin taken from a log-confirmed record (`issued` > 0),
            // after its `expires`, for 30 days.
            Some(p)
                if p.mode == Mode::Device
                    && no_keys
                    && p.log_confirmed
                    && p.issued > 0
                    && p.expires < now
                    && now <= p.expires + GRACE =>
            {
                Verdict::Grace
            }
            Some(p) if p.mode == Mode::Device => {
                unconfirmed("strictly private address lost its keys")
            }
            Some(p) if now <= p.expires + MAX_LIFETIME => unconfirmed("address lost its keys"),
            Some(_) => Verdict::Plain,
        };
    };
    let new_pin = || Pin::of(r, confirmed, now).ok().filter(|_| confirmed);
    let strict = r.mode == Mode::Device && r.account.is_some() && confirmed;
    let Some(p) = pin else {
        // Trust on first use; a record that is not log-confirmed sets no pin.
        return Verdict::Seal {
            pin: new_pin(),
            strict,
        };
    };
    if let Some(acc) = &p.account {
        let same = r.account.as_ref().is_some_and(|a| &a.pub_ == acc);
        let endorsed = r
            .account
            .as_ref()
            .is_some_and(|a| endorsement_valid(a, acc));
        if !same && !endorsed {
            return unconfirmed("record not signed by the pinned account key");
        }
        if p.mode == Mode::Device && r.mode == Mode::Server && !same {
            return unconfirmed("strictly private switched off without the account key");
        }
    }
    if p.log_confirmed && !confirmed {
        return unconfirmed("record no longer log-confirmed");
    }
    let Ok(issued) = parse_time(&r.issued) else {
        return unconfirmed("bad issued");
    };
    if issued < p.issued || (issued == p.issued && r.payload() != p.payload) {
        return unconfirmed("older or replaced record");
    }
    Verdict::Seal {
        pin: new_pin(),
        strict,
    }
}
