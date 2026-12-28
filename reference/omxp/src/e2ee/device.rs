//! A device of a strictly private user (device mode, 13 §4.2): it holds the
//! account key and the private encryption keys, signs its own records,
//! opens sealed mail stored by an untrusted server (13 §5.6 rules 5 and 6)
//! and keeps the key backup (§9.2).

use super::record::{BackupRef, Mode, Pin, UserKeys};
use super::server::{SealedStored, open_wraps};
use super::{
    KeyBackup, Outer, Rand, RecoveryKey, XWingKey, open, open_backup, seal_backup, verify_inner,
};
use crate::hopsig;
use crate::keys::{KeyPair, Purpose};
use crate::model::{Envelope, Message, Policy, domain_of};
use crate::server::Stored;
use crate::{Code, Context, Error, Result, b64u, b64u_decode, msgsig, parse_time, sha256_id};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// One device of a device-mode user.
pub struct Device {
    pub address: String,
    pub epoch: u64,
    account_seed: [u8; 32],
    /// Private encryption keys, newest first.
    pub keys: Vec<XWingKey>,
    /// Every `kid` the devices signed into a record (13 §5.6 rule 6).
    pub signed_kids: BTreeSet<String>,
    /// Key pins of correspondents (13 §4.6).
    pub pins: BTreeMap<String, Pin>,
    /// Accepted contacts (13 §4.6, "Pins without the directory").
    pub contacts: BTreeSet<String>,
    /// Highest backup version seen (rollback protection, 13 §9.2).
    pub backup_seen: Option<u64>,
}

/// A sealed message a device opened and verified.
#[derive(Debug)]
pub struct Opened {
    pub message: Message,
    pub inner: Vec<u8>,
    /// The `sealed-inner` signature.
    pub signature: String,
}

impl std::fmt::Debug for Device {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Device({}, epoch {})", self.address, self.epoch)
    }
}

impl Device {
    pub fn new(address: &str, epoch: u64) -> Device {
        let mut d = Device {
            address: address.into(),
            epoch,
            account_seed: crate::random_bytes(),
            keys: vec![],
            signed_kids: BTreeSet::new(),
            pins: BTreeMap::new(),
            contacts: BTreeSet::new(),
            backup_seen: None,
        };
        d.add_key();
        d
    }

    pub fn account(&self) -> KeyPair {
        KeyPair::from_seed(domain_of(&self.address), "account", self.account_seed)
    }

    /// A new encryption key first in `keys` (rotation, 13 §4.7).
    pub fn add_key(&mut self) -> &XWingKey {
        let k = XWingKey::generate(&format!("d{}", crate::hex(&crate::random_bytes::<4>())));
        self.keys.insert(0, k);
        self.keys.truncate(4);
        &self.keys[0]
    }

    /// A device-mode record signed by the account key; the server adds
    /// its signatures (13 §4.3). `backup` names the newest key backup.
    pub fn record(&mut self, issued: i64, backup: BackupRef) -> UserKeys {
        let keys: Vec<&XWingKey> = self.keys.iter().collect();
        let mut r = UserKeys::new(
            &self.address,
            self.epoch,
            Mode::Device,
            issued,
            30 * 86_400,
            &keys,
        );
        r.backup = Some(backup);
        r.sign_account(&self.account());
        self.signed_kids
            .extend(self.keys.iter().map(|k| k.kid.clone()));
        r
    }

    /// Opens a sealed message as stored by the user's server and checks
    /// what that server could have changed (13 §5.6 rules 5 and 6).
    /// `author` is the author domain's log-confirmed policy, `policies`
    /// gives the delivering domain's policy for the hop signature.
    pub fn open(
        &mut self,
        stored: &Stored,
        author: &Policy,
        policies: &dyn Fn(&str) -> Result<Arc<Policy>>,
    ) -> Result<Opened> {
        let fail = |m: &str| Error::new(Code::SealedMismatch, m.to_string());
        let s: &SealedStored = stored.sealed.as_ref().ok_or_else(|| fail("not sealed"))?;
        if s.kind != "hpke" {
            return Err(fail("MLS messages are opened by the group"));
        }
        let outer = Outer::parse(&stored.bytes)?;
        if author.domain != domain_of(&outer.from) {
            return Err(fail("policy of another domain than the author's"));
        }
        let at = parse_time(&outer.date)?;
        msgsig::verify_domain(
            Context::Sealed,
            &stored.bytes,
            &stored.signature,
            author,
            Purpose::Stored { at },
        )?;
        // The hop signature over the stored request, at its own time.
        let raw = &s.raw;
        let sigs = hopsig::parse(
            raw.header("signature-input").unwrap_or(""),
            raw.header("signature").unwrap_or(""),
        )?;
        let created = sigs.first().map_or(0, |s| s.created);
        let delivering = hopsig::verify_request(
            &raw.method,
            &raw.target,
            &raw.header_map(),
            !raw.body.is_empty(),
            &sigs,
            created,
            policies,
            false,
        )?;
        hopsig::check_digest(raw.header("content-digest"), &raw.body)?;
        if delivering != author.domain && author.operator.as_deref() != Some(delivering.as_str()) {
            return Err(fail(
                "delivered by a domain that may not deliver for the author",
            ));
        }
        let env = Envelope::parse(&raw.envelope_bytes()?)?;
        if env.message != sha256_id(&stored.bytes)
            || env.from != outer.from
            || !env.rcpt.contains(&self.address)
        {
            return Err(fail(
                "the signed envelope is for another message or recipient",
            ));
        }
        let wraps = env
            .sealed
            .as_ref()
            .and_then(|s| s.wraps.as_ref())
            .and_then(|w| w.get(&self.address))
            .ok_or_else(|| fail("no wrap for this user"))?;
        if let Some(w) = wraps.iter().find(|w| !self.signed_kids.contains(&w.kid)) {
            return Err(Error::new(
                Code::KeyChange,
                format!(
                    "owner-monitor-alert: wrap to {}, a key these devices never signed",
                    w.kid
                ),
            ));
        }
        let cek = open_wraps(wraps, &self.keys, &env.message, &self.address)?;
        let (signature, inner) = open(&outer, &cek)?;
        let message = verify_inner(
            &outer,
            &signature,
            &inner,
            author,
            &env.blobs,
            Purpose::Stored { at },
        )?;
        let raw_inner: Value = serde_json::from_slice(&inner).unwrap_or(Value::Null);
        if let Some(acc) = raw_inner["e2ee:account"]["pub"].as_str()
            && !self.pins.contains_key(&outer.from)
        {
            let epoch = outer.from_epoch.unwrap_or(1);
            self.pins
                .insert(outer.from.clone(), Pin::from_account(epoch, acc, at));
        }
        Ok(Opened {
            message,
            inner,
            signature,
        })
    }

    /// The backup plaintext (13 §9.2).
    fn backup_plaintext(&self) -> Value {
        json!({
            "account": b64u(&self.account_seed),
            "keys": self.keys.iter().map(|k| json!({ "kid": k.kid, "seed": b64u(&k.seed()) })).collect::<Vec<_>>(),
            "signedKids": self.signed_kids,
            "pins": self.pins,
            "contacts": self.contacts,
        })
    }

    /// Encrypts the next backup version under the recovery key. Returns
    /// the stored bytes and the reference for the record.
    pub fn backup(&mut self, rk: &RecoveryKey, updated: i64) -> Result<(Vec<u8>, BackupRef)> {
        let version = self.backup_seen.map_or(1, |v| v + 1);
        let b = seal_backup(
            rk,
            &self.address,
            self.epoch,
            version,
            &crate::format_time(updated),
            &self.backup_plaintext(),
            &mut Rand::Os,
        )?;
        let bytes = serde_json::to_vec(&b).expect("serializable");
        self.backup_seen = Some(version);
        let hash = KeyBackup::hash(&bytes);
        Ok((bytes, BackupRef { version, hash }))
    }

    /// A new device from the recovery key and the backup the record names.
    pub fn restore(rk: &RecoveryKey, bytes: &[u8], named: &BackupRef) -> Result<Device> {
        let (b, v) = open_backup(rk, bytes, None, Some((named.version, &named.hash)))?;
        let bad = || Error::new(Code::Schema, "backup plaintext");
        let seed = |s: &Value| -> Result<[u8; 32]> {
            b64u_decode(s.as_str().ok_or_else(bad)?)?
                .try_into()
                .map_err(|_| bad())
        };
        let mut keys = vec![];
        for k in v["keys"].as_array().ok_or_else(bad)? {
            keys.push(XWingKey::from_seed(
                k["kid"].as_str().ok_or_else(bad)?,
                seed(&k["seed"])?,
            ));
        }
        Ok(Device {
            address: b.address,
            epoch: b.epoch,
            account_seed: seed(&v["account"])?,
            keys,
            signed_kids: serde_json::from_value(v["signedKids"].clone()).map_err(|_| bad())?,
            pins: serde_json::from_value(v["pins"].clone()).map_err(|_| bad())?,
            contacts: serde_json::from_value(v["contacts"].clone()).map_err(|_| bad())?,
            backup_seen: Some(b.version),
        })
    }
}
