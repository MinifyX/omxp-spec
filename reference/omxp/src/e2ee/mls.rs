//! MLS groups over OMXP (13 §6, feature `mls`), with `openmls`: suite
//! 0x0011 (`MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519`), the
//! `omxp_group` binding in the GroupContext, credentials naming address,
//! epoch and client, commit-auth keys from the exporter, and the transport
//! as sealed `mls` / `mls-welcome` outer objects.

use super::home::{COMMIT_AUTH_LABEL, commit_auth_key, sign_request, verify_acceptance};
use super::{Outer, frame, unframe};
use crate::keys::KeyPair;
use crate::model::Policy;
use crate::{Code, Error, Result, b64u, b64u_decode, jcs, sha256_id};
use openmls::prelude::tls_codec::Deserialize as _;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use serde_json::{Value, json};

/// The only suite (13 §6.2).
pub const SUITE: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519;
/// GroupContext extension `omxp_group` (13 §6.3; provisional).
pub const OMXP_GROUP: u16 = 0xF0A0;

fn mls(e: impl std::fmt::Debug) -> Error {
    Error::new(Code::SealedMismatch, format!("MLS: {e:?}"))
}

/// The `omxp_group` value (13 §6.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub kind: String,
    pub address: String,
    pub home: String,
}

impl Binding {
    /// Three `opaque<V>` fields with TLS varint lengths (RFC 9420 §2.1.2).
    pub fn encode(&self) -> Vec<u8> {
        let mut v = vec![];
        for f in [&self.kind, &self.address, &self.home] {
            // Addresses are at most 254 bytes, so 1 or 2 length bytes.
            let n = f.len();
            if n < 64 {
                v.push(n as u8);
            } else {
                v.extend_from_slice(&(0x4000 | n as u16).to_be_bytes());
            }
            v.extend_from_slice(f.as_bytes());
        }
        v
    }

    pub fn decode(b: &[u8]) -> Result<Binding> {
        let bad = || Error::new(Code::SealedInvalid, "omxp_group extension");
        let mut f = vec![];
        let mut rest = b;
        for _ in 0..3 {
            let (n, l) = super::home::varint(rest).ok_or_else(bad)?;
            if (n < 64) != (l == 1) || n > 254 {
                return Err(bad()); // not minimal, or longer than an address
            }
            let (x, r) = rest[l..].split_at_checked(n).ok_or_else(bad)?;
            f.push(String::from_utf8(x.to_vec()).map_err(|_| bad())?);
            rest = r;
        }
        if !rest.is_empty() || !["devices", "mailbox", "list", "thread"].contains(&f[0].as_str()) {
            return Err(bad());
        }
        let b = Binding {
            kind: f.remove(0),
            address: f.remove(0),
            home: f.remove(0),
        };
        let bound = b.kind != "thread";
        if bound && crate::model::domain_of(&b.address) != b.home || !bound && !b.address.is_empty()
        {
            return Err(bad());
        }
        Ok(b)
    }
}

/// One MLS client of an address (a device, or the server in server mode).
pub struct Member {
    pub address: String,
    pub epoch: u64,
    pub client: String,
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
}

/// A commit waiting for the home domain's acceptance.
pub struct PendingCommit {
    /// `POST /mls/commits` body, signed with the commit-auth key.
    pub request: Value,
    pub commit: Vec<u8>,
    pub welcome: Option<Vec<u8>>,
}

/// What [`Member::receive`] yields.
#[derive(Debug, PartialEq, Eq)]
pub enum Received {
    /// The plaintext of 13 §5.1: (`sealed-inner` signature, inner message).
    Application(String, Vec<u8>),
    /// A Commit was applied.
    Commit,
}

fn capabilities() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[SUITE]),
        Some(&[ExtensionType::Unknown(OMXP_GROUP)]),
        None,
        Some(&[CredentialType::Basic]),
    )
}

impl Member {
    pub fn new(address: &str, epoch: u64, client: &str) -> Result<Member> {
        let provider = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(SUITE.signature_algorithm()).map_err(mls)?;
        signer.store(provider.storage()).map_err(mls)?;
        let id =
            jcs::canonicalize(&json!({ "address": address, "epoch": epoch, "client": client }))?;
        let credential = CredentialWithKey {
            credential: BasicCredential::new(id.into_bytes()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        Ok(Member {
            address: address.into(),
            epoch,
            client: client.into(),
            provider,
            signer,
            credential,
        })
    }

    /// The leaf signature key, for the record's `clients` (13 §4.3).
    pub fn signature_key(&self) -> Vec<u8> {
        self.signer.to_public_vec()
    }

    /// A KeyPackage as `MLSMessage` bytes (13 §4.5).
    pub fn key_package(&self) -> Result<Vec<u8>> {
        let kp = KeyPackage::builder()
            .leaf_node_capabilities(capabilities())
            .build(SUITE, &self.provider, &self.signer, self.credential.clone())
            .map_err(mls)?;
        MlsMessageOut::from(kp.key_package().clone())
            .to_bytes()
            .map_err(mls)
    }

    /// Creates a group with a random 32-byte ID bound by `omxp_group`.
    /// Returns it with the registration request for the home domain
    /// (epoch 0 key as `pub`, 13 §6.4); the creator merges nothing yet.
    pub fn create_group(&self, binding: &Binding) -> Result<MlsGroup> {
        let ext = Extensions::single(Extension::Unknown(
            OMXP_GROUP,
            UnknownExtension(binding.encode()),
        ))
        .map_err(mls)?;
        MlsGroup::builder()
            .with_group_id(GroupId::from_slice(&crate::random_bytes::<32>()))
            .ciphersuite(SUITE)
            .with_capabilities(capabilities())
            .with_group_context_extensions(ext)
            .use_ratchet_tree_extension(true)
            .build(&self.provider, &self.signer, self.credential.clone())
            .map_err(mls)
    }

    /// The commit-auth key of the group's current epoch (13 §6.4).
    pub fn commit_auth(&self, g: &MlsGroup) -> Result<KeyPair> {
        let s = g
            .export_secret(
                self.provider.crypto(),
                COMMIT_AUTH_LABEL,
                g.group_id().as_slice(),
                32,
            )
            .map_err(mls)?;
        Ok(commit_auth_key(s.as_slice().try_into().expect("32 bytes")))
    }

    /// Adds members by their KeyPackages: the Commit, the Welcome and the
    /// signed commit request. Merge with [`Member::merge`] once accepted.
    pub fn add(&self, g: &mut MlsGroup, key_packages: &[Vec<u8>]) -> Result<PendingCommit> {
        let mut kps = vec![];
        for b in key_packages {
            let m = MlsMessageIn::tls_deserialize_exact(b.as_slice()).map_err(mls)?;
            let MlsMessageBodyIn::KeyPackage(kp) = m.extract() else {
                return Err(mls("not a KeyPackage"));
            };
            let kp = kp
                .validate(self.provider.crypto(), ProtocolVersion::Mls10)
                .map_err(mls)?;
            // shortcut: the leaf key is not checked against the `clients`
            // of a verified record (13 §6.2, §4.5); add with JMAP UserKeys.
            if kp.ciphersuite() != SUITE {
                return Err(mls("KeyPackage of another suite"));
            }
            kps.push(kp);
        }
        let epoch = g.epoch().as_u64();
        let first = epoch == 0;
        let key = self.commit_auth(g)?;
        let (commit, welcome, _) = g
            .add_members(&self.provider, &self.signer, &kps)
            .map_err(mls)?;
        let next = g
            .pending_commit()
            .expect("pending")
            .export_secret(
                self.provider.crypto(),
                COMMIT_AUTH_LABEL,
                g.group_id().as_slice(),
                32,
            )
            .map_err(mls)?;
        let next = commit_auth_key(next.as_slice().try_into().expect("32 bytes"));
        let commit = commit.to_bytes().map_err(mls)?;
        let mut request = json!({
            "group": b64u(g.group_id().as_slice()),
            "epoch": epoch,
            "commit": b64u(&commit),
            "next": next.pub_b64(),
        });
        if first {
            request["pub"] = json!(key.pub_b64());
        }
        sign_request(&mut request, &key);
        Ok(PendingCommit {
            request,
            commit,
            welcome: Some(welcome.to_bytes().map_err(mls)?),
        })
    }

    /// TEST ONLY: a Commit by a dishonest member that replaces
    /// `omxp_group` (13 §6.3 says members reject it).
    #[doc(hidden)]
    pub fn commit_binding_change(&self, g: &mut MlsGroup, b: &Binding) -> Result<Vec<u8>> {
        let ext = Extensions::from_vec(vec![
            Extension::Unknown(OMXP_GROUP, UnknownExtension(b.encode())),
            Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
                &[ExtensionType::Unknown(OMXP_GROUP)],
                &[],
                &[],
            )),
        ])
        .map_err(mls)?;
        g.commit_builder()
            .propose_group_context_extensions(ext)
            .map_err(mls)?
            .load_psks(self.provider.storage())
            .map_err(mls)?
            .build(
                self.provider.rand(),
                self.provider.crypto(),
                &self.signer,
                |_| true,
            )
            .map_err(mls)?
            .stage_commit(&self.provider)
            .map_err(mls)?
            .commit()
            .to_bytes()
            .map_err(mls)
    }

    pub fn merge(&self, g: &mut MlsGroup) -> Result<()> {
        g.merge_pending_commit(&self.provider).map_err(mls)
    }

    /// Joins from a Welcome; rejects other suites and groups without a
    /// valid `omxp_group` (13 §6.2, §6.3).
    pub fn join(&self, welcome: &[u8]) -> Result<(MlsGroup, Binding)> {
        let m = MlsMessageIn::tls_deserialize_exact(welcome).map_err(mls)?;
        let MlsMessageBodyIn::Welcome(w) = m.extract() else {
            return Err(mls("not a Welcome"));
        };
        if w.ciphersuite() != SUITE {
            return Err(Error::new(
                Code::SealedInvalid,
                "Welcome of another cipher suite",
            ));
        }
        let cfg = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .build();
        let g = StagedWelcome::new_from_welcome(&self.provider, &cfg, w, None)
            .map_err(mls)?
            .into_group(&self.provider)
            .map_err(mls)?;
        let b = binding_of(&g)?;
        if b.kind == "devices" && b.address != self.address {
            return Err(Error::new(
                Code::SealedInvalid,
                "devices group of another address",
            ));
        }
        Ok((g, b))
    }

    /// An application message carrying the plaintext of 13 §5.1.
    pub fn send(&self, g: &mut MlsGroup, inner_sig: &str, inner: &[u8]) -> Result<Vec<u8>> {
        g.create_message(&self.provider, &self.signer, &frame(inner_sig, inner))
            .map_err(mls)?
            .to_bytes()
            .map_err(mls)
    }

    /// Processes a group message. A Commit is applied only with a valid
    /// acceptance by the home domain for exactly this group, epoch and
    /// Commit (13 §6.4).
    pub fn receive(
        &self,
        g: &mut MlsGroup,
        msg: &[u8],
        acceptance: Option<(&Value, &Policy)>,
    ) -> Result<Received> {
        let m = MlsMessageIn::tls_deserialize_exact(msg).map_err(mls)?;
        let epoch = g.epoch().as_u64();
        let pm = m.try_into_protocol_message().map_err(mls)?;
        if let Some((_, home)) = acceptance
            && home.domain != binding_of(g)?.home
        {
            return Err(Error::new(
                Code::MlsAuth,
                "acceptance policy is not the group's home domain",
            ));
        }
        let p = g.process_message(&self.provider, pm).map_err(mls)?;
        match p.into_content() {
            ProcessedMessageContent::ApplicationMessage(a) => {
                let (sig, inner) = unframe(&a.into_bytes())?;
                Ok(Received::Application(sig, inner))
            }
            ProcessedMessageContent::StagedCommitMessage(c) => {
                // A Commit that changes omxp_group is rejected (13 §6.3).
                if omxp_ext(c.group_context().extensions()) != omxp_ext(g.extensions()) {
                    return Err(Error::new(Code::SealedInvalid, "commit changes omxp_group"));
                }
                let (acc, home) = acceptance
                    .ok_or_else(|| Error::new(Code::MlsAuth, "commit without acceptance"))?;
                verify_acceptance(acc, home, g.group_id().as_slice(), epoch, msg)?;
                g.merge_staged_commit(&self.provider, *c).map_err(mls)?;
                Ok(Received::Commit)
            }
            _ => Err(mls("proposals are not used")),
        }
    }
}

fn omxp_ext(e: &Extensions<GroupContext>) -> Option<Vec<u8>> {
    e.iter().find_map(|e| match e {
        Extension::Unknown(OMXP_GROUP, UnknownExtension(v)) => Some(v.clone()),
        _ => None,
    })
}

/// The `omxp_group` of a group (13 §6.3).
pub fn binding_of(g: &MlsGroup) -> Result<Binding> {
    let ext = omxp_ext(g.extensions())
        .ok_or_else(|| Error::new(Code::SealedInvalid, "group without omxp_group"))?;
    Binding::decode(&ext)
}

/// An outer object of kind `mls` or `mls-welcome` (13 §6.5).
pub fn outer(
    kind: &str,
    from: &str,
    from_epoch: Option<u64>,
    date: &str,
    ct: &[u8],
    inner: Option<&[u8]>,
    commit: Option<Value>,
) -> Outer {
    Outer {
        omxp: 1,
        sealed: kind.into(),
        from: from.into(),
        from_epoch,
        date: date.into(),
        inner: inner.map(sha256_id),
        aead: None,
        nonce: None,
        ct: b64u(ct),
        commit,
    }
}

/// The MLS bytes of an outer object.
pub fn ct_of(o: &Outer) -> Result<Vec<u8>> {
    b64u_decode(&o.ct)
}
