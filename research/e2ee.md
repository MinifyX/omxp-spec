# End-to-end encryption: state of the art (December 2026)

Research for Draft 2 ([spec/13-e2ee.md](../spec/13-e2ee.md)). Checked on
2026-12-19 against the IETF datatracker, crates.io and the project pages
listed. Drafts change; recheck before a draft leaves "unreleased".

## Summary for OMXP

| Need | Choice | Why |
|---|---|---|
| 1:1 and small-group encryption | HPKE (RFC 9180) base mode, KEM `MLKEM768-X25519` (= X-Wing), HKDF-SHA256, AES-256-GCM | Only standardised public-key encryption with a KEM interface; the hybrid KEM is the one every PQ effort converges on (TLS, HPKE-PQ, MLS-PQ, OpenPGP). |
| Groups, lists, shared mailboxes | MLS (RFC 9420) with `MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519` (0x0011) | Standardised group key agreement with forward secrecy and post-compromise security; PQ suite with the same hybrid KEM, Ed25519 signatures like the rest of OMXP. |
| Attachments | RFC 8188 (`aes128gcm` content coding) with a random key per blob | Standardised chunked AEAD, streamable, used by Web Push; no own construction. |
| Per-user key transparency | Existing OMXP logs (12) with VRF-hidden labels (RFC 9381), modelled on draft-ietf-keytrans | KT drafts are not RFCs yet; the VRF label idea is stable across all of them and RFC 9381 is final. |
| Recovery | Random recovery key (160 bits), HKDF-SHA256, AES-256-GCM | High-entropy key: no password hashing needed, and the server that stores the backup cannot guess it. |

Codepoints of the PQ drafts are provisional. OMXP names algorithms by
string in JSON and maps them to the codepoints of the drafts in force when
Draft 2 is published; test vectors pin the exact values.

## HPKE

- **RFC 9180** (February 2022): HPKE, base/PSK/auth modes, DHKEM(X25519),
  HKDF, AES-GCM, ChaCha20-Poly1305.
  <https://www.rfc-editor.org/rfc/rfc9180>
- **draft-ietf-hpke-hpke-06** (2026-10-29): HPKE revision, in the RFC
  Editor queue, obsoletes RFC 9180 when published. Keeps the base mode
  wire format; drops the auth modes from the main text (codepoints
  reserved), adds input length limits. OMXP uses only base mode, so it is
  unaffected. <https://datatracker.ietf.org/doc/draft-ietf-hpke-hpke/>
- **draft-ietf-hpke-pq-05** (2026-07-06, WG document, Standards Track):
  PQ and hybrid KEMs for HPKE: `MLKEM768-P256` (0x0050),
  `MLKEM1024-P384` (0x0051), `MLKEM768-X25519` (0x647a), plus pure
  ML-KEM. <https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/>
- **draft-irtf-cfrg-concrete-hybrid-kems-04** (2026-07-06, CFRG):
  defines `MLKEM768-X25519` and states it "is identical to the X-Wing
  construction". So "X-Wing" and "MLKEM768-X25519" name one KEM.
  <https://datatracker.ietf.org/doc/draft-irtf-cfrg-concrete-hybrid-kems/>
- **draft-connolly-cfrg-xwing-kem-11** (2026-09-23, independent
  submission, Informational): X-Wing, public key 1216 bytes, ciphertext
  1120 bytes, private key 32 bytes (seed), shared secret 32 bytes;
  requests HPKE KEM ID 0x647a and the same TLS group.
  <https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/>

## MLS

- **RFC 9420** (July 2023): the MLS protocol. Group ID, epoch and content
  type are visible in `PrivateMessage`; everything else is encrypted.
  <https://www.rfc-editor.org/rfc/rfc9420>
- **RFC 9750** (April 2025): MLS architecture. Defines the roles of the
  Authentication Service (AS) and Delivery Service (DS), requires the DS
  to order Commits per epoch or the clients to resolve forks, and
  discusses metadata the DS sees. <https://www.rfc-editor.org/rfc/rfc9750>
- **draft-ietf-mls-pq-ciphersuites-08** (2026-11-18): submitted to the
  IESG, IESG evaluation deferred (2 DISCUSS, telechat 2027-01-07), IANA
  "not OK" yet. Suites 0x0010–0x0017 (ML-KEM alone or hybrid with
  X25519/P-256/P-384, classic signatures) and 0x0020–0x0022 (ML-DSA
  signatures). OMXP picks 0x0011
  `MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519`.
  <https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/>
- **draft-mahy-mls-xwing** (expired): the earlier X-Wing suite 0x004D,
  superseded by the suites above.
  <https://datatracker.ietf.org/doc/draft-mahy-mls-xwing/>

## Key transparency

- **draft-ietf-keytrans-architecture-13** (2026-12-03): in the RFC Editor
  queue (Informational). Deployment modes: contact monitoring (owners
  check their own labels, no third party), third-party management and
  third-party auditing.
  <https://datatracker.ietf.org/doc/draft-ietf-keytrans-architecture/>
- **draft-ietf-keytrans-protocol-06** (2026-11-02): WG document, not yet
  at the IESG. Prefix tree plus log tree; search keys are VRF outputs
  "for preserving the privacy of labels".
  <https://datatracker.ietf.org/doc/draft-ietf-keytrans-protocol/>
- **RFC 9381** (August 2023): verifiable random functions,
  `ECVRF-EDWARDS25519-SHA512-TAI`. <https://www.rfc-editor.org/rfc/rfc9381>

OMXP takes contact monitoring and VRF labels from KT but keeps the logs of
chapter 12 (plain Merkle logs, two operators) instead of a prefix tree, so
that one log design serves domain and user keys. The cost is that owners
look up their label through a log API instead of a prefix-tree proof of
absence; see 13 §4.4 and the open questions.

## OpenPGP and Autocrypt

- **RFC 9980** (June 2026, Proposed Standard, formerly
  draft-ietf-openpgp-pqc): PQC in OpenPGP; composite
  `ML-KEM-768+X25519` (algorithm 35) is MUST-implement; key combiner with
  SHA3-256. <https://datatracker.ietf.org/doc/draft-ietf-openpgp-pqc/>
- **draft-autocrypt-openpgp-v2-cert-03** (July 2026, Informational):
  Autocrypt v2 certificates: v6 OpenPGP, PQ-hybrid encryption against
  store-now-decrypt-later, explicitly no PQ authentication, rotation of
  encryption subkeys for "reliable deletion".
  <https://datatracker.ietf.org/doc/draft-autocrypt-openpgp-v2-cert/>,
  FOSDEM 2026 talk:
  <https://fosdem.org/2026/schedule/event/autocrypt_2_post-quantum-cryptography_and_reliable_deletion_forward-secrecy>

Lessons taken: keys travel without user key management (Autocrypt);
encryption is PQ-hybrid from day one while signatures may stay classic for
now (store-now-decrypt-later is the urgent threat); short-lived
encryption keys give deletion a meaning. Not taken: OpenPGP packet format
(OMXP is JSON and already has domain signatures; RFC 9980 would add a
second key and signature system).

## Messengers for comparison

- **Signal PQXDH** (2023) protects the initial key agreement with ML-KEM;
  **SPQR / Triple Ratchet** (October 2025) adds a sparse PQ ratchet that
  runs next to the double ratchet. <https://signal.org/blog/spqr/>,
  ePrint 2025/078 <https://eprint.iacr.org/2025/078>
- **Apple iMessage PQ3** (2024): PQ initial key establishment and a PQ
  rekeying about every 50 messages.
  <https://security.apple.com/blog/imessage-pq3/>

Both are synchronous-ish messengers with per-device sessions. Mail is
stored for years and read on many devices, so OMXP does not copy the
ratchets for 1:1 mail: forward secrecy for mail that the user keeps
anyway protects little, and per-device sessions would put device counts
into every envelope. Groups get forward secrecy and post-compromise
security from MLS.

## Rust crates

| Crate | Version (date) | PQ support |
|---|---|---|
| `openmls` | 0.9.2 stable; 0.10.0 (2026-11-23); 0.10.0-rc.3 on crates.io (2026-12-15) | `draft-ietf-mls-pq-ciphersuites` feature: ML-KEM and X-Wing (MLKEM768-X25519) HPKE KEMs; 0.10 changed key derivation to the current drafts (no interop with ≤ 0.9); unreleased #2354 moves to the -08 codepoints 0x0010–0x0017, 0x0020–0x0022. Experimental X-Wing suite 0x004D since 0.6 (libcrux provider). |
| `hpke` (rozbb) | 0.15.3 (2026-12-13) | Default feature `mlkem` pulls in `x-wing` and `ml-kem`. |
| `libcrux` / `openmls_libcrux_crypto` | pre-1.0 | Formally verified ML-KEM and X25519; not fully audited. |

Sources: <https://crates.io/crates/openmls>,
<https://github.com/openmls/openmls/blob/main/CHANGELOG.md>,
<https://crates.io/crates/hpke>, <https://cryspen.com/post/pq-openmls/>,
<https://docs.rs/crate/openmls_libcrux_crypto/latest>.

Not checked: whether `hpke` 0.15's X-Wing matches draft-11 byte for byte
(test vectors will show), and an audit status of the PQ code in either
crate.

## Other references

- RFC 8188, Encrypted Content-Encoding for HTTP (`aes128gcm`):
  <https://www.rfc-editor.org/rfc/rfc8188>
- Padmé padding: Nikitin et al., "Reducing Metadata Leakage from
  Encrypted Files and Communication with PURBs", PETS 2019.
- Key commitment ("invisible salamanders"): Dodis, Grubbs, Ristenpart,
  Woodage, CRYPTO 2018; message franking: Grubbs, Lu, Ristenpart,
  CRYPTO 2017. OMXP commits to the plaintext hash in the signed outer
  object instead of a franking tag, because the domain signature already
  makes a reported message provable (13 §11).
