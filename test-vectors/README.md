# OMXP test vectors (Draft 2.0, unreleased)

Deterministic vectors for implementers, produced by the reference
implementation:

```sh
cd reference && cargo run --bin gen-vectors   # rewrites test-vectors/
```

Every file is regenerated and compared byte for byte by the reference test
suite (`vectors::vectors_are_up_to_date_and_verify`), which also verifies all
positive vectors and runs every negative vector. Edit the generator in
`reference/omxp/src/vectors.rs`, never the files.

**All private keys here are TEST ONLY and public.** Never use them for real mail.
ML-DSA-65 vectors use the FIPS 204 deterministic variant so they are
byte-reproducible; real signers SHOULD sign hedged (01 §3.5).
Domains are the reserved `a.test`, `b.test`, `c.test`, `esp.test`, `pq.test`, and the logs `log1.test` to `log3.test`.

Fixed clock: `now` = 2026-12-12T09:00:00Z (Unix 1797066000). Signing input of
every JSON signature is `"OMXP/1 " || context || 0x00 || payload` (01 §3.1).

## Files

| File | Content |
|---|---|
| `keys.json` | All key pairs: `keyId`, `alg`, use, raw 32-byte seed in hex (TEST ONLY; for ML-DSA-65 the FIPS 204 key generation seed ξ), `pub` (base64url, no padding). Seeds are SHA-256 of `omxp-test-key:<domain>#<kid>`. |
| `policy/<d>.json` | Self-signed policy documents as served at `https://omxp.<d>/.well-known/omxp`. `a.test` has stage `prefer`, an endorsed key `k2`, a retired `k0`, a revoked `kx` (`compromisedSince`), a receipt key and a delegate `esp.test`. `pq.test` lists `pq-sig` in `extensions` and `critical` and has an Ed25519 key `k1` and an ML-DSA-65 key `pq1`; its policy carries both signatures. |
| `policy/<d>.payload.json` | The JCS payload the policy signatures cover (document without `signatures`), context `policy`. |
| `endorsement/a.test-k2.payload.json` | JCS payload of the `k2` endorsement by `a.test#k1`, context `key-endorsement`. |
| `jcs/<name>.input.json` / `.output.json` | RFC 8785 canonicalisation: key sorting by UTF-16 code units, string escaping, nesting and the I-JSON integer limit. |
| `message/message.json` | The exact message bytes; `message-id.txt` is `sha256:<hex>` of them. |
| `message/omxp-signature.txt` | `OMXP-Signature` value over the message bytes, signed with `a.test#k1`, context `message`. |
| `message/blob-notes.txt` | The attachment blob the message references. |
| `hop/request.http` | Complete hop-signed `POST /deliveries` from `a.test` to `b.test`: `Content-Type`, `Idempotency-Key`, `Content-Digest` (RFC 9530), `Signature-Input`, `Signature` (RFC 9421, `tag="omxp-hop"`, fixed `nonce`). |
| `hop/request.json` | The same request as JSON, plus `signatureBase`; `hop/signature-base.txt` is the RFC 9421 signature base alone. |
| `message/pq-message.json` | Message from `alice@pq.test`; `pq-omxp-signature.txt` is its hybrid `OMXP-Signature`: `s1` Ed25519 by `pq.test#k1`, `s2` ML-DSA-65 by `pq.test#pq1` (FIPS 204 pure mode, empty context string, 3309 bytes), both in context `message`. |
| `hop/pq-request.json` | Hybrid hop-signed `POST /deliveries` from `pq.test` to `b.test`: `sig1` with `alg="ed25519"`, `sig2` with `alg="ml-dsa-65"` and its own `nonce`, same covered components. `signatureBase` and `signatureBase2` are the two signature bases. |
| `receipt/receipt.json` | Signed `delivered` receipt by `b.test#rcpt1`; `payload.json` is the JCS payload (without `sig`, `altSigs`, `tst`), context `receipt`. |
| `read-receipt/<name>.json` | Read receipts (01 §4.6.1): `message` (bytes, with or without `readReceipt`), its `delivered` receipt at `now` and signed `answers` by `b.test#rcpt1`, in arrival order. `expect` is the author-side outcome of each answer: `accepted`, or why it is ignored: `not-requested`, `answered` (a second answer), `outside-window` (`displayed` at `D` + 3 days, `declined` before it). |
| `read-receipt/mutual-*.json` | Mutual read receipts (01 §4.6.2) from the view of `me`. `messages`: alice@a.test to bob@b.test, carol@b.test and dave@a.test, first with `readReceipt` and alice's `on` in `readConsents`, then without request. Process the messages, then each statement in `consents` (signed by `a.test#rcpt1` or `b.test#rcpt1`), then each answer in `answers`. `expect.consents`: `accepted`, `invalid` (signature or domain wrong), `not-participant`, `other-round` or `ended-round` (an `on` for the round after it ended: never a member, it only lets a `declined` of the same body through; the vector's `consents` and `answers` form one body); `expect.audience`: per message, the members `me` would answer (sorted); `expect.answers`: `accepted` or why it is ignored (`not-participant` for a message whose author is not a participant, `not-a-member`, `ended`, `not-named`, `outside-window`, `answered`). `mutual-reply-outsider` adds a third message: eve@a.test, named by no participant, replies to the first with a request and her own `on`. |
| `tunnel/binding.json` | Tunnel binding for `bob@b.test` signed by `a.test#k1`; `binding.payload.json` is its JCS payload, context `tunnel-binding`. |
| `address/valid.json` | Addresses every receiver MUST accept (01 §5.6): `+` subaddress, apostrophe, dotted local-part, NFC non-ASCII, and local-parts of exactly 64 octets (64 ASCII characters; 32 × U+00E9). |
| `direct-path/candidates.json` | Direct-path candidate list from `a.test` for `b.test` signed by `a.test#k1`, context `direct-path` (10 §4.4.2); `candidates.payload.json` is its JCS payload. `session` stands in for the TLS exporter value: SHA-256 of `omxp-test-session`. Candidates use documentation addresses, so `usable` returns none of them without an allowlist. |
| `transparency/log-list.json` | Log list (12 §6) of three TEST ONLY logs; `log1.test` and `log3.test` share an operator. Log keys are the test keys `log<i>.test#log`; a log ID is base64url SHA-256 of the raw key. |
| `transparency/entry.json` | JCS of the `a.test` key-set entry (12 §3.1): `k0`, `k1`, `k2`, `rcpt1` with `kid`, `alg`, `pub`, `use`, and for the retired `k0` its `validFrom` and `validUntil`; `entry.leaf-hash.txt` is its RFC 9162 leaf hash, base64url. |
| `transparency/a.test.policy.json` | The `a.test` policy with log proofs (12 §4) from `log1.test` and `log2.test`, re-signed by `a.test#k1`. Each log holds 7 leaves, the entry at index 5; tree heads are dated `now` − 1 h. |
| `transparency/tree-head.payload.json` | JCS payload of the `log1.test` tree head of size 7, context `tree-head`. |
| `transparency/consistency.json` | Two `log1.test` tree heads (sizes 6 and 7) and the RFC 9162 consistency proof between them. |
| `e2ee/check-continuity-*.json` | Continuity checks that MUST pass, as `e2ee-continuity` vectors whose `expect` names the verdict: `ok` (seal to the fresh record) or `seal-pinned` (seal to the pinned record in the grace period; sending in plaintext or sealing to anything else fails the vector): the same keys reissued later (`reissue`), an account key endorsed by the pinned one (`account-rotation`), the owner's switch to server mode with `accountSig` (`owner-downgrade`), and a server-mode reissue without `accountSig` against the pin that switch left, which holds no account key (`server-reissue`), and a `404` one day after the pinned device-mode record expired, inside the 30-day grace period (`grace`, `expect: "seal-pinned"`, `fresh: null`, evaluated at `at`). |
| `transparency/check-*.json` | Checks that MUST pass, in the form of the `transparency` and `consistency` negative vectors with `expect: "ok"`: a broken proof from a log outside the log list is ignored (`unlisted-log-ignored`), a `readonly` log still counts (`readonly-log`), and a consistency proof from size 4 (a power of two) to 7 (`consistency-4-7`). |
| `tunnel/message.eml` | Complete tunnelled-OMXP RFC 5322 message: legacy `multipart/alternative`, the blob with `Content-ID: <hex@blob.omxp.invalid>` (blob `sha256:hex`), and the `multipart/related` part with binding and message. |
| `e2ee/keys.json` | End-to-end encryption (13), TEST ONLY: bob@b.test's X-Wing key `x1` (32-byte seed, 1216-byte `pub`), the `b.test#vrf1` ECVRF key and bob's Ed25519 account key. Seeds are SHA-256 of `omxp-test-e2ee:<label>`. |
| `e2ee/b.test.policy.json` | `b.test` with the `vrf` key and `e2ee` in `extensions`, signed by `b.test#k1`. |
| `e2ee/user-keys.json` | Device-mode user key record of bob@b.test (13 §4.3), epoch 1, signed by the account key (context `user-keys-account`) and `b.test#k1` (context `user-keys`); `user-keys.payload.json` is the JCS payload both cover. |
| `e2ee/vrf.json` | ECVRF-EDWARDS25519-SHA512-TAI (RFC 9381) over `alphaHex` (`"OMXP/1 user-keys" 0x00 address 0x00 epoch`): proof `pi`, output `betaHex`, `label` (first 32 bytes of beta) and the `user-keys` log `entry`. |
| `e2ee/inner.json` | Inner message alice@a.test (epoch 1) to bob@b.test; `inner-signature.txt` is its `sealed-inner` signature by `a.test#k1` over JCS of `{from, message}`. |
| `e2ee/outer.json` | The sealed `hpke` outer object (13 §5.2): padded plaintext (Padmé, at least 1024 bytes) under AES-256-GCM with a seeded content key; `outer-signature.txt` is its `sealed` signature by `a.test#k1`. `sealed.json` gives the outer ID, the content key (TEST ONLY), the HPKE `info`, the `aad` and the plaintext length. |
| `e2ee/envelope.json` | Sealed envelope with bob's X-Wing wrap (HPKE base mode, KEM 0x647a, HKDF-SHA256, AES-256-GCM, seeded encapsulation). |
| `e2ee/blob.json` | A blob in RFC 8188 `aes128gcm` (record size 65 536, seeded key and salt, zero padding towards the Padmé size); `id` is SHA-256 of `encoded`. |
| `e2ee/key-backup.json` | Key backup (13 §9.2) under the recovery key in `recovery-key.txt` (Crockford base32 with check characters). |

## Wrapped originals (`wrapped/*.json`)

Nested forwards ([01-core.md §5.5.1](../spec/01-core.md#551-verifying-wrapped-originals)):
`carol@c.test` wraps `bob@b.test`'s forward of `alice@a.test`'s message
(`message/message.json`). Each file has `message` and `signature` (the
wrapper, signed by `c.test#k1`; it verifies), `blobs` (blob ID → content of
every layer), optional `limits` (`layers`: the receiver's lower layer
limit), optional `notLogConfirmed` (domains whose policy the receiver
holds as not log-confirmed, 12 §5), a `description` and `expect`: one entry
per layer, outermost first, with `id`, `from` (null if not parsed),
`result`, the provenance or the reason (a problem code, `limit` or
`outer-unverified`), and `logConfirmed`: `false` is the warning
`not-log-confirmed` for that layer (the policy of its author or of a
verifying signer is not log-confirmed), `true` for a verified SMTP layer
(it has no policy), always `false` without provenance.
None of them rejects the delivery.

| File | Layers |
|---|---|
| `two-layers.json` | `omxp`, `omxp` |
| `tampered-inner.json` | `omxp`, `bad-signature` (b.test forwarded an altered copy with a.test's signature) |
| `forged-outer.json` | `unauthorized` (b.test mail signed by c.test), `outer-unverified` |
| `limit.json` | `omxp`, `limit` (receiver limit of one layer) |
| `unconfirmed-inner.json` | `omxp`, `omxp` with `logConfirmed` `false` (a.test's policy is not log-confirmed) |

## Evidence bundles (`evidence/*.json`)

Each file has `message` (the original's bytes), `bundle` (an evidence
bundle, [09-organizations.md §11](../spec/09-organizations.md#11-evidence-bundles)),
a `description` and `expect`: the result (`valid`, `dated-by-receipt`,
`undated`, `revoked` or `invalid`) with the policies in `policy/` and no
trusted TSA. Bundles carry receipts and RFC 3161 timestamps only; log proofs
date key sets, not signatures, and are not evidence (12 §4.3). Originals are signed with the retired `a.test#k0` (window
2026-01-01 to 2026-06-30) or the revoked `a.test#kx` (`compromisedSince`
2026-05-01); receipts are by `b.test#rcpt1`, except one by the author's own
`a.test#rcpt1`, which must not count. Timestamps (`dated`) need an RFC 3161
token from a trusted TSA and have no vectors.

## Negative vectors (`negative/*.json`)

The JSON Schemas in `schemas/` only approximate the address rules: a regex
cannot express PRECIS classes, NFC, tag characters outside the BMP or UTF-8
octet lengths. The prose of
[01-core.md §5.6](../spec/01-core.md#56-addresses-and-display-strings) is
normative; the `address` vectors marked above pass the schema and MUST still be
rejected.

Each file has `kind`, the inputs, a `description` and `expect`: the error code
an implementation must fail with (the problem codes of
[01-core.md §4.7](../spec/01-core.md#47-errors-and-retries)). Policies are the
ones in `policy/`; `now` is the fixed clock unless the vector says otherwise.

| `kind` | Inputs | Checks |
|---|---|---|
| `ijson` | `input` | I-JSON profile: duplicate keys, depth > 32, fractions, lone surrogates |
| `message` | `input` | Message schema and rules (file names, absent-not-null) |
| `address` | `input` | Address syntax: uppercase domain, dot-atom, and rules the schema pattern cannot express (tag character, non-NFC local-part, local-part over 64 octets and address over 254 octets while under the limits in code points) |
| `message-signature` | `message`, `signature` | `OMXP-Signature` verification and key lifecycle (retired, revoked, unauthorised signer, missing context); `pq-*`: a tampered ML-DSA-65 signature next to a valid Ed25519 one, and a stripped ML-DSA-65 signature of a `pq-sig` critical domain |
| `freshness` | `date`, `now` | Message date window |
| `hop` | `request`, `now` | Hop signature (wrong key, missing tag or nonce, skew, ML-DSA-65 hop signature stripped) and `Content-Digest` |
| `receipt` | `receipt` | Receipt signature and `receipt` key use |
| `policy` | `domain`, `document` | Policy self-signature and domain binding; ML-DSA-65 signature stripped from a `pq-sig` critical policy |
| `continuity` | `cached`, `fresh` | Key continuity between a cached and a fresh policy |
| `transparency` | `document` (an `a.test` policy), `logs`, `now` | Policy check of 12 §5 and proof rules of 12 §4.2: proofs from one log or one operator only, a `retired` log, a proof older than 90 days (ignored), a tree head 600 s in the future, a changed inclusion path, a changed tree head, an entry for another domain or of another type, a key the logged key set lacks, and a retired key presented as active |
| `consistency` | `first`, `second`, `path`, `logs`, `now` | Two tree heads of one log (12 §7): equal size with different roots, and sizes 4 and 7 with a changed consistency proof, are a fork |
| `tunnel` | `eml`, `rcptTo`, `now` | Binding signature, authorised signer, recipient binding |
| `e2ee-open` | `outer`, `signature`, `envelope`, `rcpt`, `keySeedHex_TEST_ONLY`, `kid` | Opening a sealed message (13 §5.6 rule 5) with the recipient's X-Wing key: a wrap copied to another recipient, an enc cut to its X25519 part, a flipped ciphertext bit, an inner message of `class: verification` |
| `e2ee-continuity` | `policy`, `pinned`, `fresh`, `pinnedLogConfirmed`, `freshLogConfirmed`, optional `at` | Record continuity (13 §4.6) against a pin taken from `pinned`; the two flags say whether each record counts as log-confirmed (section 4.4; the vectors carry no logs); `fresh: null` means the directory answered `404`, and `at` (default: the vector time) is when the sender decides: mode downgrade without `accountSig`, downgrade under a newly endorsed account key (rule 2), higher epoch, older `issued`, a `404` after the grace period |
| `direct-path` | `list`, `from`, `to`, `session`, `now` | Candidate list received by `to` from the authenticated peer `from` on the connection with exporter value `session`: signature, session binding, expiry (`hop-clock-skew`, not the message codes `stale`/`future`) |
