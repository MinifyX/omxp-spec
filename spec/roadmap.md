# OMXP Roadmap

## Draft 0 (2026-11-01)

- Core protocol: discovery, policy pinning, hop and message signatures,
  structured messages, content-addressed blobs, synchronous delivery, signed
  receipts, thread IDs.
- Limits discovery, verification messages, first-contact request box,
  authenticated unsubscribe, JMAP extensions and SMTP interop rules.

## Draft 1 (2026-12-12)

Built from the problem catalogue ([research/problems.md](../research/problems.md))
and the use-case study ([research/use-cases.md](../research/use-cases.md)).

- Replay protection: delivering domain must be author, operator or scoped
  delegate, else wrap; envelope `from` = message `from`; freshness.
- Unpinning (stage `none`, `maxAge` cap), fetch rules against SSRF, learning
  policies from inbound deliveries.
- Key lifecycle: endorsed rotation, key continuity, retired and revoked keys,
  `receipt` keys, multiple signatures for post-quantum migration.
- I-JSON profile, address syntax, display-string and file-name rules.
- Message classes, `auto` field and responder rules, `list.kind` and list
  fields, idempotent create and commit.
- Forwarding with the original as blob, chain and loop limit, `smtpAuth`.
- Scoped `delegates`, `operator`, `actor` chain with `onBehalfOf` for
  assistants, shared mailboxes and AI agents.
- Relationship privacy, per-recipient caps, display rules, signed complaints,
  aggregate-only reporting.
- Structured content (08): events, invoices, orders, shipments, receipts,
  notifications, security alerts and more, with `supersedes` updates.
- Organisations (09): shared mailboxes, org identity, grants, admin policy,
  journaling and archive records, retention and legal hold, DLP labels,
  proof-of-delivery profile, multi-tenancy.
- Enforcement principle (01 §1, trust model in 07): no security property
  depends on another party following an uncheckable rule; local behaviour
  (display, autofill, retention, statistics) is recommended guidance, and
  rules addressed to remote parties state the honest side's checks and the
  worst case.
- SMTP bridge (06) as a mandatory profile: provenance labels, tunnelled OMXP
  over SMTP with recipient binding, migration stages (`stage` replaces `mode`
  and `smtpSend`), bridge operators, per-domain statistics, public adoption
  document, versioned SMTP sunset.

## Draft 1.1 (2026-12-14)

Security review of Draft 1: signed policies at `omxp.<domain>`, key
continuity over the whole policy, signature contexts, message ID in the
envelope, scoped `supersedes`, strict local-parts and more. Full list in
[CHANGELOG.md](../CHANGELOG.md).

## Draft 1.2 (2026-12-15)

Findings from building the reference implementation and a second review:
reachability (10), scaling (11), `pq-sig`, `critical` extensions and more.
Full list in [CHANGELOG.md](../CHANGELOG.md).

## Draft 1.3 (2026-12-15)

Authenticated first contact with DANE and key transparency logs (12),
evidence bundles and evidence privacy for silent blocks (09), verification
of every nested wrapped original (01 §5.5.1), the direct-path exchange for
hole punching (10 §4.4), a check of the legal references, and the fixes of
a review of these changes. Full list in [CHANGELOG.md](../CHANGELOG.md).

## Draft 1.4 (2026-12-15)

OMXP works completely without SMTP: a first-contact policy without valid
log proofs is used over OMXP as not log-confirmed (one-day pin, warning
`not-log-confirmed`, never over a pin with proofs) instead of falling back
to SMTP (12 §5). Server software logs its own key sets. The direct-path
timing values are marked provisional (10 §4.4.4). Full list in
[CHANGELOG.md](../CHANGELOG.md).

## Draft 1.5 (2026-12-16)

Read receipts only on request (01 §4.6.1): the author sets
`readReceipt: "requested"`, every request gets exactly one answer,
`displayed` at once after consent inside 3 days, otherwise `declined` at a
time drawn at delivery from [3 days, 5 days], whatever the reason.
Asking is an offer and agreeing accepts it for the whole thread (01
§4.6.2): those who agreed answer each other automatically and see "read
by" in group threads, proven by signed read-consent statements; anyone of
them can end it for all. Only the mailbox owner in person asks, agrees or
ends. Full list in [CHANGELOG.md](../CHANGELOG.md).

## Draft 1.6 (2026-12-19)

Limits and rules for `POST .../receipts` (01 §4.6): at most 200 receipts,
40 read-consent statements and 8 `by` domains within 1 MiB, only the `by`
domain or its operator may post, and an `on` after the end of a round only
next to the `declined` still due. The reference implementation is
complete: transparency logs, first contact, a domain server binary with key
rotation without restart, read receipts and a Compose demo. Full list in
[CHANGELOG.md](../CHANGELOG.md).

## Draft 2.0 (unreleased)

End-to-end encryption (13), decided scope: whole messages sealed with
HPKE and the hybrid KEM X25519 + ML-KEM-768 (X-Wing), MLS (RFC 9420) with
a post-quantum suite for group threads, lists, shared mailboxes and a
user's own devices. Keys held by the user's own server by default
(filtering, search and journaling keep working) or, per user, only on the
user's devices ("strictly private"), stated in signed user key records
that are logged under private VRF labels and checked for continuity, so
that no server can fake the mode unnoticed. E2EE starts with an accepted
relationship; first contact goes to the server's request box. Recovery
with a written-down recovery key and an encrypted key backup. Planted-pin
recovery by logged pin overrides (12 §5.1). Address epochs against
recycled addresses (01 §5.6.1). A security review of the draft added
device-side envelope checks, owner monitoring in both modes, key pins
that outlive `expires`, key rotation on device removal, authenticated
MLS commit ordering and a stricter pin override rule. Decisions taken
after review: a recycled address is never taken silently (one
confirmation, nothing carried over); a 24-hour wait before a mode
switch; a 30-day grace period for expired device-mode records of pinned
correspondents; one virtual MLS client per address so nobody counts a
user's devices; a drawn `declined` for every sealed delivery. Full list
in [CHANGELOG.md](../CHANGELOG.md).

## Known issues

| Issue | Notes |
|---|---|
| Schema patterns approximate the address rules | JSON Schema regexes cannot express PRECIS classes, tag characters or UTF-8 octet length portably; the prose of 01 §5.6 is normative. `test-vectors/negative/` has address vectors that pass the schema and must still be rejected. |
| Planted pins outlive detection | Without DNSSEC a mis-issued certificate can still plant a policy on first contact. Without log proofs the pin lasts at most one day and every message carries `not-log-confirmed`, without verified effects (12 §5, 06 §2.3). An attacker who logs its keys gets a full pin; Draft 2.0 lets the domain lift it with a logged pin override (12 §5.1). An attacker that lists the domain's real keys in its planted key set blocks the log path; then only DANE or a manual drop helps. |
| Provisional E2EE codepoints | The HPKE KEM ID of X-Wing (0x647a), the MLS suite 0x0011 and the `omxp_group` extension type are not assigned by IANA yet (draft-ietf-hpke-pq, draft-ietf-mls-pq-ciphersuites in IESG evaluation). Test vectors pin the values used. |
| Virtual MLS clients follow a working-group draft | Device mode emulates one MLS client per address with draft-ietf-mls-virtual-clients (13 §6.2). Its handling of two devices that send in the same epoch over delivery that is not strongly consistent is still open there; 13 §6.2 asks devices to apply their Sent copies first and resend a displaced message. Align once the draft settles; `omxp-ref` does not implement it (openmls has no virtual clients). |
| User-key transparency without prefix trees | Owners find their records by label lookup in each log (13 §4.4), not by the prefix-tree proofs of draft-ietf-keytrans-protocol. Align once that draft is published. |
| First record is trust on first use | A correspondent's first user key record is checked only by the owner's monitoring, up to a day later; a server can make a new correspondent seal that long to keys it holds (13 §16). Out-of-band fingerprint comparison closes it. |
| Pin override trusts per-domain log indexes | Finding the predecessor of a planted key set (12 §5.1 rule 3a) relies on `GET /domains/{domain}/key-sets` of two log operators; an omission is visible in `entries` but not proven by a Merkle proof. |
| Partial reference code for chapter 13 | `omxp-ref` covers sealed 1:1 mail, both key modes, recovery, MLS groups (feature `mls`) and pin overrides; the key-packages endpoint, JMAP objects, sealed forwarding and part of the 13 §15 vectors are missing ([implementations/omxp-ref.md](../implementations/omxp-ref.md)). |
| Stolen retired keys within 90 days | A key the domain logged as active in the last 90 days can be planted again with its old log proofs, without a new log entry (12 §11). Re-logging promptly after a key change shortens the window; DANE closes it. |
| ETSI mapping | Checked against EN 319 522-1 V1.2.1, the V1.3.0 draft (public enquiry until 2027-03-08) and EN 319 532-1 V1.1.1. Recheck once V1.3 is published; EN 319 532-2 to -4 (SMTP/MIME bindings) not reviewed. |
| Tunnels in forwarded SMTP originals | `omxp-ref` does not yet verify a tunnel inside an `smtp` layer (06 §2.2 `omxp-tunnelled`); the spec covers it. |
| Evidence bundle timestamps | The reference checks RFC 3161 tokens only through a caller-supplied function, and receivers do not yet grade `forwarded.evidence`. Log proofs are no evidence for signatures (12 §4.3); an entry type that commits to a message and its signature is not defined. |

## Migration timeline (non-normative)

An illustration of how the stages of
[06-smtp-bridge.md §8](06-smtp-bridge.md#8-migration-stages) could play out.
Nothing here is a deadline; each domain moves on its own signals (§9.4) and
the ecosystem on the sunset signals (§10).

| Phase | Typical domain stage | Ecosystem |
|---|---|---|
| Early adoption | `testing`, then `coexist` | Few OMXP domains; SMTP carries most mail; provenance labels already show which mail is verified. |
| Growth | `prefer` | OMXP between most active providers; SMTP mainly towards long-tail domains; tunnels cover SMTP hops. |
| Enforcement | `enforce` | Spoofing of OMXP domains over SMTP is rejected everywhere OMXP runs; SMTP holdouts are known by name in each domain's statistics. |
| SMTP off | `smtp-off`, bridge operators for exceptions | Sunset signals met; OMXP/2 makes the SMTP bridge optional. |
| Legacy | – | SMTP survives only at bridge operators; the bridge profile moves to a separate legacy document. |

## Later drafts

| Feature | Notes |
|---|---|
| Recall and edit of text | Only unread messages, only between OMXP servers, visibly marked, never deleting from archives; builds on `supersedes`. |
| Per-contact aliases | Negotiated during first contact, revocable per correspondent. |
| Address portability | Signed `moved` answer (`reason: "moved"`, `newAddress`) from the old domain. |
| External attachments | `blobRef` with sender-hosted URL, hash and expiry, fetched by the recipient's server after acceptance. |
| Subscription consent proof | Dropped for now: a subscription counts only after a click in the recipient's client (04 §1.1), which needs no token. A signed token for the author's records may follow. |
| Payee accounts in the policy | `invoice.payees` with the IBANs a domain pays into, so clients can check invoices and free-text bank changes against them (04 §1.5, 08 §5.2). |
| Calibrate abuse values | Replace the provisional warm-up (01 §6.1.1), fast-lane (03 §4) and request-box values (04 §1.4) with measured ones. |
| Reputation sharing | Optional exchange of abuse reports and malware hashes between servers. |
| Reporting details | Full report schema for 01 §7. |
| Peppol bridge | OMXP ⇄ AS4 profile for invoices. |
| Organisation directory attestations | Verifiable `org` beyond the author domain's own claim. |
| `device-approval` verification | Approve/deny instead of a code (number matching). |
| Server-side image proxy | Receivers fetch remote images after acceptance instead of clients. |
| OMXP ⇄ SMTP gateway | Drop-in sidecar implementing the SMTP bridge profile, so large providers can adopt without touching their MTA. |
| Sunset thresholds | Calibrate the provisional values of 06 §9.4 and §10 with real adoption data. |
| Calibrate direct-path timing | Measure hole punching across real NATs and routers and replace the provisional values of 10 §4.4.4 (candidate lifetime, punch datagrams, 10 s limit, back-off). |

## Non-goals

| Feature | Why not |
|---|---|
| Self-destruct / expiry dates on normal mail | Cannot be enforced against the recipient; gives a false sense of security. Mailbox cleanup is a client feature. Verification codes are the exception because the issuer enforces the expiry. |
| Forwarding restrictions ("do not forward") | Same reason; `sensitivity` labels are informative only. |
| Logos (BIMI replacement) in the core | A self-asserted logo helps lookalike phishing; marks need third-party verification. |
| Real-time chat, presence, typing indicators | Different product; Matrix and others exist. |
| Paid delivery (postage) | Legal complexity, excludes small senders. |
| Mail access protocols, client autoconfig, CRM sync | Client side; JMAP covers it. |
| Legal electronic signatures | OMXP signs domains, not people; signing providers are linked via `signature-request`. |
| Custom cryptography | Only established primitives: TLS 1.3, Ed25519, ML-DSA, SHA-256, HPKE, ML-KEM (X-Wing), MLS, AES-GCM, HKDF, RFC 8188, ECVRF. |
| Deniable mail | OMXP signs every message by the author domain; receipts, evidence and archives depend on it (13 §10.1). |
| Encrypting first contact end to end | The recipient's server must be able to filter unknown authors (13 §7). |
