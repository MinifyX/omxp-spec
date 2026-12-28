# Implementation plan: UwUMail Server

Reference implementation target: [UwUMail-Server](https://github.com/MinifyX/UwUMail-Server)
(Rust workspace). Paths below are relative to that repository and reflect its
state on 2026-11-01; the plan was updated for Draft 1 on 2026-12-12.

**Implementation is paused (2026-12-12).** The standard is refined first
(Draft 1 and later); OMXP is not built into UwUMail until the spec is more
mature. Phase 1 is shipped, Phase 2 exists only as an unmerged draft. The
architecture below is the preferred design, not a final one.

## Existing building blocks

| Need | Already there |
|---|---|
| HTTP server | axum 0.8 + hyper 1 + rustls (aws-lc-rs), h2 and http/1.1 ALPN (`crates/uwumail-server/src/http.rs`, `tls.rs`) |
| Certificates | ACME via `instant-acme` (`crates/uwumail-server/src/acme.rs`) |
| DNS / DNSSEC | hickory-resolver with DNSSEC, cached (`crates/uwumail-smtp/src/dns.rs`), DANE (`dane.rs`), MTA-STS (`mta_sts.rs`), TLS-RPT (`tlsrpt.rs`) |
| Ed25519 domain keys | DKIM keys per domain, RSA + Ed25519 (`crates/uwumail-smtp/src/dkim.rs`, stored in DB) |
| Content-addressed blobs | `blobs/ab/cd/<sha256>`, refcounted (`crates/uwumail-store/src/blobs.rs`) |
| Inbound pipeline | `receive()` in `crates/uwumail-smtp/src/inbound.rs` (auth checks, ClamAV, spam score, sender lists, Sieve, forwarding) → `Store::ingest` |
| Outbound queue | per-recipient SQLite queue with retries (`crates/uwumail-store/src/queue.rs`, `crates/uwumail-smtp/src/outbound.rs`), per-domain `deliver_group` / `deliver_domain`, `Outcome::{Delivered, Deferred, Failed}` |
| Limits | `max_message_size`, `max_recipients`, SIZE advertised (`crates/uwumail-smtp/src/config.rs`), account quotas |
| JMAP | method dispatch in `crates/uwumail-jmap/src/methods/mod.rs`, session document in `session.rs`, Web Push / EventSource / WebSocket |
| Allowlist / contacts / aliases | `sender_lists.rs`, CardDAV + JMAP Contacts, masked email (`crates/uwumail-store/src/masked.rs`) |
| Unsubscribe | vendor JMAP extension already present |
| Two-server tests | `crates/uwumail-smtp/tests/integration/flow.rs` starts `a.test` and `b.test` in process with pinned DNS |

Gaps: no HTTP/3, no SVCB lookups, no per-sender-domain message rate limiter,
read receipts are a stub.

## Architecture

```
                   ┌──────────── uwumail-omxp (new crate) ────────────┐
 HTTPS :443 ──────►│ server: /.well-known/omxp, /omxp/v1/*            │
                   │   hop-sig verify → envelope check → uploads      │──► receive() (Origin::Omxp)
                   │ client: discovery, policy cache, deliver()       │       └► Store::ingest
                   │ message: parse/serialize, sign/verify, to_mime   │
                   └──────────────────────────────────────────────────┘
 outbound.rs::deliver_group ── router: OMXP? ──► uwumail-omxp::client::deliver
                                         └────► existing SMTP path
```

- **New crate `uwumail-omxp`** holds the protocol: message model, I-JSON
  parsing with limits, address and display-string validation, signatures
  (Ed25519, RFC 9421, RFC 9530, multi-signature slots), discovery with the
  fetch rules of 01 §2.5 and the policy cache, server routes and client. It
  depends on `uwumail-store` for blobs and on the DNS layer of `uwumail-smtp`
  (decision 2).
- **The existing SMTP stack becomes the SMTP bridge** ([06-smtp-bridge.md](../spec/06-smtp-bridge.md)).
  Draft 1 makes the bridge mandatory, so it is built first and is useful
  without any OMXP peer: `inbound.rs` assigns provenance from the existing
  DMARC result (later also from tunnel verification) and strips incoming
  `OMXP-*` header fields and `omxp` Authentication-Results; the store keeps
  per-domain transport statistics; `outbound.rs` later adds the tunnel part
  through `uwumail-omxp::tunnel`. The stage check on SMTP inbound (reject
  plain SMTP claiming a domain at stage ≥ `enforce`) lives in `inbound.rs`
  next to the DMARC check.
- **Inbound:** routes are mounted in `crates/uwumail-server/src/http.rs`. After
  commit, the message is converted to RFC 5322 ([06-smtp-bridge.md §4](../spec/06-smtp-bridge.md#4-converting-omxp-to-rfc-5322))
  and passed to `receive()` with a new `Origin::Omxp { domain, key }`, so spam
  scoring, ClamAV, Sieve and forwarding stay one pipeline. Sieve forwarding
  and vacation must follow Draft 1: forwards are wrappers (01 §5.5, never a
  re-delivery of the original), vacation follows the responder rules (01 §5.7). SPF/DKIM/DMARC
  checks are skipped for `Origin::Omxp`; an `omxp=pass` Authentication-Results
  header is added instead. The original OMXP bytes and signature are stored as
  an extra blob linked to the message.
- **Blobs:** uploads stream into the existing blob store by hash. The
  `missingBlobs` answer consults a new table `omxp_blob_seen(domain, hash)`
  instead of the global store (dedup oracle rule).
- **Outbound:** at the top of `deliver_group` a router checks the policy cache
  for the recipient domain. OMXP delivery reuses `Outcome`, so retries,
  expiry and DSN-style failure notices remain shared. The OMXP message is
  built at submission time (`crates/uwumail-smtp/src/submission.rs`) from the
  MIME tree and signed with a separate, automatically generated OMXP key
  (decision 1). Signing is the last step after content checks and
  disclaimers; the submission check binds the authenticated user to `from`
  and derives `actor` from grants.
- **Policy document:** generated from the domain table, signed with the
  domain's `message` key (context `policy`) and served at
  `https://omxp.<domain>/.well-known/omxp` (Draft 1.1; needs an ACME
  certificate per `omxp.<domain>`). `dnscheck.rs` learns the `_omxp` SVCB record
  so the portal can show admins what to publish.

## Phases

| Phase | Content | Done when |
|---|---|---|
| 1 ✅ | Verification codes for SMTP mail: `Verification-Info` header + heuristic detection, `Email/verification`, `VerificationCode/query`, encrypted push | Codes from SMTP mail show up in notifications; works with today's senders |
| 2 (draft) | `Recipient/limits` with SMTP `SIZE` probing | Client warns about oversized attachments before sending |
| 3 | Bridge foundations on the existing SMTP stack: provenance (`smtp-authenticated` / `smtp-unauthenticated` from DMARC) stored per message and exposed as `omxpProvenance`, client markers, header stripping, per-domain transport statistics and SMTP-holdout list in the admin portal | Webmail and client show "via SMTP" / "sender not verified"; statistics visible; works with today's senders |
| 4 | `uwumail-omxp` core: message model with I-JSON, address and display-string rules; classes and `auto`; signatures with multi-signature slots; key generation and lifecycle (endorsed rotation, retired/revoked, `receipt` key, key-continuity check); policy document with `stage` and scoped `delegates`; discovery with SSRF fetch rules and negative cache; inbound API with replay protection, idempotent create/commit; outbound router; forwarding as wrapper with chain and loop limit; tunnel creation on outbound SMTP and tunnel verification on inbound SMTP (`omxp-tunnelled`); stage `testing` only | Two UwUMail instances exchange mail over OMXP and over SMTP with a tunnel in a `flow.rs`-style test, including a rejected replay, a tunnel replayed to another recipient, a wrapped forward and an A→B→A loop |
| 5 | Receipts in `EmailSubmission/deliveryStatus`, preflight `/limits` with relationship privacy (tunnel overhead in the SMTP hint), stages `coexist` and `prefer` (pinning, learning from inbound, flagging plain SMTP from OMXP domains), aggregate reports incl. SMTP result types | Signed receipts visible in client; downgrade and unpinning tests pass |
| 6 | Stage `enforce` (reject plain SMTP claiming enforcing domains with the DKIM2/ARC forwarder exception, tunnel only towards OMXP-capable receivers) and `smtp-off` (notice-host mode, null MX guidance in the portal), bridge operator `in`/`out`, optional public adoption document, stage advisor in the portal using 06 §9.4 | A domain moves `coexist` → `smtp-off` and back in an integration test |
| 7 | First contact (request box, proof of work, per-recipient caps, display warnings), list fields, authenticated unsubscribe and complaints, per-domain/class/list rate limiter, IMAP "Requests" folder | Request box in webmail and client |
| 8 | Structured content (08): `content` parsing and rendering rules (only for `omxp`/`omxp-tunnelled`), origin binding of URLs, `supersedes`, responses as messages; `event` ⇄ iMIP and `invoice` first (existing shipment and calendar code as consumers), then order/shipment/receipt, notification, security-alert | Invitations and invoices round-trip between two instances and to SMTP |
| 9 | Organisations (09): `actor` and grants (shared mailboxes, delegates, agent scopes), journaling to archive records with provenance, retention and legal hold, sensitivity labels; evidence profile last | Shared-mailbox reply shows the actor; archive records verify offline |
| 10 | HTTP/3 (quinn is already a dependency via the gateway tunnel) | Optional |

Phases 1 to 3 are useful immediately without any OMXP peer. The order is
bridge first: the SMTP side every OMXP/1 server must have comes before OMXP
between peers.

### Status

- **Phase 1** shipped in UwUMail-Server 0.26.1 (2026-11-02), with Webmail 0.24.0 and
  UwUMail-Client 0.12.0-beta.1. The JMAP capability is vendor-namespaced as
  `urn:uwumail:jmap:verification` until the OMXP URIs are stable. Details in the
  server's `docs/verification-codes.md`, `docs/jmap-verification.md` and
  `docs/security-audit-0.26.0.md`. Deviations from the draft:
  - Submission strips `Verification-Info` from user mail, so a domain never vouches for
    codes its users write; only the server itself may add it.
  - Heuristic codes are recorded only after DMARC pass.
  - A signed code skips greylisting at most 10 times per sender and 30 times per account
    per hour, counted when the pass is granted.
  - Draft 1 adds a per-recipient cap across all authors (03 §4); not implemented yet.
- **Phase 2** exists as an unmerged draft (UwUMail-Server PR #99). Draft 1 does
  not change the `Recipient/limits` shape; only the note that `unknown` may
  hide a relationship (02 §4) is new.
- **Phases 3 and later** are paused until the standard is more mature.
  Draft 1 reordered them bridge first (2026-12-12): provenance labelling of
  today's SMTP mail is the next step once implementation resumes.
- Draft 1 recommends for Phase 1 (03 §5, local client policy, not a
  protocol rule): no automatic autofill of heuristic codes, which carry no
  OMXP guarantee, and autofill from SMTP mail only from an aligned
  `Verification-Info` header. UwUMail follows the recommendation; check the
  shipped behaviour against it when work resumes.

## Tests

- Unit tests per module in `uwumail-omxp`.
- Integration tests go into the existing integration binary (per repo rules),
  modelled on `crates/uwumail-smtp/tests/integration/flow.rs`: two in-process
  servers `a.test` and `b.test`, pinned DNS including `_omxp` SVCB records.
- Fuzz targets for message parsing and the structured `Verification-Info`
  header (run outside the regular CI to keep it fast).
- Security review with the `security-reviewer` agent before the first release
  containing OMXP (new network parser), again before phase 4 (tunnel and MIME
  parsing in the bridge), and before phase 8 (content objects, iCalendar and
  XRechnung parsing).

## Preferred decisions

Taken as the preferred direction (2026-12-12); they are not final while
implementation is paused.

1. **Separate OMXP Ed25519 keys, not the DKIM key.** Draft 1 strengthens this:
   OMXP keys have their own lifecycle (endorsed rotation, retired keys kept for
   years, separate `hop`/`message`/`receipt` uses, later a post-quantum
   companion key), which does not fit DKIM selectors. The server generates
   them automatically per domain and handles rotation, so admins have zero
   setup.
2. **DNS code stays in `uwumail-smtp` for now.** `uwumail-omxp` uses
   `uwumail-smtp`'s DNS layer (resolver handle, DNSSEC, SVCB added there). It
   moves into a shared crate only when a second crate needs more than the
   resolver handle. The SSRF fetch rules (01 §2.5) live in `uwumail-omxp`'s
   HTTP client, not in the DNS layer.
3. **Convert to RFC 5322 on ingest and keep the original signed OMXP JSON as
   an extra blob.** Still right for Draft 1, with two conditions: the original
   bytes, signature, signed envelope data and receipts are what journaling and
   archive records (09 §5) use, so the blob is mandatory, not optional; and
   OMXP-only data (`content`, `actor`, `class`, `list`) is exposed to JMAP from
   that blob, not re-parsed from converted headers. Messages that cannot be
   represented in RFC 5322 (EAI addresses without SMTPUTF8 support in the
   store) need the native path, which is the trigger to revisit this.
