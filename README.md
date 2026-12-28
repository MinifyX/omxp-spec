# OMXP – Open Mail Exchange Protocol

**This is a concept. It is archived and not developed further** (December 2026).
Feel free to build on it under the licences below.

**Status: Draft 2.0 (unreleased). Draft 1.6 (2026-12-19) is the latest published draft.** Changes are in [CHANGELOG.md](CHANGELOG.md). Everything here may change.

OMXP is a server-to-server mail protocol meant to **replace SMTP step by
step**. SMTP is built in: every OMXP/1 server bridges to SMTP, uses OMXP
towards domains that announce support, and each domain can switch SMTP off
once its correspondents have moved. When enough of the ecosystem has moved, a
later version drops the mandatory SMTP bridge.

Design principle: **no security property of OMXP depends on another party
following a rule it cannot be checked against.** Everyone runs their own
server as they like. The spec makes normative only what a peer can verify on
the wire and what a party must check before it relies on an OMXP guarantee;
local behaviour (display, autofill, retention, statistics) is recommended
guidance. [spec/07-security.md](spec/07-security.md#trust-model-what-you-can-rely-on)
lists every guarantee and who enforces it.

What it changes compared to SMTP:

- **SMTP built in, switchable off.** A mandatory SMTP bridge with lossless
  mapping and tunnelled, still verifiable OMXP over SMTP hops; every message
  is labelled with its provenance (`omxp`, `omxp-tunnelled`,
  `smtp-authenticated`, `smtp-unauthenticated`); per-domain stages
  `coexist` → `prefer` → `enforce` → `smtp-off` with measurable thresholds,
  and a versioned sunset of SMTP for the ecosystem.
- **Always encrypted, no downgrade.** HTTPS with TLS 1.3, discovery via DNS
  `SVCB`, a signed policy at `https://omxp.<domain>/.well-known/omxp`,
  pinning and key continuity like MTA-STS; first contact secured by DANE
  where DNSSEC exists and by public key transparency logs everywhere.
- **Authenticated by design.** Every hop and every message is signed with
  Ed25519 domain keys. No SPF, DKIM, DMARC or ARC needed between OMXP peers.
- **Structured messages.** JSON instead of MIME, binary content-addressed
  attachments without base64, resumable uploads.
- **Limits before content.** Sizes are declared up front; clients can ask for
  recipient limits while composing.
- **End-to-end encrypted, post-quantum.** Whole messages sealed with HPKE
  (X25519 + ML-KEM-768) or MLS for groups, lists and shared mailboxes;
  servers see only addresses, padded size and time. By default the own
  server holds the user's keys and can still filter; "strictly private"
  keeps them on the user's devices only, shown honestly through signed,
  logged key records. Recovery with a written-down recovery key.
- **Synchronous, signed receipts.** No bounce messages, no backscatter.
- **No replay.** Only the author domain or its scoped delegates deliver a
  message; forwarders and lists wrap it.
- **Declared purpose.** Message classes (`personal`, `transactional`,
  `notification`, `bulk`, `auto-reply`, `verification`) and typed content
  objects (events, invoices, shipments, security alerts) instead of guessing.
- **Built-in features:** signed verification codes bound to their origin (for origin-bound autofill),
  first-contact request box, authenticated unsubscribe and complaints, stable
  thread IDs, delegation with disclosed actors (including AI agents).
- **For organisations:** shared mailboxes, journaling with verifiable archive
  records, retention and legal hold hooks, proof-of-delivery profile.

## Documents

| Document | Content |
|---|---|
| [spec/01-core.md](spec/01-core.md) | Discovery, keys and key lifecycle, replay protection, delivery API, message format, classes, actors, receipts |
| [spec/02-limits.md](spec/02-limits.md) | Domain limits and per-recipient preflight |
| [spec/03-verification.md](spec/03-verification.md) | Verification code / sign-in link messages |
| [spec/04-first-contact.md](spec/04-first-contact.md) | Request box, proof of work, per-recipient caps, lists, unsubscribe, complaints |
| [spec/05-jmap.md](spec/05-jmap.md) | JMAP extensions for clients |
| [spec/06-smtp-bridge.md](spec/06-smtp-bridge.md) | Mandatory SMTP bridge: provenance, routing, OMXP ⇄ RFC 5322, tunnelled OMXP, migration stages, adoption signals, SMTP sunset |
| [spec/07-security.md](spec/07-security.md) | Trust model (who enforces which guarantee), security and privacy considerations |
| [spec/08-structured-content.md](spec/08-structured-content.md) | Typed content objects: events, invoices, orders, shipments, alerts |
| [spec/09-organizations.md](spec/09-organizations.md) | Shared mailboxes, delegation, journaling, retention, DLP, proof of delivery, evidence bundles |
| [spec/10-reachability.md](spec/10-reachability.md) | Dynamic addresses, NAT and CGNAT: signed locator, rendezvous helpers, direct path after introduction |
| [spec/11-scaling.md](spec/11-scaling.md) | Large providers: several endpoints, batched policy refresh, multi-domain delivery, backpressure |
| [spec/12-transparency.md](spec/12-transparency.md) | Authenticated first contact: DANE for `omxp.<domain>`, key transparency logs, log proofs, log lists, monitoring, phase-in |
| [spec/13-e2ee.md](spec/13-e2ee.md) | End-to-end encryption: user key records and key directory, sealed messages (HPKE, X-Wing), MLS groups, lists and shared mailboxes, first contact, recovery, interplay with signatures, receipts, forwarding, SMTP and organisations |
| [registry/extensions.json](registry/extensions.json) | Registered extension IDs (01 §8.1) |
| [spec/roadmap.md](spec/roadmap.md) | Later drafts, known issues and non-goals |
| [CHANGELOG.md](CHANGELOG.md) | Changes between drafts |
| [implementations/uwumail-server.md](implementations/uwumail-server.md) | Implementation plan for UwUMail Server |
| [implementations/omxp-ref.md](implementations/omxp-ref.md) | Rust reference implementation (`reference/`) and test vectors (`test-vectors/`): what is covered |
| [conformance/](conformance/README.md) | Conformance suite: checks a live receiver over the network (`omxp-conformance`) |
| [research/problems.md](research/problems.md) | Problems of today's mail stack and where Draft 1 addresses them |
| [research/use-cases.md](research/use-cases.md) | What mail is used for and how OMXP serves it |
| [research/reachability.md](research/reachability.md) | Options for reachability behind NAT and CGNAT, and why chapter 10 chose them |
| [research/review-draft1.md](research/review-draft1.md) | Adversarial review of Draft 1 (the basis of Draft 1.1) |
| [research/e2ee.md](research/e2ee.md) | State of HPKE, X-Wing, MLS and its PQ suites, key transparency, Autocrypt v2 and Rust crates (basis of chapter 13) |
| [test-vectors/](test-vectors/README.md) | Deterministic test vectors (TEST ONLY keys), generated and checked by `omxp-ref` |
| [schemas/](schemas/) | JSON Schemas (draft 2020-12) |
| [examples/](examples/) | Example documents, validated in CI |

## Validate schemas and examples

```bash
pip install -r scripts/requirements.txt && python scripts/validate.py
```

## License

- Specification text, research notes, schemas, examples, registry and test
  vectors: [Creative Commons Attribution 4.0 International](LICENSE-SPEC)
  (CC BY 4.0).
- Code (`reference/`, `scripts/`): [Apache License 2.0](LICENSE-CODE).

Copyright 2026 MinifyX. Implementing OMXP needs no permission and no fee.
