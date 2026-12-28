# OMXP Draft 1 – adversarial review

Scope: `omxp-spec` main @ 43e5286 (README, spec/01–09, roadmap, schemas, examples). `scripts/validate.py` passes ("ok"), so all schema/example findings below are gaps the validator does not catch. Read-only review, no exploit payloads.

Severity: **Critical** = breaks a core guarantee for any network attacker or any domain; **High** = breaks a stated guarantee under realistic conditions or is unimplementable; **Medium** = exploitable edge, privacy leak or interop ambiguity; **Low** = hygiene.

Counts: Critical 2 · High 8 · Medium 17 · Low 14

---

## Critical

### C1 – Policy authenticity depends on an attacker-chosen host name (01 §2.1, §2.2, §2.5; 07 Transport, Downgrade)
**Problem.** The policy is fetched from `https://<svcb-target>/.well-known/omxp/<domain>`, and the TLS cert only has to be valid for the SVCB target. Without DNSSEC, the target comes from an unauthenticated `_omxp` answer. An attacker who can spoof or poison one DNS answer can point `_omxp.victim.example` at a host they own, with a valid cert for that host, and serve any policy for `victim.example`: their own keys, `delegates`, `operator`, `bridge`, `stage`. The receiver then trusts hop and message signatures that the attacker made "as" the victim domain. This works for impersonating senders (hop auth, 3.2), not only for downgrades.
**Why it matters.** MTA-STS (which 07 says it matches) needs a cert for `mta-sts.<domain>`, which a DNS-only attacker cannot get. As written, OMXP domain authentication is no stronger than an unsigned DNS TXT record, unlike what 01 §1 ("authenticated by the protocol itself") and the 07 trust table promise. Shared and AliasMode targets make this the normal case, not an edge case.
**Fix.** Separate *where the API lives* from *who vouches for the policy*:
- Fetch the policy from a name under the domain: `https://omxp.<domain>/.well-known/omxp` (hosting providers CNAME it and get ACME certs). Or require the cert to also be valid for `omxp.<domain>`.
- Keep SVCB only for locating `endpoint`, and allow `endpoint` anywhere once the policy is authenticated.
- When the zone is DNSSEC-signed, MUST validate `_omxp` and SHOULD use DANE for the target.
- In 07, state the residual risk precisely: "first contact without DNSSEC trusts the WebPKI for `omxp.<domain>`".

### C2 – Key continuity is bypassable, and stage, delegates, operator and bridge are not protected at all (01 §2.4, §3.4; 06 §8.1; 07 "Stage downgrade")
**Problem.**
1. 3.4 treats a fresh policy as continuous if it "contains [any] key that is either already cached or endorsed by a cached key". An attacker who controls the policy fetch (C1, a compromised web host, or a mis-issued cert) copies the victim's *public* keys and adds their own unendorsed key. The rule passes, and the attacker's key is accepted for new deliveries.
2. Continuity only looks at keys. The attacker can serve the genuine key set and change only:
   - `stage: none`. 2.4 then *requires* the sender to delete the pin ("MUST delete its cached pinned policy").
   - a new `delegates` entry, `operator` or `bridge`. Each of these lets a foreign domain sign or deliver without touching `keys`.
3. 06 §8.1 claims "a pinned stage cannot be lowered without the domain's keys". That is false, because policy documents are not signed. 07 "Stage downgrade" repeats the error.

**Fix.**
- Sign the policy: add a REQUIRED `sig` (or `OMXP-Signature` response header) by an active `message` key over the JCS policy without `sig`. Use a domain-separated context, see H8.
- For a domain with an unexpired cached policy, accept a fresh one only if its signature verifies with a *cached* key, **and** every new active key is cached or endorsed by a cached active key.
- Otherwise apply the key-change path (defer, alert, accept after the cached `maxAge`) to *any* change of `keys`, `stage` downwards, `delegates`, `operator` or `bridge`.
- Reword 3.4 as "every key in the fresh `keys` MUST be cached or endorsed by a cached key".
- Correct the 06 §8.1 and 07 sentences.

---

## High

### H1 – The envelope (recipient binding) is not bound to the message (01 §3.7 rule 2, §4.2, §4.3; 09 §5; archive-record schema)
**Problem.** The hop-signed envelope has `from`, `rcpt`, `class`, sizes and `blobs`, but no message ID. The message arrives in a separate `PUT .../{id}/message`, tied only by a receiver-assigned delivery ID in the URL. So the "author's authorisation to deliver *this message* to exactly these recipients" is never signed as such.

The journal makes this worse:
- It stores a single `hop` signature, while there are at least two hop-signed requests.
- It stores the envelope as a parsed object rather than its bytes, so `content-digest` cannot be recomputed.
- It omits `@method`, `@target-uri` and `@signature-params`. An offline auditor (09 §6 "verifiable offline") cannot verify the binding at all.

**Fix.**
- Add REQUIRED `message` (the message ID) to the envelope (prose plus envelope schema). The receiver MUST reject a message upload whose hash differs. This also matches the tunnel binding, which already has `message`.
- Archive records store the raw envelope bytes as a blob (`envelopeBlob`) plus the full RFC 9421 signature base inputs (`@method`, `@target-uri`, `Signature-Input`, `Signature`).

### H2 – `supersedes` and merging are scoped to the author *domain*, not the author (08 §4, §5.1)
**Problem.** "Only messages of the same author domain may supersede; delegates count as the author domain". The same applies to merging by (`type`, `id`). This lets:
- any user of a multi-user domain (any large mail provider), or
- any delegate (for example the helpdesk delegate scoped to `support`, class `personal`)

replace another sender's objects, if they know or guess the message ID or object id. The obvious target is the `payee.iban` of an invoice from `billing@`. The IBAN-change warning (5.2) compares with "the last invoice", so a supersede may not trigger it. Event `uid` binding to a domain has the same weakness.
**Fix.**
- A superseding (or merging) message MUST have the same `from.address` as the superseded one, or be signed by a delegate whose scope covers that address *and* class.
- `uid` is bound to the organizer address, not the domain.
- Clients SHOULD run the IBAN-change check on every superseded invoice state.

### H3 – Retired keys plus a self-asserted `date` allow forging "old" messages; revocation has no time (01 §3.4, §5.5; 09 §6)
**Problem.**
- Wrapped originals are verified "as retired keys if the original is older". "Older" is the signer's own `date`. Anyone holding a leaked *retired* private key can create new, backdated messages that verify as genuine originals. The forwarder exemption from freshness makes them deliverable through any wrapper. Retired private keys are typically less protected than active ones, and the spec does not say to destroy them.
- Revocation is all-or-nothing (`revoked: [kid]`). It also invalidates every legitimate archived signature, which undermines the 10-year archive claim.

**Fix.**
- A signature by a retired key proves nothing about time. Label such originals "signed with a retired key, date not attested" unless a receipt or RFC 3161 `tst` from inside the validity window exists.
- RECOMMEND destroying retired private keys.
- Make `revoked` entries `{kid, compromisedSince}`. Signatures with independent evidence (receipt or `tst`) dated before `compromisedSince` stay valid.

### H4 – Local-parts allow invisible and bidi characters (01 §5.6; common.schema `address`)
**Problem.** Local-parts exclude only whitespace, control characters and `@`. Bidi overrides (U+202A–E, U+2066–9), zero-width characters (U+200B–D, U+2060, U+FEFF), tag characters and other default-ignorables are format characters (Cf), not controls. The schema regex therefore accepts them. The *signed* `from` address, which 07 calls the thing that is "honest", can then render as a different address. Display strings ban bidi controls but still allow zero-width characters and U+2028/2029. The schema also counts 64 *characters*, while the prose says 64 *octets*.
**Fix.**
- Local-parts: base them on the PRECIS IdentifierClass (RFC 8264), or explicitly forbid general category Cf, default-ignorable code points, U+2028/2029 and unassigned code points. State that the octet length is checked on UTF-8 bytes.
- Display strings: add the zero-width characters, U+2028/9 and tag characters to the reject list.
- Clients SHOULD apply the UTS #39 checks (already in 04 §1.5) to local-parts too.

### H5 – The coverage of receipt `sig` and `tst` is circular (01 §4.6; 09 §9)
**Problem.** `sig` covers the JCS receipt "without `sig` and `altSigs`", which includes `tst` if present. `tst` covers the JCS receipt "without `tst`", which includes `sig`. Neither can be computed first. Implementations will disagree, and legal evidence will fail to verify.
**Fix.** `sig`/`altSigs` cover the JCS receipt without `sig`, `altSigs` and `tst`. `tst` is computed over the SHA-256 of the JCS receipt *including* `sig` and `altSigs`, without `tst`. Say explicitly whether `evidence` and `ial` are covered (they should be).

### H6 – Proof of work cannot be implemented as specified (04 §1.3; envelope schema `pow`)
**Problem.** The PoW input contains `delivery-id`, but the sender answers with a *new* `POST /deliveries` carrying `pow`.
- A new body under the same `Idempotency-Key` is an error under the idempotency draft (422).
- A new key yields a new delivery ID, which does not match the one the work was done for.
- `seed || delivery-id || rcpt || nonce` has no defined encoding (bytes vs. base64 seed, separators, nonce alphabet and length). That also makes it ambiguous what was hashed.
- Seed single use and expiry enforcement are unstated.

**Fix.**
- Bind the work to `seed || 0x00 || from || 0x00 || rcpt || 0x00 || nonce` (UTF-8, seed as decoded bytes).
- Have the sender answer with `POST /deliveries/{id}/pow` (same delivery), or define that a retry with `pow` uses a new Idempotency-Key and the receiver looks up `seed`.
- Seeds are single-use and bound to (delivering domain, rcpt).

### H7 – Anyone can unsubscribe or complain on behalf of other domains' users (04 §2.2, §2.4)
**Problem.** Unsubscribe and complaint requests are hop-signed by "the recipient's domain", but no rule makes the author check that the `rcpt` domain *is* the signing domain (or its operator). Any OMXP domain can unsubscribe arbitrary third-party addresses from lists, for example to suppress transactional or alert lists that carry `list`. The claim "an unsubscribe cannot be forged by a third party" does not hold.
**Fix.**
- Authors MUST reject (403) unsubscribes and complaints with `rcpt` unless the `rcpt` domain equals the delivering domain or names it as `operator`.
- Authors SHOULD count complaints only for message IDs they actually delivered to the complaining domain (they have the receipts).

### H8 – No domain separation between signature contexts (01 §3.3, §3.4, §4.6; 06 §5.2)
**Problem.** Signatures from the same keys cover several kinds of data, with nothing in the signed bytes saying which kind:
- `message` keys sign raw message bytes and JCS key-endorsement objects, and, "for compatibility", receipts.
- `hop` keys sign RFC 9421 signature bases and JCS tunnel bindings.
- Policy signatures (C2) would add one more context.

Today, safety rests on the schemas happening to be disjoint (the reserved-namespace rule). A future extension field, or a lax parser, could make one signed object valid as another.
**Fix.**
- Sign `"OMXP/1 <context>\x00" || bytes`, with contexts `message`, `key-endorsement`, `receipt`, `tunnel-binding`, `policy`.
- Drop "or `message` for compatibility" for receipts (there is no installed base).
- Use the RFC 9421 `tag="omxp-hop"` parameter for hop signatures.

---

## Medium

### M1 – Wrapped originals are re-presented with full authority (01 §5.5; 06 §2.2; 05 §7; 08)
Anyone who holds a signed message can wrap it and send it to anyone. The original gets provenance `omxp`, is shown as the original author's ("via ..."), and has no freshness limit. The spec is silent on what happens to its content objects:
- fixed-chrome `security-alert`,
- invoices (duplicate-payment fraud with a genuine old invoice),
- events,
- `verification` autofill (03 only checks provenance and origin),
- `supersedes`.

The `omxpProvenance` filter "only verified" includes such forwards.
**Fix (08 §2):** content objects and `verification` in wrapped originals are shown as quoted data only. That means no fixed chrome, no actions as the author's, no side effects, no autofill and no `supersedes`. Expose the original's provenance as `omxpVia.originalProvenance` and keep `omxpProvenance` for the delivered message.

### M2 – Deduplication across wrapped and direct copies lets a forwarder suppress direct delivery (01 §3.7 rule 4, §5.5)
It is ambiguous whether a wrapped original counts as "stored for the recipient". If it does, a co-recipient who forwards M to Bob first causes the author's later direct delivery of M (for example a Bcc or a retry) to be dropped as a duplicate. Bob then only ever sees it "via" the forwarder, without the author's recipient binding.
**Fix:** dedup only against copies delivered directly. A later direct delivery is stored, or upgrades the forwarded copy.

### M3 – Duplicate and loop receipts state "delivered" for content that was not stored (01 §3.7, §5.5; 09 §9)
In the loop case, the *wrapper* (a new message ID) gets a `delivered` receipt but is not stored. With `evidence` that becomes `consignment` evidence that is false.
**Fix:** add `duplicateOf: <message id>` to the receipt. Do not attach `consignment` evidence for a wrapper that was not stored.

### M4 – Evidence requests reveal silent blocks, and a design-principle MUST (04 §1.2; 07 "Receipts"; 09 §9)
Any sender can set `evidence: true` to tell a silent discard apart from consignment. That defeats the privacy choice 04 offers, and 07 admits as much. 09's "MUST NOT issue `consignment` evidence" is a rule about the truth of a remote statement, which nobody can check (01 §1). Also, nothing says what a discarding receiver returns.
**Fix:**
- Make evidence a receiver option: a receiver MAY decline evidence (receipt without `evidence`) for any author that is not known, uniformly, so declining does not single out blocks.
- Turn the MUST into "a receiver that issues `consignment` evidence for discarded mail makes a false signed statement attributable to it".
- Define the discard answer (`delivered` without evidence).

### M5 – The bridge-out receipt contradicts synchronous commit (06 §8.4; 01 §4.5)
Commit returns receipts at once, but the bridge "returns `delivered` once the SMTP transaction succeeded", which can take up to 5 days of retries. The receipt is also signed by the bridge's key, not the recipient domain's.
**Fix:**
- Add receipt `status: relayed` (evidence `relay-to-non-erds` ↔ ETSI RelayToNonERDS).
- Send the later SMTP outcome as a status update to `POST <author endpoint>/receipts`.
- State that a bridge receipt is the bridge's statement.

### M6 – Relationship for mail from a declared inbound bridge (04 §1.1 vs 06 §2.2, §8.4)
The relationship is computed for the *wrapper's* author. For a declared inbound bridge, that is the bridge domain for *all* legacy mail, so either everything is "known" or nothing is.
**Fix:** for a declared inbound bridge, compute the relationship on the original `From`, using the provenance rules of 06 §2.3.

### M7 – The 8 KiB tunnel binding vs. 100 recipients (06 §5.1, §5.2; tunnel schema)
A binding with up to `maxRecipients` (100) addresses of up to 254 octets each exceeds 8 KiB. The schema has no `maxItems`. Receivers would discard valid tunnels and label the mail `smtp-*` (and reject it at `enforce`).
**Fix:** either raise the binding limit to 32 KiB, or cap `rcpt` per binding (for example 25) and require the sender to split SMTP transactions.

### M8 – `auto` in the envelope (03 §2 vs 01 §4.2 and envelope schema)
03 says `auto: "generated"` goes "in the message and the envelope". The envelope has no `auto` field, and its schema uses `additionalProperties: false`, so a conforming sender that follows 03 gets rejected.
**Fix:** delete "and the envelope" (class already travels in the envelope).

### M9 – Schemas reject extension fields (01 §5.1 vs schemas)
01 §5.1 says extension keys `<ext>:<name>` MUST be ignored. Only the message and policy schemas allow them. These all use `additionalProperties: false` without `patternProperties`, so they reject extensions:
- envelope, receipt, tunnel, archive record, complaint, limits, verification,
- all content sub-schemas, including `event`.

Also, 08 says "the schema for all types is in content.schema.json", but `reservation`, `signature-request`, `ticket`, `contact`, `subscription` and `document` have no schema. The example `ticket` validates only because it is unchecked.
**Fix:** add `"patternProperties": {"^[a-z0-9-]+:[A-Za-z0-9-]+$": {}}` everywhere, and add the missing type schemas.

### M10 – The origin-bound URL rule is too broad (08 §2 rule 4, §5.4; JSCalendar)
- "A domain whose policy lists the author domain in `delegates`" turns delegation the wrong way round. An ESP that is a delegate of 1,000 customers may then put links on all of their domains.
- "A domain the author lists as delegate" counts shared ESP click-tracking hosts, which other tenants of the ESP also control.
- The `shipment` exception lets the author choose `carrier.domain`, so any URL becomes allowed.
- URL-bearing JSCalendar properties (`links[].href`, `virtualLocations[].uri`, `locations[].links`) are not mentioned. Implementers will either skip them (phishing join links) or drop legitimate meeting links on third-party conferencing domains.

**Fix:**
- Count a URL as the author's only if it is on the author's registrable domain, or on a delegate that the author lists *and* that is scoped to this `from`/class.
- Show all other URLs as foreign, with their host.
- List the JSCalendar properties that rule 4 applies to, and say that conferencing URLs are shown as foreign rather than dropped.

### M11 – The verification origin check accepts sibling subdomains (03 §3)
Matching on the registrable domain lets `tenant1.shop.example` (a hosted tenant whose suffix is not on the PSL) issue codes and links for `login.shop.example`. Separately, DMARCbis is now published (RFC 9989, May 2026), which settles the "PSL vs tree walk" open question.
**Fix:**
- Require `origin` to equal the author domain or be a subdomain of it, or be explicitly delegated via `delegates`.
- If the registrable domain is kept, use the RFC 9989 tree walk.

### M12 – Encodings are not defined (01 §2.2, §3.3–3.5; 04 §1.3; schemas)
Several wire encodings are left open:
- `pub`: the example shows an SPKI DER prefix, but raw 32 bytes are also possible; base64 vs. base64url is not fixed.
- `sig`/`tst`/endorsement `sig` encoding.
- The RFC 9421 `alg` parameter (`ed25519`).
- How `OMXP-Signature` members map to keys when several have the same `kid`.
- The PoW nonce format.

Two implementations can both conform and still fail to interoperate.
**Fix:** define them in 01 §3.1 (for example: `pub` = base64url of the raw 32-byte key, signatures = RFC 8941 Byte Sequence or base64url, `alg="ed25519"` REQUIRED in Signature-Input).

### M13 – Chain consistency and the cost of nested originals (01 §5.5)
"`chain` is consistent with the wrapped message" is not an algorithm. Verifying a chain can mean parsing up to 8 nested originals of up to 1 MiB each, with signature checks and policy fetches for up to 8 foreign domains (including retired keys) for each incoming message.
**Fix:**
- Define the rule: `chain[-1] == original`, and if the original has `forwarded`, then `chain[:-1] == original.forwarded.chain`.
- Verify recursively with a total byte budget.
- Allow at most N policy fetches per message (else `deferred`).
- Let receivers verify only the outermost original.

### M14 – The security-alert trust condition cannot be checked (08 §5.7)
"Only if the author domain is the service the account belongs to" is not checkable by a client.
**Fix:** render fixed chrome only for known authors (relationship), with `actions` that pass rule 4 in its strict form. Otherwise render it as a normal object.

### M15 – Archive records for SMTP mail reuse the OMXP envelope schema (09 §5; archive-record schema)
`envelope.messageSize` has a maximum of 1 MiB and `blobs` is REQUIRED. Many RFC 5322 originals are larger, so the records cannot represent them.
**Fix:** use a separate `smtpEnvelope` (`mailFrom`, `rcptTo`, size without a cap, `heloHost`), or drop the size cap for `smtp-*` provenance.

### M16 – A delegate can re-deliver messages the author signed (01 §3.7 rule 1)
Rule 1 checks that the delivering domain is a delegate "whose scope covers the message", not that the delegate signed it. A newsletter ESP could therefore re-deliver any `bulk` message from `news@` that the author signed itself (within the 7-day window) to new recipients.
**Fix:** the delivering domain MUST be the author domain, the author's operator, or the delegate that signed this message.

### M17 – A design-principle MUST in the sender rules (06 §5.3)
"MUST include a tunnel" and "MUST NOT drop the tunnel while ≥ enforce" are unobservable local sender behaviour. The consequence already protects the receiver.
**Fix:** rephrase as a condition, for example "a sender that omits the tunnel gets `smtp-*` labels and, at ≥ `enforce`, rejections".

---

## Low

- **L1** (01 §2.5, 06 §8.1). The lookup of the `From` domain policy for every inbound SMTP message is a fetch-amplification path. The per-IP rule in 2.5 only covers hop requests. Add a per-message and per-SMTP-client fetch budget.
- **L2** (02 §4). The 403 rule for preflight omits the `operator` case that 01 §3.7 allows. Align it.
- **L3** (01 §4.2). Same `Idempotency-Key` with a different body is unspecified. Use 422 as in the idempotency draft.
- **L4** (01 §3.2). Hop signatures do not cover `idempotency-key` or `content-type`. Add both to the required components.
- **L5** (01 §4.3/4.4). Blobs that are declared but never referenced can be uploaded and stored. Require declared set = referenced set (transitively), and `attachments[].size` = envelope size.
- **L6** (content schema `event`). `sequence` is not required, although the prose says it is. JSCalendar strings (`title`, `description`, participant names) are not checked as display strings (bidi in titles). State that 01 §5.6 applies to all JSCalendar/JSContact string values.
- **L7** (message schema). A `verification` field is allowed in non-`verification` classes. Forbid it with `if class != verification then not required verification`.
- **L8** (message schema). `list: null` / `verification: null` give two byte encodings for "absent". Allow only absence.
- **L9** (01 §4.6). "`displayed` … to `<sender endpoint>`" is ambiguous: the author domain, delivering domain, operator or delegate? Say: the author domain's endpoint.
- **L10** (01 §3.4). `kid` uniqueness across `keys`/`retired`/`revoked`, and never reusing a revoked `kid`, is unstated.
- **L11** (06 §5.4 step 2). A tunnel queued at SMTP for up to 5 days fails if the hop key used for `by` was retired in the meantime. Allow retired hop keys whose `validUntil` ≥ `created`.
- **L12** (08 §5.8 `document`). "Only from domains offering the proof-of-delivery profile" has no defined check. Use "author policy lists `evidence` in `extensions`".
- **L13** (08 §1). A vendor type domain that is "a domain it controls" cannot be checked. Restrict it to the author domain or one of its delegates.
- **L14** (examples). `delegated-message.json` sends `sensitivity: internal` to an external recipient (contradicts 09 §8 guidance). `policy-smtp-off.json` combines `message`, `hop` and `receipt` in one key, against the 07 recommendation. That is fine as a minimal example, but add a comment, or split the key.

---

## Fact check

### (a) ETSI EN 319 522 names (09 §9)
**Where the names come from.** The event and evidence names, and whether each is mandatory, are defined in **ETSI EN 319 522-1 (Framework), clause 6.1, Table 1**, current published version **V1.2.1 (2024-01)**. **EN 319 522-2 (Semantic contents)** defines the evidence components and the EventReason codes. A V1.3.0 draft dated 2026-12-11 is listed on the ETSI server and was not reviewed. Cite: "ETSI EN 319 522-1 V1.2.1, clause 6.1, Table 1; ETSI EN 319 522-2 V1.2.1".
- https://www.etsi.org/deliver/etsi_en/319500_319599/31952201/01.02.01_60/en_31952201v010201p.pdf
- https://www.etsi.org/deliver/etsi_en/319500_319599/31952202/01.02.01_60/en_31952202v010201p.pdf

Defined names:

| Group | Events |
|---|---|
| A | SubmissionAcceptance, SubmissionRejection |
| B | RelayAcceptance, RelayRejection, RelayFailure |
| C | NotificationForAcceptance, NotificationForAcceptanceFailure, ConsignmentAcceptance, ConsignmentRejection, AcceptanceRejectionExpiry, NotificationDelivered |
| D | ContentConsignment, ContentConsignmentFailure, ConsignmentNotification, ConsignmentNotificationFailure, NotificationAccessTracking, ContentAccessTracking |
| E | ContentHandover, ContentHandoverFailure |
| F | RelayToNonERDS, RelayToNonERDSFailure, ReceivedFromNonERDS |

Corrections to the 09 §9 table:
- **"AcceptanceByRecipient" does not exist.** The closest names are **ConsignmentAcceptance** (C.3, the recipient accepts a consignment) or **ContentHandover** (E.1). Pick one and say "closest equivalent".
- **Receipt `rejected`.** A rejection at the receiving server's door corresponds to **RelayRejection** (B.2, from the recipient's ERDS) more than to ContentConsignmentFailure (D.2, a failure *after* acceptance). Keep D.2 for "accepted, then could not be stored".
- **Missing events:**
  - **RelayAcceptance** (B.1) for a successful commit between providers. B.x is conditional-mandatory for messages between ERDSs.
  - **RelayToNonERDS / RelayToNonERDSFailure** (F.1/F.2) for bridge `out`.
  - **ReceivedFromNonERDS** (F.3) for bridge `in`.
- **`displayed` → ContentHandover** is acceptable. Note 4 of Table 1 says E.1 and D.6 (ContentAccessTracking) should not appear together.
- **Mandatory in practice:** A.1/A.2, B.x (between ERDSs), and D.1/D.2 or E.1/E.2.

### (b) German retention periods (09 §6, §7)
The 09 §7 table is right for its two rows (invoice 8 years since 2025, commercial letters 6 years), but it is incomplete:
- **8 years:** Buchungsbelege, which include incoming and outgoing invoices.
  - § 257 Abs. 1 Nr. 4, Abs. 4 HGB
  - § 147 Abs. 1 Nr. 4, Abs. 3 AO
  - for invoices, also **§ 14b Abs. 1 UStG**
  - In force since 1 Jan 2025 (BEG IV). It applies to all documents whose old period had not yet expired on 31 Dec 2024 (Art. 97 § 19a Abs. 2 EGAO; for UStG § 27 Abs. 40 UStG).
- **Exception:**
  - Credit institutions, insurers and Wertpapierinstitute keep **10 years** for Buchungsbelege (§ 257 Abs. 4 Satz 2 HGB; Art. 97 § 19a Abs. 3 EGAO).
  - For the UStG invoice period, § 27 Abs. 40 Satz 2 UStG moves the start for these firms to 1 Jan 2026, according to the secondary sources found.
  - Verify the exact interplay against the statutes before citing it.
- **6 years:** empfangene Handels- und Geschäftsbriefe and Wiedergaben abgesandter Handelsbriefe (§ 257 Abs. 1 Nr. 2, 3 HGB; § 147 Abs. 1 Nr. 2, 3 AO), and other tax-relevant documents (§ 147 Abs. 1 Nr. 5 AO).
- **10 years:**
  - Handelsbücher, Inventare, Eröffnungsbilanzen, Jahresabschlüsse, Einzelabschlüsse nach § 325 Abs. 2a, Lageberichte, Konzernabschlüsse, Konzernlageberichte, and the Arbeitsanweisungen und sonstigen Organisationsunterlagen needed to understand them.
  - Sources: § 257 Abs. 4 with Abs. 1 Nr. 1 HGB; § 147 Abs. 3 Satz 1 with Abs. 1 Nr. 1, 4a AO.
- **Start of the period:** the end of the calendar year in which the document arose, was received or was sent (§ 257 Abs. 5 HGB; § 147 Abs. 4 AO; for invoices, the end of the year of issue, § 14b Abs. 1 Satz 3 UStG).
- **Ablaufhemmung:** the period does not end while the document matters for a tax whose Festsetzungsfrist is still running (§ 147 Abs. 3 AO).
- **Suggested edits:**
  - 09 §6: change "6 to 10 years" to "6, 8 or 10 years".
  - Add a footnote to the `invoice` row: "8 years (§ 14b UStG, § 147 AO, § 257 HGB since 1 Jan 2025; 10 years for banks, insurers and Wertpapierinstitute)".
  - Note that an e-mail carrying an invoice can be a Handelsbrief (6 years) while the invoice itself is a Beleg (8 years). Retention hints apply per document, not per message.
  - `contract`: usually a Handelsbrief (6 years) or a Beleg (8 years), so "per local policy" is fine.

Sources:
- https://www.gesetze-im-internet.de/hgb/__257.html
- https://www.gesetze-im-internet.de/ao_1977/__147.html
- https://www.gesetze-im-internet.de/aoeg_1977/art_97__19a.html
- https://www.gesetze-im-internet.de/ustg_1980/__14b.html
- https://www.haufe.de/steuern/gesetzgebung-politik/viertes-buerokratieentlastungsgesetz_168_613390.html

### (c) JSCalendar ⇄ iCalendar (08 §1, §5.1)
- **RFC 8984** (JSCalendar, July 2021, Proposed Standard) is still the current RFC.
- **Successor:** draft-ietf-calext-jscalendarbis, version -25 (2026-12-01). It is with the IESG ("Waiting for AD Go-Ahead") and has **no RFC number yet**. It will obsolete RFC 8984.
- **Mapping:** draft-ietf-calext-jscalendar-icalendar, version -32 (2026-12-01), same state, **no RFC number yet**. It updates RFC 5545, 7986 and 9073.
- **Suggested wording for 08 §5.1:** "JSCalendar (RFC 8984; draft-ietf-calext-jscalendarbis, work in progress). The JSCalendar ⇄ iCalendar mapping follows draft-ietf-calext-jscalendar-icalendar (work in progress); OMXP will reference the RFCs once published."
- Sources:
  - https://datatracker.ietf.org/doc/draft-ietf-calext-jscalendarbis/
  - https://datatracker.ietf.org/doc/draft-ietf-calext-jscalendar-icalendar/

### (d) Other citations checked
- **RFC 9989** (03 §3) is correct. DMARCbis was published 20 May 2026 as RFC 9989 (protocol), RFC 9990 (aggregate reports) and RFC 9991 (failure reports), obsoleting RFC 7489. Update 06 §2.1 "RFC 7489 and successors" to "RFC 9989", and decide the 03 §3 open question (see M11). Sources:
  - https://www.rfc-editor.org/subjects/dmarc/
  - https://dmarc.org/2026/05/ietf-publishes-updated-dmarc-specification/

## Not checked
- README beyond its citation list.
- research/ and implementations/.
- The JSON-schema validator logic itself.
- The ETSI EN 319 522 V1.3.0 draft and EN 319 532.
- RFC 9553/9554 details.
