# Email Protocol Problem Catalog vs. OMXP Draft 0 and Draft 1

Status: research note, 2026-12-12. Compares well-known problems of today's mail stack (SMTP, IMAP/POP3, MIME, RFC 5322 headers, SPF/DKIM/DMARC/ARC, MTA-STS/DANE, BIMI, lists, abuse) with OMXP Draft 0 (`omxp-spec/`, spec dated 2026-11-01).

**Status legend**

- **Solved**: Draft 0 removes the problem between OMXP peers. The section is cited.
- **Partial**: Draft 0 helps but leaves a gap. The proposal closes it.
- **Open**: Draft 0 does not address it (some are listed in `roadmap.md`).
- **Non-goal**: out of scope for a server-to-server protocol. Another layer, usually JMAP, owns it.
- **Best effort** (added 2026-12-12, Draft 1 enforcement principle, core §1): the protection holds only where another party cooperates (for example receivers that honour a sender's stage). Rows marked this way are "Solved" only between OMXP peers or at your own server; `sec` "Trust model" lists who enforces each guarantee.

Section references such as `core §4.6` point to `spec/01-core.md`. The other files are cited as `limits`, `verif`, `fc` (first-contact), `jmap`, `interop`, `sec` and `roadmap`.

**Draft 1 column** (added 2026-12-12): where Draft 1 changed the spec for a
row, the column names the section that now addresses it; `content` is
`spec/08-structured-content.md`, `org` is `spec/09-organizations.md`.
`bridge` is `spec/06-smtp-bridge.md` (Draft 0's `interop`, now the mandatory
SMTP bridge profile; `interop` citations in the Draft 0 column refer to the
old file). Draft 1 replaced the policy fields `mode` and `smtpSend` with
`stage`. `roadmap` means the proposal was moved to a later draft or non-goal. `–` means
no change (already solved, non-goal, or deliberately left out). The other
columns still describe Draft 0. All 15 prioritised changes at the end were
applied in Draft 1, except the preload list (§6) and `list.subscribed`
(roadmap).

All examples use reserved names only (example.com/net/org, *.test).

---

## 1. SMTP transport

| Problem | Why it matters | OMXP Draft 0 | Proposal for OMXP | Status | Draft 1 |
|---|---|---|---|---|---|
| No mandatory encryption | SMTP falls back to plaintext. Opportunistic TLS often skips certificate validation. | HTTPS with TLS 1.3 only, and certificates are validated (core §2.2, sec Transport). | – | Solved | – |
| STARTTLS stripping | An on-path attacker removes `STARTTLS` and reads or alters the mail. | There is no in-band upgrade: TLS starts before any data. A downgrade to SMTP is blocked by DNSSEC or the pinned `enforce` policy (core §2.3). | Close the first-contact TOFU gap, see §6. | Solved (TOFU caveat in §6) | core §2.3, bridge §5, §8.1 |
| Open relays | A misconfigured MTA relays for anyone. | Not possible. `rcpt` MUST be in the receiver's own domains, and every request is hop-signed (core §4.2, §3.2). | – | Solved | – |
| Backscatter / bounces | Asynchronous bounces go to forged return paths and become spam. | Delivery is synchronous with signed receipts and there are no bounce messages (core §4.6, §4.7). | – | Solved | – |
| DSN unreliability | DSNs are optional, often missing, have no standard format in practice and cannot be trusted. | Each recipient gets a signed `delivered`/`rejected` receipt. JMAP exposes it (core §4.6, jmap §2). | – | Solved | – |
| Greylisting delays | Legitimate first mail is delayed by minutes to hours, including OTP codes. | Verification messages get a fast lane (verif §4). Normal mail can still be greylisted. | Greylisting adds nothing once the hop is authenticated. Say receivers SHOULD NOT greylist authenticated deliveries and SHOULD use `deferred`+`retryAfter` with a reason code (`rate`, `reputation`, `quota`). | Partial | core §6.2, §4.2 |
| 8BITMIME / SMTPUTF8 / EAI gaps | Non-ASCII addresses fail at random hops. 8-bit content is downgraded. | Content is always UTF-8 JSON (core §5.1). **Address syntax is not defined anywhere.** | Add an address ABNF to core §5: local-part UTF-8 NFC, domain carried as lowercase A-label on the wire (U-label for display), case rules for local-parts, and subaddress (`+tag`) handling for relationship matching. | Partial | core §5.6 |
| Line length limits (998/78), CRLF rules | Mail gets rewrapped or truncated and signatures break. | JSON has no line limits (core §5.1). | – | Solved | – |
| SMTP smuggling (end-of-data differential, CVE-2023-51764 family, USENIX Sec '25) | Spoofed mail passes SPF/DMARC through a shared outbound server. | There is no in-band terminator: framing is HTTP length plus a content digest and hash (core §3.2, §4.3). | The SMTP→OMXP converter MUST reject bare LF/CR in DATA before it builds an OMXP message (interop §3). | Solved (OMXP) / Partial (interop) | bridge §6 |
| Envelope vs header mismatch (MAIL FROM ≠ From) | Spoofing and alignment confusion. DMARC exists largely to patch this. | The envelope has `from` and the message has `from`. **No rule says they must match.** | Core §4.2: the envelope `from` MUST equal the message `from.address`, or the forwarder's address for a `forwarded` wrapper. Otherwise reject with `policy`. | Partial | core §4.2 |
| VRFY / RCPT enumeration | Spammers harvest valid addresses. | `/limits` MUST NOT reveal existence. `/deliveries` MAY say `unknown-recipient`, with rate limits and an accept-and-discard fallback (limits §4, sec). | Fine as is. Also require a uniform response time for `/limits` so timing does not leak existence. | Partial | limits §4 |
| Queue / retry semantics | Retries are MTA-specific. Duplicate deliveries happen after a lost `250`. | Backoff from 1 min to a 1 h cap, give up after 5 d (core §4.7). Replays are deduplicated per message ID and recipient (sec Replay). | Make `POST /deliveries` idempotent with an `Idempotency-Key` (draft-ietf-httpapi-idempotency-key-header). Make `commit` idempotent so it returns the same receipts. | Partial | core §4.2, §4.5 |
| No delivery proof | `250 OK` proves nothing to a third party. | Signed receipts over the message hash (core §4.6). Evidential receipts are on the roadmap. | See §17 "Legal proof". | Partial | org §9 |
| Backup MX accepts everything | Secondary MXs without the recipient list are a spam and backscatter vector. | SVCB priorities give failover (core §2.1). The receipt must be signed by the receiving domain, so a third-party backup host would need that key. | Add a key `use: "receipt"`, so a backup host can sign receipts without holding the domain's message or hop keys. Store-and-forward hosts MUST know the valid recipients. | Partial | core §3.1, §4.6 |

## 2. Mail access (IMAP, POP3)

| Problem | Why it matters | OMXP Draft 0 | Proposal for OMXP | Status | Draft 1 |
|---|---|---|---|---|---|
| IMAP complexity and extension zoo (CONDSTORE, QRESYNC, MOVE, …) | Every client and server supports a different subset, and bugs are common. | OMXP is server-to-server only. Clients use JMAP (jmap intro). | Keep it that way. Recommend JMAP. Define what IMAP users see (the request box as a folder, verification as a header). | Non-goal | – |
| Sync inefficiency, IDLE per folder, UIDVALIDITY resets | Battery and bandwidth cost, plus full resyncs. | Not OMXP's layer. JMAP state strings and push solve it. | – | Non-goal | – |
| POP3 (no sync, download-and-delete) | Gmail ended POP fetching and Gmailify for new users in 2026. Legacy tools keep breaking. | Not OMXP's layer. | – | Non-goal | – |
| OMXP features invisible to legacy clients | IMAP users cannot accept or block first contacts or use structured codes. | Conversion maps `verification` to a header and `list` to List-* headers (interop §2). The request box exists only as a JMAP role (jmap §4). | Interop §2: put the request box in an IMAP special-use mailbox. Moving a message out of it means "accept". | Partial | bridge §7, jmap §4 |

## 3. MIME and message format

| Problem | Why it matters | OMXP Draft 0 | Proposal for OMXP | Status | Draft 1 |
|---|---|---|---|---|---|
| Base64 overhead (+33%) | It wastes bandwidth and storage, and size limits get confusing. | Blobs are raw binary (core §4.4). | – | Solved | – |
| Malformed MIME and parsing differentials | A filter and a client parse the same mail differently, which leads to malware or phishing bypasses. | Strict JSON: duplicate keys are rejected, unknown reserved fields are rejected, and depth and size limits apply (core §5.1). | JSON has differentials too: lone surrogates, BOM, big numbers, `\u0000`. Require the I-JSON profile (RFC 7493), forbid a BOM, and treat numbers as integers within ±2^53. | Partial | core §5.1 |
| Multipart ambiguity (alternative vs related vs mixed nesting) | Content can be hidden in one alternative the filter does not inspect. | Flat `body` alternatives plus an `attachments` list (core §5.2). | Receivers SHOULD inspect every alternative. Clients MAY flag a large text/plain vs text/html divergence as suspicious. | Partial | core §5.2 |
| Charset hell (RFC 2047, mislabelled charsets) | Mojibake, and filters can be bypassed with exotic charsets. | UTF-8 only (core §5.1). | – | Solved | – |
| Attachment size surprises | Users learn about the limit only after a bounce. | Sizes are declared before transfer, there is a per-recipient preflight and uploads are resumable (limits, core §4.2–4.4). | – | Solved | – |
| Inline vs attachment confusion, `cid:` breakage | Images show twice or go missing. | `disposition` plus `cid:sha256:` references (core §5.2). | State that every `cid:` target MUST appear in `attachments` with `disposition: inline`. Reject dangling references. | Solved (minor clarification) | core §5.2 |
| Filename spoofing (RTLO `‮`, double extensions, MIME type lies) | `invoice‮fdp.exe` looks like a PDF. | `name` and `type` are free text. | Forbid bidi and control characters in `name`. Receivers SHOULD sniff the content type and flag a mismatch. | Open | core §5.6 |
| Hidden or zero-width text tricks | Invisible text fools filters and AI summaries. | Not addressed (sec Content: "OMXP does not make HTML safe"). | Leave to content filtering. Recommend clients render text/plain for unknown senders in the request box (fc §1.2 already restricts the preview). | Non-goal | – |

## 4. Headers and sender identity

| Problem | Why it matters | OMXP Draft 0 | Proposal for OMXP | Status | Draft 1 |
|---|---|---|---|---|---|
| From spoofing (exact domain) | It is the basis of most BEC and phishing. | The author domain signature is mandatory, with no policy opt-out (core §3.3). | – | Solved (OMXP); SMTP side: best effort | bridge §2, §8.1 (SMTP side only at receivers that honour stages) |
| Display-name spoofing (`"PayPal" <x@example.net>`) | It is the #1 BEC technique on mobile, where only the name is shown. | Not addressed. | Core §5.2 or a client section: for unknown authors, clients MUST show the address next to the name. Receivers MAY strip names that contain an address or a protected brand string. | Open | core §5.6, fc §1.5 |
| IDN homographs / lookalike domains (`examp1e.com`) | The signature proves the lookalike domain. That is authentic but misleading. | Not addressed. The request box helps because a lookalike is "unknown" (fc §1.2). | Apply UTS #39 mixed-script and confusable checks to the author domain before display. Show a "first mail from this domain" hint. Warn when an unknown domain is confusable with a known contact's domain. | Partial | fc §1.5 |
| Header injection (CRLF in user input) | Attackers inject Bcc or other headers through web forms. | Impossible in JSON. Conversion back to RFC 5322 can reintroduce it. | Interop §2: the converter MUST reject or strip CR/LF/NUL in names and subjects and RFC 2047-encode the rest. | Solved (OMXP) / Partial (interop) | bridge §4 |
| Reply-To redirection | Replies go to an attacker-controlled domain. | `replyTo` is unrestricted (core §5.2). | Clients SHOULD show a warning when the `replyTo` domain differs from the author domain and the author is unknown. | Open | fc §1.5 |
| Date trust (backdating, far-future dates) | Mail gets sorted to the top, and fake evidence is possible. | `date` is UTC, and dates more than 24 h in the future SHOULD be rejected (core §5.2). The receipt has the receiver's `at`. | Receivers store a server `receivedAt`. Clients sort by it and flag skew of more than 24 h in either direction. | Partial | core §3.7 (receivedAt sorting left to clients) |
| Message-ID trust and collisions | IDs can be forged, reused or missing, which breaks threading and dedup. | The ID is the SHA-256 of the signed bytes plus a nonce (core §5.1). | – | Solved | – |
| Sender vs From / send-as | `Sender` is ignored by most UIs and abused or misunderstood. | Only domain-level `delegates` exist. Per-user delegation is on the roadmap. | See §15 "Delegation". | Open (roadmap) | core §5.8, org §3 |
| Domain vouches for any local-part | User A of a domain can sign as user B. | Implicit: the domain key signs everything. | Note in sec: the submission server MUST bind the authenticated user to the allowed `from` addresses before signing (like the `Verification-Info` stripping rule, verif §6.1). | Partial | core §3.3, sec Delegation |

## 5. SPF, DKIM, DMARC, ARC, DKIM2

| Problem | Why it matters | OMXP Draft 0 | Proposal for OMXP | Status | Draft 1 |
|---|---|---|---|---|---|
| SPF breaks on forwarding | Forwarded mail fails SPF and DMARC. | SPF is not used. Authorization is by key, not by IP (core §2.2, §3). | – | Solved | – |
| SPF 10-lookup limit, include sprawl | permerror, and SaaS includes cover huge IP ranges, so one shared tenant can spoof another. | No IP authorization at all. | – | Solved | – |
| SRS needed for forwarding | Complex, and it breaks reply paths and bounces. | Forwarders author a new wrapper message (core §5.5). | – | Solved | – |
| DKIM replay attacks | A once-signed mail (e.g. from a big domain) is resent to millions and passes DKIM. | **Partially open.** The message signature does not cover recipients, and the spec does not require the hop domain to equal the author domain (core §3.3 only says they "usually" match). Dedup covers only the same recipient (sec Replay). | Core §3.3: the hop (delivering) domain MUST equal the author domain or a listed `delegate`. Otherwise the message MUST arrive wrapped in a `forwarded` envelope. Optionally the author signs a per-delivery attestation (message ID, rcpt hash, expiry) as DKIM2 does. | Partial | core §3.7 |
| DKIM `l=` body length tag | Attackers append content after the signed part. | No partial signing: the signature covers exact bytes (core §3.3). | – | Solved | – |
| Canonicalization breakage by lists and gateways | Footers, subject tags and line rewrapping break DKIM. | No canonicalization. Modifiers must wrap instead of modify (core §3.3, §5.5). | – | Solved | – |
| Security gateways rewriting links or adding banners (Safe Links, "EXTERNAL") | This breaks signatures and is the main reason for ARC. | Implicitly forbidden, because bytes are immutable. | State in sec: receivers put annotations (warnings, rewritten links) in their own storage or JMAP properties and never change message bytes. | Partial | core §6.2 |
| Outbound corporate disclaimers | Footers are added after signing. | Not addressed. | Operational note: signing MUST be the last step of the outbound pipeline. | Partial | core §3.3 |
| DKIM key rotation pain | Keys stay around for years and rotation is rare. | A rotation procedure tied to `maxAge` (core §3.1). | Add a cross-signature: the new key is signed by the old one, to keep key continuity (see §18). | Solved | core §3.4 |
| Weak RSA keys (512/1024-bit) still used | They can be factored, and spoofing becomes possible. | Ed25519 only (core §3.1). | – | Solved | – |
| Algorithm agility / post-quantum | Ed25519 becomes forgeable once quantum computers can break it. Long-term receipts would then lose their value. | `alg` field exists. There is no migration plan. | Allow several signatures per message (an `OMXP-Signature` list) so an ML-DSA (FIPS 204) signature can sit next to the Ed25519 one. Define the receiver rule "all known algorithms must verify". | Open | core §3.5 |
| DMARC `p=none` inertia | Most domains never reach enforcement, so spoofing stays possible. | Signatures are mandatory, and there is no policy knob (core §3.3). | – | Solved (OMXP); SMTP side: best effort | bridge §8 (stages on the SMTP side, honoured only by OMXP receivers) |
| DMARC breaks mailing lists (`From` munging) | Lists rewrite From to "X via list", which hurts UX. | Lists wrap and the client shows "via" (core §5.5). | – | Solved | – |
| DMARC aggregate report privacy | `rua` reports go to third parties and contain IPs and volumes. | Reporting is TBD (core §7). | Core §7: aggregate counts only, no recipient addresses, no IPs. `reportTo` MUST be under the policy's domain or an explicitly delegated domain. | Open | core §7 |
| DMARCbis (RFC 9989–9991, May 2026) tree walk / PSD changes | It changes organizational-domain logic, and the PSL is no longer used. | Verification origin binding still uses the PSL (verif §3). | Consider the DMARCbis DNS tree walk, or an explicit `delegates` list only, for origin binding so OMXP does not depend on the PSL. | Partial | verif §3 (PSL kept, open question) |
| ARC trust problems and low adoption, moving to Historic (draft-ietf-dmarc-arc-to-historic) | ARC only helps with a reputation system for each intermediary. The IETF is retiring it. | Not needed: the wrapper keeps the original signature verifiable (core §5.5). | – | Solved | – |
| DKIM2 (draft-ietf-dkim-dkim2-spec, WG draft, -09 Nov 2026): chain of custody, recipient binding, recorded modifications, bounces only to signers | It solves replay and backscatter for SMTP, but the design is still moving. | OMXP covers the same goals natively (receipts, wrapping). There is no DKIM2 interop. | Interop §3: accept a valid DKIM2 chain as `forwarded.smtpAuth` evidence. When OMXP converts to SMTP, sign with DKIM2 where available. Borrow DKIM2's recipient binding (see the replay row). | Partial | bridge §4, §6 |

## 6. Transport security policy (MTA-STS, DANE) and OMXP discovery

| Problem | Why it matters | OMXP Draft 0 | Proposal for OMXP | Status | Draft 1 |
|---|---|---|---|---|---|
| MTA-STS low adoption (~0.7% of the top 1M in 2026) | Most domains have no downgrade protection. | OMXP itself is the policy: any OMXP domain is pinned (core §2.3). | – | Solved (for OMXP domains) | – |
| MTA-STS / OMXP TOFU on first contact | DNS stripping on the very first lookup forces SMTP. | Same model as MTA-STS (sec Downgrade). | (1) **Learn from inbound:** if domain X delivered to us via OMXP, cache X's policy for outbound too. (2) Optional preload list. (3) Also publish an `omxp` SVCB hint in the domain's MX/MTA-STS policy. | Partial | core §2.3, bridge §5 (no preload list) |
| DANE needs DNSSEC (adoption 1–17% depending on the TLD) | Many zones are unsigned, and registrars and DNS hosts lack support. | DNSSEC is optional and makes absence authentic. TLSA is a SHOULD with DNSSEC (core §2.3, sec Transport). | – | Solved (as optional hardening) | – |
| Key authenticity depends on unsigned DNS | Whoever controls the `_omxp` answer can point to their own host and keys. That is equivalent to DKIM's DNS trust. | Implicit. Cached policies act as pins for maxAge. | Key continuity: a new key set must be signed by a currently pinned key. Receivers flag or hold mail when an unpinned key set appears for a domain with a live pin. Longer term, add a key transparency log for domain keys (roadmap mentions KT only for user E2EE keys). | Partial | core §3.4 (domain KT: roadmap) |
| Unpinning / turning OMXP off | An `enforce` pin with no endpoint makes mail undeliverable until expiry. MTA-STS solved this with `mode: none`. | Only `testing` and `enforce` modes. maxAge has no upper bound (core §2.2). | Add `mode: "none"` (still served, clears the pin) and cap `maxAge` (e.g. ≤ 31 536 000 s). Document a shutdown procedure. | Open | core §2.4 |
| SSRF via SVCB target or `endpoint` | A malicious domain points `_omxp` at an internal address (private, loopback or link-local cloud metadata ranges), and the receiver fetches it when verifying hop signatures. | Not addressed. | Sec: MUST NOT connect to non-global addresses for policy or endpoint fetches unless allowlisted. `endpoint` MUST be on the SVCB target host. Cap the policy size and follow no redirects. | Open | core §2.5, sec SSRF |
| TLS-RPT style reporting | Operators never notice failures. | Planned, format TBD (core §7). | See §5 report privacy. Define it in Draft 1. | Open | core §7 |

## 7. BIMI and brand display

| Problem | Why it matters | OMXP Draft 0 | Proposal for OMXP | Status | Draft 1 |
|---|---|---|---|---|---|
| BIMI cost (VMC ~1,100–1,750 USD/yr, CMC ~800–1,400 USD/yr) and trademark requirement | Small organisations can't get a logo. Provider support varies (Gmail requires a VMC for the checkmark). | Not addressed. | Keep logos out of the core: a self-asserted logo would help lookalike phishing. If anything, add an optional `brand` extension that points to existing BIMI/VMC evidence, shown only when the receiver verifies it. | Non-goal | roadmap (non-goal) |

## 8. Forwarding and mailing lists

| Problem | Why it matters | OMXP Draft 0 | Proposal for OMXP | Status | Draft 1 |
|---|---|---|---|---|---|
| Forwarding breaks authentication | SPF, DKIM and DMARC fail, and the mail lands in spam or is rejected. | The forwarder wraps the original and both signatures verify (core §5.5). | – | Solved | – |
| Wrapped original overflows the 1 MiB message limit | The original is embedded as an escaped JSON *string* inside a ≤1 MiB message. A near-1 MiB original cannot be forwarded, and escaping bloats it further. | Not addressed. | Carry the original as a blob of type `application/omxp-message+json` referenced by hash, with its signature in `forwarded`. That needs no escaping and allows dedup. | Open | core §5.5 |
| Forwarding loops (A→B→A) | Every wrap creates a new message ID, so per-ID dedup never fires. There is no hop counter. | Not addressed. | `forwarded` carries a chain of original message IDs, with a maximum depth (e.g. 8). Receivers reject when the inner original ID is already in their store for that recipient or the depth is exceeded. | Open | core §5.5 |
| Lists modify content (subject tags, footers) | They break signatures today. | The wrapper may add its own body. The original stays intact (core §5.5). | Define optional `list.footer` and `list.subjectPrefix` on the wrapper, so clients can render them separately. | Solved | fc §2.1 |
| List subscription vs first-contact box | List mail from a list the user subscribed to lands in the request box. | Not addressed. | Fc §1.1: a confirmed subscription (the user sent a subscribe request, or a JMAP action) makes the list domain plus `list.id` "known". | Partial | fc §1.1 |
| SMTP-origin forwarding into OMXP | Trust is unclear. | The `message/rfc822` blob plus `forwarded.smtpAuth` (interop §3). | Specify the `smtpAuth` structure (DMARC/DKIM2 result, signer domain, timestamp) in the schema. | Partial | bridge §2.2, §6 |
| Reply semantics on lists (reply to list vs author) | Private replies go to the whole list, and vice versa. | Not addressed. | Add `list.post` (address) so clients offer "Reply to list" vs "Reply to author" explicitly. | Open | fc §2.1 |

## 9. Spam, abuse, reputation, deliverability

| Problem | Why it matters | OMXP Draft 0 | Proposal for OMXP | Status | Draft 1 |
|---|---|---|---|---|---|
| IP reputation hurts small senders, IPv6 and shared IPs | New or self-hosted servers start blacklisted. | Reputation is keyed on the authenticated domain, not the IP (core §3.2, §6). | – | Solved | – |
| Domain reputation cold start and cheap throwaway domains | Spammers rotate domains, so receivers distrust new domains. Small legit senders pay for that. | The request box gives unknown domains a path that does not depend on reputation (fc §1.2). | Make clear that "unknown" plus the request box is the default treatment for new domains, not rejection. Recommend PoW (fc §1.3) instead of blocking. | Partial | core §6.1, fc §1.3 |
| Big-provider gatekeeping and adoption chicken-and-egg | Gmail, Microsoft and Yahoo set de facto rules. OMXP is useless unless large receivers adopt it. | SMTP stays alongside, and adoption is per domain (core §1, interop). | Publish a drop-in gateway (OMXP ⇄ SMTP sidecar) so providers can adopt without touching their MTA. Map OMXP features to the bulk-sender rules (next row) to make the case. | Open | bridge §1, §8–10, roadmap |
| Gmail/Yahoo (2024), Microsoft (May 2025) bulk sender rules: SPF+DKIM+DMARC, one-click unsubscribe, unsubscribe honored within 2 days, spam rate <0.3% | Non-compliant mail is rejected (550 5.7.515 at Microsoft, ramped-up enforcement at Gmail since Nov 2025). | Authentication is mandatory. Mandatory `list` with authenticated unsubscribe and a 48 h deadline (fc §2). | Spam-rate feedback is missing, see the complaint row. | Partial | fc §2.4 |
| Spam complaint feedback loop (ARF/FBL) | Senders cannot remove complainers, and receivers cannot prove abuse. | Not defined. "Reputation sharing" is on the roadmap. | New endpoint `POST <author endpoint>/complaints`, signed by the receiver, listing the message ID and `list.id`. No recipient address unless the list is identified. The message hash proves the content. | Open | fc §2.4 |
| Compromised accounts at large domains | Domain reputation is useless for big free providers. Per-account abuse needs a report path. | Not addressed. | Receivers keep reputation per author address as well. Complaints (above) go to the author domain, which can act on that account. | Partial | core §6.1, fc §2.4 |
| Request-box flooding from many domains | Distributed spam across throwaway domains floods the request box. | Per-domain `unknownSender` limits and optional PoW (limits §2, fc §1.3). | Add a per-recipient global cap on request-box entries per day, plus collapse and summary in the UI. | Partial | fc §1.4 |
| Subscription bombing / email bombing (signing the victim up to thousands of forms to bury fraud alerts) | Common since 2023. Alerts get lost. | The verification fast lane is limited per author domain (10/h), so the flood still arrives across 1,000 domains (verif §4). | Add a per-recipient cap across all authors for `verification` and first-contact mail. Beyond it, deliver collapsed and silent. Clients can still surface mail from known contacts. | Partial | fc §1.4, verif §4 |
| Rate limiting is ad hoc and invisible | Senders guess and get 421s. | Per-domain limits, `deferred`+`retryAfter`, 429 (core §4.7, §6). | – | Solved | – |
| Greylisting / tempfail as anti-spam | See §1. | – | – | Partial (see §1) | core §6.2 |
| Malware in attachments | Every receiver re-scans the same file. | Content-addressed blobs allow hash-based verdict caches (core §5.4). | Optional: a shared malware-hash feed as part of "reputation sharing". | Partial | roadmap |
| DoS on verification (policy fetch on every bogus keyid) | An attacker makes the receiver fetch arbitrary domains' policies. | Not addressed. | Negative-cache policy fetch failures. Limit fetches per source IP before the signature verifies. | Open | core §2.5 |

## 10. Phishing and user safety

| Problem | Why it matters | OMXP Draft 0 | Proposal for OMXP | Status | Draft 1 |
|---|---|---|---|---|---|
| Exact-domain phishing | Banks, PayPal and others are impersonated. | Impossible between OMXP peers (core §3.3). | Also block it on the SMTP side: add a policy flag `"smtpSend": false` ("this domain never sends via SMTP"), so receivers reject SMTP mail whose From is that domain. That is stronger than DMARC `p=reject`. | Partial | core §6.3, bridge §8.1 |
| OTP/link phishing, codes typed into the wrong site | Real-time phishing relays codes. | Origin-bound autofill (verif §3, §5). | – | Solved (with an OMXP-aware client) | verif §3 (cryptographic origin binding), §5 (autofill is client policy; heuristic codes carry no guarantee) |
| Malicious links in general | This is the main phishing vector. | Not addressed (sec Content). | Leave to filters and clients. Clients SHOULD show the real host of a link for unknown authors. | Non-goal | – |
| Calendar invite spam / phishing (auto-added events) | Invites from strangers appear in calendars. | Not addressed (structured content is on the roadmap). | See §15 calendaring: never auto-add invites from unknown authors. | Open | content §2, §5.1 |

## 11. Privacy and tracking

| Problem | Why it matters | OMXP Draft 0 | Proposal for OMXP | Status | Draft 1 |
|---|---|---|---|---|---|
| Received headers leak client IPs | They reveal home IPs and the network layout. | There is no trace header. Clients never talk to foreign servers. Unsubscribe and preflight run server-side (limits §1, fc §2.2). | State it explicitly in sec: no OMXP object may carry a client IP. Converters MUST NOT add the submission IP. | Solved | bridge §4, sec Receipts |
| Tracking pixels | They reveal open time, IP and location. | Clients SHOULD NOT load remote content. The request box never loads it (core §5.2, fc §1.2). | Optional: receivers proxy remote images server-side after acceptance (like Apple MPP) instead of the client fetching them. | Partial | roadmap |
| Link tracking / redirect wrappers | They track clicks, and wrappers hide destinations. | Not addressed. | Out of protocol. Clients MAY strip known tracking parameters. For `list` mail, an optional sender declaration `tracking: none` could become a trust signal later. | Open | – |
| Social-graph leak via `relationship` | `/limits` and the `201` response tell the author domain whether a recipient "knows" any of that domain's users. A big provider could map foreign users' contacts against its own users. | Answered only for a `from` in the asking domain (limits §4). Users may opt out. | Only report `known` for relationships the author domain can already see: the recipient mailed that author, or accepted their request. Contacts-only and domain allowlists report `unknown`. Rate-limit per `from`. | Partial | limits §4 |
| Blob dedup oracle | It reveals whether a file exists on the server. | Dedup is scoped to the delivering domain (sec). | – | Solved | – |
| Blob hash confirms file contents | Anyone who sees a message can check whether a known file was attached. | Inherent in content addressing. | For future E2EE, use keyed or encrypted blob IDs. Document the limitation in sec. | Partial | sec Blob dedup |
| Aggregate reports leak data | See §5. | – | – | Open | core §7 |

## 12. Receipts, unsubscribe, auto-replies

| Problem | Why it matters | OMXP Draft 0 | Proposal for OMXP | Status | Draft 1 |
|---|---|---|---|---|---|
| Read receipts (MDN) unreliable and privacy-hostile | They are rarely honored and sometimes used for tracking. | `displayed` is opt-in per sender, off by default, and signed (core §4.6, sec). | – | Solved | – |
| One-click unsubscribe (RFC 8058) abuse | Link scanners trigger unsubscribes, the URL leaks the identity, and unsubscribe compliance cannot be verified. | Server-to-server, signed both ways, 48 h deadline, enforced by rejecting `unsubscribed` (fc §2). | – | Solved | fc §2.2 (enforced by the recipient's own server, not by the author) |
| No subscription proof / double opt-in | Receivers cannot tell solicited bulk mail from unsolicited. | Not addressed (the request box catches it). | Optional `list.subscribed` with a signed confirmation token that the recipient's server issued at confirm time (ties to §8 list subscriptions). | Open | roadmap |
| Auto-reply loops and out-of-office storms (RFC 3834) | Two auto-responders ping-pong, and OOO replies confirm addresses to spammers. | **No `Auto-Submitted` equivalent.** | Core §5.2: `auto: "generated" \| "replied"`. Never auto-reply to `auto`, `list` or `verification` messages, or to unknown authors. At most one auto-reply per author per N days. | Open | core §5.7 |
| Bounce and notification mail to automation addresses | Noise and loops. | No bounces exist (core §4.7). | – | Solved | – |

## 13. Threading

| Problem | Why it matters | OMXP Draft 0 | Proposal for OMXP | Status | Draft 1 |
|---|---|---|---|---|---|
| References / In-Reply-To breakage | Clients drop headers and threads split. | A required `thread` ID copied on reply, plus `inReplyTo` (core §5.3). | – | Solved | – |
| Subject-based threading merges unrelated mail | "Re: Invoice" collisions. | A random thread ID, not the subject (core §5.3). | – | Solved | – |
| Thread injection | Attackers slip into existing threads. | Merge only if the author is a participant or replies to a message in the thread (core §5.3). | – | Solved | – |
| Cross-protocol threading (OMXP ⇄ SMTP) | Threads split when one side is SMTP. | `OMXP-Thread` header plus a Message-ID mapping (interop §4). | – | Solved | – |

## 14. End-to-end encryption and metadata

| Problem | Why it matters | OMXP Draft 0 | Proposal for OMXP | Status | Draft 1 |
|---|---|---|---|---|---|
| PGP and S/MIME UX failure | Almost nobody encrypts. | E2EE is a non-goal for Draft 0. Roadmap: `.well-known` keys, KT, MLS. | Draft 1 priority. Make it automatic and default-on between capable OMXP servers, with no user key management. | Open (roadmap) | roadmap |
| Key discovery (WKD, keyservers, S/MIME directories) | Users cannot find keys, and keys are not authenticated. | Roadmap: per-user keys via `.well-known` plus a transparency log. | Publish user keys through the already-authenticated domain policy channel and back them with KT. | Open (roadmap) | roadmap |
| Autocrypt (v2 draft, PQ hybrid, 2026) | Opportunistic, TOFU, client-only. | Not referenced. | Evaluate Autocrypt v2 certificates as the per-user key format, so SMTP and OMXP E2EE share keys. | Open | roadmap |
| EFAIL (mixing encrypted and plain parts, exfiltration via HTML) | Decrypted content leaks through remote content. | – | When E2EE comes: encrypt the whole message object only (never parts), use AEAD only, and allow no remote content in decrypted messages. | Open (roadmap) | roadmap |
| Metadata leakage (subject, participants in clear to servers) | Providers and attackers learn who talks to whom about what. | TLS on the wire only, and servers see everything. | When E2EE comes: encrypt everything except the envelope, including `subject`, `to/cc` and `thread`. | Open (roadmap) | roadmap |
| Encrypted mail vs spam filtering | Servers cannot scan E2EE content. | – | Couple it with first contact: E2EE by default only between "known" relationships, where filtering matters less. | Open | roadmap |

## 15. Feature gaps

| Problem | Why it matters | OMXP Draft 0 | Proposal for OMXP | Status | Draft 1 |
|---|---|---|---|---|---|
| Large attachments (>25 MB) | People fall back to link services that leak and expire. | Blobs, limits, resumable upload (core §4.4, limits). There are no external references. | Optional `attachments[].external` with a URL plus SHA-256 plus expiry, fetched by the **recipient's server** (not the client) and verified against the hash. | Partial | roadmap |
| Recall / edit | Outlook recall only works inside Exchange. | Roadmap: unread only, OMXP only, edits visibly marked. | Define a signed `supersedes` field (a new message replacing an old one by ID), never silent deletion. | Open (roadmap) | content §4 (text recall: roadmap) |
| Delegation (assistant sends as boss) | Sender vs From confusion, and send-as is not portable. | Roadmap. | Add `onBehalfOf` with a user-level grant signed by the domain (scope, expiry), and show "X on behalf of Y". | Open (roadmap) | core §5.8, org §3 |
| Domain `delegates` too broad | A newsletter ESP listed in `delegates` can sign any local-part and any class, including verification for the whole domain. | Unscoped list of domains (core §2.2, verif §3). | Scope delegates: `{domain, localParts: ["news", "*-noreply"], classes: ["normal"], expires}`. | Partial | core §3.6 |
| Shared mailboxes (`support@`) | Assignment and status are proprietary. | Roadmap. | Mostly a JMAP or server matter. Protocol-wise, only a reply may need `onBehalfOf` (above). | Non-goal (protocol) | org §1 |
| Calendaring / iMIP mess | iTIP over MIME is fragile, invites get spoofed, and updates get lost. | Roadmap "structured content". | Add a body type `application/jscalendar+json` (RFC 8984) with iTIP methods. The organizer MUST equal the author. Invites from unknown authors are never auto-added. | Open (roadmap) | content §5.1, bridge §4 |
| Structured content (invoices, shipments, approvals) | Today's heuristics are wrong in many cases. | Roadmap. | Namespaced message fields (core §5.1 extension keys) are already the right hook. | Open (roadmap) | content |
| Aliases / masked addresses | No standard. Relationships do not carry across aliases. | Roadmap (fc §3). | Negotiated per-contact aliases. Define that `relationship` is per real recipient, not per alias. | Open (roadmap) | fc §1.1 (aliases: roadmap) |

## 16. Discovery, portability, migration

| Problem | Why it matters | OMXP Draft 0 | Proposal for OMXP | Status | Draft 1 |
|---|---|---|---|---|---|
| Client autoconfig mess (Thunderbird ISPDB, Microsoft Autodiscover, SRV RFC 6186) | Manual setup errors. | Not OMXP's layer. | Point to JMAP session discovery (RFC 8620 `.well-known/jmap`) and the IETF mailmaint autoconfig work. | Non-goal | – |
| No address portability (provider-bound addresses) | Users are locked in to @provider addresses. | Custom domains move by repointing SVCB and policy. Provider addresses are not addressed. | Signed "moved" answer: `rejected` with `reason: "moved"` and `newAddress`, signed by the old domain, so senders' clients can update contacts. The old provider keeps answering for N months. | Open | roadmap |
| Mailbox migration between providers | IMAP sync tools are lossy and signatures are lost. | Not addressed. | Define an export format: the original OMXP message bytes plus signatures plus receipts. It is verifiable offline if old keys stay published (see §17). | Open | org §5 |
| No way to retire SMTP | Dual stacks tend to stay forever (IPv6 lesson); as long as SMTP is accepted, its spoofing and downgrade problems stay for everyone. | SMTP runs alongside indefinitely (interop). | Make the SMTP bridge part of the standard, label provenance, add per-domain stages up to `smtp-off` with measurable thresholds, and a versioned sunset of the mandatory bridge. | Open | bridge §2, §8–10 |
| Address recycling / expired-domain takeover | A new owner inherits password resets and "known" relationships. | Not addressed. | Tie relationships to key continuity (§6). Add an optional per-address `epoch` so recipients can tell that the address owner changed. | Open | roadmap |

## 17. Internationalisation, time, quotas, archival, legal

| Problem | Why it matters | OMXP Draft 0 | Proposal for OMXP | Status | Draft 1 |
|---|---|---|---|---|---|
| Internationalisation of content | – | UTF-8 everywhere (core §5.1). | Optional `lang` per body alternative (BCP 47) for screen readers and translation. | Solved | core §5.2 |
| Internationalised addresses (EAI) | See §1. | – | – | Partial | core §5.6 |
| Time zones | `Date` offsets are often wrong. iMIP time zone handling is chaotic. | `date` is UTC only, so the author's local time is lost (core §5.2). | Optional `tzOffset`. Calendaring uses JSCalendar time zones (§15). | Partial | core §5.2, content §5.1 |
| Full mailboxes and quotas | Late bounces and quota leaks. | Full mailbox is reported as `deferred` at delivery only, and preflight never leaks quota (limits §4). | – | Solved | – |
| Legal proof of delivery and content | Courts distrust mail, and eIDAS registered delivery (ERDS) exists separately. | Signed receipts over the hash. Silent block also yields `delivered` (fc §1.2), which weakens the evidential value. Evidential receipts are on the roadmap. | Evidential mode: an optional RFC 3161 timestamp in the receipt, and receipts that distinguish "accepted for mailbox" from "accepted" (sender opt-in, still not revealing the request box). Check alignment with eIDAS ERDS. | Partial | org §9 |
| Archival verifiability after key rotation | A removed key makes old signatures unverifiable, so archives lose their proof. | Rotation removes old keys after maxAge (core §3.1). Only `revoked` is listed. | Add `retired` keys (verify-only, with a validity window), distinct from `revoked`. Recommend storing the policy snapshot alongside archived messages. | Open | core §3.4, org §6 |
| GDPR erasure vs immutable signed messages | Deletion requests conflict with proof retention. | Not addressed. | Note in sec: only receipts and hashes need retention for proof, and bodies and blobs can be deleted independently. | Open | org §7, sec Archives |

## 18. New risks introduced by OMXP's own design

These problems are created or moved by Draft 0 itself. Most are referenced above.

| Problem | Why it matters | OMXP Draft 0 | Proposal for OMXP | Status | Draft 1 |
|---|---|---|---|---|---|
| Hop ≠ author domain unrestricted (replay) | See §5. | core §3.3 | Require hop = author or delegate, else wrap. | Partial | core §3.7 |
| Envelope `from` ≠ message `from` | See §1. | core §4.2 | Must match. | Partial | core §4.2 |
| No `mode: none`, unbounded `maxAge` | See §6. | core §2.2–2.3 | Add `none`, cap maxAge. | Open | core §2.2, §2.4 |
| SSRF through discovery | See §6. | – | Forbid non-global addresses. | Open | core §2.5 |
| Forward loops / oversized wrappers | See §8. | core §5.5 | Blob-based wrapper, ID chain, depth limit. | Open | core §5.5 |
| Social-graph leak via relationship | See §11. | limits §4 | Reveal only author-observable relationships. | Partial | limits §4 |
| Key continuity / DNS-controlled keys | See §6. | core §3.1 | Cross-signed rotation, pin warnings, domain KT later. | Partial | core §3.4 |
| JSON parser differentials | See §3. | core §5.1 | I-JSON profile. | Partial | core §5.1 |
| Commit / create idempotency | See §1. | core §4.5 | Idempotency key, idempotent commit. | Partial | core §4.2, §4.5 |
| Receipt key for backup receivers | See §1. | core §4.6 | `use: receipt` keys. | Partial | core §3.1, §4.6 |

## 19. Business

| Problem | Why it matters | OMXP Draft 0 | Proposal for OMXP | Status | Draft 1 |
|---|---|---|---|---|---|
| Shared mailboxes (`support@`, `info@`): who answered, who owns a thread | Proprietary features (Exchange, Front, Zendesk) give no interop. Replies go out as the group address and the author is unclear. | Roadmap only. | Keep the core small: a reply from a shared mailbox is `from: support@` with `onBehalfOf: alice@` (internal-visible or stripped by policy). Assignment and status stay in JMAP (a sharing/collaboration extension), not on the wire. | Open (roadmap) | org §1, core §5.8 |
| Delegation / deputies (assistant, vacation deputy, executive mailboxes) | `Sender` vs `From` and send-as/send-on-behalf are vendor-specific, so external recipients can't tell who really acted. | Roadmap "Delegation". Only domain-level `delegates` exist. | Add a user-level grant signed by the domain (`grantor`, `grantee`, scope `send\|read`, expiry), referenced by `onBehalfOf`. The receiver shows "X on behalf of Y". Revocation goes through the policy (`revokedGrants`). | Open (roadmap) | core §5.8, org §3 |
| Compliance archiving (German GoBD, HGB §257 / AO §147: 6–10 years, unchanged and complete; US SEC 17a-4, FINRA) | Archives must prove completeness and immutability. With SMTP, original bytes are often lost or rewritten by gateways. | Immutable signed bytes, a hash ID and signed receipts (core §3.3, §4.6) are a good basis. Old keys disappear after rotation. | Add `retired` keys (§17) and recommend archiving message bytes + signature + policy snapshot + receipt together. Define the export format (§16) as the archive format, so an auditor can verify it offline in 10 years. | Partial | org §5, §6 |
| Journaling (a copy of every in/outbound mail to an archive) | Exchange journal reports wrap mail in proprietary envelopes, and Bcc journaling leaks or duplicates. | Not addressed. A journal copy must keep the original bytes to stay verifiable. | Define a server-internal "journal" delivery: original bytes + signature + envelope (incl. Bcc recipients) + receipts, never re-signed as a new message. Specify it informatively, since it is not inter-domain. | Open | org §5 |
| eDiscovery / legal hold | Holds must stop deletion, recall and expiry of the affected mail. | Recall and edit are on the roadmap (core §5 not yet). Request-box auto-delete after 30 days (fc §1.2) can conflict with holds. | State that legal hold overrides recall/edit (`supersedes` keeps the original), request-box expiry and silent-block discard. Recalls never delete from the archive of the recipient organisation. | Partial | org §7 |
| DLP (outbound content inspection, blocking sensitive data) | Business gateways must inspect and block before mail leaves the organisation. | Possible because signing happens at the outbound server. Future E2EE would blind DLP. | Require signing after DLP (§5 operational note). For E2EE later, specify an org-escrow or "DLP before encrypt at submission" model so businesses can adopt it. | Partial | org §8, core §3.3 |
| Mail gateways / SEGs (Proofpoint, Mimecast, Defender) in front of the MX | Gateways rewrite links and add banners, which breaks signatures. The OMXP endpoint may sit behind a third party that terminates TLS. | Hop identity is independent of TLS termination (sec Transport). Bytes are immutable. | Gateways must annotate out-of-band (§5). Allow the gateway to be listed as an authorised receiving host with its own `use: receipt` key (§1), so it can sign receipts for the customer domain. | Partial | core §6.2, §3.1 |
| Multi-tenancy at hosting providers | One provider serves thousands of domains. Each tenant needs its own keys and policy, and a compromised tenant must not affect others. | SVCB AliasMode and a per-domain policy path (core §2.1, §2.2). Hop identity is per delivering domain. | Allow the provider to sign hops with its own domain on behalf of tenants (`senders`/hop delegation), while message keys stay per tenant. Give per-tenant rate limits and reputation, and avoid shared keys across tenants. | Partial | core §3.6, org §10 |
| Admin policies (who may send outside, allowed recipients, attachment rules, verification issuance) | Today these are vendor features. Inbound rules (allowlists) are per product. | Domain admin allowlists count as "known" (fc §1.1). `Verification-Info` needs an admin grant on SMTP (verif §6.1). | Define admin-level knobs only where they cross the wire: domain allowlists in relationships, scoped `delegates` (§15), and an `internalOnly` class that receivers reject from outside. Everything else stays local. | Partial | org §4 |
| GDPR Art. 28 processors (hosted mail, ESPs, gateways) | Data flows to processors must be documented. Signing delegation hands a third party the power to speak for the domain. | `delegates` and SVCB AliasMode make processors visible in DNS and policy. Nothing says who processes what. | Optional `processors` entry in the policy (domain, role: hosting/gateway/ESP), so a DPA inventory is machine-readable. Scoped `delegates` limit what an ESP can sign. Note data minimisation in reports (§5) and receipts. | Partial | org §10 |
| Bulk sending with shared reputation (ESPs sending for many customers) | One bad customer hurts all customers on a shared IP or domain. Businesses can't separate marketing from transactional reputation. | Reputation is per authenticated domain (core §6). `list.id` exists. | Receivers SHOULD keep reputation per (author domain, `list.id`) and per class, so marketing can't poison transactional and verification mail. An ESP delegate signs with the customer's author domain, so reputation follows the customer, not the ESP. | Partial | core §6.1 |
| Ticketing / support mailboxes (Zendesk, Jira SM) | Auto-acknowledgements loop with other auto-responders, tickets split when headers get lost, and ticket systems send as the customer's support address. | Thread IDs survive (core §5.3). No `auto` marker (§12). Ticket systems would need to be delegates. | `auto` field (§12) to stop loops. Scoped delegates for ticketing providers (local-part `support`). Recommend that ticket systems key tickets on `thread`. | Partial | core §5.7, §3.6, org §1 |
| CRM integration (logging mail to CRM, sales tools, shared contact history) | BCC-to-CRM addresses and mailbox scraping are fragile and leak data. | Not addressed. | Out of protocol: CRM access is a client/JMAP matter. Avoid BCC-to-CRM patterns because Bcc gets separate deliveries (core §4.2). Recommend JMAP access with scopes instead. | Non-goal | – |
| Internal-only / confidential markings (TLP, "do not forward") | Classifications are vendor-specific (Microsoft Purview labels) and not visible across organisations. | Not addressed. | Optional namespaced field `class:label` (e.g. TLP), informative only, since forwarding cannot be enforced (same reasoning as self-destruct, roadmap non-goals). | Open | org §8 |
| Partner/B2B trust (always-encrypted, verified partner domains) | Businesses set up TLS-forced connectors per partner by hand. | Every OMXP connection is authenticated and encrypted. Admin allowlists exist (fc §1.1). | – | Solved | – |

---

## Recommended spec changes (prioritised)

1. **01-core §3.3: replay protection.** Require the hop domain to equal the author domain or a listed delegate. Otherwise the message MUST arrive inside a `forwarded` wrapper. Consider a DKIM2-style author attestation that binds message ID, recipients and expiry.
2. **01-core §4.2: envelope/message alignment.** The envelope `from` MUST equal the message `from` (or the forwarder's address for a wrapper).
3. **01-core §2.2–2.3: unpinning.** Add `mode: "none"`, an upper bound for `maxAge`, and a shutdown procedure (MTA-STS parity).
4. **07-security: SSRF and fetch hardening.** No connections to non-global addresses, `endpoint` on the SVCB target host, no redirects, size caps, negative caching of failed policy fetches.
5. **01-core §5.5: forwarding rework.** The original goes in as a blob of type `application/omxp-message+json`. Add an `originals` ID chain with a depth limit (loop detection) and `list.post`/`footer`/`subjectPrefix`.
6. **01-core §5.2: `auto` field (RFC 3834 equivalent)** with no-reply rules for `auto`, `list`, `verification` and unknown authors.
7. **02-limits §4 and 01-core §4.2: relationship privacy.** Report `known` only for relationships the author domain can observe itself, and rate-limit per `from`.
8. **01-core §3.1: key lifecycle.** Cross-signed rotation (new keys signed by the old one), `retired` verify-only keys for archives, `use: receipt` keys, multi-signature support for a future PQ algorithm (ML-DSA).
9. **01-core §5 (new subsection): address and JSON profile.** Address ABNF (A-label domains, NFC local-parts, comparison and subaddress rules) and I-JSON (RFC 7493), with no lone surrogates, no BOM and the integer range. Forbid bidi and control characters in `name` and `attachments[].name`.
10. **01-core §2.2 and new 08-abuse.md: anti-phishing and feedback.** Add a `smtpSend: false` policy flag (receivers reject SMTP mail with that From). Add a signed `complaints` endpoint (FBL replacement, privacy-preserving). Add per-recipient global caps for verification and request-box mail (subscription bombing). Scope `delegates` by local-part, class and expiry.
11. **04-first-contact:** confirmed list subscriptions count as "known". Add a global request-box cap. Clients show the address for unknown authors, warn on a different-domain `replyTo`, and apply UTS #39 confusable checks.
12. **06-smtp-interop:** reject bare CR/LF in DATA (smuggling) and strip CR/LF in converted headers. Accept DKIM2 chains as `smtpAuth` evidence and specify the `smtpAuth` schema. Map the request box to an IMAP mailbox. Learn OMXP support from inbound deliveries to shrink the TOFU window.
13. **01-core §7 reporting:** aggregate-only and same-organisation `reportTo` rule.
14. **Business profile (new 09-business.md or in roadmap):** a user-level delegation grant with `onBehalfOf`, an archive/journal format (bytes + signature + policy snapshot + receipts), legal hold overriding recall and expiry, reputation per (domain, `list.id`, class), an optional `processors` policy entry (GDPR Art. 28), and receipt keys for gateways.
15. **roadmap.md:** add address portability (`moved` answers), signed export format, per-address epoch (recycling), external attachments fetched server-side, an evidential receipt mode (RFC 3161, eIDAS ERDS), and JSCalendar invites. Mark BIMI-style logos as a non-goal.

---

## Sources (checked Dec 2026)

- DKIM2 spec, WG draft: https://datatracker.ietf.org/doc/draft-ietf-dkim-dkim2-spec/ · BCP: https://datatracker.ietf.org/doc/draft-ietf-dkim-dkim2-bcp/
- ARC → Historic: https://datatracker.ietf.org/doc/html/draft-ietf-dmarc-arc-to-historic
- DMARCbis as RFC 9989/9990/9991 (May 2026): https://datatracker.ietf.org/doc/rfc9989/ · https://dmarc.org/2026/05/ietf-publishes-updated-dmarc-specification/
- MTA-STS adoption 2026 (URIports, top 1M: 0.7%): https://www.uriports.com/blog/mta-sts-survey-update-2026/
- DANE vs MTA-STS adoption (Fox Loop): https://buttondown.com/foxloopsoftware/archive/email-ecosystem-dashboard/ · NL 2025 (14% DANE / 6% MTA-STS): https://www.zivver.com/blog/use-of-email-security-standards-in-the-netherlands-september-2025-only-14-dane-6-mta-sts
- Bulk sender rules: Google FAQ https://support.google.com/a/answer/14229414 · Microsoft (May 2025, 550 5.7.515): https://learn.microsoft.com/dynamics365/customer-insights/journeys/requirements-for-bulk-senders
- SMTP smuggling (USENIX Security 2025): https://www.usenix.org/conference/usenixsecurity25/presentation/wang-chuhan · CERT VU#517845: https://kb.cert.org/vuls/id/517845
- BIMI CMC announcement: https://bimigroup.org/announcing-common-mark-certificates/ · pricing overview: https://www.thesslstore.com/resources/bimi-certificate-cost-for-cmcs-and-vmcs/
- Autocrypt v2 certificates draft: https://datatracker.ietf.org/doc/draft-autocrypt-openpgp-v2-cert/
- Gmail ending POP fetch / Gmailify: https://support.google.com/mail/answer/16604719 · https://www.theregister.com/2026/01/05/gmail_dropping_pop3/
- Older standards referenced: RFC 3834 (auto-replies), RFC 8058 (one-click unsubscribe), RFC 8461 (MTA-STS), RFC 7671 (DANE), RFC 8617 (ARC), RFC 7493 (I-JSON), RFC 8984 (JSCalendar), RFC 3161 (timestamps), UTS #39 (confusables).
