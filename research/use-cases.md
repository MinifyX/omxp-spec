# OMXP Use Cases: What Email Is Used For, and How OMXP Should Serve It

Status: research note for Draft 1 planning, 2026-12-12. Companion to the
problem catalogue. Sections 3 and 4 were turned into
`spec/08-structured-content.md` and `spec/09-organizations.md` in OMXP Draft 1
(2026-12-12). All examples use reserved names (`example.com/.net/.org`,
`*.example`, `*.test`) only.

Numbers marked **(est.)** are estimates or extrapolations; numbers from
vendor telemetry cover only that vendor's users. Hard, current data on the
*purpose* mix of email is scarce: the most-cited breakdown (Return Path) is
from 2014/15.

---

## 1. Overview table

Global volume: ~376 billion messages sent+received per day in 2025, ~4.6 billion
users ([Radicati 2024–2028 exec. summary](https://radicati.com/wp/wp-content/uploads/2024/10/Email-Statistics-Report-2024-2028-Executive-Summary.pdf)).
Spam is ~45 % of all traffic (Kaspersky telemetry 2025: 44.99 %, 2024: 47.27 %,
[Kaspersky](https://www.kaspersky.com/about/press-releases/kaspersky-reports-15-growth-in-malicious-email-attacks-in-2025);
other estimates 47–52 %, [EmailTooltester](https://emailtooltester.com/en/blog/spam-statistics)).
Of *legitimate* consumer inbox mail, Return Path (3.8 bn messages, 2 m users,
Q4 2014) found **54 % promotional, 28 % transactional, 18 % personal**;
transactional split into 35 % alerts/notifications and 30 % receipts
([MarTech](https://martech.org/whats-inside-consumers-inboxes-means-email-marketing),
[DirectIQ](https://www.directiq.com/inbox-these-days/)). A 2020s analysis of
~1 bn messages by sender type found personal providers + low-volume senders
are < 30 % of received mail ([Hostinger](https://www.hostinger.com/blog/email-data-analysis/)).
Office workers receive ~117–121 and send ~40 messages per day
([Clean Email roundup of cloudHQ / Microsoft WTI 2025](https://clean.email/blog/insights/email-productivity-statistics-report)).

Share columns: share of *legitimate* (non-spam) volume; importance = value to
users/businesses and failure cost, independent of volume.

| # | Use case | Share of legit volume | Importance | Consumer / Business | Sources / notes |
|---|---|---|---|---|---|
| 1 | Newsletters, marketing, promotions (bulk) | ~45–55 % | Medium (high for senders) | C (B2C), some B2B | Return Path 54 %; Gmail/Yahoo/Microsoft bulk rules ≥ 5 000/day ([MarTech](https://martech.org/new-rules-for-bulk-email-senders-from-google-yahoo-what-you-need-to-know/), [Microsoft](https://learn.microsoft.com/dynamics365/customer-insights/journeys/requirements-for-bulk-senders)) |
| 2 | Service notifications (social, SaaS, CI, monitoring, alerts) | ~10–15 % (est.) | Medium–High | C + B | ~35 % of transactional = alerts (Return Path); B2B share unmeasured |
| 3 | Transactional commerce (orders, shipping, receipts) | ~8–10 % (est.) | High | C | ~30 % of transactional = receipts; Gmail Purchases view (Sep 2025), Apple Mail "Transactions" (iOS 18.2) show platforms treat it as its own class |
| 4 | Business communication (internal + external, human) | ~10–15 % (est.) | Very high | B | Office worker 117–121 in / 40 out per day; business/consumer split paywalled at Radicati |
| 5 | Personal communication | ~5–10 % | High (low volume) | C | Return Path 18 % of consumer inbox (2014), declining (messengers) |
| 6 | Login codes, magic links, 2FA | ~2–5 % (est.) | Very high (latency-critical) | C + B | Email OTP used by 74 % of 2FA users in Duo 2021 survey, behind SMS 85 % ([Duo](https://duo.com/blog/the-2019-state-of-the-auth-report-has-2fa-hit-mainstream-yet)) |
| 7 | Account recovery and security alerts | ~1–2 % (est.) | Critical (account takeover) | C + B | Email reset is the default fallback in most services (academic surveys, e.g. [USENIX Sec '24](https://usenix.org/system/files/usenixsecurity24-holtervennhoff.pdf)) |
| 8 | Invoices, B2B billing, e-invoicing | ~1–3 % (est.) | Very high (legal, money) | B (+ C bills) | Most "electronic" invoices are PDF via email ([Belgian gov.](https://efactuur.belgium.be/en/node/145); EY: 72 % PDF, 64 % email channel); DE mandate 2025/27/28; ViDA 07/2030 |
| 9 | Calendar invitations and appointments (iMIP) | ~1–3 % (est.) | High | B (+ C bookings) | RFC 6047 iMIP; every doctor/hairdresser/booking tool sends confirmations |
| 10 | Support / ticketing / shared mailboxes | ~2–4 % (est.) | High | B | `support@`, `info@`, `invoice@` are the de-facto B2C/B2B front door |
| 11 | Travel bookings and tickets | < 1 % | High (time-critical) | C + B | Gmail highlights for flights/trains/buses/car rental ([Google](https://developers.google.com/gmail/markup/highlights)) |
| 12 | Mailing lists, community discussion | < 1 % | Medium (critical for OSS, IETF, kernel) | C + B | Lists break DKIM/DMARC today; ARC is a patch |
| 13 | File sharing / large attachments | n/a (bytes, not count) | Medium | B + C | Gmail 25 MB, Outlook ~20–25 MB → links to cloud storage |
| 14 | Forms, approvals, workflow | < 1 % (est.) | Medium–High | B | AMP for Email tried this; < 5 % of capable senders used it ([Suped](https://www.suped.com/learn/email-deliverability/who-is-using-amp-in-email-and-what-are-the-roadblocks)) |
| 15 | Contracts, e-signatures | < 0.5 % | High | B + C | DocuSign-style notifications are links; signature itself happens on the web |
| 16 | Government, authorities, courts, registered delivery | < 0.5 % | Very high (legal effect) | C + B | De-Mail failed (Telekom shut down 2022, losses in the hundreds of millions, [t-online](https://www.t-online.de/digital/internet/id_90717970/telekom-stellt-de-mail-dienst-ab.html), United Internet left 2024, [heise](https://heise.de/-9737138)); beA for 172 k lawyers ([BRAK](https://brak.de/fileadmin/04_fuer_journalisten/presseerklaerungen/PE_04_Mitgliederstatistik_zum_01.01.2024.pdf)); eIDAS QERDS standards fixed by [Impl. Reg. (EU) 2025/1944](https://eur-lex.europa.eu/eli/reg_impl/2025/1944) |
| 17 | CRM integration, sales sequences | part of #1/#4 | Medium | B | Sales tools log mail into CRM via BCC/IMAP hacks |
| 18 | Delegation / assistants / AI agents | growing | High (security) | B + C | Agent-inbox vendors (AgentMail, Nylas); prompt injection is the main risk ([arXiv 2507.02699](https://arxiv.org/html/2507.02699v1)) |
| 19 | Compliance: archiving, retention, eDiscovery, legal hold, journaling, DLP | cross-cutting | Very high (B) | B | GoBD: invoices 8 y since 1 Jan 2025 (BEG IV), Handelsbriefe 6 y ([IHK](https://www.ihk-muenchen.de/ratgeber/steuern/finanzverwaltung/aufbewahrungsfristen/)) |
| 20 | Multi-tenant hosting, admin policy, GDPR | cross-cutting | High (operators) | B | One domain key per tenant; DPA/AVV obligations |

**Reading of the table.** By volume, email is mostly *machine-to-human*:
bulk + notifications + transactional + codes are ~70–80 % of legitimate mail
(est.). By value, the human business correspondence, invoices, codes,
recovery and legal/registered delivery dominate. OMXP Draft 0 already covers
the latency-critical case (codes) and the high-volume nuisance case (bulk
unsubscribe). The biggest open gaps are **typed transactional content**,
**invoices**, **calendar**, **organisational features** and **proof of
delivery**.

---

## 2. Per use case: pain, Draft 0 coverage, proposed OMXP support

Notation: "D0" = already in Draft 0. Section references point into
`omxp-spec/spec/`.

### 2.1 Newsletters, marketing, bulk
- **Pain:** unsubscribe via tracking links; `List-Unsubscribe-Post` (RFC 8058)
  only mandatory at Gmail/Yahoo ≥ 5 000/day, Microsoft since May 2025; no way
  to verify compliance; tracking pixels; spoofed brands (BIMI needs VMC
  certificates and DMARC enforcement).
- **D0:** `list` field + authenticated server-to-server unsubscribe with 48 h
  deadline and measurable compliance (04 §2); request box for unknown
  authors (04 §1); no remote content by default (01 §5.2); `delegates` for
  ESPs (01 §2.2).
- **Proposed:**
  - `list.kind`: `marketing | newsletter | product-update | mandatory`
    (receivers can tab/filter without heuristics, Apple/Gmail do this by ML today).
  - `list.frequency` hint and `list.preferences` URL (signed, origin-bound like 03 §3).
  - Consent evidence: optional `list.consent = {at, method: "double-opt-in", proof: <message id of confirmation>}` so the confirmation mail and subscription link up.
  - Brand identity: domain-signed `brand` object in the policy document (logo as blob hash + display name). Replaces BIMI for OMXP peers; receivers MAY require a verified-mark attestation before showing logos.
  - Feedback: `POST /complaints` (signed "this is spam" signal, aggregated), analogous to unsubscribe; replaces FBL/ARF.

### 2.2 Service notifications (social, SaaS, CI, monitoring)
- **Pain:** high volume, low value, no structure; users build filters on
  subjects; "reply to comment" requires ugly reply-by-email parsing; alert
  storms.
- **D0:** stable `thread` (01 §5.3), `list` with `unsubscribe: false` for
  mandatory notices (04 §2.1).
- **Proposed:** content object `omxp:notification` with `source` (service,
  project, object URL), `severity`, `dedupeKey` (receivers collapse
  repeats: monitoring "firing → resolved" updates the same item),
  `supersedes` message ID, and `actions` (mute thread, open, reply
  inline). `class: "notification"` in the envelope (01 §4.2) so receivers can
  batch/digest.

### 2.3 Transactional commerce (orders, shipping, receipts)
- **Pain:** every client re-parses HTML (Gmail Purchases, Apple
  Transactions, our own shipment detection) with brittle heuristics;
  schema.org markup only honoured by Gmail and only for registered senders;
  phishing "your parcel is held" mails abuse the very same look.
- **D0:** nothing specific; extension fields `<ext>:<name>` (01 §5.1) allow it.
- **Proposed:** `order`, `shipment`, `receipt` objects (section 3). Receiver
  shows them only if the author domain signature verifies; carrier tracking
  links must be origin-bound to the carrier domain or a domain the shop
  delegates. `shipment.updates` by `supersedes` so one card evolves instead of
  ten mails. Client actions: track, add delivery to calendar, return.

### 2.4 Business communication (human)
- **Pain:** spoofing/BEC (CEO fraud, invoice-redirect fraud); reply-all
  storms; lost attachments; no reliable read/delivery evidence; threading
  across systems.
- **D0:** signed authorship (01 §3.3), signed receipts (01 §4.6), stable
  threads, no bcc leaks (01 §4.2), recipient preflight (02).
- **Proposed:** org-level features (section 4): verified sender role/title
  from the org directory (`from.org = {name, unit, role}` signed by the
  domain), external-sender banners driven by first-contact state, change of
  bank details flagged (see invoices), sensitivity labels (§4).

### 2.5 Personal communication
- **Pain:** spam and phishing, privacy (tracking), drowning in machine mail.
- **D0:** request box, no remote content, verification view separated
  from the inbox, displayed-receipts off by default.
- **Proposed:** the class/kind fields above let clients put human mail
  first ("Primary" without ML). E2E encryption (roadmap) matters most here.
  Contact card object `contact` (vCard-equivalent JSContact, RFC 9553) for
  "here are my new details".

### 2.6 Login codes, magic links, 2FA
- **Pain:** delays (greylisting), phishing relays, codes in lock-screen
  previews, mailbox clutter.
- **D0:** fully covered: `verification` field, origin binding, fast lane,
  rate limit, exempt from request box, E2E push (03 §§2–5); SMTP
  `Verification-Info` header (03 §6).
- **Proposed:** only small additions: `purpose: "device-approval"` with
  `actions: approve/deny` (number-matching style) instead of a code; tie
  `expiresAt` into the "self-destruct is a non-goal except here" rule
  (roadmap).

### 2.7 Account recovery and security alerts
- **Pain:** email is the master key of all other accounts; recovery mails are
  the top phishing template ("unusual sign-in"); real alerts get ignored.
- **D0:** `purpose: "reset-password"` (03 §2) with origin binding.
- **Proposed:** `security-alert` object (`event: new-login | password-changed | email-changed | mfa-changed | recovery-started`, `device`, `ipCountry`, `at`, action `this-wasnt-me` URL origin-bound). Clients render it in a fixed, non-spoofable frame only for verified senders; an HTML mail that *looks* like a security alert but lacks the object gets a warning. For recovery of the mailbox itself: out of scope (provider-local), but note that delegation (§4) must never allow changing recovery addresses.

### 2.8 Invoices and B2B e-invoicing
- **Facts:** DE: all businesses must *receive* EN 16931 e-invoices since
  1 Jan 2025; issuers with > €800 k turnover must *send* them from 1 Jan 2027,
  everyone from 1 Jan 2028 ([ecosio](https://ecosio.com/en/compliance/germany/e-invoicing/),
  [BDO](https://www.bdo.global/en-gb/insights/tax/indirect-tax/germany-mandatory-e-invoicing-what-you-need-to-know!)).
  Formats: XRechnung (pure XML), ZUGFeRD / Factur-X (PDF/A-3 + XML). Email is
  an explicitly allowed transport in Germany. EU ViDA (Directive (EU)
  2025/516): mandatory e-invoicing + digital reporting for intra-EU B2B from
  1 July 2030 ([Deloitte](https://www.deloitte.com/global/en/services/tax/perspectives/vat-in-the-digital-age.html),
  [vatcalc](https://www.vatcalc.com/eu/eu-vida-10-day-e-invoicing-digital-reporting-july-2030/)).
  Peppol: > 6 m registered participants by Aug 2026
  ([vatupdate](https://www.vatupdate.com/2026/08/20/peppol-network-exceeds-six-million-participants-as-e-invoicing-mandates-accelerate-adoption/)),
  but most SMEs will use email.
- **Pain:** invoice-redirect fraud (changed IBAN), attachment parsing,
  `invoice@` mailboxes full of PDFs, no proof the invoice arrived (Zugang),
  GoBD archive must keep the original unchanged.
- **D0:** signed, unchanged bytes (01 §3.3) = immutable original; content-addressed
  blobs (01 §5.4); signed delivery receipts (01 §4.6).
- **Proposed:** `invoice` object (section 3) that *references* the legal
  document blob (XRechnung XML / Factur-X PDF) by hash and duplicates only key
  fields for display and routing (number, seller/buyer IDs, totals, due date,
  IBAN). Receiver rule: if `payee.iban` differs from the last verified invoice
  from the same seller, flag prominently. Policy document can advertise
  `invoiceAddress` per domain (where invoices go; like a Peppol endpoint
  lookup) and accepted formats. Receipts usable as proof of access (§2.16). A
  bridge profile to Peppol (OMXP ↔ AS4) is a later document, not core.

### 2.9 Calendar invitations and appointments (iMIP)
- **Pain:** `text/calendar` parts handled inconsistently (Outlook vs Google
  vs Apple), duplicates, spoofed invites (calendar spam auto-inserted),
  time-zone bugs, attendee replies leak.
- **D0:** nothing; RFC 5322 conversion would carry `text/calendar` as a body
  alternative or attachment.
- **Proposed:** `event` object carrying JSCalendar (RFC 8984) with iTIP
  method (`request | reply | cancel | counter`), `uid`, `sequence`. Clients
  never auto-add events from unknown authors (request box rule). Replies are
  sent as structured messages with `inReplyTo`. Conversion: `event` ⇄
  iCalendar iMIP (06). `appointment` is the same object with `kind:
  "booking"` plus cancel/reschedule actions (origin-bound URLs).

### 2.10 Support, ticketing, shared mailboxes
- **Pain:** ticket IDs in subjects, auto-replies loop, no assignment state,
  agents send "as" the shared address with no audit, customers get
  "no-reply" senders.
- **D0:** `delegates` let a ticketing SaaS sign for the domain (01 §2.2);
  stable threads replace subject tags.
- **Proposed:** `09-organizations.md` (section 4): shared mailbox role,
  signed `onBehalfOf` (agent identity inside the org), ticket object
  (`ticket = {id, status, assignee?, url}`) so customers see status; `class:
  "auto-reply"` with loop prevention (never auto-reply to auto-reply/bulk,
  replaces RFC 3834 heuristics).

### 2.11 Travel bookings and tickets
- **Pain:** PDF tickets, QR codes in images, changes arrive as new mails,
  Gmail/Apple parse only big carriers.
- **D0:** nothing.
- **Proposed:** `reservation` object (flight/train/bus/hotel/car/event
  ticket; JSON aligned with schema.org `*Reservation`) with `ticket` (barcode
  payload + format, e.g. Aztec per UIC 918.3) and `pass` blob (pkpass). Updates
  via `supersedes`. Actions: check-in, add to wallet/calendar.

### 2.12 Mailing lists and community discussion
- **Pain:** lists rewrite headers → DKIM breaks → DMARC `From:` munging; ARC
  is fragile; archives lose authenticity.
- **D0:** forwarding/list model with embedded original + double signature
  (01 §5.5); `list` field.
- **Proposed:** `list.post` (submission address), `list.archive` URL,
  `list.moderation` status; the receiver keeps the original signature so
  archives remain verifiable. Group E2E via MLS (roadmap).

### 2.13 File sharing, large attachments
- **Pain:** 20–25 MB caps, base64 overhead (33 %), links to cloud drives
  leak, no integrity.
- **D0:** binary blobs, sizes declared up front, resumable uploads, dedupe,
  limits preflight (01 §4.4, 02).
- **Proposed:** `blobRef` with `fetch` = sender-hosted URL + hash + expiry
  for files above the receiver's `maxBlobSize`: content stays integrity
  protected (hash in the signed message), receiver MAY pull and store it
  instead of the user clicking a link. Respects request box (no pull before
  acceptance).

### 2.14 Forms, approvals, workflow
- **Pain:** AMP for Email needed sender registration, ran sandboxed remote
  code, Outlook/Apple never adopted it; adoption stayed < 5 %.
- **D0:** nothing.
- **Proposed:** declarative `approval` and `poll` objects: question, options,
  deadline, response target. The response is a **signed OMXP reply message**
  (not an HTTP call from the client), so it is attributable, archivable and
  works offline. No scripts, no remote rendering.

### 2.15 Contracts and e-signatures
- **Pain:** "please sign" mails are a top phishing lure; signed PDFs travel
  as attachments without proof of what was delivered.
- **D0:** message signature = authenticity of author domain, not a legal
  signature.
- **Proposed:** `signature-request` object (document blob hash, signing
  provider origin, deadline) with origin-bound URL; completed contract as
  blob + optional qualified seal (eIDAS) attached as detached signature. No
  attempt to make OMXP itself a QES.

### 2.16 Government, authorities, courts, registered delivery
- **Facts:** De-Mail failed (expensive accreditation, separate addresses,
  poor UX, no reach); beA (lawyers), beBPo, eBO and Mein Justizpostfach are
  separate OSCI/EGVP silos; eIDAS QERDS interop standards (ETSI EN 319 522,
  REM EN 319 532) referenced by Impl. Reg. 2025/1944.
- **Pain:** citizens need a separate inbox nobody checks; no proof of
  receipt in normal mail; legal "Zugang" disputes.
- **D0:** signed `delivered` receipts (01 §4.6) are already non-repudiable
  proof of acceptance by the receiving domain.
- **Proposed:** "Proof of delivery" profile (roadmap item) defined so that a
  QERDS provider can *wrap* OMXP: receipts with RFC 3161 timestamp, `evidence`
  types aligned with ETSI EN 319 522 (submission, relay, delivery, retrieval
  = `displayed`), identity assurance level of the recipient account
  (`ial` attested by the receiving domain). Keep it optional; the lesson of
  De-Mail is "use the user's normal address".

### 2.17 CRM integration, sales
- **Pain:** BCC dropbox addresses, IMAP sync with full mailbox access,
  tracking pixels for "opens".
- **D0:** receipts give delivery status without pixels.
- **Proposed:** nothing protocol-level beyond stable thread IDs and message
  IDs (already in D0); CRM sync is a JMAP/client concern. Explicitly **no**
  open tracking: `displayed` stays opt-in.

### 2.18 Delegation, assistants, AI agents
- **Pain:** "on behalf of" (`Sender` vs `From`) is unauthenticated;
  assistants share passwords; AI agents read untrusted mail (prompt
  injection) and send mail with no marker.
- **D0:** domain-level `delegates` only (01 §2.2); delegation on roadmap.
- **Proposed:** signed `author` chain: `from` (principal) + `actor = {type:
  human | assistant | agent, id, grant}` where `grant` references a scoped,
  revocable authorisation (who, what classes, which recipients, until when)
  held by the domain. Receivers show "sent by Alex's assistant" /
  "written by an AI agent". Agents receiving mail: JMAP scope "structured
  objects only" so an agent can process orders/invoices/events without ever
  reading free text; content objects are data, never instructions.

### 2.19 Compliance: archiving, retention, eDiscovery, legal hold, journaling, DLP
- **Pain:** journaling = copying every mail to an archive via SMTP; archives
  cannot prove integrity; retention needs content classification (GoBD: 6
  vs 8 years); DLP rewrites/blocks messages and breaks signatures.
- **D0:** immutable signed bytes + message ID = hash (01 §5.1): perfect
  archive integrity for free; converters SHOULD keep original bytes (06 §2).
- **Proposed:** `retention` hints from the sender (`category: invoice |
  commercial-letter | contract | other`) that receiver-side policy MAY use;
  journaling as a server hook defined in 09 (archive receives original bytes
  + signatures + receipts); legal hold flag in JMAP; DLP happens **before**
  signing on the sending side and as accept/reject on the receiving side,
  never as in-transit modification. Sensitivity labels (`confidential`,
  `internal`) as a signed field so the receiving org's DLP can enforce.

### 2.20 Multi-tenant hosting, admin policies, GDPR
- **Pain:** shared IP reputation, SPF include chains, tenants' DKIM keys
  managed by the host, no machine-readable DPA/processing info.
- **D0:** reputation per authenticated domain (01 §6), policy per domain,
  `senders` informative only.
- **Proposed:** policy document `operator` field (hosting provider + its
  hop key domain) so one host can serve many tenants with per-tenant message
  keys; `privacy` field (data location, retention of delivery logs, contact
  for data requests). Admin policy hooks in 09.

---

## 3. Proposed `08-structured-content.md`

### 3.1 General rules (apply to all object types)

1. New message field `content: [ {type, id, ...} ]` (array of typed objects).
   Reserved types without prefix; vendor types as `<domain>:<name>` (01 §5.1).
2. **Text fallback stays mandatory**: `text/plain` body must carry the
   essential information (like 03 §2).
3. **Signed senders only**: clients render objects only if the message
   signature verified (always true over OMXP; for SMTP-converted mail only
   with DMARC pass + aligned DKIM, and with a visible downgrade marker).
4. **Data, not code**: no scripts, no templates, no remote rendering, no
   AMP. Clients render with their own native UI. Strings are plain text.
5. **Origin-bound URLs**: every action URL must be `https` and on the
   author's registrable domain or a domain listing the author in
   `delegates` (same check as 03 §3). Otherwise the action is dropped.
6. **Request box**: objects from unknown authors are not rendered and never
   cause side effects (no auto-add to calendar, no wallet passes) before
   acceptance. Exception: `verification` (already in 03).
7. **Updates**: `supersedes: <message id>` plus `id` (stable object ID within
   the author domain) so a newer message updates the card; only the same
   author domain may supersede.
8. **Responses are messages**: client actions that answer the sender
   (RSVP, approve, poll) produce a signed OMXP reply with a `response`
   object, never a client-side HTTP POST. Link actions open the browser.
9. **Privacy**: rendering an object must not trigger network requests.
   Images referenced by blob only.
10. **Size**: at most 64 objects, each ≤ 64 KiB, total within the 1 MiB
    message limit; receivers MAY drop unknown types.
11. **SMTP interop**: map to schema.org JSON-LD in the HTML part (Gmail
    markup) and to `text/calendar` for `event`; reverse mapping only from
    authenticated senders (06).

### 3.2 Object types (prioritised)

| Prio | Type | Key fields | Client actions | Specific security rules |
|---|---|---|---|---|
| P1 | `event` | JSCalendar (RFC 8984) `uid`, `sequence`, `method` (request/reply/cancel/counter), `start`, `duration`, `timeZone`, `location`, `participants`, `kind` (meeting/booking) | RSVP (signed reply), add to calendar, reschedule/cancel link | No auto-insert from unknown authors; `organizer` must equal `from` or a delegate |
| P1 | `invoice` | `number`, `issueDate`, `dueDate`, `seller{name, vatId, leitwegId?}`, `buyer{...}`, `currency`, `net`, `tax`, `gross`, `payee{iban, bic, name}`, `document{blob, format: xrechnung-cii/xrechnung-ubl/factur-x/zugferd/pdf}`, `orderRef` | Open document, copy IBAN / pay (EPC QR / SEPA payload), export to accounting, mark paid | `document` blob required for B2B; flag IBAN change vs previous invoice from same seller; displayed totals must equal XML totals (receiver/client check) |
| P1 | `security-alert` | `event` (new-login/password-changed/email-changed/mfa-changed/recovery-started/…), `at`, `device`, `location` (coarse), `actionUrl` | "This wasn't me" (origin-bound), "Yes, it was me" | Render in fixed, non-spoofable chrome; only from domain that matches the account origin |
| P1 | `order` | `orderId`, `merchant`, `items[{name, qty, price, image(blob)}]`, `total`, `status` (placed/confirmed/cancelled/returned), `url` | View order, cancel/return (link) | Prices/amounts informational only |
| P1 | `shipment` | `carrier` (name + domain), `trackingNumber`, `trackingUrl`, `status` (label/transit/out-for-delivery/delivered/exception/pickup-ready), `eta`, `pickupPoint`, `orderRef` | Track, notify, add to calendar | `trackingUrl` must be on the carrier domain *or* the author's; carrier claims shown as "reported by <author>" unless author is the carrier |
| P1 | `notification` | `source{service, project, objectUrl}`, `severity` (info/warning/critical/resolved), `dedupeKey`, `summary` | Open, mute source, collapse | `critical` never bypasses DND unless user allowed the author |
| P2 | `receipt` (payment) | `merchant`, `paidAt`, `amount`, `method` (masked), `items`, `vat`, `document` blob | Export for expenses/tax | Same as order |
| P2 | `reservation` | `kind` (flight/train/bus/hotel/car/rental/event), `reservationId`, `provider`, `segments[{from, to, depart, arrive, seat, gate}]`, `ticket{format: qr/aztec/pdf417, payload}`, `pass` blob | Check in, add to wallet/calendar, show ticket offline | Ticket payload displayed only for verified authors; wallet import needs user tap |
| P2 | `approval` | `question`, `options[]`, `deadline`, `requiredFrom[]`, `context{objectUrl}` | Approve/reject/choose (signed reply with `response`) | Response bound to message ID; no hidden auto-approve; replies from non-addressed recipients ignored |
| P2 | `signature-request` | `document{blob, hash}`, `provider` origin, `deadline`, `signUrl` | Open signing page | `signUrl` origin must be provider listed by author in `delegates` |
| P2 | `ticket` (support) | `id`, `status` (open/pending/solved/closed), `url`, `queue` | View ticket, reopen (reply) | Same as notification |
| P3 | `contact` | JSContact (RFC 9553) card | Add/update contact | Only for the author's own card or with explicit user tap |
| P3 | `poll` | `question`, `options`, `multi`, `deadline`, `anonymous=false` | Vote (signed reply) | Votes are normal messages, author-visible |
| P3 | `document` (official/registered) | `reference`, `issuer`, `legalBasis`, `deadline`, `blob` | Acknowledge (signed receipt) | Only from domains with proof-of-delivery profile |
| P3 | `subscription` | `service`, `plan`, `renewsAt`, `price`, `cancelUrl` | Remind before renewal, cancel link | `cancelUrl` origin-bound |

`verification` stays as defined in 03 (it is the first content object and
the model for the others).

### 3.3 Prior art and what to take from it

| Prior art | Lesson for OMXP |
|---|---|
| schema.org Email Markup / Gmail highlights & actions ([Google](https://developers.google.com/gmail/markup/)) | Good vocabulary (Order, ParcelDelivery, *Reservation, RSVP). Failed on: Gmail-only, sender registration with Google, unsigned JSON-LD in HTML. OMXP: reuse vocabulary, replace registration by domain signature. |
| AMP for Email ([Google](https://developers.google.com/gmail/ampemail/)) | Interactive mail is wanted, but remote code + registration + one-vendor rendering killed it (22 % of ESPs could send, < 5 % of their customers did). OMXP: declarative objects, replies as messages. |
| Gmail Purchases view (Sep 2025, [Google blog](https://blog.google/products/gmail/one-stop-purchase-tracking-in-gmail/)), Apple Mail categories (iOS 18.2, [MacRumors](https://www.macrumors.com/2024/12/13/ios-18-2-mail-categories/)) | Platforms already split Primary / Transactions / Updates / Promotions by ML. OMXP `class` + `list.kind` + objects make this deterministic and available to every client. |
| Gmail promotions annotations (deal, expiry, image) | Marketing wants cards too; offer a `promotion` vendor type later, low priority. |
| JMAP (RFC 8620/8621), JSCalendar (RFC 8984), JSContact (RFC 9553) | Use as data formats; don't invent calendar/contact JSON. |
| `List-Unsubscribe-Post` (RFC 8058) | Already superseded within OMXP by signed server-to-server unsubscribe (04 §2). |
| BIMI | Logos are useful but VMC/CMC certificates are expensive. OMXP: brand in signed policy document, optional mark attestation. |
| iMIP (RFC 6047) | Map 1:1 to `event` for interop. |
| ZUGFeRD / Factur-X / XRechnung, Peppol BIS | OMXP is transport + display summary; the legal invoice stays the standard document. |
| ETSI REM / ERDS (EN 319 532 / 319 522) | Evidence types to align with for proof of delivery. |

---

## 4. Proposed `09-organizations.md` (business/admin features)

Priority order:

1. **Shared mailboxes and roles (P1).** Address role `shared` in policy/JMAP;
   messages sent from a shared address carry signed `actor` (member ID, not
   necessarily the personal address); assignment/status as JMAP properties
   (`assignee`, `state: open|waiting|done`), optionally mirrored to the
   customer as a `ticket` object. Auto-reply `class` with loop prevention.
2. **Delegation and agents (P1).** Signed grants (principal, delegate, scope:
   read / send-as / send-on-behalf / classes / recipient patterns / expiry),
   stored by the domain; message carries `actor{type: human|assistant|agent,
   grant}`; receivers display it. Agents get scoped JMAP tokens, e.g.
   "structured objects only", "draft only, human sends". Revocation by
   domain.
3. **Org identity and directory attestations (P1).** Optional signed
   `from.org{name, unit, role}`; external/internal markers; lookalike-domain
   warnings for first contact (04 §1). Helps against BEC.
4. **Journaling and archive hook (P1).** Server MUST be able to deliver an
   exact copy of each sent and received message (original bytes, message
   signature, hop info, receipts) to a configured archive endpoint; archive
   integrity is verifiable by hash. Satisfies GoBD "unveränderbar" without
   extra signatures.
5. **Retention and legal hold hooks (P2).** Sender `retention.category`
   hint; receiver policy maps categories to periods (e.g. DE invoice 8 y,
   commercial letter 6 y); legal hold overrides deletion incl. user delete
   (JMAP `Email/legalHold`), eDiscovery export as original bytes + signatures.
6. **Admin policy (P2).** Domain-level rules expressed declaratively and
   partly published: allowed/blocked author domains, required features
   (e.g. "invoices only with XRechnung blob"), outbound restrictions
   (internal-only addresses, max recipients), external first-contact policy
   per mailbox (e.g. `invoice@` accepts unknown senders but only `invoice`
   objects).
7. **DLP and sensitivity labels (P2).** Signed `sensitivity` field; DLP
   only before signing (outbound) or as reject/quarantine (inbound), never
   modify in transit; receivers advertise label support in policy so senders
   can refuse to send `confidential` to domains that don't honour it.
8. **Multi-tenant operation (P2).** `operator` in policy, per-tenant
   message keys with operator hop key, tenant isolation for blob dedupe
   (07 already restricts dedupe to the same delivering domain; for
   multi-tenant hosts restrict to same *author* domain).
9. **Proof of delivery / registered profile (P3, own doc "10-evidence.md").**
   Timestamped receipts (RFC 3161), retrieval evidence, identity assurance
   attestation; designed so a QERDS provider can offer eIDAS-qualified
   delivery on top of OMXP.
10. **GDPR / processing transparency (P3).** Policy `privacy` field (log
    retention, data region, contact), data-subject export of delivery logs,
    receipts limited to what SMTP 250 reveals (already 07).

---

## 5. Top 10 recommended spec additions (prioritised)

1. **`08-structured-content.md` framework**: `content[]`, general rules 3.1
   (signed only, no code, origin-bound actions, request-box gating,
   `supersedes`, replies as messages).
2. **`event`** (JSCalendar + iTIP methods, iMIP mapping).
3. **`invoice`** with mandatory legal document blob (XRechnung/ZUGFeRD) and
   IBAN-change warning; policy `invoiceAddress` + accepted formats.
4. **`order` / `shipment` / `receipt`** commerce trio with update chains.
5. **`security-alert`** in non-spoofable chrome.
6. **Envelope `class` extension**: `notification`, `transactional`, `bulk`,
   `auto-reply` + `list.kind`, enabling deterministic inbox sorting and loop
   prevention; `notification` object with `dedupeKey`.
7. **Delegation / actor chain** incl. AI agents and scoped agent tokens.
8. **`09-organizations.md`**: shared mailboxes, assignment, auto-reply,
   org identity, admin policy.
9. **Journaling + retention/legal hold hooks** (original bytes as archive
   format, retention categories).
10. **Proof of delivery profile** (timestamped receipts, ETSI-aligned
    evidence) as the bridge to registered e-delivery and invoice "Zugang".

Also worth adding cheaply: `approval`/`poll` declarative responses,
`reservation` with ticket payload, `blobRef` with sender-hosted fetch for large
files, brand object replacing BIMI, signed complaint endpoint next to
unsubscribe.

## 6. Data gaps

- No current (post-2015) independent breakdown of email by purpose; table
  shares besides Return Path are estimates.
- Radicati's business vs consumer split and Billentis' share of PDF-by-email
  invoices are behind paywalls.
- No public beA message volumes or OpenPeppol global transaction totals found.
- Several regulatory facts come from advisory/vendor summaries (dates
  consistent across sources); check BMF and EUR-Lex texts before citing them
  in the spec.
