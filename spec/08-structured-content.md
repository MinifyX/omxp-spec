# OMXP Structured Content

Status: **Draft 2.0** (unreleased). Extension name: `content`.

## 1. Purpose and content field

Most legitimate mail is machine-generated: orders, shipments, invoices,
invitations, alerts. Today every client guesses their meaning from HTML, and
phishing copies the same look. OMXP lets the author domain state the meaning
as **typed content objects** that clients render with their own native UI.

Prior art and what OMXP takes from it:

| Prior art | Lesson |
|---|---|
| schema.org email markup (Gmail) | Good vocabulary; failed on one vendor, sender registration and unsigned JSON-LD. OMXP reuses the vocabulary, the domain signature replaces registration. |
| AMP for Email | Interactive mail is wanted, but remote code and single-vendor rendering killed it. OMXP objects are declarative, responses are messages. |
| JSCalendar (RFC 8984; draft-ietf-calext-jscalendarbis, work in progress), JSContact (RFC 9553), iMIP (RFC 6047) | Used as data formats; OMXP does not invent calendar or contact JSON. |
| XRechnung, ZUGFeRD/Factur-X (EN 16931) | The legal invoice stays the standard document; OMXP carries it and a display summary. |

A message carries objects in `content`:

```json
"content": [
  { "type": "shipment", "id": "ord-4711-p1", "carrier": { "name": "Parcel Co", "domain": "parcel.example" },
    "trackingNumber": "PC123456789", "status": "in-transit", "orderRef": "4711" }
]
```

Common fields of every object:

| Field | Rules |
|---|---|
| `type` | REQUIRED. A type from section 5, or a vendor type `<domain>:<name>`. A vendor type counts only if its domain is the author domain or a delegate the author domain lists; clients ignore other vendor types and unknown types. |
| `id` | REQUIRED. Stable ID of the object within the author domain, 1–128 characters. Updates refer to it (section 4). |
| `actions` | OPTIONAL. Link actions `[{ "label": "...", "url": "https://..." }]`, at most 8 (section 3). |

Limits: at most 64 objects per message, each at most 64 KiB serialized, and
the whole message within 1 MiB ([01-core.md §5.1](01-core.md#51-encoding)).
All strings are display strings
([01-core.md §5.6](01-core.md#56-addresses-and-display-strings)); amounts are
decimal strings (`"119.00"`) with an ISO 4217 `currency`.

The `text/plain` body remains REQUIRED and SHOULD carry the essential
information of every object; otherwise recipients with clients without
support miss it, which is the author's loss.

`verification` ([03-verification.md](03-verification.md)) is the first content
object. It keeps its own top-level field and MUST NOT appear in `content`.

## 2. Rendering rules

Content objects are data. The author domain's signature proves where they
come from; how a client renders them is the business of the recipient's own
software. The rules below are therefore of two kinds:

- **Verification conditions** (rules 1 and 4, and the type-specific checks
  in sections 3 to 5). They can be checked by the recipient's own server or
  client against the signed message. A server or client that presents an
  object, action or response as coming from the author MUST apply them.
- **Rendering guidance** (rules 2, 3 and 5 to 8). RECOMMENDED; each protects
  only the recipient's own user, and the note says what is lost without it.

1. **Signed senders only** (verification condition). Objects, actions and
   responses count as the author's only for messages with provenance `omxp`
   or `omxp-tunnelled` and without the warning `not-log-confirmed`
   ([06-smtp-bridge.md §2](06-smtp-bridge.md#2-provenance)), that is, when the
   message signature verified with keys from log-confirmed policies, and only for messages delivered directly.
   Objects, `verification` and `supersedes` inside a **wrapped original**
   ([01-core.md §5.5](01-core.md#55-forwarding-and-mailing-lists)) are
   quoted data: no fixed chrome, no actions as the author's, no side effects,
   no autofill, no updates of earlier objects. Anyone holding a signed
   message can wrap it and send it to anyone, so its authority does not
   travel with it. An author that wants objects to act (for example an
   invitation to a list) sends them directly. For `smtp-authenticated` mail a receiver MAY
   show a read-only summary derived from iMIP or JSON-LD
   ([06-smtp-bridge.md §6.1](06-smtp-bridge.md#61-structured-content-from-smtp)),
   with a visible SMTP marker, no actions, no fixed chrome and no side
   effects. Nothing is derived from `smtp-unauthenticated` mail.
2. **Data, not code.** No scripts, templates, stylesheets or remote rendering.
   Clients render objects with their own UI. All strings are plain text, never
   HTML or Markdown. A client that interprets them as markup reopens the
   HTML attack surface the objects avoid.
3. **No network on render.** Rendering an object SHOULD NOT cause any network
   request; otherwise the author learns when and where the user looked.
   Images are blob references only (`image: "sha256:..."`).
4. **Origin-bound URLs** (verification condition). A URL in an object counts
   as the author's only if it is `https` and its host is the author domain
   or a subdomain of it, or a delegate domain that the author domain lists,
   or a subdomain of it, **and** whose scope covers this message's `from` and
   `class`
   ([01-core.md §3.6](01-core.md#36-delegates-and-operators)). Every other
   URL MUST NOT be presented as the author's action; it is shown as foreign,
   with its host, or dropped. The rest of the object stays. The rule applies
   to every URL in an object, including the JSCalendar properties
   `links[*].href`, `locations[*].links[*].href`,
   `virtualLocations[*].uri` and participants' `links[*].href`, and
   JSContact URLs. Conferencing links on third-party hosts are shown as
   foreign with their host, not dropped.
5. **Request box.** Objects from unknown authors
   ([04-first-contact.md §1](04-first-contact.md#1-first-contact)) are not
   rendered and cause no side effects (no calendar entries, no wallet passes,
   no reminders) until the recipient accepts the author. Exceptions are only
   those configured by an organisation for a mailbox
   ([09-organizations.md §4](09-organizations.md#4-admin-policy)). Without
   this, any stranger can put entries into the user's calendar.
6. **No silent side effects.** Adding to a calendar, a wallet or an address
   book, paying and approving need a user action, except that clients MAY add
   events from known authors as tentative.
7. **Data for agents.** Software agents that read mail
   ([09-organizations.md §3](09-organizations.md#3-delegation-and-agents))
   SHOULD treat object values as data, never as instructions; an agent that
   does not can be steered by any author.
8. **Fixed chrome.** Types marked "fixed chrome" in section 5 are rendered in a
   client-defined frame that message HTML cannot imitate (for example outside
   the message body view). Without it, HTML mail can imitate a security
   alert.

Receivers MAY validate objects and drop invalid ones from the view by
annotation. They SHOULD NOT change message bytes, because a changed message
no longer verifies ([01-core.md §6.2](01-core.md#62-no-greylisting-no-in-transit-modification)).

## 3. Actions and responses

- **Link actions** (`actions[].url`) open the browser. They follow rule 4.
- **Responses** to the author (RSVP, approval, poll vote) are **signed OMXP
  reply messages**, never HTTP calls from the client. They carry `inReplyTo`,
  the original `thread`, and either an `event` with `method: reply` (for
  events) or a `response` object:

```json
{ "type": "response", "id": "r1", "to": { "message": "sha256:0b14...", "object": "po-2026-118" }, "choice": ["approve"] }
```

| Field | Rules |
|---|---|
| `to.message`, `to.object` | REQUIRED. The message ID and object `id` answered. |
| `choice` | REQUIRED. Option IDs chosen; exactly one unless the object allows several. |
| `comment` | OPTIONAL plain text. |

Responses are attributable, archivable and work offline. The author side
relies on them, so it is the one that checks: it MUST ignore responses whose
signature does not verify, responses from addresses the original was not
sent to, and from addresses not listed in `requiredFrom` where the object has
one.

A response applies only to the object state in the message named by
`to.message`. When the author supersedes an object (section 4), its server and client
SHOULD NOT count responses to earlier message IDs for the new state. If one address
sends several responses to the same `to.message` and `to.object`, the one
with the latest `date` counts. Responses after the object's `deadline` SHOULD
be ignored.

## 4. Updates

A newer message updates objects of an earlier one:

- The newer message sets `supersedes` to the earlier message ID and contains
  objects with the same `type` and `id`.
- A message may supersede only a message with the **same `from.address`**
  and the same `class`, which the recipient holds as a direct delivery with
  provenance `omxp` or `omxp-tunnelled`. A delegate can therefore supersede
  only within its own scope, and one user of a shared domain cannot replace
  another user's objects. A server or client that applies `supersedes` MUST
  check this for each link of a chain of updates and ignore the update
  otherwise.
- Clients show the newest state of each object (one shipment card instead of
  ten mails) and keep the history. Superseded messages are not deleted;
  legal hold and retention see all of them
  ([09-organizations.md §7](09-organizations.md#7-retention-and-legal-hold)).
- `supersedes` applies to content objects only. Editing or recalling the text
  body is not defined (see [roadmap](roadmap.md)).
- Objects without `supersedes` but with a known (`type`, `id`) from the same
  `from.address` and `class` MAY also be merged by clients under the same
  checks; `notification.dedupeKey` (section 5.6) does the same for alert
  streams.

## 5. Object types

### 5.1 `event`

Calendar invitations and bookings, carried as JSCalendar.

```json
{ "type": "event", "id": "standup-2026-12-15", "method": "request", "kind": "meeting",
  "event": { "@type": "Event", "uid": "7f0c1b2e-3a4d-4e5f-8a9b-0c1d2e3f4a5b", "sequence": 0,
    "title": "Project sync", "start": "2026-12-15T10:00:00", "timeZone": "Europe/Berlin", "duration": "PT30M",
    "participants": {
      "o": { "@type": "Participant", "sendTo": { "imip": "mailto:alice@example.com" }, "roles": { "owner": true } },
      "b": { "@type": "Participant", "sendTo": { "imip": "mailto:bob@example.net" }, "roles": { "attendee": true }, "participationStatus": "needs-action" } } } }
```

| Field | Rules |
|---|---|
| `method` | REQUIRED. iTIP method (RFC 5546): `publish`, `request`, `reply`, `cancel`, `counter`, `declinecounter`. |
| `kind` | `meeting` (default) or `booking` (appointments with a business). |
| `event` | REQUIRED. A JSCalendar `Event` (RFC 8984) with `uid` and `sequence`. All its string values are display strings ([01-core.md §5.6](01-core.md#56-addresses-and-display-strings)). |

Rules:

- For `publish`, `request`, `cancel` and `declinecounter`, the owner
  participant's `imip` address MUST equal `from.address`, or `from` and the
  owner address MUST both be inside the scope of the delegate that signed
  the message ([01-core.md §3.6](01-core.md#36-delegates-and-operators)).
  For `reply` and `counter`, the participant whose status changes MUST equal
  `from.address`.
- Events are keyed by (owner `imip` address, `uid`), never by `uid` alone. An
  event whose owner differs from earlier copies with the same `uid` is a
  different event; it cannot change or cancel them. A `uid` is not bound to
  whoever sent it first.
- Events from unknown authors are never added to a calendar (section 2).
- RSVP produces an `event` with `method: reply` in a reply message.
- `booking` events MAY carry link actions for rescheduling and cancelling.
- Conversion to and from iMIP (RFC 6047) is defined in
  [06-smtp-bridge.md §4](06-smtp-bridge.md#4-converting-omxp-to-rfc-5322).
  The JSCalendar ⇄ iCalendar mapping follows
  draft-ietf-calext-jscalendar-icalendar (work in progress); OMXP will
  reference the RFCs for it and for draft-ietf-calext-jscalendarbis once
  published.

### 5.2 `invoice`

```json
{ "type": "invoice", "id": "RE-2026-0815", "number": "RE-2026-0815", "issueDate": "2026-12-01", "dueDate": "2026-12-15",
  "seller": { "name": "Example Supplies GmbH", "vatId": "DE000000000" },
  "buyer": { "name": "Example Corp", "vatId": "DE000000001" },
  "currency": "EUR", "net": "100.00", "tax": "19.00", "gross": "119.00",
  "payee": { "name": "Example Supplies GmbH", "iban": "DE00000000000000000000" },
  "document": { "blob": "sha256:...", "format": "xrechnung-cii" } }
```

| Field | Rules |
|---|---|
| `number`, `issueDate`, `currency`, `gross` | REQUIRED. |
| `dueDate`, `net`, `tax`, `orderRef` | OPTIONAL. |
| `seller`, `buyer` | `name` REQUIRED; `vatId`, `leitwegId` (German public buyers) OPTIONAL. |
| `payee` | `name`, `iban`, `bic`. |
| `document` | REQUIRED. `blob` (declared in `attachments`) and `format`: `xrechnung-cii`, `xrechnung-ubl`, `zugferd` (ZUGFeRD 2.x / Factur-X, PDF/A-3 with embedded XML) or `pdf`. OPTIONAL `profile` for `zugferd`: `minimum`, `basic-wl`, `basic`, `en16931`, `extended` or `xrechnung`. |

Rules:

- **The document is the invoice.** The object is a display and routing
  summary. Senders SHOULD use an EN 16931 format where the buyer's
  jurisdiction requires e-invoices; receivers MAY flag `pdf` for B2B.
  EN 16931 formats are `xrechnung-*` and `zugferd` with `document.profile`
  `en16931`, `extended` or `xrechnung`; the ZUGFeRD profiles `minimum` and
  `basic-wl` are not EN 16931 invoices.
- Receivers or clients SHOULD parse the XML and flag any difference between
  the object's `number`, totals, `dueDate` or `payee.iban` and the document.
  The document wins.
- **IBAN change.** Clients SHOULD warn prominently when `payee.iban` differs from
  the IBAN of the last invoice the user received from the same seller (same
  author domain and `seller.vatId`) and did not flag, when an invoice is
  the first one from that author domain, and whenever a superseding invoice
  changes `payee.iban` (section 4), checked for every superseded state. This targets invoice-redirect fraud;
  only the recipient's own client can do it, and without it a signed invoice
  from a compromised or lookalike seller looks normal.
- **Seller domain changed.** For every invoice, when its `seller.vatId`
  or `seller.name` matches an invoice the user received from another
  author domain, and this author domain has never sent an invoice with
  that `seller.vatId` or `seller.name`, the server sets the warning
  `seller-domain-changed`, the strongest invoice warning
  ([05-jmap.md §4](05-jmap.md#4-capability-urnomxpparamsjmapfirst-contact)).
  Earlier invoices of the author domain under other seller data do not
  lift it, so a harmless first invoice does not prepare the way. The
  invoice is never accepted directly by an invoice mailbox
  ([09-organizations.md §4](09-organizations.md#4-admin-policy)). From an
  unknown author it goes to the request box; from a known author it is
  delivered with the warning and `omxpInvoiceApproval: first`, so that it
  is not exported or given to agents before a person approved it
  (below). A lookalike domain with the real supplier's name,
  VAT ID and its own IBAN is signed correctly, so this comparison is the
  only check that catches it. A real change of domain by a supplier
  needs one confirmation.
- **First invoice.** Invoices of an issuer (author domain and
  `seller.vatId`) the user or organisation has not approved yet carry
  `omxpInvoiceApproval: first`
  ([05-jmap.md §5](05-jmap.md#5-capability-urnomxpparamsjmapcontent)),
  so that accounting imports and agents see it. They SHOULD NOT be
  exported or processed by agents before a person approved the issuer
  once ([09-organizations.md §4](09-organizations.md#4-admin-policy)).
- **Business e-mail compromise.** A hijacked, known supplier account can
  ask for payment to a new account in free text or a PDF, without an
  invoice object. The `replyTo` and IBAN warnings of
  [04-first-contact.md §1.5](04-first-contact.md#15-display-rules) apply
  to known authors for this reason.
- Invoice messages SHOULD carry `retention: "invoice"`
  ([09-organizations.md §7](09-organizations.md#7-retention-and-legal-hold)).
- Client actions: open document, copy IBAN or show an EPC QR payload, export
  to accounting, mark paid.

A domain can announce where invoices go in its policy document:

```json
"invoice": { "address": "invoice@example.com", "formats": ["xrechnung-cii", "xrechnung-ubl", "zugferd"] }
```

Senders SHOULD send invoices to `invoice.address` in one of `formats` when the
buyer is that domain. A bridge to Peppol (AS4) is out of scope.

### 5.3 `order`

`orderId`, `merchant` (`name`), `items` (`[{ name, quantity, price, image }]`),
`total` (`{ amount, currency }`), `status` (`placed`, `confirmed`,
`cancelled`, `returned`), `url`. Prices are informational. Actions: view,
cancel, return (links).

### 5.4 `shipment`

`carrier` (`{ name, domain }`), `trackingNumber`, `trackingUrl`, `status`
(`label-created`, `in-transit`, `out-for-delivery`, `delivered`,
`exception`, `pickup-ready`), `eta`, `pickupPoint`, `orderRef`.

- `trackingUrl` follows rule 4. The author chooses `carrier.domain` itself,
  so a tracking link on a carrier host is shown as a foreign link with its
  host ("track at parcel.example"), never as the author's action.
- Unless the author domain is the carrier, clients show carrier data as
  "reported by <author domain>".
- Status changes use `supersedes` (section 4).

### 5.5 `receipt`

Payment receipts: `merchant`, `paidAt`, `amount`, `currency`, `method`
(masked, for example `card ••4242`), `items`, `tax`, `document` (blob).
Actions: export for expenses or tax.

### 5.6 `notification`

```json
{ "type": "notification", "id": "alert-disk-full-db1", "severity": "critical", "dedupeKey": "db1/disk",
  "summary": "Disk usage above 95 % on db1", "source": { "service": "Monitoring", "project": "prod", "url": "https://status.example.com/db1" } }
```

- `severity`: `info`, `warning`, `critical` or `resolved`.
- `dedupeKey`: clients collapse notifications with the same key from the same
  `from.address` into one item; `resolved` closes it.
- `critical` SHOULD NOT bypass do-not-disturb unless the user allowed that
  author; the sender chooses the severity, so it is no reason on its own.
- Messages with `notification` objects SHOULD use `class: notification`.

### 5.7 `security-alert` (fixed chrome)

```json
{ "type": "security-alert", "id": "sa-2026-12-12-01", "event": "new-login", "at": "2026-12-12T08:15:00Z",
  "device": "Firefox on Linux", "location": "Berlin, DE",
  "actions": [{ "label": "This wasn't me", "url": "https://account.example.com/secure" }] }
```

- `event`: `new-login`, `password-changed`, `email-changed`, `mfa-changed`,
  `recovery-started`, `recovery-completed` or `other`.
- `location` is coarse (city, country), never an IP address.
- Rendered in fixed chrome only if the author is known to the recipient
  through a contact entry, mail the recipient sent or an administrator's
  allowlist
  ([04-first-contact.md §1.1](04-first-contact.md#11-relationship)), not
  merely through an accepted first-contact request or an account: users
  accept requests out of routine, and a lookalike domain can have its
  own code autofilled on its own sign-in page. Neither may give it the
  fixed chrome. In addition every
  action URL's host must be the author domain or a subdomain of it (rule 4
  without delegates). Otherwise it is rendered as a normal object. Clients
  MAY warn about HTML mail that looks like a security alert but carries no
  object.
- Delegation grants SHOULD NOT allow changing account recovery settings
  ([09-organizations.md §3](09-organizations.md#3-delegation-and-agents)).

### 5.8 Further types

| Type | Key fields | Rules |
|---|---|---|
| `reservation` | `kind` (flight, train, bus, hotel, car, event), `reservationId`, `provider`, `segments` (`[{ from, to, depart, arrive, seat }]`), `ticket` (`{ format: qr, aztec or pdf417, payload }`), `pass` (blob) | Ticket payload only for verified authors; wallet import only on user tap. Aligned with schema.org `*Reservation`. |
| `approval` | `question`, `options` (`[{ id, label }]`), `deadline`, `requiredFrom` (addresses), `multi` | Answered with `response` (section 3); no hidden auto-approve. |
| `poll` | `question`, `options`, `multi`, `deadline` | Votes are `response` messages, visible to the author. |
| `signature-request` | `document` (`{ blob }`), `provider` (domain), `deadline`, `signUrl` | `signUrl` counts as the author's only if it is on `provider` and `provider` is a delegate of the author domain whose scope covers the message (rule 4). OMXP is not an electronic signature. |
| `ticket` | `ticketId`, `status` (`open`, `pending`, `solved`, `closed`), `queue`, `url` | Mirrors shared-mailbox state to customers ([09-organizations.md §1](09-organizations.md#1-shared-mailboxes)). |
| `contact` | `card` (JSContact, RFC 9553) | Only the author's own card, or added on user tap. |
| `subscription` | `service`, `plan`, `renewsAt`, `amount`, `currency`, `cancelUrl` | `cancelUrl` origin-bound; clients MAY remind before renewal. |
| `document` | `reference`, `issuer`, `legalBasis`, `deadline`, `blob` | Rendered like any other object and attributed to the author domain ("document from <domain>"), without official styling; `issuer` is the author's claim. Clients MAY present it as official only for author domains on a local allowlist or with a verifiable attestation, never because of a self-declared extension. Acknowledged by a signed `response` with `choice: ["acknowledge"]` (an implicit option of every `document`); that message is the evidence of acceptance ([09-organizations.md §9](09-organizations.md#9-proof-of-delivery-profile)). |

The schema for all types is in
[`schemas/content.schema.json`](../schemas/content.schema.json).
