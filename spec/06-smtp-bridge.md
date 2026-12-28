# OMXP SMTP Bridge

Status: **Draft 2.0** (unreleased). Profile name: `smtp-bridge`. Mandatory in OMXP/1.

OMXP replaces SMTP in steps. Until enough mail moves over OMXP, every OMXP
server is also an SMTP server, and the SMTP side is part of the standard, not
an add-on. This document defines that part: how both protocols map onto each
other, how a receiver labels the trust of every message, how a domain moves
from "SMTP and OMXP" to "OMXP only" in stages, which numbers tell it when, and
how the ecosystem eventually drops the mandatory bridge.

## 1. Scope and conformance

The **SMTP bridge profile** consists of:

| Part | Section |
|---|---|
| Provenance labelling of every received message | 2 |
| Outbound routing between OMXP and SMTP | 3 |
| OMXP → RFC 5322 conversion | 4 |
| Tunnelled OMXP over SMTP (sending and verifying) | 5 |
| RFC 5322 → OMXP conversion | 6 |
| Threading and legacy access | 7 |
| Migration stages and their enforcement | 8 |
| Per-domain adoption statistics | 9 |

Rules:

- An OMXP/1 implementation MUST implement the whole profile. Operating it is
  per domain: a domain at stage `smtp-off` (section 8) turns its SMTP side off,
  but the software still has to support every stage.
- An OMXP/1 implementation MAY run the bridge on a separate host or as a
  sidecar in front of an existing MTA. The bridge is then part of the
  receiving or sending domain, not an intermediary (section 2.2).
- Section 10 defines how a later major version makes the profile optional.

## 2. Provenance

### 2.1 Values

The final receiving server sets a **provenance** for every stored message and
recipient. It says how the message reached the receiver and what was
verified:

| `provenance` | Meaning | Rank |
|---|---|---|
| `omxp` | Delivered over OMXP ([01-core.md §4](01-core.md#4-delivery-api)); hop and message signatures verified. Also mail of local users submitted to and signed by this server. | 3 |
| `omxp-tunnelled` | Received over SMTP with a tunnel (section 5) whose message signature, binding signature, recipient binding and freshness verified. | 3 |
| `smtp-authenticated` | Received over SMTP without a valid tunnel; DMARC (RFC 9989) passed for the RFC 5322 `From` domain, or a valid aligned DKIM2 chain. | 2 |
| `smtp-unauthenticated` | Everything else received over SMTP. | 1 |

`omxp` and `omxp-tunnelled` are equally trustworthy for the content; they
differ only in transport. Provenance is a receiver annotation: it is never
part of the signed message bytes and never sent to other servers. The
receiving server labels for its own users; no other party relies on its
label, and no other party can make it higher. A receiver that labels a
message `omxp` or `omxp-tunnelled` MUST have done the verification listed in
the table.

**Log confirmation.** Provenance says what was verified with a domain's
keys, not how those keys were learnt. A receiver in transparency mode
`enforce` that holds, only as not log-confirmed
([12-transparency.md §5](12-transparency.md#5-accepting-a-policy)), the
policy of the author domain or of any domain whose keys verified the
message signature (a signing delegate,
[01-core.md §3.6](01-core.md#36-delegates-and-operators)) keeps the provenance and adds
the warning `not-log-confirmed`
([05-jmap.md §4](05-jmap.md#4-capability-urnomxpparamsjmapfirst-contact)).
The same holds for each wrapped original, with that original's author and
signers. The warning limits the effects of the message (section 2.3), so a
policy planted without proofs cannot make forged mail count as verified.
Missing log proofs never move a message to SMTP.

### 2.2 Assignment

- Provenance is assigned once, at the border of the receiving domain (its
  OMXP endpoint or the first SMTP host listed in its MX or operated by a
  declared `bridge`, section 8.4). Hosts inside the receiving domain pass it
  on over an authenticated internal channel.
- Every host of the receiving domain MUST remove incoming `OMXP-Provenance`
  header fields and `Authentication-Results` fields with an `omxp` method
  from SMTP mail before assigning provenance, and MUST NOT derive provenance
  from any header field written by someone else.
- When storing a message as RFC 5322 for IMAP, the server adds its own
  `OMXP-Provenance: <value>` field and an `Authentication-Results` field:

```
Authentication-Results: mx.example.net; omxp=pass
  header.from=example.com key=example.com#2026b transport=smtp-tunnel
```

  (`transport=omxp` for direct deliveries.)
- **Wrapped originals** ([01-core.md §5.5](01-core.md#55-forwarding-and-mailing-lists)):
  the wrapper gets the provenance of its own transport. The original gets
  `omxp` if `forwarded.kind` is `omxp` and its signature verified; for
  `forwarded.kind: smtp` it gets `omxp-tunnelled` if the original carries a
  tunnel that verifies for the recipient (rare after forwarding), else
  `smtp-authenticated` if `smtpAuth.result` is `pass`, else
  `smtp-unauthenticated`. A forwarder's `smtpAuth` is the forwarder's claim
  and cannot be checked; clients SHOULD show it together with the forwarder
  ("via ..."). The worst case is a dishonest forwarder that claims `pass`:
  the original then gets at most `smtp-authenticated`, attributed to that
  forwarder, never `omxp`. Receivers MAY label originals from forwarders they
  do not trust `smtp-unauthenticated` regardless of `smtpAuth`. Deeper
  originals of nested wrappers are labelled the same way, layer by layer;
  a layer that is not verified has no provenance
  ([01-core.md §5.5.1](01-core.md#551-verifying-wrapped-originals)).
- For JMAP the wrapper's provenance is `omxpProvenance` and the original's
  is `omxpVia.originalProvenance`
  ([05-jmap.md §7](05-jmap.md#7-capability-urnomxpparamsjmapprovenance)).
  Whatever the original's provenance, its content objects, `verification`
  and `supersedes` are quoted data only
  ([01-core.md §5.5](01-core.md#55-forwarding-and-mailing-lists)).
- **Declared inbound bridge** (section 8.4): the original inside the bridge's
  wrapper is labelled as in the previous rule, but shown as direct mail
  instead of "via"; the wrapper is transparent, so the original's provenance
  is the message's provenance and its relationship is computed on the
  original `From`
  ([04-first-contact.md §1.1](04-first-contact.md#11-relationship)).
- **Stage of the original's `From` domain.** For an original with
  `forwarded.kind: smtp` that did not verify as `omxp-tunnelled`, the
  receiving domain SHOULD look up the policy of its `From` domain and apply
  the last column of section 8.1 as for plain SMTP mail; for originals from
  its own declared inbound bridge it MUST. At stage ≥ `prefer` the original
  gets at most `smtp-authenticated`, the warning `smtp-from-omxp-domain` and
  never counts as a known author; at stage ≥ `enforce` it is rejected
  (`policy`) unless the forwarder exception of section 8.1 applies. The
  lookups count against the per-delivery budget of
  [01-core.md §2.5](01-core.md#25-fetch-rules).

### 2.3 Display and effects

Display is local to the recipient's own server and clients. It is
RECOMMENDED that clients show provenance below rank 3 visibly, in UI the
message content cannot imitate (outside the message body view). A client
that does not lets SMTP mail, and mail that draws its own "verified" badge
in HTML, look as trustworthy as signed mail to its own user.

| Provenance | RECOMMENDED client display |
|---|---|
| `omxp`, `omxp-tunnelled` | Normal. `omxp-tunnelled` MAY show a detail "crossed an SMTP hop". |
| `smtp-authenticated` | A neutral marker ("via SMTP"). While the receiving domain is at stage `testing` or `coexist`, clients MAY hide it for known authors ([04-first-contact.md §1.1](04-first-contact.md#11-relationship)); from `prefer` on they SHOULD show it. They SHOULD always show it when the author address wrote over OMXP before (a known OMXP correspondent suddenly arriving over SMTP is what a spoofer looks like), and when DMARC passed only through SPF (warning `spf-only`, "checked by SPF only"). |
| `smtp-unauthenticated` | A warning ("sender not verified") on every message, also in lists and notifications. |
| warning `not-log-confirmed` (any provenance) | A marker ("sender not confirmed by logs") in the same place as the provenance marker. The message otherwise keeps the display of its provenance; its effects are limited as in the table below. |

Effects on other features. The first column is a guarantee: a server or
client that treats any of these features as verified MUST have that
provenance without the warning `not-log-confirmed` (the signatures behind
it, checked with keys from log-confirmed policies, are what make it
verified). The other columns are the RECOMMENDED local handling:

| Feature | `omxp`, `omxp-tunnelled` | with warning `not-log-confirmed` | `smtp-authenticated` | `smtp-unauthenticated` |
|---|---|---|---|---|
| Content objects, actions, responses, `supersedes`, fixed chrome ([08-structured-content.md §2](08-structured-content.md#2-rendering-rules)) | yes (not in wrapped originals) | no; read-only summary only (section 6.1) | no; read-only summary only (section 6.1) | no |
| Verification autofill ([03-verification.md §5](03-verification.md#5-client-behaviour)) | yes, with origin binding (not in wrapped originals) | no | only with an aligned `Verification-Info` header | no |
| Counts as known author ([04-first-contact.md §1.1](04-first-contact.md#11-relationship)) | yes | yes, as its provenance | only with aligned DKIM or a valid DKIM2 chain; DMARC pass through SPF alone: no, request box with warning `spf-only` | no: always request box or Junk |
| `actor`, `org`, `class` shown as attested | yes | no (hints only) | no (derived values are hints) | no |

Why SPF alone is not enough: many older domains authorise large shared
senders in SPF, so any other customer of that service can send mail
that passes SPF and DMARC for them. Aligned DKIM binds the mail to a key
the domain controls, as the `Verification-Info` header already requires
([03-verification.md §6.1](03-verification.md#61-structured-header-for-smtp-senders)).
Old senders without DKIM (routers, printers, old self-hosted servers)
land in the request box, also when the address is a contact. A user who
needs them in the inbox MAY add a local filter rule; that is the user's
own decision and creates no relationship, and the `spf-only` marker
stays.

## 3. Outbound routing

For every recipient domain the sending server decides per delivery, using the
recipient domain's `stage` ([01-core.md §2.2](01-core.md#22-policy-document)):

```
recipient domain
  ├─ declared bridge for out (own policy), recipient has no OMXP ──► OMXP to bridge (8.4)
  ├─ cached policy, stage ≥ coexist, not expired ──► OMXP (no SMTP fallback)
  ├─ accepted policy (01 §3.4), stage none ──────► SMTP via MX, drop pin
  ├─ _omxp SVCB record + valid policy ───────────► OMXP
  │     ├─ no valid log proofs ──────────────────► OMXP, not log-confirmed (12 §5)
  │     └─ OMXP failed and stage testing ────────► SMTP with tunnel (5.3)
  ├─ _omxp SVCB record, policy fetch failed ─────► defer, retry later (01 §2.3)
  ├─ DNSSEC-signed zone, validation failed ──────► defer, retry later
  ├─ cached policy, stage testing, not expired ──► OMXP; on failure SMTP with tunnel (5.3)
  └─ no _omxp record, no cached policy ──────────► clean SMTP via MX, no tunnel (5.3)
```

- The decision is made per recipient domain, so one message to several
  domains may go out over both protocols.
- Negative results (no `_omxp` record) are cached for the DNS TTL, at most
  1 hour, so that newly enabled domains are picked up quickly.
- Policies learned from inbound OMXP deliveries go into the same cache
  ([01-core.md §2.3](01-core.md#23-downgrade-protection)).
- Retry, expiry and failure reporting are shared between both transports: an
  author sees one queue and one status per recipient.
- Every message is built and signed as OMXP at submission, whatever the
  transport ([01-core.md §3.3](01-core.md#33-message-signatures)). SMTP is only
  a way to carry it.
- The sender's own stage limits which of these branches it may use
  (section 8.1).

## 4. Converting OMXP to RFC 5322

Needed when a message leaves over SMTP, when a server stores mail as RFC 5322
internally, or when a user reads mail over IMAP. A sealed message
([13-e2ee.md](13-e2ee.md)) can be converted only by a party that decrypts
it: the recipient's own server in server mode. Bridges and gateways never
can, and mail leaving over SMTP is not end-to-end encrypted
([13-e2ee.md §10.4](13-e2ee.md#104-smtp-bridge-and-tunnels)).

| OMXP | RFC 5322 / MIME |
|---|---|
| `from`, `to`, `cc`, `replyTo` | `From`, `To`, `Cc`, `Reply-To`; EAI addresses need SMTPUTF8 (RFC 6531) or the message cannot leave over SMTP to that domain |
| `subject` | `Subject` (RFC 2047 encoded if needed) |
| `date` | `Date` (with `tzOffset` if present) |
| message ID `sha256:<hex>` | `Message-ID: <hex@omxp.invalid>` and `OMXP-Message-ID: sha256:<hex>` |
| `inReplyTo` | `In-Reply-To`, `References` |
| `thread` | `OMXP-Thread`; threading by `References` still works |
| `class` | `OMXP-Class`; `bulk` also `Precedence: bulk` |
| `auto` | `Auto-Submitted: auto-generated` / `auto-replied` (RFC 3834) |
| `actor` | `Sender:` with the last actor's address (if it has one), and `OMXP-Actor` with the chain as JSON |
| `from.org` | `Organization` (name only) |
| `body` alternatives | `multipart/alternative` (`lang` as `Content-Language`) |
| attachments, inline and body blobs | `multipart/mixed` / `multipart/related`, base64 parts, `Content-ID: <HEX@blob.omxp.invalid>`; `cid:sha256:HEX` in the legacy HTML becomes `cid:HEX@blob.omxp.invalid` |
| `list` | `List-Id`, `List-Unsubscribe` (RFC 2369), `List-Unsubscribe-Post` (RFC 8058), `List-Post`, `List-Archive` |
| `verification` | `Verification-Info` header ([03-verification.md §6.1](03-verification.md#61-structured-header-for-smtp-senders)) |
| `content` | Inside the tunnel (section 5). For legacy clients additionally: JSON-LD (schema.org) in a `<script type="application/ld+json">` of the HTML part for `order`, `shipment`, `reservation`, `invoice` |
| `content` `event` | `text/calendar; method=<METHOD>` part (iMIP, RFC 6047) |
| `content` `invoice` | The `document` blob as an attachment (XRechnung XML or ZUGFeRD PDF) |
| `supersedes` | `OMXP-Supersedes: <hex@omxp.invalid>` |
| `sensitivity` | `Sensitivity` (RFC 2156 values `Personal`, `Private`, `Company-Confidential`) where it maps; always `OMXP-Sensitivity` |
| `retention` | `OMXP-Retention` |
| `forwarded` | The wrapped original as `message/rfc822` (converted recursively) |
| signature, recipients | The tunnel (section 5) |

All `OMXP-*` header fields are informative. Receivers MUST NOT trust them;
only a verified tunnel carries OMXP data across SMTP.

There is deliberately no separate unsigned `application/omxp-content+json`
part: an unsigned copy of content objects would invite rendering without
verification. Content objects survive SMTP only inside the tunnel.

Header safety: converters MUST reject or remove CR, LF and NUL in every value
taken from OMXP strings (names, subject, list fields) and MUST encode
non-ASCII with RFC 2047. Converters SHOULD NOT add the client's IP address or
a `Received` header with it; a converter that does exposes its own users'
addresses to every recipient.

The converting server keeps the original OMXP message bytes and signature, so
the message can be re-delivered over OMXP unchanged and archived
([09-organizations.md §5](09-organizations.md#5-journaling)).

When converted mail leaves over SMTP, the sending domain DKIM-signs it with
its own domain (and DKIM2, draft-ietf-dkim-dkim2-spec, where available), so
legacy receivers see DMARC pass. A forwarder converting someone else's OMXP
message signs with its own domain.

## 5. Tunnelled OMXP

A **tunnel** carries the signed OMXP message and a signed recipient binding
inside an RFC 5322 message, so that an OMXP-capable receiver behind an SMTP
hop (a smarthost, a security gateway, a fallback after OMXP failure) can
verify the message as if it had arrived over OMXP.

### 5.1 MIME structure

```
multipart/mixed
├─ multipart/alternative            text/plain, text/html (legacy view)
├─ attachments and body blobs       base64, Content-ID: <HEX@blob.omxp.invalid>
└─ multipart/related; type="application/omxp-tunnel+json"
   ├─ application/omxp-tunnel+json   binding (section 5.2), at most 32 KiB
   └─ application/omxp-message+json  exact message bytes, base64, at most 1 MiB decoded
```

- The tunnel part is the last part of the top-level `multipart/mixed`. Its
  first part is the binding, which carries
  `Content-Disposition: inline; filename="omxp-signature.json"`; the
  `multipart/related` itself and the message part carry no
  `Content-Disposition`. Both inner parts use
  `Content-Transfer-Encoding: base64`. Receivers find the tunnel by the
  `multipart/related` `type` parameter, not by the file name.
- A sealed message ([13-e2ee.md §10.4](13-e2ee.md#104-smtp-bridge-and-tunnels))
  travels as `application/omxp-sealed+json` instead of
  `application/omxp-message+json`; its binding (with wraps) may be up to
  64 KiB, its blobs are the encrypted ones, and the legacy view only says
  that the message is end-to-end encrypted and needs an OMXP client.
- Blobs are not duplicated: every blob the message references (attachments,
  inline images, body alternatives with `blob`, wrapped originals) is carried
  exactly once as a MIME part whose decoded bytes are the blob and whose
  `Content-ID` is `<<hex>@blob.omxp.invalid>` (msg-id syntax, RFC 2045
  §7; the blob ID is `sha256:<hex>`).
- Senders SHOULD put body alternatives larger than 16 KiB into blobs when
  they build the message, so the tunnel adds little more than the short
  text bodies.
- A message has at most one tunnel.

### 5.2 Tunnel binding

The binding replaces the hop-signed envelope of an OMXP delivery
([01-core.md §3.7](01-core.md#37-replay-protection)):

```json
{
  "omxpTunnel": 1,
  "message": "sha256:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
  "signature": "s1=:BASE64:;kid=\"example.com#2026b\"",
  "from": "alice@example.com",
  "rcpt": ["dave@example.org"],
  "class": "personal",
  "created": "2026-12-12T09:00:00Z",
  "by": "example.com#2026b",
  "sig": "BASE64..."
}
```

| Field | Rules |
|---|---|
| `omxpTunnel` | REQUIRED. `1`. |
| `message` | REQUIRED. Message ID (SHA-256 of the message bytes). |
| `signature` | REQUIRED. The message's `OMXP-Signature` value ([01-core.md §4.3](01-core.md#43-upload-message)). |
| `from`, `class` | REQUIRED. As in the envelope; MUST equal the message. A binding for a sealed message carries `sealed` (with the wraps of this transaction's recipients) instead of `class` ([13-e2ee.md §10.4](13-e2ee.md#104-smtp-bridge-and-tunnels)). |
| `rcpt` | REQUIRED. 1 to 25 recipients of this SMTP transaction, all in one recipient domain. A sender with more recipients in one domain splits them over several SMTP transactions. Bcc recipients get their own transaction and binding. |
| `created` | REQUIRED. RFC 3339 UTC. |
| `by` | REQUIRED. A `hop` key of a domain allowed to deliver this message ([01-core.md §3.7](01-core.md#37-replay-protection) rule 1: author, its `operator` or the delegate that signed the message). |
| `sig`, `altSigs` | Signature by `by` in context `tunnel-binding` over the JCS-canonical (RFC 8785) binding without `sig` and `altSigs` ([01-core.md §3.1](01-core.md#31-keys-and-encodings)). |

The schema is [`schemas/tunnel.schema.json`](../schemas/tunnel.schema.json).

### 5.3 Sender rules

- Mail keeps OMXP provenance across an SMTP hop only if it carries a tunnel.
  A sender includes one **when the receiving side is known to speak OMXP**
  but the message leaves over SMTP: the recipient domain has a cached policy
  or `_omxp` record at stage ≥ `testing`, or the next hop is a host the
  sender's administrator configured as OMXP-capable (an own smarthost,
  security gateway or declared bridge). A sender that omits it gets `smtp-*`
  labels and, once its own stage is ≥ `enforce`, rejections at receivers
  that honour stages.
- Towards all other recipients it SHOULD NOT include a tunnel. Legacy
  receivers then get clean RFC 5322 mail (section 4), signed with DKIM as
  usual, and never see an `omxp-signature.json` attachment. Nobody depends on
  this rule: a tunnel sent to a legacy receiver is only an unused attachment,
  and its recipient binding stops reuse elsewhere (section 5.4). Mail that a
  legacy recipient later forwards to an OMXP receiver is covered by the
  forwarder exception (section 8.1).
- The binding is created and signed by the author domain (or its operator or
  delegate). Receivers enforce this by checking `by` (section 5.4 step 2), so
  a third-party bridge (section 8.4) cannot create one.
- If the tunnel would push the message over the recipient's SMTP `SIZE`, a
  sender at stage ≥ `enforce` that drops the tunnel gets its mail rejected
  by OMXP receivers that honour stages; it SHOULD fail the delivery and tell
  the author instead. Below `enforce` it MAY send without a tunnel.

### 5.4 Receiver verification

An OMXP-capable receiver that gets SMTP mail with a tunnel part:

1. **Limits first.** It stops decoding at 32 KiB for the binding and 1 MiB for
   the message, and parses both with the I-JSON profile
   ([01-core.md §5.1](01-core.md#51-encoding)). More than one tunnel part
   invalidates the tunnel.
2. **Signatures.** SHA-256 of the message bytes equals `message`; the message
   signature verifies with the rules of [01-core.md §3.3](01-core.md#33-message-signatures);
   the `by` domain is allowed to deliver this message; `sig` verifies with a
   current `hop` key of `by`. Because SMTP queues hold mail for up to 5 days,
   a `message` or `hop` key that was retired after `created`
   (`validUntil` ≥ `created`) is accepted here; step 5 bounds how old
   `created` can be.
3. **Alignment.** `from` equals the message `from.address` and the RFC 5322
   `From` address; `class` equals the message `class`.
4. **Recipient binding.** Every SMTP `RCPT TO` of the transaction, before the
   receiver's own alias or forwarding expansion, is in `rcpt`. A recipient not
   in `rcpt` gets no `omxp-tunnelled` label.
5. **Freshness.** `created` and the message `date` are at most 7 days in the
   past and at most 24 hours in the future.
6. **Blobs.** Every blob the message references is present as a part with the
   matching `Content-ID` (`<<hex>@blob.omxp.invalid>` for blob
   `sha256:<hex>`), and its decoded bytes hash to that ID.
7. **Replay and duplicates.** A message ID already stored for a recipient is
   accepted without storing it again ([01-core.md §3.7](01-core.md#37-replay-protection)
   rule 4). Receivers SHOULD keep binding `sig` values for 7 days and treat a
   repeated binding for a recipient as a duplicate.

If all checks pass, the recipient gets provenance `omxp-tunnelled` and the
receiver stores and shows **the tunnelled OMXP message**, not the MIME legacy
view, so an SMTP hop cannot change what a verified message shows. If any check
fails, the tunnel is ignored, the message is labelled by its SMTP
authentication (section 2.1) and gets the warning `tunnel-invalid`; section
8.1 decides whether it is rejected.

## 6. Converting RFC 5322 to OMXP

Needed when SMTP mail is stored for an OMXP client, forwarded to an OMXP
destination, or when a client submits RFC 5322 (SMTP submission, IMAP APPEND,
JMAP `Email/import`).

- **Input hygiene.** Before building an OMXP message, the converter MUST reject
  SMTP `DATA` containing bare CR or bare LF (SMTP smuggling) and MUST reject
  header fields with NUL or invalid encodings that cannot be represented as
  display strings ([01-core.md §5.6](01-core.md#56-addresses-and-display-strings)).
- **Submission by the author:** the server builds a fresh OMXP message from the
  parsed MIME tree, signs it with the author domain key and delivers it. Base64
  parts become blobs. Unknown headers are dropped, except those mapped in
  section 4. The class is derived: `Auto-Submitted` → `auto`, `List-Id` →
  `bulk` with `list`, everything else `personal` unless the submitting
  account is configured as a system sender. The `actor` chain comes from the
  authenticated user and grant ([09-organizations.md §3](09-organizations.md#3-delegation-and-agents)),
  never from a submitted `Sender` header. Submitted `OMXP-*` header fields and
  tunnel parts are dropped.
- **Forwarding of SMTP mail:** the forwarder cannot sign as the original author.
  It sends a new message from its own domain with `forwarded.kind: "smtp"`,
  the original RFC 5322 bytes as the `forwarded.original` blob (type
  `message/rfc822`, including any tunnel part), and `forwarded.smtpAuth`:

```json
"smtpAuth": { "method": "dmarc", "result": "pass", "domain": "example.org", "at": "2026-11-01T17:00:03Z" }
```

`method` is `dmarc`, `dkim2` (a valid DKIM2 chain, the best evidence) or
`dkim`; `result` is `pass`, `fail` or `none`; `domain` is the authenticated
domain. Provenance of such originals follows section 2.2.

### 6.1 Structured content from SMTP

A receiving server MAY derive a **read-only summary** from
`smtp-authenticated` mail, for display only:

- `Verification-Info` ([03-verification.md §6](03-verification.md#6-smtp-interop)),
- `text/calendar` iMIP parts → `event`, and schema.org JSON-LD → `order`,
  `shipment`, `reservation`, `invoice`,

but only if an aligned DKIM signature covers the part, and the organizer or
merchant matches the authenticated domain. Summaries carry
`renderable: false` in `omxpContent` ([05-jmap.md §5](05-jmap.md#5-capability-urnomxpparamsjmapcontent)),
have no actions, no fixed chrome and no automatic side effects, and are never
re-signed as OMXP content. Calendar clients MAY still process iMIP as they do
today. Nothing is derived from `smtp-unauthenticated` mail.

## 7. Threading and legacy access

- A message delivered over OMXP and its RFC 5322 form SHOULD map to the same
  thread in clients. Servers use `OMXP-Thread` only from a verified tunnel or
  from their own conversion, else the usual `References` algorithm.
- A reply from an SMTP-only client to an OMXP message carries
  `In-Reply-To: <hex@omxp.invalid>`; the server maps it back to the message ID
  and copies `thread` when converting.
- **IMAP.** The request box ([04-first-contact.md §1.2](04-first-contact.md#12-request-box))
  is exposed as a normal folder named "Requests". Moving a message from it to
  any other folder except Junk and Trash means "accept"; moving it to Junk
  means "block". Collapsed messages over a cap stay in that folder.
  Provenance is visible to IMAP clients through `OMXP-Provenance`
  (section 2.2).

## 8. Migration stages

### 8.1 Stages

Each domain publishes its **stage** in its policy document (`stage`,
[01-core.md §2.2](01-core.md#22-policy-document)). The stage is the only knob:
it covers pinning (formerly `mode`) and SMTP spoofing protection (formerly
`smtpSend`). Stages are ordered; "stage ≥ X" means X or a later row.

| Stage | Senders towards this domain | This domain's own SMTP sending | This domain's SMTP inbound | OMXP receivers getting SMTP mail with `From` in this domain |
|---|---|---|---|---|
| `none` | SMTP; drop any pin ([01-core.md §2.4](01-core.md#24-unpinning-and-shutdown)) | as before OMXP | accepted, labelled | DMARC as usual |
| `testing` | OMXP; MAY fall back to SMTP after an OMXP failure | allowed; tunnel per 5.3 | accepted, labelled | DMARC as usual; tunnel honoured |
| `coexist` | OMXP, pinned, no fallback | SHOULD use OMXP towards every OMXP domain; SMTP otherwise | accepted, labelled | DMARC as usual; tunnel honoured |
| `prefer` | as `coexist` | OMXP towards every domain at stage ≥ `testing` (all sources: own hosts, delegates, devices); SMTP only to other domains or after a `testing` fallback; tunnel per 5.3 | accepted, labelled, marker always shown (2.3) | plain SMTP: at most `smtp-authenticated`, warning `smtp-from-omxp-domain`, never known author |
| `enforce` | as `coexist` | towards OMXP-capable receivers only with tunnel; clean mail to legacy receivers (5.3) | accepted, labelled | plain or failed-tunnel SMTP: rejected (`550 5.7.1`), regardless of SPF, DKIM, DMARC, except the forwarder exception below; tunnelled: accepted |
| `smtp-off` | OMXP only; SMTP senders see section 8.3 | none from own hosts; legacy recipients only through a declared `bridge` (8.4) | none (or a declared bridge) | as `enforce`, without the forwarder exception |

The third column describes what a domain does before publishing a stage
(section 8.2). Nobody can check it from outside; a domain that publishes
`prefer` or `enforce` without behaving accordingly only gets its own SMTP
mail flagged or rejected at receivers that honour stages.

The last column is what a receiver does **to protect its own users**. A
domain's stage protects the domain's name only at receivers that choose to
honour it; a sender cannot force any receiver to, and legacy receivers never
do. Downgrade resistance does not depend on goodwill: at a receiver that
implements OMXP, a pinned stage cannot be lowered before the pin expires
except by a policy signed with a key the receiver already holds (signed
policies and the continuity rule,
[01-core.md §3.4](01-core.md#34-policy-signatures-and-key-lifecycle)), and
nothing an attacker strips can raise a label.

- An OMXP-capable receiver SHOULD look up the policy of the RFC 5322 `From`
  domain of every SMTP message (cached like any policy, negative results as in
  section 3; at most one lookup per message and the per-client budget of
  [01-core.md §2.5](01-core.md#25-fetch-rules), since every SMTP client can
  name any `From` domain). A receiver that offers its users protection against spoofing
  of OMXP domains MUST apply the stage of a valid cached policy as in the
  last column, and MUST NOT label plain SMTP mail claiming a domain at stage
  ≥ `prefer` higher than `smtp-authenticated`.
- Before rejecting because of a cached stage ≥ `enforce`, it SHOULD refresh a
  cached policy older than 24 hours (rate limited per domain), so rollbacks
  take effect quickly. If the refresh fails, the cached policy applies.
- Rejection happens at the end of `DATA` with `550 5.7.1` and a text naming
  the stage. This is stronger than DMARC `p=reject` because it does not
  depend on alignment or on intermediaries.
- **Forwarder exception (stage `enforce` only).** Clean mail the domain sent to
  a legacy recipient may reach an OMXP receiver through that recipient's SMTP
  forwarding (an alias, a mailing list, a mailbox redirect). The receiver MAY
  accept such plain SMTP mail instead of rejecting it if all of these hold:
  1. a valid DKIM2 chain (draft-ietf-dkim-dkim2-spec) or a valid ARC chain
     (RFC 8617) shows that the first hop authenticated the message for the
     `From` domain (DMARC or DKIM2 pass);
  2. the last sealer is a forwarder the receiver trusts: on the receiver's own
     list of known forwarders, or the recipient's own configured forwarding
     source;
  3. the domain is at `enforce`, not `smtp-off`.
  Accepted mail gets provenance `smtp-authenticated` with the forwarder shown
  ("via ..."), the warning `forwarded-smtp`, is never treated as a known
  author and carries no structured content. At `smtp-off` the exception ends:
  the domain sends no SMTP mail any more, so there is nothing legitimate to
  forward. Forwarders that want to keep working there speak OMXP and wrap
  (01-core.md §5.5).

### 8.2 Transitions and rollback

- **Up.** A domain first changes its behaviour, then publishes the higher
  stage: it publishes `prefer` only after all its sending sources use OMXP
  towards OMXP domains, and `enforce` only after every SMTP message it sends
  to OMXP-capable receivers carries a tunnel (5.3). It SHOULD move one stage at a time and stay at least 14
  days at `testing` and 30 days at every later stage. Section 9.4 gives the
  signals.
- **Down (rollback).** Always allowed, to any lower stage, at once. A domain
  first restores the lower stage's behaviour (MX, SMTP listeners, outbound
  SMTP), then publishes. Peers keep the old stage until they refresh
  (`maxAge`, and the refresh rule in 8.1). Domains SHOULD publish
  `maxAge: 86400` for the first 30 days after reaching `enforce` or
  `smtp-off`.
- **`none`** is reached from any stage through the shutdown procedure of
  [01-core.md §2.4](01-core.md#24-unpinning-and-shutdown); from stage ≥
  `enforce` the domain restores SMTP sending first.
- An organisation with many domains MAY set one stage for all of them
  ([09-organizations.md §4](09-organizations.md#4-admin-policy)), but stages
  are always published and enforced per domain.

### 8.3 SMTP off

A domain at `smtp-off` no longer runs SMTP itself. Steps:

1. Publish `stage: "smtp-off"`. OMXP peers are already pinned and see no
   change; they keep rejecting plain SMTP claiming the domain.
2. Change the MX records to one of:
   - a declared `bridge` (section 8.4), to stay reachable for legacy senders;
   - a **notice host**: an SMTP server that accepts connections and answers
     every `RCPT TO` with `550 5.7.1 <domain> accepts OMXP only, see <https URL>`.
     It SHOULD NOT accept `DATA` and never generates mail. The legacy sender's
     own server returns the notice to its user; there is no backscatter.
     RECOMMENDED for at least 12 months after the switch;
   - a null MX (RFC 7505). Legacy senders then fail at once with a generic
     error.
3. Publish SPF `v=spf1 -all` (or only the bridge) and DMARC `p=reject`, so
   legacy receivers also reject SMTP mail claiming the domain.
4. Stop the SMTP listeners after the old MX TTL plus the 5-day SMTP retry
   window, so mail already queued at legacy senders still arrives.

Mail to `postmaster@` and `abuse@` of the domain stays reachable over OMXP.

### 8.4 Bridge operators

A domain that switched SMTP off, or wants to stop running it, can still reach
SMTP-only correspondents through a **bridge operator** declared in its
policy:

```json
"bridge": { "domain": "bridge.example.net", "directions": ["in", "out"] }
```

| Field | Rules |
|---|---|
| `domain` | REQUIRED. The bridge operator's OMXP domain. |
| `directions` | REQUIRED. `in` (the bridge receives SMTP for this domain) and/or `out` (the bridge sends SMTP for this domain). |

- **Out.** The domain delivers over OMXP to the bridge's endpoint, with
  recipients in other domains (an exception to [01-core.md §4.2](01-core.md#42-create-delivery)),
  and adds signed bindings (at most 25 recipients each) for every recipient
  domain in the envelope field `tunnels`. The bridge checks that the author
  domain's policy names it with `out`, converts per section 4, includes the
  matching binding unchanged as the tunnel only when the recipient side is
  known to speak OMXP (5.3), and DKIM-signs with a selector the domain
  delegated to it. At commit it returns receipts with `status: relayed`
  signed by its own `receipt` key: the bridge's statement that it took the
  message for SMTP, not the recipient's. When the SMTP outcome is known
  (success, permanent failure, or giving up after 5 days) it sends a
  `delivered` or `rejected` update to the author domain's endpoint
  ([01-core.md §4.6](01-core.md#46-receipts)).
- **In.** The domain's MX points to the bridge. The bridge does the SMTP
  checks (SPF, DKIM, DMARC, DKIM2) and delivers each message over OMXP as a
  wrapper from its own domain with `forwarded.kind: "smtp"`, the original
  bytes and `smtpAuth`; the wrapper's class is the one derived in section 6.
  The receiving domain trusts that `smtpAuth` only because it declared the
  bridge, verifies any tunnel in the original itself, and labels the original
  per section 2.2.

Trust implications:

- A bridge never holds the domain's OMXP keys. It cannot produce mail that a
  receiver labels `omxp` or `omxp-tunnelled`; OMXP-capable receivers keep
  rejecting its plain SMTP claiming the domain (stage ≥ `enforce`).
- Through the delegated DKIM selector it can send SMTP mail as the domain to
  legacy receivers, as any email service provider can today. Domains SHOULD
  scope the selector to the bridge and list the bridge in `processors` with
  role `bridge` ([09-organizations.md §10](09-organizations.md#10-multi-tenancy-and-processing-transparency)).
- For `in`, the bridge sees legacy mail in clear and decides its
  `smtpAuth`; a dishonest bridge can inject mail labelled
  `smtp-authenticated`, never higher.
- A bridge is not a `delegate` or `operator`: it signs nothing for the
  domain, so a compromised bridge does not compromise OMXP mail.

## 9. Adoption signals

### 9.1 Per-domain statistics

Statistics are local and serve only the domain's own administrator; this
section is implementation guidance. Without them an administrator moves
stages blind, and the cost (rejected or lost mail) falls on that domain.
A server SHOULD keep, per domain it serves, daily counts for at least 90 days
and show the administrator 30-day and 90-day totals and shares of:

- **inbound** messages by provenance,
- **outbound** messages by transport: `omxp`, `smtp-tunnelled`, `smtp-plain`,
- **correspondent domains**: distinct peer domains with at least one
  legitimate message in either direction, split into "reached over OMXP" and
  "needed SMTP" (at least one message only over SMTP).

It SHOULD also keep:

- the top 100 peer domains still on SMTP, with message counts per direction
  ("SMTP holdouts"), so administrators can contact them or put them on an
  exception list,
- the count of plain SMTP mail received with `From` in its own domains,
- an **exception list**: SMTP-only correspondents the administrator accepts to
  reach through a bridge or to lose at `smtp-off`.

"Legitimate" excludes mail that was rejected or classified as spam, malware or
phishing. These statistics are local; peer domain names never leave the
server.

### 9.2 Peer reports

Aggregate reports ([01-core.md §7](01-core.md#7-reporting)) carry these
result types, so a domain learns how others see its mail:
`smtp-plain-from-domain`, `smtp-tunnelled-from-domain`, `tunnel-failure`,
`stage-rejected`. A receiver SHOULD send them for every domain at stage ≥
`prefer` whose `From` it saw over SMTP. Counts only.

### 9.3 Public adoption document

A domain MAY publish monthly aggregate figures (extension `adoption`) at
`GET <endpoint>/adoption`, so anyone can measure ecosystem adoption without a
central collector:

```json
{
  "omxpAdoption": 1, "domain": "example.com", "period": "2026-11", "stage": "prefer", "volume": "10k-100k",
  "inbound": { "omxp": 61, "omxp-tunnelled": 2, "smtp-authenticated": 30, "smtp-unauthenticated": 7 },
  "outbound": { "omxp": 64, "smtp-tunnelled": 30, "smtp-plain": 6 },
  "correspondents": { "omxp": 38, "smtp": 62 }
}
```

- Values are whole percentages of legitimate messages (or correspondent
  domains) in the period; `volume` is a bucket (`1k-10k`, `10k-100k`, `100k-1m`,
  `>1m`).
- The document is the publishing domain's own statement about itself and
  cannot be verified by readers. To protect its own correspondents, a domain
  SHOULD NOT publish a period with fewer than 1000 legitimate messages, and
  never peer names, addresses or exact counts; small periods can reveal
  individual correspondents. The schema rejects exact counts.
- An operator MAY publish one document for all tenant domains with its own
  `domain`.

The schema is [`schemas/adoption.schema.json`](../schemas/adoption.schema.json).

### 9.4 Stage thresholds

RECOMMENDED signals for moving up, measured from 9.1 and 9.2 over the window
given:

| Move to | Signal | Threshold |
|---|---|---|
| `coexist` | OMXP failures (`signature-failure`, `policy-fetch-failure`, `key-change`) towards and from the domain, 14 days | none unresolved; at least one successful OMXP delivery in each direction |
| `prefer` | Share of outbound mail to domains at stage ≥ `testing` sent over OMXP, all sources, 30 days | ≥ 99 % |
| `enforce` | Share of legitimate mail with `From` in the domain, seen by its own servers and in peer reports, that was `omxp` or `omxp-tunnelled`, 30 days | ≥ 99.5 %, and every remaining plain-SMTP source identified |
| `smtp-off` | Share of correspondent domains that needed SMTP, 90 days | < 2 % of correspondents and < 1 % of messages, each remaining one reachable through a declared bridge or on the exception list |

These are defaults for administrators, not protocol checks; peers never
second-guess a published stage.

## 10. Ecosystem sunset

SMTP support is removed from the standard by major version, never by a flag
day, and never forced on a domain:

| Version | SMTP bridge profile |
|---|---|
| OMXP/1 | Mandatory to implement (section 1). |
| OMXP/2 | OPTIONAL. Implementations without it serve only domains at `smtp-off` and reach legacy users only through bridge operators (8.4). OMXP/2 servers interoperate with OMXP/1 servers over OMXP. |
| Later | The profile moves out of the core into a separate legacy-bridge document for bridge operators. |

OMXP/2 is started only when these **sunset signals** hold for two consecutive
quarters, measured from public adoption documents (9.3, self-reported and
unverifiable, so S3 relies on independent scans only) and independent scans:

| Signal | Threshold (provisional) |
|---|---|
| S1: share of legitimate inbound volume with provenance `omxp`, across publishing domains | ≥ 95 % |
| S2: publishing domains at stage ≥ `enforce` | ≥ 90 % |
| S3: domains of a public top-10 000 list of mail domains without an `_omxp` policy at stage ≥ `prefer` (scan) | ≤ 5 % |

Until then, every new draft keeps the bridge mandatory. A conforming OMXP/1
implementation stays conforming after OMXP/2 exists.
