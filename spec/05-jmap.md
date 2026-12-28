# OMXP JMAP Extensions

Status: **Draft 2.0** (unreleased).

OMXP is server-to-server. Clients keep using JMAP (RFC 8620, RFC 8621) and do
not need to know which transport delivered or will deliver a message. This
document defines the JMAP additions that expose OMXP features to clients.

All OMXP properties are computed by the user's own server for its own users:
`omxpProvenance`, `verification.autofill`, `omxpContent[].renderable`,
`omxpWarnings` and the like are that server's verdicts, informational to the
client and never sent to other servers. How a client uses them is its own
business; the client rules below are recommendations
([01-core.md §1](01-core.md#1-introduction)).

Capability URIs are provisional and will move to a stable namespace before
publication.

## 1. Capability `urn:omxp:params:jmap:limits`

### 1.1 `Recipient/limits`

Arguments:

| Name | Type | Notes |
|---|---|---|
| `accountId` | `Id` | |
| `identityId` | `Id` | The identity (sender address) used for the draft. |
| `addresses` | `String[]` | Recipient addresses, max 100. |

Response:

```json
["Recipient/limits", {
  "accountId": "a1",
  "list": [
    { "address": "bob@example.net",   "transport": "omxp", "relationship": "known",   "maxMessageSize": 52428800, "maxBlobSize": 26214400, "logConfirmed": true },
    { "address": "carol@example.net", "transport": "omxp", "relationship": "unknown", "maxMessageSize": 1048576,  "maxBlobSize": 1048576, "logConfirmed": true },
    { "address": "dave@example.org",  "transport": "smtp", "maxMessageSize": 36700160, "source": "smtp-size" }
  ],
  "notFound": []
}, "0"]
```

- `transport` is a hint (`omxp`, `smtp` or `local`).
- Values come from the server's cache or a fresh preflight
  ([02-limits.md](02-limits.md)). The call SHOULD return within 2 seconds; on
  timeout the entry contains only what is known.
- Clients SHOULD call it when recipients change and warn as soon as an
  attachment exceeds a limit, offering alternatives such as a share link.
- `logConfirmed` (`Boolean`, only for `transport: omxp`): `false` when the
  server holds the recipient domain's policy only as not log-confirmed
  ([12-transparency.md §5](12-transparency.md#5-accepting-a-policy)).
  Clients SHOULD then show "recipient not confirmed by logs". Delivery still
  goes over OMXP.
- `relationship` is what the receiver chose to reveal
  ([02-limits.md §4](02-limits.md#4-privacy-rules)); `unknown` does not mean
  the recipient does not know the author.

## 2. Capability `urn:omxp:params:jmap:receipts`

### 2.1 `EmailSubmission/deliveryStatus`

`EmailSubmission` already has `deliveryStatus` (RFC 8621 §7). For OMXP
deliveries the server fills it from signed receipts:

| OMXP receipt | `delivered` | `displayed` |
|---|---|---|
| `delivered` | `yes` | `unknown` |
| `rejected` | `no` | `unknown` |
| `relayed` (bridge operator, SMTP outcome pending) | `queued` | `unknown` |
| later `displayed` update (requested and agreed) | `yes` | `yes` |
| later `declined` update, or no answer in time | `yes` | `unknown` |

The additional property `omxpReceipts` holds the raw signed receipts, so a
client can show or export proof of delivery. With the proof-of-delivery
profile ([09-organizations.md §9](09-organizations.md#9-proof-of-delivery-profile))
they include `evidence`, `tst` and `ial`. A client requests evidence for a
submission with the `EmailSubmission` property `omxpEvidence: true`.

### 2.2 Asking for a read receipt

A client asks for read receipts with the `EmailSubmission` property
`omxpReadReceipt: true` on creation (default `false`, immutable). The
server then sets `readReceipt: "requested"` in the message it signs
([01-core.md §4.6.1](01-core.md#461-read-receipts)) and adds the user's
own `on` statement for the user's current round in the thread
([01-core.md §4.6.2](01-core.md#462-mutual-read-receipts-in-a-thread))
if that round is not ended; otherwise the request carries no `on` of the
user and starts a new round. Asking is consent to mutual read receipts, so
only the principal in person may set `omxpReadReceipt: true`; any other
token (a person with a grant, `send: as` included, an agent or a service)
gets the SetError `forbidden`. Clients SHOULD show before sending: "If you
ask, you also send read receipts in this thread to everyone who agrees."

Each entry of `deliveryStatus` gets the server-set property
`omxpReadReceipt` (`String|null`): `null` without an open request,
`requested` while waiting, `displayed` after an accepted `displayed`, and
`declined` after an accepted `declined` or once the request counts as
declined (`D` + 10 days). Servers SHOULD already report `declined` from
`D` + 5 days on, the end of the answer window, and still accept a valid
answer that arrives later by retry; an accepted `displayed` then replaces
it. A missing answer then looks the same as `declined`. Clients SHOULD
show `declined` neutrally ("no read receipt") and never guess a reason.

### 2.3 Answering a read receipt

- Read-only `Email` property `omxpReadReceipt` (`Object|null`): `null`
  without an open request for this user, otherwise `{ "state", "until" }`.
  `state` is `open` (the user can agree, until `until`, the end of the
  decision window), `agreed` or `closed` (the window ended, a setting
  declines, or the message is in the `requests` or `blocked` mailbox). The
  server never says when `declined` will be sent.
- `Email/agreeReadReceipt` with `accountId` and `emailIds`: the user
  agrees; the server sends `displayed` at once and, unless the agreement
  is one-way, the user's `on` statement for the request's round
  ([01-core.md §4.6.2](01-core.md#462-mutual-read-receipts-in-a-thread)).
  It is one-way if that round is ended, if the request's author is not a
  participant of that round, or if the user's current round in the thread
  is another one that is not ended and in which someone else agreed. A
  current round in which only the user agreed does not block: the server
  leaves it with the user's `off` and joins the request's round.
  Response: `agreed` (`Id[]`) and `notAgreed` (`Id[SetError]`, type
  `requestClosed` for anything not `open`). An agreement is final.
- There is no method to decline: not agreeing is declining. A client MAY
  offer "No"; it only hides the question on that client, nothing is sent,
  and the user can still agree while `state` is `open`.
- Only the principal in person, the owner of the mailbox, may call
  `Email/agreeReadReceipt`, `Email/endMutualReadReceipts` and
  `ReadReceiptSettings/set`. Every other token gets the method-level error
  `forbidden`: persons with a grant, `send: as` included
  ([09-organizations.md §3](09-organizations.md#3-delegation-and-agents)),
  agents and services. Fetching an `Email` with any token is not
  displaying it ([01-core.md §4.6.1](01-core.md#461-read-receipts) rule 5).
  For a shared mailbox, `state` is always `closed`.
- Clients SHOULD show, before the user agrees: "If you agree, you and the
  others who agree in this thread see when each of you read messages.
  Everyone in the thread sees that you agreed, and so that you opened
  this message."
  and "The answer is sent by your server." For `closed` they show no
  button, at most "expired".
- `ReadReceiptSettings` (one object with id `singleton`, like
  `VacationResponse`, RFC 8621 §8), with `/get` and `/set`:

| Property | Type | Notes |
|---|---|---|
| `mode` | `String` | `ask` (default) or `decline` (all requests). |
| `decline` | `String[]` | Addresses or domains whose requests are always declined. |
| `agree` | `String[]` | Addresses or domains answered `displayed` on first display, inside the decision window. Empty by default. Applies to requests delivered after the change, answers only the one request and never issues `on`: it neither starts nor joins a round of mutual read receipts. |
| `serverDeclines` | `Boolean` | Read-only. The administrator declines all requests; `mode`, `decline` and `agree` have no effect. |

### 2.4 Mutual read receipts

For threads with mutual read receipts
([01-core.md §4.6.2](01-core.md#462-mutual-read-receipts-in-a-thread)):

- Read-only `Email` property `omxpMutualReadReceipts` (`Object|null`):
  `null` if no participant of the email's thread has agreed, otherwise
  `{ "state", "members" }`. `state` is `offered` (others agreed in a
  round the user can still join by agreeing to an open request, the user
  did not), `active` (the user and at least one other participant agreed
  in the user's current round) or `ended` (the user's current round
  ended and no new round was joined). `members` (`String[]`) lists the
  addresses in the consent set of that round, the user included; it is
  shown to every participant on purpose.
- Read-only `Email` property `omxpReadBy` (`Object[]|null`): for members,
  the accepted `displayed` answers for this email, each `{ "address",
  "at" }`; for the user's own emails this includes the answers to their
  request. `null` unless the user is in the consent set or asked for a
  read receipt. Addresses that did not agree never appear, and nothing
  says why an address is missing.
- `Email/endMutualReadReceipts` with `accountId` and `emailIds` (any email
  of the thread): ends the user's current round in each thread at once,
  for all participants. Response: `ended` (`Id[]`) and `notEnded`
  (`Id[SetError]`, type `notMember` if the user is not in the consent
  set). Ending is final for the round; a new request in the thread starts
  a new round, in which only new agreement counts.
- Clients SHOULD show the members in the thread view ("Read receipts with
  Alice and Bob"), a "read by" list per email for members, and the end
  button. They SHOULD NOT show members who answered nothing for a while
  to anyone but the user.

## 3. Capability `urn:omxp:params:jmap:verification`

### 3.1 `Email/verification` property

A server-computed, read-only property on `Email`:

```json
"verification": {
  "kind": "otp",
  "origin": "login.shop.example",
  "code": "482913",
  "purpose": "login",
  "expiresAt": "2026-11-01T17:05:00Z",
  "source": "omxp",
  "autofill": true
}
```

- `source`: `omxp`, `header` (SMTP `Verification-Info`) or `heuristic`.
- `autofill`: `true` only for `source: omxp` with a verified origin binding
  ([03-verification.md §3](03-verification.md#3-origin-binding)), or
  `source: header` with aligned DKIM and a verified origin binding against
  the DKIM `d=` domain
  ([03-verification.md §6.1](03-verification.md#61-structured-header-for-smtp-senders));
  always `false` for `heuristic`. Clients SHOULD NOT autofill
  automatically when it is `false`
  ([03-verification.md §5](03-verification.md#5-client-behaviour)).

### 3.2 `VerificationCode/query`

Shortcut for a "codes" view: returns `Email` ids that have `verification`, not
expired, newest first. Standard `/query` arguments; filter `expired: Boolean`.

`VerificationCode/used` with `emailId`: the client reports that it
autofilled the message's verified `otp` code on its exact `origin`
([03-verification.md §5](03-verification.md#5-client-behaviour)). The
server checks that `autofill` is `true` and `kind` is `otp`, and records
the author domain as an **account** of the user, a domain-level
relationship for automatic classes only
([04-first-contact.md §1.1](04-first-contact.md#11-relationship)). It
records nothing while the message carries the warning `confusable`.
Copying a code or opening a link does not count.

### 3.3 Push

When a verification message arrives in the inbox, the server SHOULD send a
Web Push (RFC 8030, encrypted per RFC 8291) containing the `verification`
object, so the client can show the code without a sync round trip. A
verification message that goes to the request box causes no push
([03-verification.md §4](03-verification.md#4-receiver-behaviour),
[04-first-contact.md §1.2](04-first-contact.md#12-request-box)).

## 4. Capability `urn:omxp:params:jmap:first-contact`

- New mailbox role `requests` for the request box. Over IMAP it is a normal
  folder ([06-smtp-bridge.md §7](06-smtp-bridge.md#7-threading-and-legacy-access)).
- `Contact/acceptRequest` with `emailIds`: marks the authors as known and moves
  the messages to the inbox.
- `Contact/blockSender` with `address` or `domain` and `mode`
  (`reject` or `discard`). `discard` stores the author's messages in the
  mailbox with role `blocked`.
- New mailbox role `blocked`: silently blocked messages, hidden from normal
  views but openable by the recipient, expiring like `requests`
  ([09-organizations.md §9.1](09-organizations.md#91-evidence-and-silent-blocks)).
- `Contact/confirmSubscription` with `emailId`: makes the message's author
  domain and `list.id` known ([04-first-contact.md §1.1](04-first-contact.md#11-relationship)).
  It is the only way to confirm a subscription, and the only way to
  lift an earlier unsubscribe of that list or a "no more bulk mail from
  this domain"; it moves the list's messages from `unsolicited` to the
  inbox. Servers MUST NOT call it on their own or on behalf of anything
  but an explicit user action.
- `Contact/unsubscribe` with `emailId` and `scope`: `list` (the message's
  author domain and `list.id`, [04-first-contact.md §2.2](04-first-contact.md#22-unsubscribe-request)),
  `domain-bulk` (every `bulk` message of the author domain), `sender`
  (mute of author address and class for messages without `list`),
  `sender-all` (mute of every class of the author address except
  `personal` and `verification`) or `sender-domain` (mute of author domain
  and class)
  ([04-first-contact.md §2.5](04-first-contact.md#25-unsubscribe-button)).
  The server decides whether a request goes to the author (only to known
  authors) and answers `notified: Boolean`. Not allowed for class
  `personal` or `verification` (`invalidArguments`).
- `Contact/unmute` with `address` or `domain`, and optional `class`:
  lifts a `sender`, `sender-all` or `sender-domain` mute.
- Read-only `Email` property `omxpSubscription` (`String|null`):
  `confirmed`, `unconfirmed` (`bulk` without a confirmed subscription),
  `unsubscribed` or `muted`; null for `personal` and `verification`.
  Clients use it to show "Unsubscribe" or "Subscribe".
- New mailbox roles `unsolicited` (unconfirmed `bulk`, collapsed, no push,
  no preview, [04-first-contact.md §1.2](04-first-contact.md#12-request-box))
  and `muted` (messages sorted out by a mute or a silent unsubscribe, and
  collected `mandatory` lists, no push,
  [04-first-contact.md §2.5](04-first-contact.md#25-unsubscribe-button)).
- `Mailbox` property `omxpRequestPush: Boolean` (default `false`): push for
  new request-box entries of this mailbox
  ([04-first-contact.md §1.2](04-first-contact.md#12-request-box)).
- Read-only `Email` property `collapsed: Boolean`: the message exceeded a
  per-recipient cap and is grouped and silent
  ([04-first-contact.md §1.4](04-first-contact.md#14-per-recipient-caps)).
- Read-only `Email` property `omxpWarnings: String[]` with display warnings
  computed by the server: `address-shown`, `reply-to-domain`, `confusable`,
  `first-from-domain`, `iban-changed` (also for IBANs detected in text,
  PDF or XML, [04-first-contact.md §1.5](04-first-contact.md#15-display-rules)),
  `reply-to-changed` (`replyTo` differs from earlier messages of the
  author address in the thread), `seller-domain-changed` (an invoice
  names a seller or VAT ID known from another author domain,
  [08-structured-content.md §5.2](08-structured-content.md#52-invoice)),
  `possible-new-owner` (the author domain's keys do not chain to the
  remembered ones,
  [01-core.md §3.4](01-core.md#34-policy-signatures-and-key-lifecycle)),
  `spf-only` (SMTP mail that passed DMARC only through SPF,
  [06-smtp-bridge.md §2.3](06-smtp-bridge.md#23-display-and-effects)),
  `type-mismatch`, `tunnel-invalid`,
  `smtp-from-omxp-domain`, `forwarded-smtp` ([06-smtp-bridge.md](06-smtp-bridge.md)),
  `retired-key` (signed with a retired key, date not attested,
  [01-core.md §3.4](01-core.md#34-policy-signatures-and-key-lifecycle);
  not set when an evidence bundle grades `dated`,
  [09-organizations.md §11](09-organizations.md#11-evidence-bundles)),
  `not-log-confirmed` (the policy of the author domain or of a domain whose
  keys verified the signature, such as a signing delegate, has no valid
  log proofs; the message gets no verified effects,
  [12-transparency.md §5](12-transparency.md#5-accepting-a-policy),
  [06-smtp-bridge.md §2.3](06-smtp-bridge.md#23-display-and-effects)).
  Draft 2.0 adds `planted-key`, `new-epoch`, `key-change-unconfirmed` and
  `owner-monitor-alert` (section 8).
- When the user moves a message to the `junk` mailbox, the server MAY send a
  complaint ([04-first-contact.md §2.4](04-first-contact.md#24-complaints)),
  but only to an author the user knew.

## 5. Capability `urn:omxp:params:jmap:content`

Server-set `Email` properties, filled for OMXP messages and for SMTP mail where
the server derived a read-only summary ([06-smtp-bridge.md §6.1](06-smtp-bridge.md#61-structured-content-from-smtp)):

| Property | Type | Content |
|---|---|---|
| `omxpClass` | `String` | Message class ([01-core.md §5.7](01-core.md#57-message-classes-and-automatic-messages)). |
| `omxpAuto` | `String\|null` | `generated`, `replied` or null. |
| `omxpList` | `Object\|null` | The `list` field. |
| `omxpActor` | `Object[]\|null` | The `actor` chain ([01-core.md §5.8](01-core.md#58-actors-and-delegation)). |
| `omxpOrg` | `Object\|null` | `from.org` ([09-organizations.md §2](09-organizations.md#2-organisation-identity)). |
| `omxpContent` | `Object[]` | Content objects after the server's checks; each has an added `renderable: Boolean` that is `false` while the author is unknown or the object failed validation ([08-structured-content.md §2](08-structured-content.md#2-rendering-rules)). URLs that failed origin binding carry `foreign: true` and must be shown with their host. Objects of wrapped originals are always `renderable: false` (quoted data). |
| `omxpSupersededBy` | `Id\|null` | Newer `Email` that supersedes this one. |
| `omxpInvoiceApproval` | `String\|null` | For messages with an `invoice` object: `first` (first invoice of this issuer, or `seller-domain-changed`; not yet approved by a person) or `approved`; null otherwise ([08-structured-content.md §5.2](08-structured-content.md#52-invoice), [09-organizations.md §4](09-organizations.md#4-admin-policy)). Exports and agents SHOULD NOT process invoices with `first`. |
| `omxpVia` | `Object\|null` | For wrapped messages: wrapper author, `forwarded.kind`, `chain` length and `originalProvenance`, the provenance of the wrapped original, and `layers`: one object per wrapped original, outermost first, with `id`, `from` (`String\|null`), `provenance` (`String\|null`) and `reason` (`String\|null`, set when `provenance` is null) ([01-core.md §5.5.1](01-core.md#551-verifying-wrapped-originals)). |

`Contact/approveInvoiceIssuer` with `emailId`: a person approves the
issuer of the message's invoice (author domain and `seller.vatId`); its
invoices then get `omxpInvoiceApproval: approved`. Not allowed for
agents and tokens with `urn:omxp:scope:content-only`.

Responses: `omxpClass` and `omxpContent` are immutable. When creating a draft
with `Email/set`, a client MAY set `omxpContent` to a list containing one
`response` object or one `event` with `method: reply`, and `omxpClass`. The
server validates them, builds the OMXP message and signs it on submission.
Any other value, any other property of this table, and any of them in an
update is rejected with `invalidProperties` (RFC 8620 §5.3). Clients SHOULD NOT send responses
through any other channel; the author side accepts only signed reply messages
as responses ([08-structured-content.md §3](08-structured-content.md#3-actions-and-responses)).

For messages whose `omxpProvenance` is below `omxp-tunnelled` (section 7),
`omxpContent` holds only summaries with `renderable: false`, and `omxpActor`,
`omxpOrg` and `omxpClass` are hints derived from headers, not attested.

## 6. Capability `urn:omxp:params:jmap:organizations`

| Addition | Notes |
|---|---|
| `Email/assignee` (`Id\|null`), `Email/workState` (`open`, `waiting`, `done`) | Shared mailbox assignment ([09-organizations.md §1](09-organizations.md#1-shared-mailboxes)). Writable by members. |
| `Email/legalHold` (`Boolean`) | Admin only; blocks destroy and expiry ([09-organizations.md §7](09-organizations.md#7-retention-and-legal-hold)). |
| `Email/omxpRetention`, `Email/omxpSensitivity` | Read-only, from the message. |
| `EmailSubmission/omxpGrantId` | Grant used for this submission. The server derives `actor` from the authenticated user and grant; clients cannot set `actor` directly. |
| Access token scopes `urn:omxp:scope:content-only` and `urn:omxp:scope:drafts` | For agents: read only metadata and content objects, or create drafts only ([09-organizations.md §3](09-organizations.md#3-delegation-and-agents)). Tokens for agents SHOULD be bound to a grant, so the server can derive `actor`. No read scope includes `verification`: unless the grant names the `origin` explicitly, the server redacts `Email/verification` to `{ kind, origin, purpose, redacted: true }`, withholds the body of `class: verification` messages, and excludes `VerificationCode/query`. |

## 7. Capability `urn:omxp:params:jmap:provenance`

Servers that implement the SMTP bridge profile
([06-smtp-bridge.md](06-smtp-bridge.md)) MUST advertise this capability.

| Addition | Notes |
|---|---|
| `Email/omxpProvenance` (`String`) | Read-only. `omxp`, `omxp-tunnelled`, `smtp-authenticated` or `smtp-unauthenticated` ([06-smtp-bridge.md §2](06-smtp-bridge.md#2-provenance)) of the delivered message. For wrapped messages that is the wrapper; the original's is in `omxpVia.originalProvenance`. Exception: for a declared inbound bridge the wrapper is transparent and this is the original's provenance. |
| `Email/omxpSmtpAuth` (`Object\|null`) | Read-only. For `smtp-*`: `{ method, result, domain }` as in `smtpAuth`. |
| Filter `omxpProvenance` (`String[]`) on `Email/query` | So clients can build views such as "only verified". |

Clients SHOULD show values below `omxp-tunnelled` as recommended in
[06-smtp-bridge.md §2.3](06-smtp-bridge.md#23-display-and-effects), outside
the message body view and also in message lists and notifications. A client
that hides them lets SMTP mail look as trustworthy as signed mail to its
user.

## 8. Capability `urn:omxp:params:jmap:e2ee`

End-to-end encryption ([13-e2ee.md](13-e2ee.md)). In server mode the
server decrypts and clients use JMAP as before; these additions only show
what was encrypted. In device mode the client does the cryptography and
the server stores ciphertext.

| Addition | Notes |
|---|---|
| `Email/omxpE2ee` (`Object\|null`) | Read-only. `null` for unencrypted mail. Otherwise `{ kind, readableBy, strict, verified }`: `kind` is `hpke` or `mls`; `readableBy` lists the parties that can read the message (addresses and the domains whose servers hold keys, [13-e2ee.md §11](13-e2ee.md#11-display)); `strict` is true only under the conditions of [13-e2ee.md §4.6](13-e2ee.md#46-continuity-and-honest-modes); `verified` is the decrypting party's result of [13-e2ee.md §5.6](13-e2ee.md#56-receiving-rules) rules 5 and 6 (in device mode set by the client). |
| `Email/omxpSealed` (`Id`) | Device mode: blob ID of the stored outer object with its `OMXP-Signature` and the signed envelope as received: the exact request body with the wraps and the hop signature with every covered component ([13-e2ee.md §5.3](13-e2ee.md#53-wraps-in-the-envelope)). The client decrypts it and checks both signatures itself (§5.6 rule 6). |
| `Email/omxpArchiveCopy` (`Id\|null`) | Device mode: blob ID of the archive copy the client uploaded ([13-e2ee.md §9.3](13-e2ee.md#93-archive-key)). |
| `UserKeys/get` | The user's current record and the records of correspondents the server fetched (each with `vrfKid` and VRF proof, for the client's own checks and pins). Given `vrfKid` and `epoch`, the VRF proof of the user's own label under that key and epoch, for owner monitoring ([13-e2ee.md §4.4](13-e2ee.md#44-transparency-for-user-keys)); the server MUST answer for every `vrf` key it logged and for the current epoch and the next three. |
| `UserKeys/set` | Device mode: the client submits a record signed by the account key; the server checks it, adds `signatures`, logs it and publishes it. Also switches between modes ([13-e2ee.md §8](13-e2ee.md#8-transitions)), after the fresh authentication and waiting period of [13-e2ee.md §4.2](13-e2ee.md#42-modes) (SHOULD). The server MUST NOT accept a lower mode without `accountSig` by the current account key. |
| `MlsGroup/get`, `MlsGroup/set` | Device mode: the group IDs the user's devices are members of, so the server rejects MLS messages for other groups at the door ([13-e2ee.md §5.6](13-e2ee.md#56-receiving-rules) rule 3). |
| `KeyPackage/upload`, `KeyBackup/get`, `KeyBackup/set` | KeyPackage pool of the address's MLS client, which the devices emulate together ([13-e2ee.md §6.2](13-e2ee.md#62-cipher-suite-and-credentials)); a new device hands its KeyPackage for the `devices` group to an existing device during pairing ([13-e2ee.md §9.2](13-e2ee.md#92-key-backup)), not through the server; the key backup ([13-e2ee.md §9.2](13-e2ee.md#92-key-backup)). `KeyBackup/set` MUST refuse a `version` not higher than the stored one. |
| `EmailSubmission/omxpSeal` | Device mode: the client sends the outer object, the inner ID, `from` and its wraps or MLS data; the server checks `from` (01 §3.3), returns the `sealed` and `sealed-inner` signatures and delivers. It never receives the plaintext. |
| `Email/omxpReadRequest` (`Object\|null`) | Device mode: set by the client only when its user agreed to a read receipt or a mutual read-consent statement, so the server sends `displayed` or the statement ([13-e2ee.md §10.2](13-e2ee.md#102-receipts-and-read-receipts)). A request the user declines or ignores is never reported; the server sends the pre-drawn `declined`. |

New `omxpWarnings` values (section 4): `planted-key` (verified only with
keys of a key set that a pin override exposed as planted,
[12-transparency.md §5.1](12-transparency.md#51-overriding-a-planted-pin)),
`new-epoch` (the author address has a new owner since the last message:
"This address now belongs to someone else", or the hedged notice of
[13-e2ee.md §4.6](13-e2ee.md#46-continuity-and-honest-modes) where a live
key pin exists, until the user confirmed it,
[01-core.md §5.6.1](01-core.md#561-address-epochs)), `key-change-unconfirmed`
and `owner-monitor-alert`
([13-e2ee.md §4.4, §4.6](13-e2ee.md#46-continuity-and-honest-modes)).
