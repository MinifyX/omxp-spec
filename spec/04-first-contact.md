# OMXP First Contact, Unsubscribe and Complaints

Status: **Draft 2.0** (unreleased). Extension names: `first-contact`, `unsubscribe`,
`complaints`.

## 1. First contact

### 1.1 Relationship

For each recipient the receiver decides whether the author is **known**.
For every class except `bulk` the author is known if:

- the author address is in the recipient's contacts or allowlist, or
- the recipient has sent mail to the author address before, or
- the recipient accepted an earlier first-contact request from the author, or
- the author domain is an **account** of the recipient and the class is
  `transactional`, `notification` or `verification` (not `personal`):
  the recipient's client autofilled a verified `otp` code of that domain
  on its exact `origin`
  ([03-verification.md §5](03-verification.md#5-client-behaviour)), so
  the user evidently has an account there, or
- the author domain is allowlisted by the recipient or by the receiving
  domain's administrator.

For class `bulk` only these count, per (author domain, `list.id`):

- the recipient confirmed the subscription in the client
  (`Contact/confirmSubscription`,
  [05-jmap.md §4](05-jmap.md#4-capability-urnomxpparamsjmapfirst-contact)),
  or
- the author domain is allowlisted by the recipient or by the receiving
  domain's administrator.

An account is a weaker relationship than the others. A lookalike domain
can run its own sign-in page and have its own code autofilled there, so
an account never covers `personal` mail, never gives fixed chrome
([08-structured-content.md §5.7](08-structured-content.md#57-security-alert-fixed-chrome))
and never gives keys (below). Opening a sign-in link does not create
one, and the receiver does not record one while the client warns that
the domain is confusable with that of a known author (section 1.5).

A known author address does not make its `bulk` mail known: a user who
accepted an order confirmation from `shop@` has not subscribed to its
newsletter, and every `list.id` needs its own confirmation. Nothing the
server merely observes confirms a subscription: not a confirmation link
that was opened (link scanners open them), not a pre-ticked box on a web
form, not a message from the author. A web double opt-in therefore needs
the click in the client too. `transactional` and `notification` messages
that carry a `list` follow the rules for their class.

A relationship through a list ends with an unsubscribe from it
(sections 2.2 and 2.5): the subscription, and with it the key directory's
answer for the list address
([13-e2ee.md §4.5](13-e2ee.md#45-key-directory)), is gone until the
recipient subscribes again in the client.

Everyone else is **unknown**. A message with provenance
`smtp-unauthenticated`, a message with provenance `smtp-authenticated`
that passed DMARC only through SPF (no aligned DKIM or DKIM2), or plain
SMTP claiming a domain at stage ≥ `prefer`, is always treated as from an
unknown author
([06-smtp-bridge.md §2.3](06-smtp-bridge.md#23-display-and-effects)), because
its `From` is not authenticated. The relationship belongs to the recipient's
canonical mailbox: aliases, masked addresses and subaddresses (`+tag`) of the
same mailbox share it
([01-core.md §5.6](01-core.md#56-addresses-and-display-strings)). For a wrapped
message ([01-core.md §5.5](01-core.md#55-forwarding-and-mailing-lists)) the
relationship is computed for the wrapper's author and `list.id`, except for
a declared inbound bridge
([06-smtp-bridge.md §8.4](06-smtp-bridge.md#84-bridge-operators)): its
wrapper is transparent, so the relationship is computed for the original
`From`, under the provenance rules of
[06-smtp-bridge.md §2.3](06-smtp-bridge.md#23-display-and-effects)
(`smtp-unauthenticated` is always unknown).

The relationship belongs to the address **and** its epoch
([01-core.md §5.6.1](01-core.md#561-address-epochs)): a recycled address
starts unknown. Contacts and allowlist entries, mail sent and requests
accepted for an earlier epoch never count for a later one, also not after
the user confirmed the new owner. The confirmation and the contact
question are separate, and the confirmation alone creates no
relationship. Clients that keep a contact entry for the address ask the
user once whether it now means the new owner: answering yes is a
deliberate acceptance of the new owner as a contact for the new epoch
(known, so the directory gives keys); answering no, or not answering,
leaves the new owner unknown. A domain whose keys no longer chain to
the ones the receiver remembers is handled the same way for all its
addresses: the user confirms the domain once, and that confirmation
restores no earlier relationship, account, subscription or allowlist
entry either
([01-core.md §3.4](01-core.md#34-policy-signatures-and-key-lifecycle),
key memory). The relationship also gates end-to-end encryption: the key
directory gives keys only to known authors, and only for relationships
with the address or the confirmed list address, never for domain-level
ones (accounts, domain allowlists), and sealed mail from unknown authors
is rejected, so first contact always reaches the recipient's server and
its filters ([13-e2ee.md §7](13-e2ee.md#7-first-contact)).

What a receiver may reveal about the relationship is limited by
[02-limits.md §4](02-limits.md#4-privacy-rules). Verification messages are
handled separately ([03-verification.md §4](03-verification.md#4-receiver-behaviour)).

### 1.2 Request box

Messages from unknown authors:

- are subject to the `unknownSender` limits
  ([02-limits.md §2](02-limits.md#2-domain-limits)) and, for new senders,
  to the warm-up of [01-core.md §6.1.1](01-core.md#611-new-senders),
- are delivered into a **request box** instead of the inbox. Before
  acceptance, clients SHOULD show the sender address, subject and a text
  preview only: no blobs (images, attachments), no remote content, and no
  rendering or side effects of content objects (no calendar entries, no
  wallet passes, [08-structured-content.md §2](08-structured-content.md#2-rendering-rules)).
  Links, phone numbers and IBANs in the subject and preview are not
  clickable or copyable as actions ("parcel stuck, pay 1.99 at …" works
  without any acceptance otherwise),
- do not cause push notifications. The client shows a badge or a daily
  summary instead. A user MAY turn push back on per mailbox (for example
  for `jobs@`). The verification fast lane
  ([03-verification.md §4](03-verification.md#4-receiver-behaviour)) is
  the only exception.

This is local behaviour that protects the recipient; the author cannot
tell which box was used.

**Unsolicited bulk.** A `bulk` message whose (author domain, `list.id`)
the recipient has not confirmed (section 1.1) does not go to the request
box but to a separate area "unsolicited bulk" (mailbox role
`unsolicited`,
[05-jmap.md §4](05-jmap.md#4-capability-urnomxpparamsjmapfirst-contact)):
collapsed, no push, no preview, not counted against the request-box cap
of section 1.4. Its actions are "Subscribe" (confirms the list,
section 1.1) and "Block". This applies to known author addresses too:
knowing `shop@` does not admit its newsletter. Bought address lists
therefore reach nobody's request box, and a proof of work would not
change that. The receiver needs no token from the author, because it
knows its own users' subscriptions.

Only small, inert verification messages with a valid origin binding MAY skip
the request box ([03-verification.md §4](03-verification.md#4-receiver-behaviour));
any other `class: verification` message from an unknown author is handled as
above.

The recipient can:

| Action | Effect |
|---|---|
| Accept | Author becomes known, message moves to the inbox. For `bulk` this is "Subscribe": it confirms (author domain, `list.id`) only. |
| Ignore | Message stays in the request box and is deleted after 30 days, unless a legal hold or retention rule applies ([09-organizations.md §7](09-organizations.md#7-retention-and-legal-hold)). |
| Block | Author address (or domain) is blocked, future deliveries get `rejected` with `reason: "blocked"` – or, if the user prefers not to reveal the block, are kept in a hidden mailbox after the same receipt an unblocked delivery would get, evidence included ([09-organizations.md §9.1](09-organizations.md#91-evidence-and-silent-blocks)). |

The receipt has no field for this: it says `delivered` in both cases.
Receivers SHOULD NOT reveal the difference in other ways (timing, later
status updates); a receiver that does tells senders about its own users'
contacts. A read-receipt request from an author in the request box or
under a silent block gets `declined` at the time drawn at delivery, like
every other request without consent
([01-core.md §4.6.1](01-core.md#461-read-receipts)).

An organisation MAY configure a mailbox to accept unknown authors directly for
selected content, for example an `invoice@` mailbox that accepts messages with
an `invoice` object ([09-organizations.md §4](09-organizations.md#4-admin-policy)).
Such direct acceptance delivers the message but does not make its author
known.

### 1.3 Proof of work (optional)

When a receiver sees a burst from an unknown author domain, it MAY answer a
recipient in `POST /deliveries` with `status: "challenge"`:

```json
"carol@example.net": {
  "status": "challenge",
  "pow": { "alg": "sha256", "bits": 20, "seed": "AAECAwQFBgcICQoLDA0ODw", "expires": "2026-11-01T17:10:00Z" }
}
```

- `seed` is at least 16 random bytes, base64url without padding. `bits` is
  an integer from 1 to 24. `nonce` is 1 to 64 characters from
  `[A-Za-z0-9_-]`.
- The sender finds a `nonce` such that

  ```
  SHA-256(seed || 0x00 || from || 0x00 || rcpt || 0x00 || nonce)
  ```

  has at least `bits` leading zero bits, where `seed` is the decoded bytes,
  `from` and `rcpt` are the envelope `from` and the challenged recipient in
  UTF-8, and `nonce` is its ASCII bytes. A retry of `POST /deliveries` with
  the same Idempotency-Key returns the same delivery and the same challenge;
  a new delivery gets a new seed and needs new work.
- The sender answers on the **same delivery** with a hop-signed
  `POST /deliveries/{id}/pow` and the body
  `{ "carol@example.net": "<nonce>" }`. The receiver answers `200` with the
  new `recipients` entries for those addresses (`ok`, `rejected`, or a new
  `challenge`).
- A seed is single-use and bound to the delivery, the delivering domain and
  the recipient; it expires at `expires`. The receiver MUST NOT accept a
  reused, expired or foreign seed; it answers with a new `challenge`.
- A sender MUST NOT attempt a challenge with `bits` greater than 24 or an
  `alg` other than `sha256`, and treats that recipient as `deferred`. It
  MUST cap the number of challenges it solves per delivery and recipient
  (RECOMMENDED: 3) and treats the recipient as `deferred` beyond that.

Difficulty SHOULD stay low enough to cost well under a second for a single
message, so that it only matters at bulk volume. Receivers SHOULD NOT
challenge known authors (their own users would miss mail from contacts whose
servers give up) and SHOULD prefer challenges and the request box over
rejecting new domains.

Proof of work only slows down occasional senders. At 24 bits a graphics
card solves a challenge in milliseconds, so a bulk sender with hardware
pays almost nothing. Receivers SHOULD NOT rely on it against bulk volume;
the warm-up and counting pots of
[01-core.md §6.1.1](01-core.md#611-new-senders) and the subscription rule
for `bulk` (section 1.1) do that. The challenge is not made harder, and
no memory-hard variant is defined: either would hurt honest small
servers more than spammers.

### 1.4 Per-recipient caps

Distributed floods (many throwaway domains, or subscription bombing that signs
a victim up at thousands of services to bury a fraud alert) stay under every
per-author limit. Receivers SHOULD therefore also count per recipient across
all authors:

| Counter | RECOMMENDED cap |
|---|---|
| New request-box entries | 50 per recipient per day |
| Fast-lane verification messages | 30 per recipient per hour |
| Messages from authors first seen in the last 24 hours | 100 per recipient per day |

Beyond a cap the receiver still accepts (receipt `delivered`), but delivers
**collapsed and silent**: no push notification, grouped into one summary entry
in the client, and kept out of the inbox. Mail from known authors is never
affected, so real alerts from the user's bank or contacts still stand out.
Caps are local and not published.

When the request-box cap is reached, the receiver collapses the **worst**
entries first, not the newest, so that a flood cannot bury a real first
contact (an application, a letter from an authority). Worst means, in
this order: provenance `smtp-unauthenticated`, the warning
`not-log-confirmed`, a new sender in the sense of
[01-core.md §6.1.1](01-core.md#611-new-senders), and everything else.
These worse entries SHOULD count against a separate, smaller quota of
their own. A reply to a message the user really sent to the author
domain (`inReplyTo`) raises an entry's priority. A known contact in `to`
or `cc` does not: anyone can copy a guessed or leaked colleague's
address there. Unsolicited
`bulk` (section 1.2) never counts against the request-box cap.

### 1.5 Display rules

Display is local to the recipient's client and no peer can observe it. These
are recommendations; a client that ignores them leaves its own user exposed
to display-name and lookalike phishing, which the signature alone does not
stop (it proves the lookalike domain). Clients SHOULD:

- show the address next to the display name for unknown authors, and
  whenever a display name contains `@` or a domain-like string,
- warn when `replyTo` points to a different registrable domain than the
  author domain, for known authors too: a hijacked supplier account
  (business e-mail compromise) writes from the real address and asks for
  replies elsewhere,
- warn when `replyTo` changes within a thread compared with earlier
  messages of the same author address,
- apply UTS #39 mixed-script and confusable checks to the domain and the
  local-part of unknown authors, and warn when an address or domain is
  confusable with that of any known author, not only of a contact. A
  list of brand names MAY be added; it is local and replaceable, never
  part of the protocol,
- MAY detect IBANs in text, PDF and XML attachments by pattern and warn
  when one differs from the IBANs seen before from the same author domain
  (warning `iban-changed`); detection in PDFs can give false alarms. Payee
  accounts published in a domain's policy are left to a later draft,
- mark the first message from a domain ("first mail from
  example.org"),
- show the class and any `actor`
  ([01-core.md §5.8](01-core.md#58-actors-and-delegation)) of a message.

Receivers MAY strip display names that contain an address or a protected brand
string; since the message is signed, this is done as an annotation, never by
changing bytes.

## 2. Unsubscribe

### 2.1 List field

Messages of class `bulk` MUST carry a `list` field; `transactional` and
`notification` messages MAY carry one to offer unsubscribe:

```json
"list": {
  "id": "news.shop.example",
  "name": "Shop newsletter",
  "kind": "newsletter",
  "unsubscribe": true
}
```

| Field | Rules |
|---|---|
| `id` | REQUIRED. Identifies the subscription within the author domain. |
| `name` | Display name of the list. |
| `kind` | `marketing`, `newsletter`, `product-update`, `discussion` (community and mailing lists) or `mandatory` (service notices users cannot leave). REQUIRED for class `bulk`. |
| `unsubscribe` | `true` if the author accepts unsubscribe requests (section 2.2). |
| `post` | Address for posting to the list, so clients can offer "Reply to list" next to "Reply to author". |
| `archive` | `https` URL of the list archive, origin-bound like action URLs ([08-structured-content.md §2](08-structured-content.md#2-rendering-rules)). |
| `subjectPrefix`, `footer` | Plain-text list decorations on a wrapper ([01-core.md §5.5](01-core.md#55-forwarding-and-mailing-lists)). Clients render them separately from the original. |

Messages with `list` and without `unsubscribe: true` are allowed only with
`kind: mandatory`; receivers MAY treat them with suspicion. Service
notices to account holders (changed terms, price changes) SHOULD be sent
as `notification`, with or without a `list` of `kind: mandatory`: they
then reach users who know the author address or have an account at the
domain (section 1.1), like any other mail of the service. The
combination `bulk` with `kind: mandatory` stays allowed, but like all
`bulk` it reaches the inbox only with a confirmed subscription and
otherwise lands in unsolicited bulk (section 1.2). Neither can be used
as advertising nobody can leave: the user can still mute the list or the
sender with the unsubscribe button (section 2.5). A muted `mandatory`
list is not rejected but delivered silently and collected (no push, one
grouped entry), so nothing real is lost.

An `hpke`-sealed message with class `bulk` or with a `list` field is
invalid ([13-e2ee.md §5.6](13-e2ee.md#56-receiving-rules) rule 5): the
receiver could not enforce subscriptions on it. Encrypted lists use MLS
groups ([13-e2ee.md §6.7](13-e2ee.md#67-encrypted-lists)).

### 2.2 Unsubscribe request

The **recipient's server** (never the client, so the user's IP is not exposed)
sends:

```http
POST <author endpoint>/unsubscribe
```

```json
{ "list": "news.shop.example", "rcpt": "bob@example.net", "at": "2026-11-01T17:20:00Z" }
```

signed with the hop key of the recipient's domain. The recipient's server
finds the author's endpoint through the author domain's policy document.
For a message without `list` (section 2.5) the body carries `class`
instead of `list` (`{ "class": "notification", "rcpt": …, "at": … }`);
`class` MUST NOT be `personal` or `verification`, and the author domain
SHOULD stop sending that class to that address, except mail the
recipient's own actions cause (section 2.5).

The author domain MUST answer `403` to an unsubscribe whose `rcpt` domain is
neither the delivering (hop-signing) domain nor a domain whose policy names
the delivering domain as `operator`. Without this check any OMXP domain could
unsubscribe other domains' users from the author's lists.

- **Only to known authors.** The recipient's server sends the request
  only if the recipient knew the author by any rule of section 1.1, for
  any class, when the user unsubscribed. To an
  author the recipient never knew, such as a sender of unsolicited
  bulk or a request-box entry, it sends nothing and only blocks locally:
  a signed request would tell a list trader that a person reads this
  address, which raises the value of a bought list. For the same reason
  it enforces such an unsubscribe silently: further messages go to the
  `muted` mailbox (section 2.5) with a normal receipt instead of being
  rejected with `reason: "unsubscribed"`.
- The author domain answers `202` and SHOULD stop sending messages of that
  `list.id` to that address within 48 hours.
- The unsubscribe does not depend on the author complying. The recipient's
  server records it when it sends the request and enforces it itself: after
  48 hours it rejects further messages of that `list.id` (signed by the
  author domain or its delegates) to that recipient with
  `reason: "unsubscribed"`, and SHOULD lower the author domain's reputation
  for every such attempt. The receiver can do this because `list.id` and the
  author domain are signed.
- **Lasting.** An unsubscribe holds until the user subscribes to the same
  (author domain, `list.id`) again in the client
  (`Contact/confirmSubscription`). Opening a link, filling in a web form
  or any message from the author never lifts it.
- **Whole domain.** After an unsubscribe the client SHOULD offer "no more
  bulk mail from this domain". The recipient's server then rejects every
  `bulk` message of that author domain to that recipient with
  `reason: "unsubscribed"`, whatever its `list.id` (for authors the
  recipient never knew it sorts them out silently instead, as above).
  Lists of `kind: mandatory` are exempt: they are collected silently in
  `muted` (section 2.5), never rejected.
- **Encrypted mail.** In device mode the server cannot see `class` or
  `list` of a sealed message; this is why `hpke`-sealed `bulk` and `list`
  mail is invalid (section 2.1) and why an unsubscribe ends the key
  directory's answer for the list address (section 1.1). The client
  still checks, after decrypting, the user's unsubscribe list and mute
  rules (section 2.5) and sorts the message as the server would have
  ([13-e2ee.md §5.6](13-e2ee.md#56-receiving-rules) rule 9).

Because both sides are authenticated and the author checks that the
recipient's own domain (or its operator) asks, an unsubscribe cannot be
forged by a third party, and compliance can be measured automatically. The worst case is
an author that ignores the request and changes `list.id`; the new list then
starts unconfirmed and lands in unsolicited bulk
([§1.2](#12-request-box)), not in the inbox, because a known author
address never covers `bulk` ([§1.1](#11-relationship)); complaints
(section 2.4) count against the author domain, and "no more bulk mail
from this domain" ends it.

### 2.3 Delegated lists

When a delegate (for example a newsletter provider) sends for the author
domain, the unsubscribe still goes to the author domain's endpoint. The author
domain forwards it to its provider. This keeps the request with the party the
user knows.

### 2.4 Complaints

A complaint replaces ARF feedback loops. When a user marks a message as spam,
the recipient's server MAY send:

```http
POST <author endpoint>/complaints
```

```json
{
  "complaints": [
    { "message": "sha256:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
      "class": "bulk", "list": "news.shop.example", "rcpt": "bob@example.net", "at": "2026-11-01T18:00:00Z" }
  ]
}
```

signed with the hop key of the recipient's domain.

- `rcpt` MUST NOT be included for class `personal`; for every other class
  it MAY be included, with or without `list`, so that honest authors can
  stop mailing that recipient. Without `rcpt` the complaint carries the
  message ID only. The message ID proves which content was reported; the
  author domain can look up internally which account sent it.
- **Only to known authors.** As for unsubscribes (section 2.2), the
  recipient's server sends a complaint only to an author the recipient
  knew when the user complained. Spam from unknown authors is blocked and
  counted locally, never reported to its sender.
- The author domain MUST reject (`403`) a request containing an entry whose
  `rcpt` domain is neither the delivering domain nor a domain that names it
  as `operator`, as for unsubscribes. It SHOULD count a complaint only for a
  message ID it delivered to the complaining domain (it holds the receipts),
  so a domain cannot complain about mail it never got.
- A complaint with `rcpt` also counts as an unsubscribe: with `list` as
  in section 2.2, without `list` as a mute of (author address, class) as
  in section 2.5. The recipient's server enforces it, and the author
  domain SHOULD treat it as one. A complaint against a `verification`
  message is neither: verification mail cannot be unsubscribed or muted
  (section 2.5), and subscription bombing is handled by the caps of
  section 1.4. A complaint against a `transactional`
  message without a content object and without `inReplyTo` counts as
  suspected misclassification
  ([01-core.md §5.7](01-core.md#57-message-classes-and-automatic-messages)).
- Receivers SHOULD send complaints only for an explicit user action, MAY batch
  them (at most 1 000 entries per request; larger requests are rejected), and
  SHOULD NOT send complaints for `personal` messages from known authors.
  Complaints are signed claims by the complaining domain; the author domain
  decides how much weight they get, per complaining domain.
- The author domain answers `202`. Complaint rates per (author domain, class,
  `list.id`) are what large receivers compare against their bulk-sender
  thresholds.

### 2.5 Unsubscribe button

Not every unwanted mail carries a `list`: advertising sent as
`transactional` or `notification` has nothing to unsubscribe from, and
blocking the sender would also drop the user's real order and password
mails. Unsubscribing is therefore a function of the recipient's own
client and server, not of the author's goodwill. Everything in this
section is local, except the optional request to known authors.

- **Button.** Clients SHOULD show a native "Unsubscribe" button on every
  message except class `personal` and `verification`, in the client's
  own interface. It is never taken from the message body.
- **With `list`.** The button unsubscribes from (author domain,
  `list.id`) as in section 2.2, and offers "no more bulk mail from this
  domain".
- **Without `list`.** The recipient's server records a mute for
  (author address, class). Further messages of that class from that
  address are not rejected but **sorted out**: delivered to a separate
  mailbox (role `muted`,
  [05-jmap.md §4](05-jmap.md#4-capability-urnomxpparamsjmapfirst-contact)),
  without push, with the normal receipt. A `transactional` message from a
  muted sender still arrives normally if it carries a content object
  ([08-structured-content.md §5](08-structured-content.md#5-object-types),
  for example `order`, `invoice`, `shipment`, `receipt`) or its
  `inReplyTo` names a message the user sent to an address of the author
  domain. A plain-text order
  confirmation of a small shop then lands in the muted mailbox, but only
  for the user who muted it. Clients SHOULD say clearly when muting
  `notification` also hides real alerts of that sender.
- **Closing the gaps.** A sender can dodge a mute by switching class,
  by attaching a made-up content object, or, when the domain is known
  only at domain level, by switching the local-part. Therefore:
  - when the user mutes a second class of the same address, or on
    request, the mute covers every class of that address except
    `personal` and `verification`;
  - when the author is known only through an account or a domain
    allowlist (section 1.1), any new local-part of the domain is known
    at once, so the client SHOULD offer the scope (author domain, class)
    and preselect it;
  - when the user presses the button on a message that arrived only
    through the content-object or `inReplyTo` exception, the mute
    becomes full for that sender (no exception any more), and the
    receiver counts suspected misclassification
    ([01-core.md §5.7](01-core.md#57-message-classes-and-automatic-messages)).
- **`mandatory` lists.** Muting a `list` of `kind: mandatory` collects its
  messages silently (section 2.1) instead of rejecting them.
- **Who learns of it.** If the recipient knew the author (section 2.2),
  the server sends `/unsubscribe` with `list` or with `class`
  (section 2.2), so honest authors can stop. To unknown authors it sends
  nothing.
- **Lasting.** A mute or unsubscribe holds until the user subscribes or
  unmutes in the client. Opening links and messages from the author
  never lift it.
- **Links in the body.** Unsubscribe links in the message body have no
  effect on any of this. Clients SHOULD NOT present them as a way to
  unsubscribe; the button is the way. Opening one may still help with
  the author, but it also tells the author that someone reads the
  address.
- **Encrypted mail.** In device mode the client applies the mutes after
  decrypting ([13-e2ee.md §5.6](13-e2ee.md#56-receiving-rules) rule 9).

Mutes and unsubscribes belong to the canonical mailbox and the author's
address epoch, like relationships (section 1.1).

## 3. Per-contact aliases (later)

Handing out a separate address per correspondent during first contact is
planned for a later draft (see [roadmap](roadmap.md)). Servers that already
support masked addresses can offer this today without protocol support; the
relationship is per canonical mailbox (section 1.1).
