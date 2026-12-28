# OMXP Verification Messages

Status: **Draft 2.0** (unreleased). Extension name: `verification`.

## 1. Purpose

One-time codes and sign-in links are a large share of mail and the most
time-critical. Today clients guess codes from free text. This extension makes
them a structured message type so that:

- the receiver can deliver them without delay,
- clients can show the code in the notification, offer autofill on the
  matching site only, show the remaining validity and clean up afterwards.

Unlike a general "self-destruct" date, the validity here needs no enforcement
by the client: the issuing service rejects the code after expiry anyway. The
client only displays and cleans up what is already true.

**What OMXP guarantees, and what it does not.** The protocol-level guarantee
is cryptographic: a `verification` field in a message with provenance `omxp`
or `omxp-tunnelled` whose origin binding verified (section 3) was issued by a
domain entitled to `origin`. Everything a client does with it (notification,
autofill, cleanup) is local behaviour of the user's own software, described
in section 5 as recommendations. Codes found any other way (section 6.2)
carry no OMXP guarantee.

## 2. Message field

A verification message is a normal OMXP message with `class: "verification"`
and `auto: "generated"` in the message
([01-core.md §5.7](01-core.md#57-message-classes-and-automatic-messages); the
envelope carries the class only) and a
`verification` field in the message. It is the first typed content object and
the model for those in [08-structured-content.md](08-structured-content.md);
it is not repeated in `content`.

```json
"verification": {
  "kind": "otp",
  "origin": "login.shop.example",
  "code": "482913",
  "purpose": "login",
  "expiresAt": "2026-11-01T17:05:00Z"
}
```

| Field | Rules |
|---|---|
| `kind` | REQUIRED. `otp` (a code to type) or `link` (a sign-in or confirmation link). |
| `origin` | REQUIRED. The host name where the code or link is used: a lowercase A-label domain without port or trailing dot (`common` schema `domain`). Hosts are compared after the same normalization. |
| `code` | REQUIRED for `otp`. 4 to 12 characters from `[0-9A-Z-]`. |
| `url` | REQUIRED for `link`. An `https` URL whose host is `origin` or a subdomain of it. |
| `purpose` | REQUIRED. `login`, `signup`, `confirm-email`, `reset-password`, `confirm-action` or `other`. |
| `expiresAt` | REQUIRED. RFC 3339 with `Z` (UTC), at most 24 hours after the message `date`. |

The message MUST still contain a `text/plain` body with the code or link, so
clients without support work as before.

## 3. Origin binding

A receiver that exposes a `verification` field as verified (for example as
`autofill: true`, [05-jmap.md §3.1](05-jmap.md#31-emailverification-property))
MUST first check the origin against the author domain. The binding holds
only if one of these is true:

1. `origin` equals the author domain or is a subdomain of it, or
2. the policy document of the **organizational domain** of `origin`,
   determined with the DMARC tree walk of RFC 9989, lists the author domain
   in `delegates` with `verification` in its `classes`
   ([01-core.md §3.6](01-core.md#36-delegates-and-operators)). For this
   check only the entry's `domain`, `classes` and `expires` are evaluated;
   `localParts` is ignored, because `from` is in the author domain, not in
   the delegating one. Delegate entries without an explicit `verification`
   class do not count. Such an entry also lets the delegate sign
   `verification` messages with a `from` in the delegating domain (within
   its `localParts`); a domain that wants to grant only the origin binding
   SHOULD set `localParts` to a local-part it never uses for anything else.

Sibling subdomains do not match: a hosted tenant at `tenant1.shop.example`
cannot issue codes for `login.shop.example` unless `shop.example` delegates
to it. A service that sends codes from a mail subdomain (for example
`mail.shop.example` for `login.shop.example`) needs such a delegation.

The same rule applies when the message is signed by a delegate of the author
domain: that delegate's entry must list `verification`. A `verification`
field in a wrapped original
([01-core.md §5.5](01-core.md#55-forwarding-and-mailing-lists)) is never
exposed as verified.

Examples, author domain `shop.example`:

| `origin` | Result |
|---|---|
| `shop.example` | valid |
| `login.shop.example` | valid |
| `login.shop.example`, author domain `tenant1.shop.example` | invalid, unless `shop.example` lists `tenant1.shop.example` in `delegates` with class `verification` |
| `bank.example` | invalid, unless `bank.example` lists `shop.example` in `delegates` with class `verification` |

If the check fails, the receiver MUST NOT expose the field as verified: it
strips the `verification` field (delivers as normal mail) or keeps it marked
as unverified, and SHOULD lower the sender's reputation.

## 4. Receiver behaviour

- **Fast lane.** `class: verification` deliveries SHOULD skip queue delays such
  as greylisting. A verification message that goes to the inbox (from a
  known author, or from an unknown author that meets every condition of
  "Unknown senders" below) SHOULD be pushed to the recipient's clients
  immediately. One that goes to the request box, for example a
  `kind: link` from a stranger or one over a limit, causes no push
  ([04-first-contact.md §1.2](04-first-contact.md#12-request-box)).
  Content checks still apply.
- **Abuse limits.** Only messages with a valid origin binding and provenance
  `omxp`, `omxp-tunnelled` or `smtp-authenticated`
  ([06-smtp-bridge.md §2](06-smtp-bridge.md#2-provenance)), and without
  the warning `not-log-confirmed`
  ([12-transparency.md §5](12-transparency.md#5-accepting-a-policy)), get
  the fast lane. Receivers SHOULD apply a separate rate limit
  (RECOMMENDED: 10 per recipient per author domain per hour). Excess
  messages are delivered as normal mail.
- **Per-recipient cap.** Subscription bombing signs a victim up at thousands of
  services, so per-author limits do not help. Receivers SHOULD also cap fast-lane
  verification messages per recipient across all authors (RECOMMENDED: 30 per
  hour). Beyond the cap, messages are delivered collapsed and silent (no push),
  as described in [04-first-contact.md §1.4](04-first-contact.md#14-per-recipient-caps).
- **Unknown senders.** The user usually expects a code from a service they
  never mailed before, so a verification message from an unknown author MAY
  skip the first-contact request box
  ([04-first-contact.md §1.2](04-first-contact.md#12-request-box)). The
  origin binding is trivial for an author's own domain, including a
  lookalike of a bank's name, so the conditions below, not the binding,
  keep this exemption from becoming a phishing channel with push. It
  applies only if all hold:
  - the message qualifies for the fast lane (valid origin binding,
    allowed provenance, no `not-log-confirmed`, within the limits above);
  - `kind` is `otp`. A `kind: link` message from an unknown author goes
    to the request box: a sign-in link from a service the user does not
    know yet is one click further away, which is the price of not
    delivering clickable links from strangers with push;
  - the message is at most 64 KiB, has no blobs and no content objects
    besides `verification`, and its only body is `text/plain` (no
    `text/html`);
  - the author is within a stricter rate limit (RECOMMENDED: 3 per
    recipient per author domain per hour, at most 5), counted in the pots
    of [01-core.md §6.1.1](01-core.md#611-new-senders) for new senders;
  - the author domain is within a budget across all of the receiver's
    users (RECOMMENDED: about 100 distinct recipients per hour per
    registrable domain, counted in the pots of
    [01-core.md §6.1.1](01-core.md#611-new-senders)). Only recipients
    that do not know the domain count against it, and a user who knows
    the domain lifts the budget for nobody else. A receiver MAY exempt a
    domain from it once it is established in the sense of
    [01-core.md §6.1.1](01-core.md#611-new-senders). The budget must be
    high enough for large sign-in services.

  Every other verification message from an unknown author goes to the
  request box as normal. Clients show such fast-lane messages as
  described in section 5.

## 5. Client behaviour

This section is implementation guidance for the user's own server and
clients. No peer can observe it, and a client that deviates harms only its
own user. The origin binding is what makes autofill safe; a client that
ignores it gives up the phishing protection.

Clients that support this extension SHOULD:

- show the code in the push notification with a copy action. Whether it
  appears on the lock screen is a user setting, off by default. The
  notification and the message view always show `origin` and `purpose`.
  For `login`, `reset-password` and `confirm-action` they add "Enter only
  on <origin>. Never pass it on, not even on the phone"; for
  `reset-password` also "Not requested? Ignore this message". Real-time
  phishing (a proxy page or a caller asking for the code) cannot be
  stopped by the protocol; this text is the remaining defence
  (section 7).
- for fast-lane messages from unknown authors (section 4), render the
  body as plain text with nothing clickable: no links, phone numbers or
  addresses turned into actions. Only the structured code is actionable
  (copy, origin-bound autofill), shown together with its `origin`.
- after the user autofilled a verified `otp` code of an author domain on
  its exact `origin`, report it to the user's server
  (`VerificationCode/used`,
  [05-jmap.md §3.2](05-jmap.md#32-verificationcodequery)). The server
  then counts the author domain as an **account** of the user
  ([04-first-contact.md §1.1](04-first-contact.md#11-relationship)), so
  that later automatic mail of the service is known without an "Accept"
  click that users would otherwise give out of routine. Opened links do
  not count, and clients do not report a domain they warn about as
  confusable with that of a known author
  ([04-first-contact.md §1.5](04-first-contact.md#15-display-rules)).
- offer autofill only on an `https` page or an app whose host equals
  `origin`, never on its subdomains or anywhere else. This matches WebOTP's
  exact-origin rule and is the main phishing protection; a service that
  needs codes on another host names that host in `origin`. (The subdomain
  allowance in section 2 applies only to `url`, which the user opens and
  which is never filled in.)
- treat the sources differently
  ([06-smtp-bridge.md §2.3](06-smtp-bridge.md#23-display-and-effects)):

  | Source | OMXP guarantee | RECOMMENDED autofill |
  |---|---|---|
  | `verification` field, provenance `omxp` or `omxp-tunnelled` without the warning `not-log-confirmed` ([12-transparency.md §5](12-transparency.md#5-accepting-a-policy)), origin binding verified (section 3) | yes: issued by a domain entitled to `origin` | yes, origin-bound |
  | `Verification-Info` header with aligned DKIM, provenance `smtp-authenticated` (section 6.1) | DKIM-level only | yes, origin-bound |
  | Heuristic detection (section 6.2), provenance `smtp-unauthenticated`, or warning `not-log-confirmed` | none | no automatic fill; at most copy, or fill after explicit user confirmation with a visible "origin not verified" note |

- show the remaining validity and grey out the code after `expiresAt`.
- move the message to a dedicated folder or the trash after expiry or after
  use (configurable).
- show verification messages in a separate view instead of the inbox.

Push payloads that contain the code SHOULD be end-to-end encrypted between
the mail server and the device (for example Web Push message encryption,
RFC 8291). Otherwise the platform push service sees the code in clear
text.

## 6. SMTP interop

### 6.1 Structured header for SMTP senders

Services that send codes over SMTP can add:

```
Verification-Info: kind="otp", origin="login.shop.example",
  code="482913", purpose="login", expires="2026-11-01T17:05:00Z"
```

The field is a Structured Field Dictionary (RFC 8941) whose members are
Strings: `kind`, `origin`, `code`, `url`, `purpose` and `expires` (for
`expiresAt`), with the rules of section 2. Unknown members are ignored. A
field that does not parse or breaks these rules is ignored as a whole. If the
message contains more than one `Verification-Info` field, the receiver
ignores all of them. Signers SHOULD oversign the field (list it once more in
DKIM `h=` than it occurs), so that a second instance cannot be added later.

A receiving OMXP server treats the mail like a verification message only if
the header is covered by a DKIM signature whose `d=` domain is aligned (DMARC
relaxed alignment) with the `From` domain, using the DKIM `d=` domain as
author domain for the origin binding (section 3). Otherwise the header MUST
NOT be exposed as verified.

A mail server that DKIM-signs (or OMXP-signs) mail submitted by its users
SHOULD remove a `Verification-Info` header, and SHOULD NOT build a
`verification` field from user input, unless an administrator has allowed
that sender to issue codes. Receivers cannot check this. The worst case is
bounded by the origin binding: a user of a careless domain can issue codes
and links only for origins of that domain itself (or origins that delegated
`verification` to it), so the domain endangers only its own sites.

### 6.2 Heuristic detection

A server or client MAY detect codes in normal mail (subject and plain text
patterns such as "Your code is 482913"). This is a local feature, not part
of the protocol, and carries no OMXP guarantee: nothing ties the code to an
origin or to the domain that is entitled to it. RECOMMENDED handling:

- show in notifications and offer copying,
- no automatic autofill (section 5); autofill would let any mail that looks
  like a code be typed into whatever page is open, which is exactly the
  phishing relay the origin binding prevents,
- record only for mail with provenance `smtp-authenticated` or better,
- a default validity of 15 minutes for display and cleanup,
- expose it as `source: "heuristic"`, `autofill: false`
  ([05-jmap.md §3.1](05-jmap.md#31-emailverification-property)).

## 7. Limits of this feature

If the mailbox itself is compromised, the attacker receives the codes too. This
extension makes mail-based codes faster and harder to phish, not stronger than
passkeys or authenticator apps.

A user can still be talked into reading a real code to an attacker who
triggered it (a proxy page, a phone call). The origin binding protects
autofill, not the user's own copy action, which stays. The warnings of
section 5 are all a client can add; this is a fundamental limit of
one-time codes.
