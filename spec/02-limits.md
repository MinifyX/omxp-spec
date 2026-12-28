# OMXP Limits Discovery

Status: **Draft 2.0** (unreleased). Extension name: `limits`.

## 1. Purpose

A client should know **while the message is being written** whether it will be
accepted, instead of getting a rejection after sending. OMXP exposes limits in
two layers:

1. **Domain limits** in the policy document ([01-core.md §2.2](01-core.md#22-policy-document)),
   public and cacheable.
2. **Per-recipient preflight**, which adds the sender–recipient relationship
   (known contact or first contact), because first-contact limits are much
   stricter.

Clients never contact a foreign server directly. They ask their own server
(through JMAP, see [05-jmap.md](05-jmap.md)), which asks the receiver and
caches the result. The receiver therefore never learns the author's IP
address. It does learn that the author domain asked about these recipients;
servers that want to hide drafting SHOULD answer from the cached domain
limits and send a preflight only when the cache has no entry.

## 2. Domain limits

```json
"limits": {
  "maxMessageSize": 52428800,
  "maxBlobSize": 26214400,
  "maxBlobs": 100,
  "maxRecipients": 100,
  "unknownSender": {
    "maxMessageSize": 1048576,
    "maxBlobs": 3,
    "maxMessagesPerDay": 50
  }
}
```

| Field | Meaning |
|---|---|
| `maxMessageSize` | Message bytes plus all blob sizes, in bytes. |
| `maxBlobSize` | Largest single blob. |
| `maxBlobs` | Maximum number of blobs per message. |
| `maxRecipients` | Maximum `rcpt` entries per delivery. |
| `maxConcurrent` | Maximum concurrent deliveries per sending domain ([11-scaling.md §4](11-scaling.md#4-backpressure)). Default 8. |
| `unknownSender` | Stricter limits applied when the author is not a known contact of the recipient ([04-first-contact.md](04-first-contact.md)). `maxMessagesPerDay` counts per author domain and recipient; for new senders the receiver SHOULD also count in the counting pots (registrable domain, operator, IP prefix, [01-core.md §6.1.1](01-core.md#611-new-senders)). |

Per-recipient caps across all authors (subscription bombing) are receiver-local and not published, see [04-first-contact.md §1.4](04-first-contact.md#14-per-recipient-caps).
So is the warm-up of new senders, which limits how many distinct
unknown recipients a new sender reaches per day across all of the
receiver's users ([01-core.md §6.1.1](01-core.md#611-new-senders)); it
answers `deferred`, so a sender learns about it only at delivery time.

## 3. Preflight request

```http
POST /omxp/v1/limits
```

Signed like every OMXP request (hop signature of the asking domain).

```json
{
  "from": "alice@example.com",
  "rcpt": ["bob@example.net", "carol@example.net"]
}
```

Response:

```json
{
  "validUntil": "2026-11-01T18:00:00Z",
  "recipients": {
    "bob@example.net":   { "relationship": "known",   "maxMessageSize": 52428800, "maxBlobSize": 26214400 },
    "carol@example.net": { "relationship": "unknown", "maxMessageSize": 1048576,  "maxBlobSize": 1048576 }
  }
}
```

- `relationship` is `known` or `unknown`.
- Per-recipient values MAY be lower than the domain limits, never higher.
- `validUntil` MUST NOT be more than 24 hours in the future. The asking server
  caches the answer until then, keyed by (`from`, `rcpt`).

## 4. Privacy rules

The preflight endpoint and the `relationship` member of the `201` response
([01-core.md §4.2](01-core.md#42-create-delivery)) could become an oracle for
the receiver's users or their social graph. Only the answering receiver can
prevent that, and only for its own users; the asking side cannot check how a
receiver answers. The following is therefore RECOMMENDED to every receiver
for the protection of its own users, except the `403` rule, which is a wire
rule the receiver enforces at its door. A receiver that ignores them leaks
its own users' data, nobody else's.

- **No existence leak.** For an address that does not exist, the receiver
  SHOULD answer exactly like for an existing address the author is unknown to
  (`relationship: unknown` with the `unknownSender` limits), and in uniform
  time so that timing does not reveal existence.
- **No quota leak.** The response SHOULD NOT reflect the recipient's remaining
  mailbox quota. A full mailbox is then reported only at delivery time, as
  `deferred` with `reason: "quota"`.
- **Only the author's own domain asks.** The asking domain MUST be the
  domain of `from`, its `operator`, or a delegate whose scope covers `from`
  ([01-core.md §3.6](01-core.md#36-delegates-and-operators), the same
  domains that may deliver, §3.7); otherwise the receiver answers `403`.
- **Only author-observable relationships.** The receiver reports `known` only
  if the author address could already know it: the recipient sent mail to
  that author address or accepted a first-contact request from it. A
  subscription is per `list.id`, which the preflight does not carry, so
  subscription-based relationships are reported as `unknown` in preflight.
  `known` in preflight never covers class `bulk`, which needs a
  confirmed subscription
  ([04-first-contact.md §1.1](04-first-contact.md#11-relationship)).
  Relationships that come from the
  recipient's private data (address book entries, accounts, domain
  allowlists set by the recipient or the administrator) SHOULD be reported as `unknown`. They
  still apply at delivery time; the author then simply gets more than the
  preflight promised.
- **Rate limit.** Receivers SHOULD limit preflight requests per asking domain
  (RECOMMENDED: 600 recipients per hour) and per `from` address
  (RECOMMENDED: 100 recipients per hour), and answer `429` beyond that.
  For new asking domains the limits count in the pots of
  [01-core.md §6.1.1](01-core.md#611-new-senders), so that rotating
  subdomains does not multiply them.

A user who does not want to reveal even the `known` relationship MAY have the
receiver answer `unknown` for everyone; the stricter limits then apply only
until the user accepts the first message.

## 5. Preflight is a hint

Limits can change between preflight and delivery. The authoritative check
remains the envelope check at `POST /deliveries`
([01-core.md §4.2](01-core.md#42-create-delivery)), which still happens before
any content is transferred.

## 6. SMTP recipients

For domains without OMXP, the author's server SHOULD still offer a size hint:

1. Connect to the highest-priority MX, `EHLO`, read the `SIZE` parameter
   (RFC 1870), `QUIT` without starting a transaction.
2. Cache the value per domain for 24 hours.
3. Return it through the same client API with `relationship` omitted and
   `source: "smtp-size"`.

When the message will carry a tunnel
([06-smtp-bridge.md §5.3](06-smtp-bridge.md#53-sender-rules)), the server
lowers the hint by the expected tunnel size: the message JSON and binding,
base64-encoded (about 4/3 of their bytes).

If the MX does not advertise `SIZE`, the server returns no limit. Probing
SHOULD be rate limited per destination domain and SHOULD NOT use `VRFY`,
`RCPT TO` or any other per-address probing; a server that probes per address
looks like an address harvester and gets blocked by the probed MX.
