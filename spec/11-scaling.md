# OMXP 11: Scaling for large providers

Status: **Draft 2.0** (unreleased). Depends on [01-core.md](01-core.md) and
[02-limits.md](02-limits.md).

A provider with millions of tenant domains and many data centres needs four
things the core leaves open: several endpoints with priorities, policy
refreshes without one HTTPS connection per domain, one transfer for
recipients in many tenant domains, and clear backpressure. Everything here
is optional; a small server ignores it and stays conforming.

## 1. Several endpoints

A policy MAY carry `endpoints` next to the REQUIRED `endpoint`:

```json
"endpoint": "https://mx1.example.net/omxp/v1",
"endpoints": [
  { "url": "https://mx1.example.net/omxp/v1", "priority": 10, "weight": 60 },
  { "url": "https://mx2.example.net/omxp/v1", "priority": 10, "weight": 40 },
  { "url": "https://mx-backup.example.org/omxp/v1", "priority": 20 }
]
```

- 1 to 16 entries; `url` follows the rules for `endpoint` (01 §2.5),
  `priority` 0 to 65535 (lower first), `weight` 0 to 65535 (default 1).
- `endpoint` MUST equal one of the URLs with the lowest priority, so senders
  that ignore `endpoints` still work.
- Senders that use `endpoints` pick within the lowest priority by weight
  (as SRV, RFC 2782), try the next entry of the same priority on a network
  error or `503`, and move to the next priority only when all of one
  priority failed. Retries of one delivery MAY go to another endpoint; the
  `Idempotency-Key` (01 §4.2) makes that safe only if all endpoints of a
  domain share idempotency, delivery and upload state (delivery IDs,
  uploaded message and blob bytes, `Upload-Offset`), which they MUST.
- A sender that gets `404` for a delivery ID on an endpoint other than the
  one that created it treats it as temporary and restarts with a fresh
  create (same `Idempotency-Key`) on the new endpoint.
- Hop signatures cover `@target-uri`, so each request is signed for the
  endpoint it actually goes to. Each instance reconstructs `@target-uri`
  from the `endpoint` or `endpoints[].url` it serves (01 §3.2), never from
  `Host`.

## 2. Batched policy refresh (extension `policy-batch`)

An operator (01 §3.6) MAY serve the current policies of its tenants in
batches, so that a sender refreshes thousands of tenant policies with one
request instead of one HTTPS connection per domain.

- `POST {operator endpoint}/policies` with a hop signature and
  `{"domains": ["a.example.com", …]}` (at most 1000). The answer is
  `{"policies": [<policy>, …], "missing": ["…"]}` with each policy exactly as
  served at its own `omxp.<domain>`, including its own `signatures`.
- A sender MUST verify each policy as if fetched directly (signature,
  `domain`, continuity rule of 01 §3.4) and MUST only accept a policy that
  names this operator in `operator`.
- **Only refreshes.** A sender MUST use a batch answer only for domains it
  has already pinned through a direct fetch. First contact always goes to
  `omxp.<domain>` (01 §2), so an operator cannot plant a policy for a domain
  that never named it.
- **Direct fetch at least once per `maxAge`.** The operator controls the
  batch answer and need never answer `missing`. A sender MUST therefore
  fetch each policy directly from `omxp.<domain>` at least once per
  `maxAge`; a batch answer never extends the cache beyond the last direct
  fetch plus `maxAge`. Continuity rule 3 (01 §3.4) stops the operator from
  answering with an older version. A domain that leaves the operator
  publishes a policy without `operator`; senders see it at the latest at
  their next direct fetch.

## 3. Recipients in several domains (extension `multi-domain`)

A list sending to 50,000 addresses in 3,000 tenant domains of one provider
should transfer the message once, not 3,000 times.

- A receiver that implements `multi-domain` accepts in one delivery `rcpt`
  entries of every domain whose current policy names the same `endpoint`
  (or an entry of `endpoints`) as the domain the request was sent for.
- The sender MUST check this against the policies it holds and MUST NOT
  combine domains otherwise. A receiver MUST still answer recipients of
  other domains with `unknown-recipient` (01 §4.2).
- Each recipient gets its own receipt (01 §4.6), signed by the receipt key
  of that recipient's domain.
- Each recipient is checked against its own domain's limits (02,
  including `unknownSender`) and `critical` (01 §8.1). The hop signatures
  MUST meet the union of the requirements of all domains in the delivery
  (for example an ML-DSA-65 hop signature if any of them lists `pq-sig` in
  `critical`, 01 §3.5); otherwise the receiver rejects the recipients whose
  domain is not satisfied (`policy`).
- The total number of `rcpt` entries is capped by the smallest
  `maxRecipients` (02) of the domains in the delivery.
- Envelope recipients of other domains are visible to the operator anyway.
  Recipients do not see them, but the signed request body names all of them,
  so each tenant's journal keeps only its own recipients
  ([09-organizations.md §5](09-organizations.md#5-journaling)).

## 4. Backpressure

- A receiver under load answers `429` (per sending domain) or `503` (whole
  endpoint), each with `Retry-After` in seconds.
- A sender MUST apply `Retry-After` to every delivery from the same sending
  domain to that endpoint (`429`) or to every delivery to that endpoint
  (`503`), not only to the request that got it.
- Senders MUST add random jitter of 0 to 25 % to every retry delay and
  MUST NOT open more concurrent deliveries to one receiving domain than its
  `maxConcurrent` limit (02), default 8.
- A receiver SHOULD start answering `429` before it is overloaded, so that
  honest senders slow down instead of piling up retries.

## 5. Security considerations

- `endpoints` come from the signed policy, so an attacker cannot add one.
- Batched policies are individually signed by their domains and accepted
  only for pinned domains whose policy names the operator.
- `multi-domain` is limited to domains whose own signed policies point to
  the same endpoint, so a sender cannot use one tenant's delivery to inject
  mail for a domain hosted elsewhere.
