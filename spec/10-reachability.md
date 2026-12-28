# OMXP 10: Reachability (dynamic addresses, NAT, CGNAT)

Status: **Draft 2.0** (unreleased). Depends on [01-core.md](01-core.md).

A server on a residential line sends and receives like any other server.
This chapter adds three layers, tried in order: direct connection (IPv6
preferred), a signed **locator** for changing addresses, and **rendezvous
helpers** chosen by the recipient for servers that accept no inbound
connection at all. IPv6 is preferred but never required. There is no pull
model and no central relay. Background and rejected designs:
[research/reachability.md](../research/reachability.md).

Sending needs nothing from this chapter: trust is bound to domain keys, not
to source addresses (01 §3), so any server with outbound HTTPS can send.

## 1. Direct connection

- A sender MUST try every address of the `endpoint` host and SHOULD prefer
  IPv6 (Happy Eyeballs, RFC 8305).
- A server that is reachable only over IPv4, or only over IPv6, is fully
  conforming.

## 2. TLS bound to the domain key

To connect by address instead of by name, the endpoint's TLS key must be
checkable without the WebPKI.

- The policy MAY carry `tlsKeys`: base64url (no padding) SHA-256 digests of
  the DER SubjectPublicKeyInfo of the endpoint's TLS keys, 1 to 4 entries.
  List the next key before rotating to it.
- A sender that connects through a locator (section 3) or a helper
  (section 4) MUST check that the endpoint's TLS key matches one of
  `tlsKeys` of a valid cached policy of the domain (verified per
  01 §3.4, any stage) and MUST NOT accept the connection otherwise. Host
  name and certificate chain are not checked in that case. The sender
  sends the `endpoint` host as SNI.
- A policy without `tlsKeys` can use neither a locator nor helpers.
- `omxp.<domain>` must stay fetchable for first contact and for helpers
  (section 4.2). A domain whose endpoint accepts no inbound connections
  serves it from a reachable host (a CNAME to a hoster or helper, 01 §2.2).

## 3. Locator

A locator tells correspondents the current addresses of a domain's endpoint,
so that a changing address needs no short DNS TTL.

```json
{
  "domain": "example.org",
  "addresses": ["[2001:db8::25]:443", "198.51.100.7:443"],
  "issued": "2026-12-15T08:00:00Z",
  "expires": "2026-12-15T14:00:00Z",
  "signatures": [{ "kid": "m1", "sig": "…" }]
}
```

- Signed like the policy, by its active `message` keys, with context
  `locator` over the JCS of the object without `signatures` (01 §3.1).
- `expires` is at most 24 hours after `issued`. A sender MUST ignore an
  expired locator, one for a domain without a valid cached policy, one whose
  signature does not verify against that cached policy, and one with an
  `issued` older than the newest it holds.
- Published at `https://omxp.<domain>/.well-known/omxp/locator`.
- When its addresses change, a server SHOULD push the new locator to the
  domains it exchanged mail with in the last `maxAge` seconds:
  `POST {endpoint}/locator` with a hop signature (01 §3.2). The receiver
  MUST NOT fetch anything in response: it stores the locator only if valid
  cached policies of `domain` and of the pushing domain already exist and
  both signatures verify against them; otherwise it discards it. It
  answers `204` either way.
- Every locator address MUST pass the address rules of 01 §2.5 (globally
  routable unicast only) before a sender connects; the port MUST be 443 or
  the port of the `endpoint` URL. Other addresses are skipped.
- A sender holding a valid locator SHOULD connect to its addresses (TLS per
  section 2) before resolving the endpoint host, and falls back to DNS if
  they fail.
- First contact always uses DNS. Dynamic DNS with a normal TTL is enough;
  known correspondents get the new address pushed.

A forged locator fails the signature. A stale one only causes a retry,
because TLS is bound to the domain key (section 2): mail can never reach
whoever holds the old address.

## 4. Rendezvous helpers

For a server that accepts no inbound connection (IPv4-only behind CGNAT,
firewalled IPv6).

### 4.1 Policy

```json
"rendezvous": [
  { "domain": "helper-a.example.net" },
  { "domain": "helper-b.example.com" }
]
```

- 1 to 8 helper domains, chosen by the recipient domain (its own VPS,
  friends, its hoster, volunteers). Order is preference.
- A helper is **not** a delegate or operator: it MUST NOT sign for the
  domain, and its keys never authorize messages of the domain.
- A helper advertises the service with the extension `rendezvous` in its own
  policy. Offering it is OPTIONAL; a helper sets its own limits.

### 4.2 Standing connection

The recipient keeps an outbound HTTP/2 or HTTP/3 connection to each helper.
The helper serves a domain only while that domain's own keys prove it:

- The registration request (`POST {helper endpoint}/rendezvous/register`)
  carries a hop signature (01 §3.2) by a `hop` key of the registering
  domain's current policy, over a fresh nonce the helper issued
  (`GET {helper endpoint}/rendezvous/challenge`, single use, valid 60 s).
- The helper MUST fetch that policy itself (01 §2, with the SSRF rules of
  01 §2.5) and MUST check that it lists the helper in `rendezvous`.
- The helper MUST repeat the check when the cached policy expires and MUST
  drop the standing connection when the helper is no longer listed or the
  signing key is retired or revoked.
- One standing connection per domain and helper; a newer verified
  registration replaces the older one.
- In HTTP/2 and HTTP/3 only the client opens streams, so the recipient
  opens them in advance: it keeps up to `maxConcurrent` (02, default 8)
  extended CONNECT requests open to `{helper endpoint}/rendezvous/accept`
  (`:protocol` `omxp-rendezvous`, section 4.3) on the standing connection,
  and opens a new one whenever one is used or closed. The helper accepts
  them only on the connection that carried the verified registration and
  answers each only when it pairs it with a sender (section 4.3).

A server without the domain's `hop` key therefore cannot register, cannot
receive that domain's mail and cannot make the helper carry traffic in the
domain's name.

### 4.3 Delivery through a helper

1. The sender fails to connect directly (section 1) and via a locator
   (section 3).
2. It opens an extended CONNECT (RFC 9220 for HTTP/3, RFC 8441 for HTTP/2)
   to `{helper endpoint}/rendezvous/{domain}`. The CONNECT request itself
   MUST carry a hop signature of the sending domain (01 §3.2), so the
   helper learns which domain is sending before it forwards a single byte.
   The signature covers what 01 §3.2 requires, so `@target-uri` binds it
   to the helper and the target domain. The `:protocol` pseudo-header is
   `omxp-rendezvous` (to be registered in the HTTP Upgrade Token
   registry); a helper answers any other value with `400`.
3. Before verifying, the helper applies the pre-verification fetch budget
   of 01 §2.5 per source address prefix, with negative caching; CONNECTs beyond it
   get `429` without a fetch. It MUST verify the signature before splicing
   and MUST answer `401` without contacting the recipient if it is missing
   or invalid. It then applies the limits of section 4.5.
4. The helper pairs the stream with one open accept stream of the target
   domain (section 4.2), answers that accept stream `200` with the verified
   sending domain in `OMXP-Rendezvous-From`, answers the sender `200` and
   copies bytes between the two streams. With no open accept stream it
   answers the sender `503` with `Retry-After`. It MUST NOT terminate or
   inspect the inner TLS.
5. Sender and recipient run TLS 1.3 end to end inside the stream; the
   sender checks the recipient's key per section 2, then delivers as usual
   (01 §4). The recipient verifies the inner hop signatures as always and
   MUST treat `OMXP-Rendezvous-From` only as a hint for limiting. If the
   inner hop signature names another domain, the recipient SHOULD send a
   `block` for the outer one (section 4.5) and close the stream.
6. If a helper fails, the sender tries the next one.

What a helper learns: the sender's IP address and domain, the target
domain, sizes and timing. It never sees content or envelope. A helper that
drops or delays traffic only causes retries.

### 4.4 Direct path after introduction (extension `direct-path`)

After a helper has introduced them, sender and recipient MAY exchange the
addresses they can be reached at and try a direct QUIC connection (hole
punching, as in ICE, RFC 8445), keeping the helper path as fallback. The
helper only forwards ciphertext; it does not take part beyond optionally
reporting what it sees (section 4.4.3). There is no STUN or TURN server and
no central relay. The extension is OPTIONAL for everyone.

#### 4.4.1 Opt-in

- A recipient domain opts in by listing `direct-path` in its policy's
  `extensions` (01 §8.1). Without it, a sender MUST NOT offer candidates
  and the recipient answers `404` on `/rendezvous/candidates`.
- A sender opts in by sending its list (section 4.4.4). Either side MAY
  decline per peer domain at any time; declining only means the helper
  path stays in use.

#### 4.4.2 Candidate list

```json
{
  "omxpCandidates": 1,
  "peer": "example.org",
  "session": "3q2-7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  "issued": "2026-12-15T08:00:00Z",
  "expires": "2026-12-15T08:02:00Z",
  "candidates": [
    { "type": "host", "address": "[2001:db8::25]:4433", "priority": 200 },
    { "type": "reflexive", "address": "203.0.113.9:50123", "priority": 100 }
  ],
  "by": "example.com#h1",
  "sig": "…"
}
```

| Field | Rule |
|---|---|
| `omxpCandidates` | `1`. |
| `peer` | The domain the list is meant for: the authenticated other side of this rendezvous. |
| `session` | base64url (no padding) of 32 bytes of TLS exported keying material (RFC 8446 §7.5, label `EXPORTER-omxp-direct-path`, empty context) of the end-to-end TLS connection inside the helper stream (section 4.3 step 5). Both ends compute it; the helper cannot. |
| `issued`, `expires` | UTC timestamps (01 §1.1). `expires` is after `issued` and at most 300 s later (provisional, section 4.4.4). |
| `candidates` | 1 to 8 entries with distinct `address`. |
| `type` | `host`: an address of a local interface. `reflexive`: the public address and port a NAT maps the local QUIC socket to, as reported by a helper (section 4.4.3) or learnt otherwise (for example PCP, RFC 6887). |
| `address` | `<IPv4>:<port>` or `[<IPv6>]:<port>`, a literal address without zone ID; port 1 to 65535. |
| `priority` | Integer 0 to 65535, higher first. A domain SHOULD give IPv6 candidates the higher priority; IPv4-only and IPv6-only lists are fully conforming. |
| `by`, `sig`, `altSigs` | Signature in context `direct-path` (01 §3.1) by a `hop` key of the signer's current policy over the JCS of the list without `sig` and `altSigs`, signed like a tunnel binding (01 §3.5 for `altSigs`). |

A receiver MUST reject a list, and MUST NOT send a single datagram to any
of its addresses, unless all of the following hold:

1. It matches the schema ([schemas/candidates.schema.json](../schemas/candidates.schema.json));
   otherwise `schema`.
2. `sig` (and every `altSigs` entry) verifies against a `hop` key of a valid
   cached policy of the domain in `by` (01 §3.4, any stage); otherwise the
   codes of 01 §4.7 (`bad-signature`, `wrong-key-use`, …).
3. The domain in `by` is the authenticated other side of this connection
   (for the recipient: the domain of the request's hop signature; for the
   sender: the domain whose `tlsKeys` matched, section 2); otherwise
   `unauthorized`.
4. `peer` is the receiver's own domain and `session` equals its own
   exporter value for this connection; otherwise `direct-path:session`
   (403). A list is therefore useless in any other rendezvous, towards any
   other domain, and cannot be reflected back to its signer.
5. `issued` is at most 300 s in the future and `expires` at most 300 s in
   the past (the clock skew of 01 §3.2); otherwise `hop-clock-skew` (401). The
   message codes `future` and `stale` are not used here: they mean the
   message `date` limits of 01 §3.7.

The receiver then skips, without failing the list, every candidate whose
address does not pass the address rules of 01 §2.5 (globally routable
unicast unless an administrator allowlisted it) and every candidate with a
port below 1024 other than 443. It tries the remaining ones in order of
`priority`.

#### 4.4.3 Reflexive addresses from the helper

A helper that offers `direct-path` MAY add `OMXP-Rendezvous-Seen` to both
`200` responses of section 4.3 step 4 (the accept stream and the sender's
CONNECT): the source address and port it sees for that side's connection,
in the `address` syntax above. It is a hint: a wrong value only makes the
attempt fail, because the candidate list is signed by the endpoint, not by
the helper, and the direct connection is checked per section 2. A
reflexive address is only useful when the endpoint uses the same local UDP
socket for the direct QUIC connection as for the HTTP/3 connection to the
helper whose mapping was reported, so a helper reports it only for HTTP/3
connections.

#### 4.4.4 Exchange

1. The sender has a helper stream with end-to-end TLS to the recipient
   (section 4.3 step 5) and the recipient's policy lists `direct-path`.
2. The sender sends `POST {endpoint}/rendezvous/candidates` inside that
   stream, hop-signed as any request (01 §3.2), with its list as
   `application/json` body. The recipient has been authenticated by
   `tlsKeys` before any address leaves the sender.
3. The recipient checks the hop signature and the list (section 4.4.2) and
   answers `200` with its own list, or `204` if it declines this sender.
   It answers at most one exchange per helper stream; a second gets `409`.
4. The sender checks the recipient's list (section 4.4.2).
5. The sender opens a new QUIC connection (HTTP/3) from the socket of its
   own reflexive candidate to the recipient's candidates, paced like Happy
   Eyeballs (RFC 8305, 250 ms between attempts). At the same time the
   recipient sends up to 5 punch datagrams, at least 100 ms apart, of 1 to
   64 random bytes from its listening socket to each of the sender's
   candidates, so that its own NAT and firewall let the sender's packets
   in. QUIC discards such datagrams (RFC 9000 §5.2). The recipient MUST
   NOT send anything else to those addresses and stops after 10 s.
6. TLS on the direct connection is checked per section 2 (`tlsKeys`, SNI
   the `endpoint` host). Address validation and the anti-amplification
   limit are QUIC's own (RFC 9000 §8.1). Deliveries on it are ordinary
   deliveries with hop signatures (01 §4).
7. If no direct connection is up within 10 s, both sides give up and the
   helper path stays in use; the sender SHOULD NOT try again with the same
   recipient domain within an hour.

**Provisional timing.** The timing values of the direct path are
provisional, to be calibrated with real-world NAT measurements: the 300 s
lifetime of a candidate list (section 4.4.2), the 5 punch datagrams at
least 100 ms apart, the 10 s limit and the one-hour back-off (steps 5 and
7). Later drafts may change them; the wire format does not depend on them.

Deliveries never wait for hole punching: the sender MAY keep delivering
over the helper stream while it tries. When an address of the direct
connection changes later, QUIC connection migration with path validation
(RFC 9000 §8.2, §9) applies; when the direct connection fails, the sender
falls back to the helpers. Candidate lists are not cached beyond
`expires` and not reused for another connection; a new attempt needs a
new exchange. Multipath QUIC is out of scope.

#### 4.4.5 Privacy

- Addresses are disclosed only to an authenticated peer, only inside
  end-to-end TLS (the helper never sees a list) and only when both sides
  opted in (section 4.4.1). The helper learns nothing new: it already sees
  both sides' source addresses.
- Each side chooses what it lists and MAY send only reflexive candidates.
- An endpoint MUST NOT list addresses that are not globally routable
  (private, unique-local, link-local, CGNAT, 01 §2.5) unless its operator
  configured the peer domain for that (for example two domains of the same
  organisation on one network). Receivers skip such candidates anyway
  unless allowlisted (section 4.4.2).
- A successful direct path shows each side's IP address to the other,
  like a locator (section 3). A domain that wants to hide it does not list
  `direct-path`.

#### 4.4.6 Abuse limits

- A list is accepted only from the authenticated peer of a running helper
  stream, at most one exchange per stream, so making a recipient send
  datagrams costs the attacker a valid domain with a `hop` key and a
  rendezvous through a helper that applies section 4.5.
- The punch traffic per exchange is bounded: at most 8 candidates, 5
  datagrams of at most 64 bytes each, only to addresses that pass 01 §2.5
  and the port rule of section 4.4.2. A recipient SHOULD limit exchanges
  per sending domain (RECOMMENDED: 10 per hour).
- The sender only sends QUIC Initial packets, under QUIC's own congestion
  and anti-amplification rules; the recipient's response is limited by
  RFC 9000 §8.1 until the sender's address is validated.
- Request bodies on `/rendezvous/candidates` larger than 4 KiB are
  rejected with `too-large`.

### 4.5 Limits and abuse

A helper never sees the messages, so it limits by what it can verify: the
signed sending domain, the source address and the target domain.

- **Per sending domain and per source address:** concurrent streams and
  new streams per minute. Unsigned or invalid CONNECT requests never reach
  the recipient; they cost the helper at most one policy fetch within the
  pre-verification budget (section 4.3 step 3) and one signature check.
- **Per stream:** a byte cap of the target's `maxMessageSize` (02) plus
  10 %, an idle timeout of 30 s and a total duration cap of 10 minutes.
- **Per target domain:** a byte quota per day chosen by the helper. A
  helper MAY serve only domains it knows (reciprocity, customers, friends).
- **Recipient feedback:** over its standing connection the recipient MAY
  send `block` requests (`{"from": "<domain>", "until": "<timestamp>"}`,
  at most 24 hours). The helper MUST then refuse CONNECTs from that sending
  domain to that recipient before forwarding. Feedback binds only the
  recipient's own traffic, so it cannot be used against third parties. A
  recipient MAY send `{"from": "*unpinned", "until": …}`: the helper
  then refuses CONNECTs from every sending domain from which it has not
  forwarded a completed stream to this recipient in the last 30 days,
  for example during a flood of rotating domains. The helper judges only
  by what it saw itself; the recipient does not hand it a list of its
  correspondents. Helpers that do not support `*unpinned`
  ignore it; the recipient's own rules below still hold.
- **Recipient slots.** The accepting streams of a recipient behind the
  helper are few (`maxConcurrent`, default 8), and rotating domains can
  hold them with trickled data. The recipient SHOULD close a stream when
  no envelope arrives within a few seconds (RECOMMENDED: 5 s), or when
  the sending domain is new and over its budget
  ([01-core.md §6.1.1](01-core.md#611-new-senders)), and SHOULD keep
  some slots free for domains it holds a pin for (RECOMMENDED: half).
  New first contacts are then delayed during an attack, while known
  correspondents still get through.
- A helper SHOULD answer refused CONNECTs with `429` and `Retry-After`, so
  that honest senders back off and try the next helper.

Because only streams addressed to a registered domain are spliced, and each
side must hold its own domain's `hop` key, the helper cannot be used as an
open proxy. Two colluding domains can still move their own data through it,
which the byte quota per target domain caps.

## 5. Security considerations

- No rule here depends on other servers behaving: locators are signed,
  connections are bound to `tlsKeys` from a valid cached policy, helpers
  see only ciphertext.
- Locator addresses pass the same address rules as fetches (01 §2.5), so a
  signed locator cannot aim senders at internal services.
- `POST {endpoint}/locator` and rendezvous streams are rate-limited like any
  other unauthenticated input (07).
- Helpers verify the sending domain before forwarding and limit per
  domain, address, stream and target (section 4.5), so they cannot be used
  as an amplifier or open proxy.
- The sending domain cannot be spoofed towards a helper: the CONNECT
  carries a hop signature bound to that helper, that target and a fresh
  nonce, so it can neither be forged without the key nor replayed at
  another helper or for another target. Helpers reject reused nonces within
  the `created` window. Inside the tunnel the recipient checks the hop and
  message signatures as on any direct connection.
- Only the domain's own `hop` key can register a domain at a helper
  (section 4.2); impostors get neither mail nor bandwidth.
- Using a helper reveals the sending domain to it. A sender that wants to
  hide that waits for the direct path.
- Address privacy: a locator shows a home server's IP to correspondents,
  as DNS does today. A domain that wants to hide it uses helpers only and
  does not offer `direct-path` (section 4.4.5).
- Candidate lists for the direct path are signed with a `hop` key and bound
  to one end-to-end TLS connection by its exporter (section 4.4.2), so they
  cannot be forged by the helper, replayed into another rendezvous or
  reflected back; a receiver sends punch datagrams only to addresses that
  pass 01 §2.5, in amounts bounded by section 4.4.6.
