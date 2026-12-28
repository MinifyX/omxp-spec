# Reachability: dynamic IPs and CGNAT (research note, 2026-12-15)

Goal: a home server on a residential line (dynamic IPv4, or behind CGNAT)
sends and receives OMXP like any other server, without a central relay,
without a pull model and without making IPv6 mandatory.

## What already works

- **Sending** needs only an outbound HTTPS connection. Trust hangs on the
  domain key, not on the source IP: no IP reputation, no PTR, no
  "dial-up range" lists. A server behind CGNAT can send today.
- **Receiving with a public address** (static, dynamic, or public IPv6
  behind a CGNAT IPv4) needs only DNS for `omxp.<domain>` and the policy's
  `endpoint`.
- The SMTP bridge is the exception: SMTP receivers still judge the IP.
  Bridge traffic from a residential line goes through a smarthost until
  `smtp-off`. Not an OMXP problem.

## Rejected

| Idea | Why not |
|---|---|
| Pull model (IM2000, Stubmail, Nostr-style mailboxes) | The sender must stay online until the recipient fetches; the sender learns when mail is read; storage moves to every sender. IM2000 failed on exactly this. |
| One central tunnel relay | A single operator sees all traffic metadata and becomes a gatekeeper for home servers. |
| Mandatory IPv6 | Decided: no. IPv6 is preferred, IPv4-only stays fully supported. |

## Proposal

Normative version: [spec/10-reachability.md](../spec/10-reachability.md).

Three layers. A server uses the first one that works.

### 1. Direct, IPv6 preferred (no change to the trust model)

- Senders try all addresses of the endpoint host, IPv6 first (Happy
  Eyeballs, RFC 8305). IPv4-only servers stay conforming.
- A CGNAT line almost always has a public IPv6 prefix, so this alone covers
  most home servers whose router lets inbound IPv6 through.

### 2. Signed locator instead of short DNS TTLs (dynamic IPs)

- New signed object `locator` (context `OMXP/1 locator`): domain, list of
  addresses with port, `issued`, `expires` (minutes to hours), signed like
  the policy by its `message` keys.
- Published at `https://omxp.<domain>/.well-known/omxp/locator` and pushed
  proactively to recently contacted domains (`POST {endpoint}/locator`) when
  the address changes.
- Senders that hold a valid locator connect to those addresses and validate
  TLS against the **domain key** (the endpoint certificate's public key is
  listed in the policy, like DANE-EE but anchored in the pinned policy), so
  no WebPKI certificate for a changing IP is needed.
- First contact still uses DNS. DynDNS with a normal TTL is enough, because
  known correspondents get the new address pushed within seconds.
- Security: a forged locator fails the signature; a stale one only causes a
  retry, never a delivery to the wrong party (TLS is bound to the domain
  key). No rule depends on others behaving.

### 3. Peer rendezvous for unreachable servers (no central relay)

For a server with no inbound path at all (IPv4-only CGNAT, firewalled IPv6):

- The server picks **several** helper servers itself (its own VPS, friends,
  volunteers, its hoster) and keeps an outbound QUIC connection to each. The
  signed policy lists them as `rendezvous` with an explicit role: they can
  neither sign for the domain nor appear as `operator`.
- **Hole punching first:** a sender contacts a helper, the helper introduces
  both sides (addresses seen from outside), and both open QUIC towards each
  other, as in ICE/WebRTC. This works for most NAT types; the helper then
  carries no mail at all.
- **Forwarding only as fallback** (symmetric CGNAT on both ends): the helper
  passes the TLS stream through end to end (TCP/QUIC splicing, it never
  terminates TLS). TLS is bound to the domain key, so a helper sees only
  ciphertext, sizes and timing, never content or envelope.
- Because TLS is end to end, this does **not** wait for message-level
  end-to-end encryption.
- Helpers are interchangeable; a sender tries the next one when one fails.
  A helper that drops traffic only causes retries.
- Optional and reciprocal: any OMXP server MAY offer `rendezvous` for others
  with its own rate limits; nobody is obliged to.

Physical limit, stated honestly: if neither side accepts any inbound
connection, a third machine must at least introduce them. Layer 3 keeps that
machine chosen by the recipient, replaceable, and blind.

## Further ideas from the project chat (assessment)

| Idea | Verdict | Where |
|---|---|---|
| Autocrypt-style key exchange | Yes, but through the signed policy channel instead of mail headers: per-user encryption keys fetched with the policy, no user key management. Easy first step for end-to-end encryption. | Roadmap: end-to-end encryption, step 1 |
| MLS (RFC 9420) for groups | Yes for lists and shared mailboxes, after step 1. Matches the existing roadmap entry. | Roadmap: end-to-end encryption, step 2 |
| Message chains like Matrix | Mostly there already: `thread` plus multiple `inReplyTo` form a reply graph, `supersedes` covers edits. A full event DAG with state resolution adds much complexity for little mail benefit. Only add a per-thread hash link if tamper-evident history is needed (for example journaling). | Not planned; revisit with recall/edit |
| Google Wave | A warning, not a feature: ship small, compatible steps. | – |
| DANE / MTA-STS | Covered by the domain key transparency entry. | Roadmap |
