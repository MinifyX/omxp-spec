# OMXP Core Protocol

Status: **Draft 2.0** (unreleased). Everything in this document may change.
Draft 1.2 is not wire-compatible with earlier drafts; see
[CHANGELOG.md](../CHANGELOG.md).

## 1. Introduction

OMXP (Open Mail Exchange Protocol) moves mail between mail servers and is
meant to replace SMTP. It does so in stages, not overnight: SMTP is built into
OMXP/1 as the mandatory SMTP bridge profile
([06-smtp-bridge.md](06-smtp-bridge.md)). Every OMXP server also speaks SMTP,
uses OMXP towards domains that announce support, labels how each message
arrived, and lets each domain switch SMTP off once its correspondents have
moved (stage `smtp-off`, section 2.2). A later major version makes the bridge
optional ([06-smtp-bridge.md §10](06-smtp-bridge.md#10-ecosystem-sunset)).

Goals:

- Encryption and authentication are mandatory and cannot be stripped by an
  on-path attacker.
- The sending domain is authenticated by the protocol itself. SPF, DKIM, DMARC
  and ARC are not needed between OMXP peers.
- A signed message cannot be replayed to other recipients by a third party.
- Messages are structured data, attachments are binary and content-addressed.
  Machine-generated mail declares what it is (class, typed content objects).
- Delivery is synchronous and acknowledged with signed receipts. There are no
  bounce messages.
- Limits are known before content is transferred.
- Interoperable with SMTP from day one, and able to turn SMTP off per domain
  and, eventually, for the ecosystem.

End-to-end encryption is defined in [13-e2ee.md](13-e2ee.md) (extension
`e2ee`): sealed messages (section 4.3), user key records and the key
directory. Non-goals for this version: real-time chat, presence, paid
delivery.

**Design principle: no security property of OMXP depends on another party
following a rule it cannot be checked against.** Everyone runs their own
server as they like, and nobody can audit another party's internals.
Normative requirements (MUST, MUST NOT, REQUIRED) are therefore used only
for:

1. **Wire behaviour a peer observes** and can verify or reject: the syntax of
   messages, envelopes, policies, receipts and tunnels; signatures, hop
   authentication and key rules; error codes; limits a receiver enforces at
   its own door.
2. **Self-protection**: what a party must verify before it relies on an OMXP
   guarantee, phrased as a condition ("a receiver that labels a message
   `omxp` MUST have verified ...").

Local behaviour that no peer can observe (display, autofill, warnings,
retention, statistics, logging, courtesy rate limits) is RECOMMENDED or
implementation guidance, with a note on what is lost if it is ignored. That
loss falls on the party that ignores it and its own users. Where a rule
addresses a remote party (a sender, forwarder, bridge or responder), the
document also says what the honest side verifies and what the worst case is
if the remote party misbehaves. [07-security.md](07-security.md#trust-model-what-you-can-rely-on)
lists each guarantee and who enforces it.

### 1.1 Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD",
"SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this
document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174)
when, and only when, they appear in all capitals.

All examples use reserved names (RFC 2606, RFC 6761) and documentation
addresses (RFC 5737, RFC 3849).

A timestamp "in UTC" is an RFC 3339 `date-time` with a zero offset, written
`Z` or `+00:00`. Senders SHOULD write `Z`; receivers MUST accept both and
MUST reject any other offset.

### 1.2 Terminology

| Term | Meaning |
|---|---|
| **Domain** | A mail domain, the part after `@` in an address. |
| **Server** | Software that accepts and/or delivers mail for one or more domains. |
| **Sender / Receiver** | The two servers of one OMXP hop. |
| **Author domain** | The domain of the message `from` address. |
| **Delivering domain** | The domain whose hop key signs the delivery requests (section 3.2). |
| **Delegate** | Another domain that the author domain allows, within a scope, to sign and deliver its messages (section 3.6). |
| **Operator** | A hosting provider that delivers for many tenant domains with its own hop key (section 3.6). |
| **Actor** | The person or software that actually wrote or sent a message for the `from` address (section 5.8). |
| **Message** | The immutable, signed content object (headers, body, content objects, attachment references). |
| **Envelope** | Per-hop delivery data: who delivers what to whom, sizes, blob list. |
| **Blob** | Binary data (attachment, inline image, large body part, wrapped original), addressed by its SHA-256 hash. |
| **Receipt** | Signed per-recipient result of a delivery. |
| **Policy document** | JSON document a domain publishes to announce OMXP support, keys and limits. |
| **Stage** | A domain's published migration step from SMTP to OMXP (section 2.2, [06-smtp-bridge.md §8](06-smtp-bridge.md#8-migration-stages)). |
| **Provenance** | The receiver's label of how a message arrived and what was verified: `omxp`, `omxp-tunnelled`, `smtp-authenticated`, `smtp-unauthenticated` ([06-smtp-bridge.md §2](06-smtp-bridge.md#2-provenance)). |
| **Tunnel** | A signed OMXP message with a signed recipient binding carried inside an RFC 5322 message ([06-smtp-bridge.md §5](06-smtp-bridge.md#5-tunnelled-omxp)). |
| **Bridge operator** | A third party that sends or receives SMTP for a domain that does not run SMTP itself ([06-smtp-bridge.md §8.4](06-smtp-bridge.md#84-bridge-operators)). |
| **Sealed message** | A message encrypted end to end: a signed outer object around the encrypted inner message ([13-e2ee.md §5](13-e2ee.md#5-sealed-messages-hpke)). |
| **Address epoch** | The number of the current owner of an address (section 5.6.1). |

## 2. Discovery

### 2.1 DNS

A domain announces OMXP with an `SVCB` record (RFC 9460) at the owner name
`_omxp.<domain>`:

```
_omxp.example.com.  3600  IN  SVCB  1 mx.example.com. alpn="h2,h3" port=443
```

- The record **announces** OMXP support. It is not authenticated without
  DNSSEC, so nothing about the domain's identity, keys or API location is
  taken from it.
- The target name SHOULD be the host of the policy's `endpoint`
  (informative; hosting providers MAY share it between many domains).
- `alpn` MUST contain `h2` and MAY contain `h3`.

If no `_omxp` record exists, the domain does not speak OMXP and the sender
uses SMTP via MX as usual (unless a pinned policy exists, section 2.3).

### 2.2 Policy document

A domain serves its policy document at a fixed name under the domain itself,
like MTA-STS (RFC 8461):

```
https://omxp.<domain>/.well-known/omxp
```

- The certificate MUST be valid for `omxp.<domain>` (WebPKI, RFC 9525). An
  attacker who can only spoof DNS answers to the sender cannot obtain one,
  so the SVCB answer cannot redirect the policy fetch to a host the
  attacker controls.
- A hosting provider serves tenants by a `CNAME` from `omxp.<domain>` to its
  own host and an ACME certificate for `omxp.<domain>`.
- If the zone is DNSSEC-signed, the sender MUST validate the `_omxp` and
  `omxp.<domain>` answers and MUST apply DANE (RFC 7671) to
  `omxp.<domain>` as in [12-transparency.md §2](12-transparency.md#2-dane-for-omxpdomain):
  a TLSA mismatch or an unvalidated TLSA answer fails the fetch.
- A party that checks transparency logs accepts the policy only with log
  proofs as in [12-transparency.md §5](12-transparency.md#5-accepting-a-policy).
- `domain` in the document MUST equal `<domain>`; the document MUST carry
  valid `signatures` (section 3.4). Otherwise the fetch counts as failed.

The API itself lives at `endpoint`, which the authenticated policy names and
which MAY be on any host (section 2.5). Fetching follows section 2.5.
Example:

```json
{
  "omxp": 1,
  "domain": "example.com",
  "endpoint": "https://mx.example.com/omxp/v1",
  "stage": "prefer",
  "maxAge": 604800,
  "issued": "2026-12-01T09:30:00Z",
  "keys": [
    { "kid": "2026b", "alg": "Ed25519", "pub": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", "use": ["message", "hop"],
      "endorsement": { "kid": "2026a", "sig": "BASE64URL..." } },
    { "kid": "rcpt1", "alg": "Ed25519", "pub": "PUAXw-hDiVqStwqnTRt-vJyYLM8uxJaMwM1V8Sr0Zgw", "use": ["receipt"] }
  ],
  "retired": [
    { "kid": "2026a", "alg": "Ed25519", "pub": "_FHNjmIYoaONpH7QAjDwWAgW7RO6MwOsXeuRFUiQgCU", "use": ["message", "hop"],
      "validFrom": "2026-01-10T00:00:00Z", "validUntil": "2026-11-20T00:00:00Z" }
  ],
  "revoked": [],
  "senders": ["mx.example.com"],
  "delegates": [
    { "domain": "esp.example.net", "localParts": ["news"], "classes": ["bulk"], "expires": "2027-06-30T00:00:00Z" }
  ],
  "limits": {
    "maxMessageSize": 52428800,
    "maxBlobSize": 26214400,
    "maxRecipients": 100,
    "unknownSender": { "maxMessageSize": 1048576, "maxMessagesPerDay": 50 }
  },
  "reportTo": "https://mx.example.com/omxp/v1/reports",
  "extensions": ["limits", "verification", "first-contact", "unsubscribe", "complaints", "content"],
  "signatures": [{ "kid": "2026b", "sig": "BASE64URL..." }]
}
```

Fields:

| Field | Rules |
|---|---|
| `omxp` | REQUIRED. Protocol major version. This document defines `1`. |
| `domain` | REQUIRED. MUST equal the domain whose policy was fetched (lowercase A-label). |
| `endpoint` | REQUIRED. Base URL of the API (section 4). An `https` URL on any host (section 2.5). |
| `endpoints` | Several endpoints with priority and weight ([11-scaling.md §1](11-scaling.md#1-several-endpoints)). |
| `stage` | REQUIRED. Migration stage, see the table below. |
| `maxAge` | REQUIRED. Seconds the sender MAY cache the document. At least 86400 for stage ≥ `coexist`, at most 31557600 (one year, as MTA-STS). |
| `issued` | REQUIRED. RFC 3339 UTC time this version was signed. Strictly later for every changed version (section 3.4, continuity rule 3). |
| `keys` | REQUIRED. Active keys (section 3.1). `use` is any of `message`, `hop`, `receipt`. |
| `retired` | Verify-only keys for stored and archived messages (section 3.4). |
| `revoked` | Compromised keys with `compromisedSince` (section 3.4). |
| `signatures` | REQUIRED. Signatures over the document by its own active `message` keys (section 3.4). |
| `senders` | Informative list of outbound hosts. Authorization is by key, not by IP. |
| `delegates` | Scoped list of domains allowed to sign for this domain (section 3.6). |
| `operator` | Domain of a hosting provider whose hop keys deliver for this domain (section 3.6). |
| `bridge` | Bridge operator for SMTP-only correspondents ([06-smtp-bridge.md §8.4](06-smtp-bridge.md#84-bridge-operators)). |
| `limits` | Domain-wide limits ([02-limits.md](02-limits.md)). |
| `reportTo` | Aggregate report endpoint (section 7). |
| `tlsKeys` | SHA-256 digests of the endpoint's TLS public keys, for connections by address ([10-reachability.md §2](10-reachability.md#2-tls-bound-to-the-domain-key)). |
| `rendezvous` | Helper domains for servers without inbound reachability ([10-reachability.md §4](10-reachability.md#4-rendezvous-helpers)). |
| `transparency` | 1 to 8 log proofs that the key set is in public transparency logs ([12-transparency.md §4](12-transparency.md#4-log-proofs)). |
| `pinOverrides` | 1 to 4 signed overrides of planted pins that the logs exposed ([12-transparency.md §5.1](12-transparency.md#51-overriding-a-planted-pin)). |
| `extensions` | Extension IDs the domain implements (section 8.1). |
| `critical` | Extension IDs a sender MUST implement to deliver here (section 8.1). |

`stage` is the single knob for pinning and SMTP. Stages are ordered; "stage ≥
X" means X or a later row. Full rules are in
[06-smtp-bridge.md §8](06-smtp-bridge.md#8-migration-stages).

| `stage` | Senders towards this domain | This domain and SMTP |
|---|---|---|
| `none` | Use SMTP, drop any pin (section 2.4). | Not using OMXP inbound. |
| `testing` | Use OMXP; MAY fall back to SMTP after an OMXP failure. | SMTP in and out as before. |
| `coexist` | Use OMXP, pinned, no SMTP fallback (section 2.3). | SMTP in and out; OMXP towards OMXP domains. |
| `prefer` | As `coexist`. | All its sources use OMXP towards OMXP domains; OMXP receivers flag plain SMTP claiming it. |
| `enforce` | As `coexist`. | SMTP mail to OMXP-capable receivers is tunnelled, legacy receivers get clean mail; OMXP receivers that honour stages reject plain SMTP claiming it, except trusted forwarders with DKIM2/ARC (06 §8.1). |
| `smtp-off` | OMXP only. | Runs no SMTP; legacy correspondents only through a declared `bridge`. |

Organisation fields (`invoice`, `labels`, `processors`, `privacy`) are defined
in [08-structured-content.md](08-structured-content.md) and
[09-organizations.md](09-organizations.md). The JSON schema is in
[`schemas/policy.schema.json`](../schemas/policy.schema.json).

### 2.3 Downgrade protection

An on-path attacker can delete the `_omxp` record and force SMTP. Four
mechanisms limit this:

1. **DNSSEC.** If the `_omxp` lookup returns a DNSSEC-validated NODATA/NXDOMAIN,
   the absence is authentic. If the zone is signed and validation fails, the
   sender MUST NOT fall back to SMTP and MUST retry later.
2. **Pinning (like MTA-STS, RFC 8461).** When a sender has a cached policy with
   stage ≥ `coexist` that has not expired, it MUST deliver via OMXP and MUST NOT
   fall back to SMTP, even if the `_omxp` record disappears. It SHOULD refresh
   the policy at least every 24 hours, whatever `maxAge` says: `maxAge` is
   how long the pin holds, not how long revocations take to arrive
   (section 3.4). A failed refresh leaves the cached policy in force. A
   refreshed policy replaces the cached one only if it passes the
   continuity rule (section 3.4). A policy that is not log-confirmed pins
   for at most one day
   ([12-transparency.md §5](12-transparency.md#5-accepting-a-policy)).
3. **Announced but unreachable.** If the `_omxp` record exists, no
   unexpired policy is cached and the policy fetch fails (network, TLS,
   HTTP status, size, invalid or unverifiable document), the sender MUST
   treat this as a temporary failure (section 4.7) and MUST NOT fall back
   to SMTP. Falling back would let anyone who can block one HTTPS
   connection downgrade a domain that announces OMXP; the price is that a
   domain with a broken policy receives no mail until it fixes it or
   removes the record, which is under its own control. After the 5-day
   retry window the sender reports the failure to the author. A valid
   policy that fails only the transparency check is not a failed fetch: it
   is used over OMXP as not log-confirmed
   ([12-transparency.md §5](12-transparency.md#5-accepting-a-policy)).
4. **Learning from inbound.** When a domain delivers to us over OMXP, the
   receiver has fetched and verified that domain's policy. It SHOULD put that
   policy into the same cache that outbound routing uses, so the first
   outbound message to that domain is already pinned.

**First contact.** A policy fetched without a cached copy is authenticated
only by the WebPKI certificate of `omxp.<domain>`, or by DANE where the zone
is signed. Log proofs ([12-transparency.md §5](12-transparency.md#5-accepting-a-policy))
make a policy planted with a mis-issued certificate or a hijacked DNS
visible to the domain's owner. A party in mode `enforce` uses a policy
without them over OMXP, but only as not log-confirmed: pinned for at most
one day and shown with a warning. Where `_omxp` is DNSSEC-validated and the
fetch was not authenticated by DANE, such a policy is a failed fetch
(rule 3 above). Missing proofs never lead to SMTP.

With stage `testing` the sender MAY fall back to SMTP (with a tunnel,
[06-smtp-bridge.md §5](06-smtp-bridge.md#5-tunnelled-omxp)) after OMXP delivery
failed, and SHOULD report the failure (section 7).

The reverse direction, an attacker stripping OMXP to make SMTP mail claiming
an OMXP domain look legitimate, is covered by provenance labels and by stages
`prefer` and higher ([06-smtp-bridge.md §8.1](06-smtp-bridge.md#81-stages)).

### 2.4 Unpinning and shutdown

Stage `none` tells senders to stop using OMXP towards this domain and to drop
any pin. A sender that accepts a policy with stage `none` (section 3.4: a
lower stage is accepted only from a policy signed by a cached key, or after
the cached policy expired) MUST delete its cached pinned policy and use
SMTP. The keys of a `none` policy stay valid
for verifying the domain's own outbound OMXP mail and stored messages.

To turn OMXP off, a domain:

1. restores SMTP if it was at stage ≥ `enforce`
   ([06-smtp-bridge.md §8.2](06-smtp-bridge.md#82-transitions-and-rollback)),
   then publishes stage `none` (the SVCB record and policy document stay),
2. keeps serving it for at least the largest `maxAge` it ever published,
3. then removes the SVCB record and the document.

Domains SHOULD lower `maxAge` some time before planned migrations.

### 2.5 Fetch rules

Policy and API fetches are triggered by untrusted input (a `keyid` in a hop
signature, a recipient address), so they MUST be hardened against SSRF and
amplification:

- Connect only to **globally routable unicast addresses**. Addresses in the
  IANA special-purpose registries that are not globally reachable (loopback,
  private, link-local, unique-local, CGNAT, multicast, unspecified, and the
  documentation ranges) MUST NOT be used unless an administrator allowlisted
  them. The check applies to every resolved address and every connection,
  after DNS resolution (no re-resolution between check and connect).
- A domain taken from untrusted input (the domain part of a `keyid`, an
  address, a wrapped original's signature) MUST be a lowercase A-label
  domain name as in section 5.6, without port, path, userinfo or trailing
  dot, and a `kid` MUST match the syntax of section 3.1. Anything else is
  rejected before any fetch (`missing-signature` for a `keyid`).
- The policy URL is always `https://omxp.<domain>/.well-known/omxp`
  (section 2.2). `endpoint` MUST be an `https` URL; its host MAY be any
  name, because the signed policy vouches for it. `reportTo` and all other
  URLs a server fetches on behalf of the protocol MUST be under `endpoint`
  or on `omxp.<domain>`. TLS certificates are validated for the host name
  in the URL.
- HTTP redirects MUST NOT be followed.
- Policy documents larger than 256 KiB MUST be rejected. Clients SHOULD time
  out after 10 seconds per fetch. An ML-DSA-65 key takes about 2.7 KB of
  JSON, so domains SHOULD keep their policy well below the limit and drop
  the oldest retired keys first when it grows (section 3.4).
- Failed policy fetches MUST be negative-cached (RECOMMENDED: 5 minutes,
  doubling up to 1 hour), and so MUST fetched policies that the
  transparency check makes a party refuse
  ([12-transparency.md §5](12-transparency.md#5-accepting-a-policy): the
  DNSSEC exception and a refresh over a pin with proofs).
- Before a hop signature has been verified, a receiver SHOULD limit policy
  fetches per source address prefix (/64 for IPv6, /24 for IPv4;
  RECOMMENDED: 10 distinct domains and 30 fetches per minute), and forced
  refreshes per signer domain (section 4.7, unknown keys).
  The same budget applies per SMTP client for the `From`-domain lookups of
  [06-smtp-bridge.md §8.1](06-smtp-bridge.md#81-stages) (at most one lookup
  per SMTP message), and per delivery for wrapped originals and delegates
  (RECOMMENDED: 4 fetches; beyond that `deferred`, `reason: "other"`).
- One provider often holds a whole /48 (IPv6) or /16 (IPv4), and with it
  thousands of /64 budgets. A receiver SHOULD therefore also keep a
  budget per /48 and per /16 (RECOMMENDED: 10 times the per-prefix
  budget above), and SHOULD cap the number of concurrent fetches for
  domains it holds no pin for (RECOMMENDED: a quarter of its fetch
  workers), so that slow answers from new domains cannot occupy every
  worker. Beyond either it answers `deferred`, `reason: "other"`, with a
  `retryAfter`. A budget per network operator (ASN) MAY be added. Large
  clouds and CGNAT share the coarser budgets; honest new domains then
  wait a few minutes under load, while pinned domains are not affected.

## 3. Identity and signatures

### 3.1 Keys and encodings

Each domain has one or more keys, published in its policy document. Keys are
identified by `<domain>#<kid>`. OMXP/1 defines `alg: "Ed25519"`
(RFC 8032) as mandatory to implement; see section 3.5 for further
algorithms.

`use` says what a key may sign (or, for `vrf`, compute):

| `use` | Signs |
|---|---|
| `message` | Messages of the author domain (section 3.3), the domain's own policy document and the `endorsement` of new keys (section 3.4). |
| `hop` | Delivery requests (section 3.2), tunnel bindings ([06-smtp-bridge.md §5.2](06-smtp-bridge.md#52-tunnel-binding)) and direct-path candidate lists ([10-reachability.md §4.4.2](10-reachability.md#442-candidate-list)). |
| `receipt` | Receipts (section 4.6), read-consent statements (section 4.6.2) and MLS commit acceptances ([13-e2ee.md §6.4](13-e2ee.md#64-home-domain-and-commit-order)). Lets a backup host or a security gateway sign receipts without holding message or hop keys. |
| `vrf` | Nothing; computes the private log labels of user key records with ECVRF (RFC 9381, [13-e2ee.md §4.4](13-e2ee.md#44-transparency-for-user-keys)). A `vrf` key has no other `use`. |

Encodings (all REQUIRED):

- `pub` is the raw public key (32 bytes for Ed25519) in base64url without
  padding (RFC 4648 §5), never an SPKI structure.
- Signatures and timestamp tokens inside JSON (`sig`, `altSigs[].sig`,
  `endorsement.sig`, `signatures[].sig`, `tst`) are base64url without
  padding. In HTTP header fields they are RFC 8941 Byte Sequences.
- `kid` is 1 to 64 characters from `[A-Za-z0-9_-]` and unique across `keys`,
  `retired` and `revoked` of one policy. A `kid` once revoked is never
  reused.

**Signature contexts.** Except for hop signatures, every OMXP signature is
computed over

```
"OMXP/1 " || context || 0x00 || payload
```

where `context` is the ASCII string of the table below, so that a signature
made for one purpose can never verify as another:

| `context` | `payload` | Key `use` |
|---|---|---|
| `message` | The exact message bytes (section 3.3). | `message` |
| `policy` | JCS (RFC 8785) of the policy document without `signatures`. | `message` |
| `key-endorsement` | JCS of the new key object without `endorsement`. | `message` |
| `receipt` | JCS of the receipt without `sig`, `altSigs` and `tst` (section 4.6). | `receipt` |
| `read-consent` | JCS of the read-consent statement without `sig` and `altSigs` (section 4.6.2). | `receipt` |
| `tunnel-binding` | JCS of the binding without `sig` and `altSigs`. | `hop` |
| `locator` | JCS of the locator without `signatures` ([10-reachability.md §3](10-reachability.md#3-locator)). | `message` |
| `direct-path` | JCS of the candidate list without `sig` and `altSigs` ([10-reachability.md §4.4.2](10-reachability.md#442-candidate-list)). | `hop` |
| `key-set` | JCS of a log entry (`key-set`, `user-keys` or `pin-override` entry) when submitted to a log ([12-transparency.md §9.2](12-transparency.md#92-admission)). | `message` |
| `tree-head` | JCS of a tree head without `sig` ([12-transparency.md §3.2](12-transparency.md#32-tree-and-tree-heads)). | The log's key, not a domain key |
| `sealed` | The exact bytes of a sealed outer object ([13-e2ee.md §5.2](13-e2ee.md#52-outer-object)). | `message` |
| `sealed-inner` | JCS of `{ "from", "message" }`: the inner message's `from.address` and ID ([13-e2ee.md §5.1](13-e2ee.md#51-inner-message-and-its-signature)). | `message` |
| `user-keys` | JCS of a user key record without `accountSig`, `signatures` and `transparency` ([13-e2ee.md §4.3](13-e2ee.md#43-user-key-record)). | `message` |
| `user-keys-account` | The same payload, signed by the user's account key. | The account key, not a domain key |
| `account-endorsement` | JCS of a new `account` without `endorsement`, signed by the previous account key. | The account key, not a domain key |
| `mls-commit` | JCS of an MLS commit acceptance without `sig` ([13-e2ee.md §6.4](13-e2ee.md#64-home-domain-and-commit-order)). | `receipt` |
| `mls-commit-auth` | JCS of an MLS commit request or fetch without `sig` (for `clientSig`: without `sig` and `clientSig`) ([13-e2ee.md §6.4](13-e2ee.md#64-home-domain-and-commit-order)). | The group's commit-auth key of that epoch, or for `clientSig` the committing client's MLS leaf key; not a domain key |
| `pin-override` | JCS of a pin override without `sig`, `altSigs` and `proofs` ([12-transparency.md §5.1](12-transparency.md#51-overriding-a-planted-pin)). | `message` |

Hop signatures are RFC 9421 signatures and are separated by their `tag`
parameter (section 3.2).

### 3.2 Hop authentication

Every request from sender to receiver MUST carry an HTTP Message Signature
(RFC 9421) made with a `hop` key of the **delivering domain**, covering at
least `@method`, `@target-uri`, and, when the request has a body,
`content-type` and `content-digest` (RFC 9530), plus `idempotency-key` when
that header is present. A request has a body when its content is at least
one byte long; an empty body (`Content-Length: 0` or no content) counts as
no body. A `Content-Digest` header that is present is checked against the
content even when it is not required. It MUST contain a `sha-256` member,
which is the one checked; other algorithms (RFC 9530 also registers
checksums such as `crc32c`) are ignored for authentication. The signature
parameters MUST
include `created`, `keyid` (`<domain>#<kid>`), `nonce`, `alg="ed25519"`
(`alg="ml-dsa-65"` for the hybrid signature of section 3.5) and
`tag="omxp-hop"`. Receivers MUST reject signatures without them, and
signatures whose `alg` does not match the algorithm of the `keyid` key.
The RFC 9421 `expires` parameter is OPTIONAL; if present, a receiver MUST
reject the request once it has passed (`hop-clock-skew`).

`nonce` is at least 64 random bits, base64url without padding, fresh for
every request including retries. Ed25519 is deterministic and `created`
has one-second resolution, so without it a retry of the same request
within a second would produce the same signature and be rejected as a
replay.

`@target-uri` is the absolute URI under the receiver's `endpoint`. A
receiver behind a proxy or path prefix MUST reconstruct it from the
advertised URL under which this instance is reached (`endpoint`, or the
entry of `endpoints`,
[11-scaling.md §1](11-scaling.md#1-several-endpoints), that this instance
is configured to serve) plus the request path and query relative to that
URL, never from the `Host` header or the proxy-facing URI.

The receiver fetches the delivering domain's policy document (section 2.2)
to get the key. Requests with `created` more than 300 seconds off the
receiver's clock MUST be rejected. Receivers MUST keep a replay cache of
the signature values they accepted and MUST reject a request with a
signature value seen in the last 600 seconds (twice the allowed skew)
with the problem code `hop-replay` (section 4.7).

TLS client certificates are deliberately **not** used: public CAs are phasing
out the clientAuth usage, and binding identity to the domain key keeps
authentication independent of the TLS terminator.

The authenticated delivering domain is the identity for rate limits and
reputation (section 6). Which delivering domains may deliver which messages is
defined in section 3.7.

### 3.3 Message signatures

Every message is signed by the **author domain**, or by one of its
`delegates` within that delegate's scope (section 3.6).

- The signature covers the exact message bytes (section 5), in context
  `message` (section 3.1). There is no canonicalization: any change to the
  bytes breaks the signature.
- The signature is transported next to the message (section 4.3), not inside
  it.
- A receiver MUST reject a directly delivered message whose signature does
  not verify, whose key is unknown, retired or revoked, or whose signing
  domain is neither the author domain nor a delegate whose scope covers the
  message. Retired keys are only for stored, archived and wrapped messages
  (sections 3.4, 5.5) and recently queued tunnels
  ([06-smtp-bridge.md §5.4](06-smtp-bridge.md#54-receiver-verification)).
- Any change to the bytes after signing breaks the signature, so the signing
  server SHOULD sign as the last step of its outbound pipeline, after content
  inspection, DLP and disclaimers.
- A domain signature vouches for the local-part, not just the domain. Before
  signing, the author domain SHOULD check that the authenticated user is
  allowed to use the `from` address (and every `actor`, section 5.8).
  Receivers cannot check this: a domain that skips it lets its own users
  impersonate each other, and receivers can only hold the whole domain
  responsible (section 6.1).

### 3.4 Policy signatures and key lifecycle

- **Policy signatures.** `signatures` is a list of `{ "kid", "sig" }`. Each
  entry is a signature in context `policy` by an active key of this document
  with `use` `message`. A party MUST verify them before using a policy
  (section 3.5 rules for several signatures). On first contact the
  self-signature proves nothing beyond the WebPKI fetch (section 2.2); its
  value is continuity. DANE and log proofs authenticate the first contact
  ([12-transparency.md](12-transparency.md)).
- **Rotation.** A new key is published with an `endorsement`: a signature in
  context `key-endorsement` by a currently active `message` key of the same
  domain. Log the new key set and add its proofs to `transparency`
  ([12-transparency.md §3.1](12-transparency.md#31-key-set-entries)),
  publish the new key, keep signing the policy with the old key for at
  least the largest `maxAge` published, start signing with the new key,
  log the key set with the old key in `retired` (with its `validFrom` and
  `validUntil`), then move the old key to `retired`.
- **Key continuity.** A party (sender or receiver) that holds an unexpired
  cached policy for a domain accepts a fresh policy only if **all** hold:
  1. at least one entry of `signatures` verifies with a key that is an
     active `message` key in the cached policy,
  2. every key in the fresh `keys` is in the cached `keys` or carries an
     `endorsement` that verifies with an active `message` key of the cached
     policy,
  3. its `issued` is not earlier than the cached one's, and if both are
     equal, the two documents without `signatures` are identical in JCS.
     Otherwise whoever kept an older signed version (a web host, a CDN, an
     operator answering batch refreshes,
     [11-scaling.md §2](11-scaling.md#2-batched-policy-refresh-extension-policy-batch))
     could serve it again and undo a later change. And
  4. if the party accepted the cached policy with a passing transparency
     check ([12-transparency.md §5](12-transparency.md#5-accepting-a-policy)),
     the fresh one passes it too (in mode `audit` and `enforce`). A domain cannot leave the logs by
     dropping `transparency`, and an attacker cannot strip it.

  The only exception is a pin override that passes
  [12-transparency.md §5.1](12-transparency.md#51-overriding-a-planted-pin):
  it lets a policy replace a cached one that the logs show was planted.

  Because the signature covers the whole document, this protects every
  field: `keys`, `retired`, `revoked`, `endpoint`, `delegates`, `operator`,
  `bridge`, a lower `stage` or `maxAge`, and the organisation fields. A fresh
  policy that fails the rule MUST NOT replace the cached one. The party keeps
  using the cached policy, SHOULD answer deliveries signed with keys that are
  only in the fresh policy with `deferred`, `reason: "key-change"` (if only
  part 4 fails: `503` `transparency-missing` or `transparency-invalid`, the
  code of the failed check, [section 4.7](#47-errors-and-retries)), SHOULD
  alert its administrator, and MAY accept the fresh policy once the cached
  one expires. A domain that lost all of its keys therefore recovers after
  at most `maxAge`.
- **Key memory after expiry (self-protection).** An expired pin does not
  tell a new owner of a re-registered domain (drop-catching) from the old
  one. A receiver therefore keeps, for every domain whose mail it
  accepted, the last accepted `message` keys (`kid`, public key, date),
  also after the cached policy expired, for as long as it keeps any
  relationship with an address of that domain. A fresh policy continues
  the chain only if one of its active `message` keys is a remembered key,
  or is linked to a remembered key by a chain of `endorsement`s: each
  key's `endorsement` verifies with the key before it, the first is
  endorsed by a remembered key, and the keys in between are listed in
  `keys` or `retired` of the fresh policy. A domain that rotated several
  times while the receiver saw no mail of it therefore still continues
  the chain. A remembered key that appears only in `retired` or `revoked`
  without such an endorsement does not continue the chain: anyone can
  copy a public key there, but not a signature by it. A key the receiver
  has seen in `revoked` never links the chain. Without a
  chain the receiver treats the domain like a new epoch of every one of
  its addresses (section 5.6.1): its addresses count as strangers, mail
  goes to the request box with the warning `possible-new-owner`
  ([05-jmap.md §4](05-jmap.md#4-capability-urnomxpparamsjmapfirst-contact)),
  and nothing is sealed to it, until the user confirms once for the
  domain ("This domain may have a new owner"). As with an address epoch,
  the confirmation only lets the domain be used again and MUST NOT
  restore anything of the time before: no relationship, contact,
  allowlist entry (also the administrator's), account, subscription,
  read-receipt consent or key pin. Authors become known again by the
  rules of [04-first-contact.md §1.1](04-first-contact.md#11-relationship).
  Blocks, mutes and unsubscribes stay in force, so that nobody sheds
  them with new keys. Until a user confirms, the remembered keys stay
  that user's reference and the new ones do not replace them: a policy
  that chains to them again lifts the warning, and the relationships
  were never lost. With the confirmation the new keys become the
  remembered ones. An accepted pin override
  ([12-transparency.md §5.1](12-transparency.md#51-overriding-a-planted-pin))
  continues the chain. An honest domain that lost all its keys therefore
  starts over with its correspondents; nothing in the protocol tells it
  from a new owner. Receivers MUST NOT
  query registries (RDAP, WHOIS) for this: the query would tell the
  registry whom their users write with.
- **Retired keys** (`retired`) are verify-only. Each entry carries
  `validFrom` and `validUntil`. Receivers MUST NOT accept retired keys for
  direct deliveries. They exist so that stored and archived messages and
  receipts stay verifiable for years
  ([09-organizations.md §6](09-organizations.md#6-archive-integrity)).
  Domains SHOULD keep retired keys published for at least 10 years, within
  the size limit of section 2.5, and SHOULD destroy the retired private key
  at retirement.
- **No time from retired keys.** A signature by a retired key proves that the
  key signed, not when: the signer's own `date` is self-asserted, and anyone
  holding the old private key can backdate. A verifier MUST NOT treat such a
  signature as evidence of a date unless it holds independent evidence from
  inside the key's validity window (a receipt for that message ID signed by
  another domain, or an RFC 3161 timestamp token). Without it the message is
  "signed with a retired key, date not attested" (warning `retired-key`,
  [05-jmap.md §4](05-jmap.md#4-capability-urnomxpparamsjmapfirst-contact)).
  Evidence bundles
  ([09-organizations.md §11](09-organizations.md#11-evidence-bundles)) carry
  such evidence with forwarded originals and exports and define how a
  verifier grades it.
- **Revocation.** A compromised key is removed from `keys` and `retired` and
  added to `revoked` with all key fields and `compromisedSince` (RFC 3339,
  the earliest time the key may have been in other hands). Signatures by
  revoked keys MUST be treated as invalid for deliveries. A revocation
  reaches a party with its next refresh, so at most a day later at parties
  that refresh as section 2.3 recommends, and at the latest when their
  cached copy expires. In archives, a
  signature by a revoked key stays valid only if independent evidence
  (receipt or RFC 3161 timestamp, as above) dates it before
  `compromisedSince`; otherwise the archive keeps the record and marks the
  signature as revoked. The same holds for a wrapped original whose evidence
  bundle grades `dated` or `dated-by-receipt`
  ([09-organizations.md §11](09-organizations.md#11-evidence-bundles)).

### 3.5 Multiple signatures and algorithm agility

Long-lived receipts and archives must survive the day Ed25519 becomes
forgeable. Therefore every signature slot can hold several signatures:

- `OMXP-Signature` (section 4.3) is a Structured Field Dictionary (RFC 8941);
  each member is one signature (a Byte Sequence) with a `kid` parameter
  naming the key as `<domain>#<kid>`. Member names are arbitrary labels. Two
  members with the same `kid` make the header invalid.
- Hop requests MAY carry several RFC 9421 signatures with different labels.
- Receipts and tunnel bindings MAY carry `altSigs` next to `sig`; policies
  MAY carry several `signatures` entries.

A verifier MUST verify every signature whose algorithm it implements and
MUST reject the object if any of them fails. At least one signature MUST use
an algorithm the verifier implements; OMXP/1 requires an `Ed25519`
signature in every slot. For hop requests only RFC 9421 signatures with
`tag="omxp-hop"` count; signatures with another or no tag (added by a proxy
or CDN) are ignored. All signatures of one slot (all hop signatures of a
request, all members of one `OMXP-Signature`) MUST name the same
`<domain>`; otherwise the request or object is rejected (`bad-signature`).

**Hybrid post-quantum signatures (extension `pq-sig`).** A domain that
implements `pq-sig` adds an `ML-DSA-65` signature next to every Ed25519
signature it makes, never instead of it. Forging such an object needs both
algorithms broken.

- Keys: `alg: "ML-DSA-65"`, `pub` is the FIPS 204 encoded public key (1952
  bytes), base64url without padding. Signatures are 3309 bytes, base64url
  without padding in JSON and RFC 8941 Byte Sequences in headers.
- Algorithm: ML-DSA-65 of FIPS 204 in pure mode (not HashML-DSA) with an
  empty context string. The signed bytes are the same as for Ed25519,
  including the `"OMXP/1 " || context || 0x00` prefix (section 3.1).
  Signers SHOULD use the hedged (randomised) variant; verifiers do not care.
- Hop requests carry a second RFC 9421 signature with its own label,
  `alg="ml-dsa-65"`, the same covered components and its own `nonce`.
  (The `alg` value is provisional until an HTTP signature algorithm for
  ML-DSA is registered.)
- **Stripping protection.** A domain that lists `pq-sig` in its policy's
  `critical` (section 8.1) declares that all its signatures are hybrid:
  its policy MUST carry an ML-DSA-65 signature, and a verifier that
  implements `pq-sig` MUST reject any object or hop request of that domain
  whose ML-DSA-65 signature is missing. A sender delivering to such a domain
  MUST implement `pq-sig` and MUST add an ML-DSA-65 hop signature; the
  domain as receiver MUST reject hop requests without a valid one
  (`missing-signature`). For key continuity (section 3.4) with such a cached
  policy, rule 1 additionally needs an ML-DSA-65 signature that verifies with
  a cached key, so dropping `critical` from a fresh policy cannot bypass it.
- The same holds for everyone acting for such an author domain: a message
  signature by a delegate, and the hop signatures and tunnel bindings of
  its `operator` or of a delegate delivering its mail, MUST be hybrid, and
  a verifier that implements `pq-sig` MUST reject them otherwise
  (`missing-signature`), whether or not the delegate's or operator's own
  policy lists `pq-sig`. Otherwise a forged Ed25519 signature of a weaker
  delegate would still pass as mail of the author domain.
  `endorsement` has a single signature slot and stays Ed25519; the hybrid
  policy signature covers it.
- Without `critical`, ML-DSA-65 signatures are verified when present
  (as any known algorithm, see above) but their absence is accepted.
- Size: a hybrid hop signature adds about 4.5 KB of headers per request;
  receivers MUST accept request header sections of at least 16 KiB.

### 3.6 Delegates and operators

**Delegates** are domains that may sign messages whose `from` is in the author
domain, for example a newsletter or ticketing provider:

```json
"delegates": [
  { "domain": "esp.example.net", "localParts": ["news", "*-noreply"], "classes": ["bulk", "transactional"], "expires": "2027-06-30T00:00:00Z" },
  { "domain": "helpdesk.example.org", "localParts": ["support"], "classes": ["personal", "auto-reply", "notification"] }
]
```

| Field | Rules |
|---|---|
| `domain` | REQUIRED. The delegate domain; it signs with its own `message` keys. |
| `localParts` | Local-parts of `from` the delegate may use. `*` matches any run of characters. Absent means all local-parts. |
| `classes` | Message classes (section 5.7) the delegate may send. Absent means every class **except** `verification`; `verification` must be listed explicitly. |
| `expires` | RFC 3339. After it the entry MUST be ignored. |

A receiver MUST reject a message signed by a delegate if `from`, `class` or
the current time are outside the scope. For the origin binding of
verification messages only `domain`, `classes` and `expires` count
([03-verification.md §3](03-verification.md#3-origin-binding)).

An **operator** hosts many tenant domains. A tenant sets `"operator":
"hosting.example.net"`; the receiver then accepts hop signatures by the
operator domain as delivering domain for that tenant. Receivers verify
message signatures against the tenant's own `keys` (or a listed delegate's),
never against the operator's. Who generates and holds a tenant's `message`
keys is between tenant and operator; it is RECOMMENDED that operators hold
them only when the tenant lists them as a delegate and never share a key
between tenants. If they do share, a compromise of one tenant or of the
operator lets the attacker sign for every tenant with that key; this is the
tenant's risk, controlled by what it publishes in `keys`. Reputation and
limits are kept per tenant once the tenant is established; new tenants
share the budget their operator earned (section 6.1.1), so that thousands
of fresh tenants cannot each start with a full budget.

Hop signatures (section 3.2) and tunnel bindings always use `hop` keys from
the **delivering domain's own policy**: an operator or delegate that
delivers signs with its own `hop` keys, and the author domain does not list
them. Its authority to deliver comes from the author domain's `operator`
or `delegates` entry (section 3.7 rule 1), not from the key.

### 3.7 Replay protection

A valid signed message must not be re-deliverable to other recipients by
anyone but its author domain. Receivers MUST enforce:

1. **Delivering domain.** The delivering domain MUST be the author domain, the
   author domain's `operator`, or the delegate that signed this message (its
   scope covering the message). A delegate cannot deliver a message the
   author domain or another delegate signed. Anyone else (a forwarder, a list, a domain that merely holds a copy) MUST
   deliver a new message that wraps the original (section 5.5). Otherwise the
   receiver rejects the delivery with `reason: "unauthorized"`.
2. **Recipient binding.** The envelope (section 4.2), with the message ID in
   `message` and the `rcpt` list, is hop-signed by that authorised
   delivering domain. This signature is the author's authorisation to deliver
   exactly this message to exactly these recipients. Receivers MUST reject a
   message whose ID differs from the envelope's `message` (section 4.3), and
   SHOULD store the signed request body and hop signature with the message,
   so the binding can be verified later
   ([09-organizations.md §5](09-organizations.md#5-journaling)).
3. **Freshness.** Receivers MUST reject messages whose `date` is more than
   7 days in the past (the retry window is 5 days) or more than 24 hours in
   the future. A wrapped original is exempt; its wrapper is checked instead.
4. **Deduplication.** A message ID that is already stored for a recipient
   **as a direct delivery** is accepted again with an identical receipt and
   not stored twice. A copy held only as a wrapped original (section 5.5)
   does not count: a later direct delivery of the same message is stored,
   and the client MAY merge both views. Otherwise a forwarder could suppress
   the author's own delivery.

## 4. Delivery API

All endpoints are relative to `endpoint` from the policy document. Bodies are
JSON (`application/json`, following the profile in section 5.1) unless stated
otherwise. All requests are signed as in section 3.2.

### 4.1 Overview

```
Sender                                   Receiver
  │ POST /deliveries  (envelope)            │  authorisation, limits,
  │◄──────────── 201 per-recipient status, │  recipients, relationship
  │              missing blobs              │
  │ POST /deliveries/{id}/pow               │  proof of work, only if challenged
  │ PUT  /deliveries/{id}/message           │  signed message bytes
  │ PUT  /deliveries/{id}/blobs/{hash}  ... │  only missing blobs, resumable
  │ POST /deliveries/{id}/commit            │
  │◄──────────── 200 signed receipts        │
```

Small messages without blobs MAY use the fast path (section 4.5).

### 4.2 Create delivery

```http
POST /omxp/v1/deliveries
Idempotency-Key: "k7Hq2xL0"
```

```json
{
  "message": "sha256:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
  "from": "alice@example.com",
  "rcpt": ["bob@example.net", "carol@example.net"],
  "class": "personal",
  "messageSize": 4182,
  "blobs": [
    { "id": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "size": 2311040 }
  ]
}
```

- `message` is the message ID (section 5.1) of the message that will be
  uploaded. It binds the hop-signed recipient list to this message
  (section 3.7).
- `from` MUST equal the message `from.address` (for a wrapper, the wrapper's
  `from`). The receiver checks the delivering domain against it (section 3.7)
  before anything else, and again when the message arrives; a mismatch is
  rejected with `reason: "unauthorized"`.
- `rcpt` MUST only contain addresses of domains served by this receiver.
  A receiver answers any other address like an unknown recipient
  (`rejected`, `reason: "unknown-recipient"`), except for deliveries to a declared bridge operator
  ([06-smtp-bridge.md §8.4](06-smtp-bridge.md#84-bridge-operators)), which
  also carry `tunnels`: signed tunnel bindings, one or more per recipient
domain, each with at most 25 recipients. Bcc
  recipients are delivered in separate deliveries, so other recipients never
  learn about them.
- `class` MUST equal the message `class` (section 5.7). A sealed envelope
  carries `sealed` instead of `class`
  ([13-e2ee.md §5.3](13-e2ee.md#53-wraps-in-the-envelope)).
- `messageSize` plus the sum of blob sizes is the total size. The receiver
  checks it against its limits **before** any content is transferred.
  `blobs` lists every blob the message references, including wrapped originals
  and their blobs.
- `Idempotency-Key` (draft-ietf-httpapi-idempotency-key-header) is REQUIRED.
  A repeated request with the same key and the same body from the same
  delivering domain within `expires` MUST return the same delivery; the same
  key with a different body MUST be answered `422`.

Response `201 Created`:

```json
{
  "delivery": "d_01JBX6Q4ZJ8Y2W3K",
  "expires": "2026-11-01T18:00:00Z",
  "recipients": {
    "bob@example.net":   { "status": "ok", "relationship": "known" },
    "carol@example.net": { "status": "rejected", "reason": "size", "limit": 1048576 }
  },
  "missingBlobs": ["sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"]
}
```

Per-recipient `status`:

| Status | Meaning |
|---|---|
| `ok` | Will be accepted if the content is valid. |
| `rejected` | Permanent. `reason`: `unknown-recipient`, `size`, `policy`, `blocked`, `unsubscribed`, `unauthorized`, `loop`, `e2ee` ([13-e2ee.md §12](13-e2ee.md#12-problem-codes-and-reasons)). |
| `deferred` | Temporary, retry later. `retryAfter` in seconds, `reason`: `rate`, `reputation`, `quota`, `key-change` or `other`. |
| `challenge` | Proof of work required; answered with `POST /deliveries/{id}/pow`, see [04-first-contact.md §1.3](04-first-contact.md#13-proof-of-work-optional). |

`relationship` follows the privacy rules of
[02-limits.md §4](02-limits.md#4-privacy-rules); receivers MAY omit it.
`epoch` (with `ok`) is the recipient address's current epoch (section
5.6.1); a sender that knew another epoch MUST NOT treat the recipient as
the correspondent it knew, SHOULD stop before uploading and ask the
author to confirm the new owner (section 5.6.1), and for a sealed message
MUST do so ([13-e2ee.md §5.5](13-e2ee.md#55-sending-rules) rule 7).

If all recipients are rejected the receiver MAY answer `422` without creating a
delivery. Rules on what `unknown-recipient` may reveal are in
[07-security.md](07-security.md#recipient-enumeration).

`missingBlobs` lists blobs the receiver needs. A receiver MAY omit blobs it
already holds, **but only blobs it previously received from the same
delivering domain**, and on multi-tenant receivers also for the same author
domain (see [07-security.md](07-security.md#blob-deduplication-oracle)).

### 4.3 Upload message

```http
PUT /omxp/v1/deliveries/{id}/message
Content-Type: application/omxp-message+json
OMXP-Signature: s1=:BASE64:;kid="example.com#2026b"
```

Body: the exact message bytes (section 5). `OMXP-Signature` carries the message
signatures (sections 3.3, 3.5). A sealed message is uploaded as
`application/omxp-sealed+json` with its `sealed` signature; the checks
below then apply to the outer object as
[13-e2ee.md §5.6](13-e2ee.md#56-receiving-rules) says. The receiver MUST verify that the SHA-256 of
the body equals the envelope's `message` (else `422`), that the length equals
`messageSize`, that `from` and `class` match the envelope, and that the
declared blobs are exactly the referenced ones: every blob the message
references is declared with the same size as in `attachments[].size`, and
every declared blob is referenced by the message or, transitively, by a
wrapped original (a receiver MAY accept declared blobs below the outermost
original without parsing deeper; those layers then get `limit`,
section 5.5.1).

### 4.4 Upload blobs

```http
PUT /omxp/v1/deliveries/{id}/blobs/{hash}
Content-Type: application/octet-stream
```

- The body is the raw blob, no transfer encoding.
- The receiver MUST verify the SHA-256 hash and the declared size once the
  blob is complete, and abort the upload as soon as the size is exceeded.
- A `PUT` whose body is shorter than the declared size starts a chunked
  upload: the receiver keeps it as the first chunk and checks the hash
  only when the offset reaches the declared size. A blob in `missingBlobs`
  that has received no bytes yet has offset 0, so a sender MAY also start
  with `PATCH` and `Upload-Offset: 0`.
- Interrupted uploads are resumed with `HEAD` (returns `Upload-Offset`) and
  `PATCH` with `Upload-Offset`, using the headers of the IETF resumable
  uploads draft (draft-ietf-httpbis-resumable-upload) but deliberately
  differing from it in what is kept. The unit of resumption is one
  complete request: each `PUT` or `PATCH` is hop-signed and its
  `Content-Digest` covers exactly its own body, so the receiver appends the
  bytes only after the whole body arrived and the digest matched. A request
  cut off mid-body is discarded and `Upload-Offset` stays at the end of the
  last complete request. A `PATCH` whose `Upload-Offset` differs from the
  current offset is answered `409` (`conflict`). Senders that expect
  interruptions send the blob in several `PATCH` requests.
- Blobs MAY be uploaded in parallel.

### 4.5 Commit and fast path

```http
POST /omxp/v1/deliveries/{id}/commit
```

The receiver verifies that the message and all missing blobs are present and
valid, stores the message for each accepted recipient and answers `200` with
receipts (section 4.6). After a successful commit the receiver is responsible
for the message, exactly like after an SMTP `250` reply.

Commit is idempotent: repeating it for a committed delivery MUST return the
same receipts and MUST NOT store the message again. A sender that lost the
response therefore simply repeats the commit. A receiver MUST keep
answering a repeated commit at least until the delivery's `expires`. If a
repeated commit still gets `404`, the sender starts over with a new
create; deduplication (section 3.7 rule 4) returns identical receipts for
recipients that already hold the message.

Fast path: a sender MAY send envelope, message and signature in one request if
the message has no blobs and is smaller than 64 KiB:

```http
POST /omxp/v1/deliveries?commit=1
Content-Type: multipart/mixed; boundary=...
```

with two parts, the envelope (`application/json`) and the message
(`application/omxp-message+json` with `OMXP-Signature`). The hop signature
covers the whole multipart body, and all checks of sections 4.2 and 4.3
apply. The response is the commit response. Since there is no create
response, every recipient the envelope checks reject gets a signed
`rejected` receipt with its `reason` in that commit response. If all
recipients are rejected the receiver MAY answer `422` (`all-rejected`)
instead. Verification codes SHOULD use the fast path.

Uncommitted deliveries expire at `expires` and are deleted by the receiver.

### 4.6 Receipts

```json
{
  "receipts": [
    {
      "message": "sha256:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
      "rcpt": "bob@example.net",
      "status": "delivered",
      "at": "2026-11-01T17:02:11Z",
      "by": "example.net#rcpt1",
      "sig": "BASE64URL..."
    }
  ]
}
```

- `message` is the SHA-256 of the message bytes, which is also the message ID.
- `status` is `delivered`, `rejected` (with `reason`), `relayed` (a declared
  bridge operator accepted the message for SMTP,
  [06-smtp-bridge.md §8.4](06-smtp-bridge.md#84-bridge-operators)) or, in
  later updates, `displayed` or `declined` (section 4.6.1).
- `epoch` (OPTIONAL): the recipient address's epoch when the receipt was
  made (section 5.6.1). Receivers that recycle addresses SHOULD set it.
- `duplicateOf` (OPTIONAL, only with `delivered`): the message was accepted
  but not stored because the recipient already holds the message with this
  ID (a loop or a wrapped copy of a stored message, section 5.5).
- `by` is a key with `use: receipt` of the domain that makes the statement:
  the recipient's domain, or for `relayed` and its later updates the bridge
  operator's domain. A receipt is that domain's signed statement, nobody
  else's.
- `sig` is a signature by that key in context `receipt` (section 3.1) over
  the JCS-canonical (RFC 8785) receipt without `sig`, `altSigs` and `tst`;
  it covers `evidence` and `ial` when present. `altSigs`
  (`[{ "by", "sig" }]`) holds additional signatures over the same payload
  (section 3.5).
- `evidence`, `ial` and `tst` are defined by the proof-of-delivery profile
  ([09-organizations.md §9](09-organizations.md#9-proof-of-delivery-profile)).
  `tst` is computed last, over the receipt including `sig` and `altSigs`.

The sending server stores receipts and makes them available to the author's
client (see [05-jmap.md](05-jmap.md)).

**Later status.** Status updates are sent as hop-signed
`POST <author endpoint>/receipts` with the body `{ "receipts": [...] }`,
where `<author endpoint>` is the `endpoint` of the author domain's policy
(not of a delegate or operator). An author MUST ignore updates whose `by`
domain is not the recipient's domain (or, after `relayed`, the declared
bridge that issued it). Three kinds exist:

- `delivered` or `rejected` after `relayed`, sent by a bridge operator once
  the SMTP outcome is known.
- `displayed` or `declined`, the one answer to a read-receipt request
  (section 4.6.1).
- `displayed` or `declined` in a thread with mutual read receipts
  (section 4.6.2). These also go to participants other than the author,
  to the `endpoint` of each participant domain's policy, and the body
  carries `readConsents` (section 4.6.2) next to `receipts`.

**Who may send.** For every receipt in the body, the hop signer (section
3.2) MUST be the domain of its `by` or the `operator` that domain's policy
declares (section 3.6). Otherwise the receiver answers `unauthorized`
(403) and takes nothing from the body. With the rule above, a status
therefore counts only if it comes from the recipient's domain, its
operator, or the bridge operator that issued `relayed` for that message
and recipient; a mutual answer to a participant other than the author
likewise only from the answering participant's domain or its operator. A
statement in `readConsents` counts only if the hop signer is its
participant's domain or that domain's operator; other statements are
ignored without failing the request.

**Size.** A body carries at most 200 receipts, at most 40 statements
in `readConsents` and receipts of at most 8 distinct `by` domains (each
costs the receiver a policy fetch), and is at most 1 MiB (section 5.1). Receivers MUST
accept bodies within these limits and MAY reject larger ones with
`too-large` (413). A sender with more MUST split them over several
bodies. Every receipt and statement is valid on its own, so splitting
changes nothing else.

### 4.6.1 Read receipts

A read receipt exists only on the author's request and only with the
recipient's consent. The author asks with the message field
`readReceipt: "requested"` (section 5.2). The field is inside the signed
message, so nobody on the path can add or remove it. It is the only thing
the author controls: there is no field for a deadline, a reminder or a
required answer, and an author cannot make a recipient answer. Only the
`readReceipt` of the message the receiver issued `delivered` for counts; a
`readReceipt` inside a wrapped original (section 5.5) is never a request,
and clients do not offer agreement for it.

A request is **open** for each recipient whose commit response
(section 4.5) holds a `delivered` receipt without `duplicateOf` for the
message. `D` is that receipt's `at`. Two fixed periods follow from `D`;
they are protocol constants, and neither side can shorten or extend them:

| Period | From | Until |
|---|---|---|
| Decision window | `D` | `D` + 259 200 s (3 days), end excluded |
| Answer window for `declined` | `D` + 259 200 s | `D` + 432 000 s (5 days), end included |

Every open request gets **exactly one** answer, as a later status update
(section 4.6) signed by the recipient's domain:

- `displayed`: the recipient agreed inside the decision window. It is sent
  at once, and its `at` is the time of agreement. It tells the author that
  and when the recipient read the message, which agreeing means anyway.
- `declined`: every other case. It carries no `reason` and no `evidence`.

**Receiver rules.** A conforming receiver MUST:

1. Send `displayed` only for an open request, only inside the decision
   window and only after the recipient agreed, by hand or by a setting
   (rule 5), or for a mutual request (section 4.6.2). Without a request it
   never sends `displayed`, whatever the recipient's settings.
2. When it issues the `delivered` receipt, draw the time of `declined`
   from a CSPRNG, uniformly over the whole seconds of the answer window,
   independently for each recipient, and store it with the request.
   Nothing that happens later changes that time. The request and its time
   are stored durably and apart from the message: deleting or moving the
   message, expiry of the request box or the hidden mailbox, a silent
   block, closing the account and a restart do not remove them.
3. Send `declined` at that time, with `at` set to it, unless `displayed`
   was sent. This holds for every reason: the recipient answered "no", did
   not react, never opened the message, or a setting declines; the author
   is silently blocked
   ([09-organizations.md §9.1](09-organizations.md#91-evidence-and-silent-blocks));
   the message is still in the request box
   ([04-first-contact.md §1.2](04-first-contact.md#12-request-box)); the
   message was deleted or the account closed; the request is over the cap
   of rule 6. It never sends both answers and never a second one; retries (section 4.7)
   repeat the same signed receipt.
4. Offer agreement only inside the decision window and only for messages
   in a mailbox the recipient reads normally, not in the request box or
   the hidden mailbox of a silent block. A message accepted from the
   request box can be agreed to for the rest of the window.
5. Let the administrator decline all requests (for the server or a
   domain), and let each recipient decline all requests or those of chosen
   authors. It MAY let a recipient agree automatically for chosen authors;
   `displayed` is then sent when the message is first displayed inside the
   decision window, that is, when a client of the recipient shows it to the
   recipient on any device. Fetches by agents or the server, notifications
   and previews in them, filters, and `$seen` set by rules do not count.
   Automatic agreement is off by default, applies only to requests
   delivered after it was turned on, and answers only the one request: it
   issues no `on`, so it neither starts nor joins a round of mutual read
   receipts (section 4.6.2), also not for a request of a running round. Only the recipient
   in person, the owner of the mailbox, can agree, end mutual read
   receipts or change these settings: no delegate, not even a person with
   `send: as` ([09-organizations.md §3](09-organizations.md#3-delegation-and-agents)),
   and never an agent. A mailbox without a single owner (a shared mailbox)
   cannot agree; its requests end in `declined`.
6. Offer agreement for at most 100 requests per recipient and author
   address (`from.address`) whose `D` lies within the last 432 000 s.
   Further requests still get `declined` at their drawn time (rule 3), but
   the recipient cannot agree to them, by hand or automatically. The count
   includes answered requests, so it depends only on how many requests that
   one author sent, never on what the recipient did or on other authors of
   the same domain. It SHOULD send `declined` answers that are due at about
   the same time for one author domain in one request; bundling only delays
   sending and never sends before or changes `at`.

**Sealed messages.** In an end-to-end encrypted message `readReceipt` is
inside the encryption, so a receiver may not see whether a request
exists. Every receiver that implements `e2ee` MUST therefore draw a time
of `declined` (rule 2) for every sealed message and MLS application
message delivered directly to a recipient (not MLS Commits, Welcomes or
list deliveries) and send it at that time (rule 3) unless `displayed` was sent,
whether or not the message carried a request; a request it can read gets
no second answer. Bundling (rule 6) applies
([13-e2ee.md §10.2](13-e2ee.md#102-receipts-and-read-receipts)).

**Changing the answer.** Until something is sent, the recipient can
change their mind: a "no" in the client is local, is never sent and does
not stop the recipient from agreeing later inside the decision window. A
sent answer is final. `displayed` (a "yes") cannot be taken back, and once
`declined` was sent the request is over. Agreeing later to future
requests, by hand or by a setting, changes nothing for requests already
answered or already declined.

Why `declined` is safe: its time is fixed at delivery, before anyone could
read the message, so a "no" three minutes after delivery, a message never
opened, a declining setting and a blocked author all produce the same
answer at an equally random time. `declined` tells the author nothing
beyond the request having ended without consent.

**Author rules.** The author's server MUST ignore a `displayed` or
`declined` update (after checking it as in section 4.6) that:

- answers no open request: the message had no `readReceipt`, or the
  recipient has no `delivered` receipt without `duplicateOf` for it;
- follows an answer it already accepted for the same message and
  recipient;
- is a `displayed` whose `at` is outside the decision window, or a
  `declined` whose `at` is outside the answer window.

Answers to messages without `readReceipt` that reach the author in a
thread with mutual read receipts are checked by section 4.6.2 instead.
Ignoring an update does not fail the request that carried it. A request
without an accepted answer by `D` + 864 000 s (the answer window plus the
retry window of section 4.7) counts as declined. Bridge operators do not
answer requests; after `relayed` no request is open.

The author's server can check only the signature, the request and the
times. Whether a receiver drew the time at random, asked the recipient or
offered the settings, only that receiver knows. A receiver that deviates,
for example by sending `declined` right after a click or `displayed`
without consent, exposes only its own users' reading habits.

Display (RECOMMENDED, [05-jmap.md §2](05-jmap.md#2-capability-urnomxpparamsjmapreceipts)):
before the recipient agrees, clients show "If you agree, you and the
others who agree in this thread see when each of you read messages." and
"The answer is sent by your server." Before the author asks, they show
"If you ask, you also send read receipts in this thread to everyone who
agrees." After the decision window they show no button, at most
"expired". Author clients show `declined` and a request that counts as
declined the same neutral way ("no read receipt"), without a reason;
there is none to show. They SHOULD show "no read receipt" from `D` +
432 000 s (5 days) on, and still accept a valid answer that arrives later
by retry until `D` + 864 000 s (10 days).

Only the owner of the author mailbox can ask, since asking is consent to
mutual read receipts (section 4.6.2): the author domain sets
`readReceipt` only for messages its owner submits in person, never for a
delegate or an agent. A message with an `actor` entry carries neither
`readReceipt` nor `readConsents`; receivers reject it like any message
that breaks the schema.

### 4.6.2 Mutual read receipts in a thread

Asking is an offer, and agreeing accepts it for the whole thread. Whoever
asks for a read receipt (section 4.6.1) also gives read receipts in that
thread (`thread`, section 5.3). A recipient who agrees to a request
agrees for the whole thread and in both directions. From then on every
further message in the thread between those who agreed is answered
automatically, without a new request: `displayed` when it is first
displayed, otherwise `declined` as in section 4.6.1. In a group thread
the answers go to everyone who agreed, not only to the author, so they
all see who read what ("read by"). Whoever did not agree gives nothing
away and sees only who agreed (see Privacy below). This runs in
**rounds**: once ended, a new request in the thread can start a new
round, in which only new agreement counts.

**Read-consent statement.** Agreement and its end are signed statements
of the participant's domain, made with a key with `use: receipt` in
context `read-consent` (section 3.1):

```json
{
  "thread": "t_0193f2a4-6c1e-7b52-9a4d-8f1e2c3b4a5d",
  "round": "sha256:4cf724a4327571a39d55ef8985bc7473c2f9e07373994e3a37aa04c1e884977b",
  "participant": "bob@example.net",
  "state": "on",
  "by": "example.net#rcpt1",
  "sig": "BASE64URL..."
}
```

- `participant` is the address that agrees (`on`) or ends (`off`).
  The domain of `by` MUST be the domain of `participant`; `altSigs`
  works as for receipts.
- `round` is the message ID (section 5.1) of the request that started the
  round (see Rounds below). A statement counts only in that round: an old
  `on` never counts in a later round, and an old `off` never ends one.
- There is no time in the statement. Only the set matters: `off` is
  final for the round, so order does not count, and the round replaces
  any need to trust a timestamp. An `on` from agreeing by hand still tells
  that its participant opened the message they agreed to (see Privacy
  below).
- A participant's domain issues `on` only when the owner of the mailbox
  asks for a read receipt in a running round (the author's own offer) or
  agrees by hand to a request (section 4.6.1 rule 5), and only for the
  round that request belongs to. Automatic agreement by a setting never
  issues `on`: it answers the one request and neither starts nor joins a
  round. The domain issues `off` when the owner ends mutual read receipts.
  Neither can be withdrawn.

**Rounds.** A request (a `personal` message with `readReceipt`) whose
`readConsents` hold no `on` of its author **starts** a round, named by
the request's own message ID. The signed request is its author's consent
for that round; it cannot carry an `on` for itself, since the statement
would change the ID. A request that carries one `on` of its author
belongs to the round that statement names; one that carries several
belongs to none and is one-way only (section 4.6.1). A message without
`readReceipt` never starts a round.

For each of its users, a server keeps at most one **current round** per
thread, and the user takes part only in it:

- When the owner agrees by hand to a request of another round, and the
  user has no current round, or it is ended, or the owner is its only
  member (nobody else agreed in it), the request's round becomes the
  current round, unless the server already knows that round as ended (a
  round the user left, or a counting `off` as below). That request is the
  **seed**. A current round that is not ended and has no other member is
  left: the server issues the owner's `off` for it and sends that `off` at
  once to the domains of the participants of that round it knows, so that
  nobody joins it later. A lone round therefore never blocks the thread.
- When the owner asks and the current round is not ended, the request
  belongs to it: the author's server puts the owner's `on` for it into the
  request. Otherwise the request starts a new round, which becomes the
  current round with that request as the seed. A user who never agreed
  in a running round joins it only by agreeing to one of its requests;
  asking starts a new one.
- Agreeing to a request whose author is not a participant of its round
  (below) is one-way only (section 4.6.1) and issues no `on`. While the
  current round is not ended and has a member other than the owner,
  agreeing to a request of another round is one-way only too.

If two users ask at the same time and each agrees to the other's request
before seeing the other's agreement, both leave their lone round with an
`off`, so both rounds end; the next request starts a round that works.
This loses mutual read receipts for a moment, never privacy.

The seed is always a signed request the owner agreed to or sent, never
the first message that happens to carry the thread ID: a message from a
stranger with a copied thread ID never seeds a round, even if it arrives
first, and cannot displace the real request.

**Participants and the consent set.** For a server holding messages of a
thread for one of its users, the **participants** of the current round
grow by invitation, from the seed on, in the order the server got the
messages: the author of the seed and the addresses it names (`from`,
`to`, `cc`) are participants, and a later message whose author already is
a participant makes the addresses it names participants. Messages the
server got before the seed add no one. A message whose author is not a
participant adds no one, even if it replies (`inReplyTo`) to a message of
the thread: clients may still group it in the thread (section 5.3), but
for mutual read receipts it does not belong to the round. A message
**belongs** to the current round if the server got it at or after the
seed and its author is a participant. Neither a copied thread ID, a
known message ID nor a copied round therefore makes anyone a participant;
only someone already in the round can invite. A statement counts only if
its signature is valid, its `round` is the current round and its
`participant` is a participant; a server MAY keep other valid statements
of the round and count them once their participant is invited. If the
seed does not start the round (it carries its author's `on` for a round
already running), its author alone cannot vouch for others: the `on` of a
participant other than the seed's author and the owner counts only once
the server got that `on` from the participant's own domain, in a message
of the thread that the participant wrote or in the body of
`POST .../receipts` from that domain or its operator (section 4.6). A copy of someone's `on` in another
author's message then never makes them a member. The
**consent set** is the set of participants with a counting `on`, the
author of the request that started the round included if the server holds
that request. The round is **ended** once a counting `off` is known from
a participant who is also in the consent set; an `off` from anyone else is
ignored. Once ended, the round stays ended for everyone: there are no
more mutual answers in it, its requests are one-way (section 4.6.1 only)
and agreeing to them issues no `on`. A new request can start a new round
(see Restarting below).

**Distribution.** Statements travel two ways:

- In the message field `readConsents` (section 5.2): the author's server
  puts in every `personal` message of the thread the counting statements
  of the author's current round it knows for the participants that the
  message names (`from`, `to`, `cc`), at most two per address, and never
  statements of another round. A request in a round that is not ended
  MUST carry the author's own `on` for it; a request that starts a round
  carries no `on` of its author.
- In the body of `POST .../receipts` (section 4.6), next to `receipts`,
  as `readConsents`. A server MUST add its own participant's `on` to
  every body that carries mutual answers of a round that is not ended,
  sends that `on` with the `displayed` that agrees to a request, and
  sends an `off` at once to the domains of all members of the consent set
  it knows. Once it knows the round is ended, a body carries an `on` for
  it only next to the `declined` still due by rule 3 of Mutual answers
  below, so that members who never got that `on` can check them. A
  receiver uses an `on` for a round it knows as ended only to check
  `declined` answers in the same body: it never adds anyone to the
  consent set and is not kept.

Statements of a wrapped original (section 5.5) never count: forwarding a
message does not carry anyone's consent to new recipients.

**Mutual answers.** When a server issues the `delivered` receipt (without
`duplicateOf`) for a message M of class `personal` in a thread, for a
recipient R named in `to` or `cc`, it computes the **audience**: the
members of the consent set of R's current round, other than R, that M
names as author, `to` or `cc`. The audience is empty if R has no current
round or it is ended, if M does not belong to it (see above), if R is not
in the consent set, if R is not named in `to` or `cc` (a recipient the author
did not name never takes part), if M names more than 20 distinct
addresses in `from`, `to` and `cc` together, or if M carries `readReceipt`
and either its round (see Rounds) is not R's current round (for example a
request that starts a new round) or its author is not in the consent set.
Such a request is one-way only (section 4.6.1): R answers it with
`displayed` only by agreeing by hand, never on display. If the audience is not empty
and M's `from.address` is below the cap of section 4.6.1 rule 6 for R, the
server opens a mutual request for M and R, with the same rules as a
requested one (section 4.6.1): the time of `declined` drawn at delivery,
durable storage, no agreement from the request box or the hidden mailbox.
At or over the cap it opens no mutual request and sends nothing to the
audience; a `readReceipt` in M is then a one-way request as in section
4.6.1 (over the cap, so it ends in `declined`). Whether the cap is reached
depends only on the author's sending, never on R's reading, and members
show "no read receipt" either way. Then:

1. It sends `displayed` when a client of R first displays M inside the
   decision window (as for automatic agreement, rule 5), and otherwise
   `declined` at the drawn time. It is one signed receipt per M and R,
   sent to every member of the audience (after an end, see rule 3). If M
   also carries `readReceipt`, the author is part of the audience and
   this is the one answer to that request.
2. The audience is fixed at delivery. A participant who agrees later gets
   answers only for messages delivered after that. Agreement applies to
   the future only, never to messages already delivered.
3. Once it knows the round is ended, it sends no more `displayed` for
   the round: its open mutual requests can no longer be answered with
   `displayed` and end in `declined` at their drawn time, sent to the
   whole audience. An open request that M's `readReceipt` also made stays
   open for the author alone: only the author gets an answer (`displayed`
   on agreement by hand, otherwise `declined` at the drawn time), and the
   other members of the audience get none for M and R and show "no read
   receipt".
4. It MUST send mutual answers only to members of the audience, after
   checking their `on` statements as above. It never sends them to an
   address that did not agree, nor to one the message does not name.

A server that receives a mutual answer for a message M of the thread,
for its user X, MUST ignore it unless:

- M belongs to X's current round (see above);
- its signature and `by` are valid as in section 4.6, and `rcpt` is
  named in `to` or `cc` of M and is not X;
- X is named in M (author, `to` or `cc`), and X and `rcpt` are both in
  the consent set it knows (the `on` of `rcpt` may come in the same body;
  after the end such an `on` counts only for a `declined`, see
  Distribution);
- it is the first answer for M and `rcpt` it accepts;
- `at` lies between M's `date` minus 86 400 s and M's `date` plus
  1 036 800 s (the 7-day freshness limit of section 3.7 plus the answer
  window), and a `displayed` arrives while the round is not ended.

The author of M checks an answer to its own `readReceipt` as in section
4.6.1. Ignoring an answer does not fail the request that carried it.

**Ending.** Any member of the consent set can end the current round at
any time; it then ends for all participants. Answers already sent stay
valid. A `displayed` that crosses an `off` on the way is ignored by
servers that already know the `off`; that loses a read receipt, never
privacy.

**Restarting.** After the end, mutual read receipts in the thread are off
until a new request starts a new round: the author's server sends it
without the author's `on`, so it starts a round named by its own ID. Only
those who agree to it by hand (or to a later request of that round) are
members; agreement from before the end never carries over, since every
old statement names the old round. Neither an old `on` nor an old `off`
can be replayed into the new round, and an old request, re-sent or
copied, still belongs to the old, ended round. A member of the old round
who does not agree again gives nothing away, exactly like a participant
who never agreed.

**What cannot be checked.** Nobody can check that another server really
sends `displayed` when its user reads. A server that cheats looks the same
as a user who does not read: it harms fairness, never anyone else's
privacy, because nobody sends it anything it did not agree to. There is no
automatic end when one side never answers: such an end would be visible
to all participants and would reveal, also to those who did not agree,
that someone did not read. Clients MAY show their own user that a member
has sent no `displayed` for a while; that user sees those answers anyway.

**Limits.** At most 20 addresses per message take part, so one answer
goes to at most 19 domains and a message carries at most 40 statements.
Larger groups are typically lists or announcements, where read states
serve surveillance rather than conversation; there only one-way requests
apply. Mutual requests count towards the cap of section 4.6.1 rule 6 for
the author of each message, and over the cap no mutual request opens, so
one author can make each recipient send at most 100 mutual answers in 5
days.

**Privacy.** Agreeing reveals reading times to the other members; that is
the point, and the consent set itself is visible to every participant on
purpose. Because agreeing by hand happens while the message is open, the
`on` it issues also shows every participant, including those who did not
agree, that its participant opened the message they agreed to, at the
latest by the date of the next message that carries the statement. That
is the only reading event visible to them. Nothing else changes: a
participant who did not agree issues no statement and no answer and gets
no answer. Their answers to requests
stay `declined` at the time drawn at delivery, so not agreeing, ending
by someone else and a silent block
([09-organizations.md §9.1](09-organizations.md#91-evidence-and-silent-blocks),
blocked messages are never displayed) look alike. Statements carry no
time, travel inside later messages to those who did not agree, and name
only addresses the message already names.

Display (RECOMMENDED, [05-jmap.md §2.4](05-jmap.md#24-mutual-read-receipts)):
clients show who is in the consent set, a "read by" list per message for
members, and a button to end mutual read receipts in the thread.

### 4.7 Errors and retries

HTTP errors use `application/problem+json` (RFC 9457) with an additional
`omxp` member carrying one of the stable error codes below. The HTTP status
alone decides the sender's action; the code says why. Senders MUST treat an
unknown code like any other problem with the same status. Codes outside
this table use `<extension>:<name>`. Negative test vectors use the same
codes.

**Unknown keys.** A `kid` missing from the cached policy may be a fresh
key rotation, so the receiver MUST refresh the signer's policy before
answering, unless it refreshed that domain's policy within the last
minute (RECOMMENDED; at most one forced refresh per signer domain per
minute, whatever `kid` is asked for). Otherwise anyone could make every
receiver fetch a chosen domain's policy with random `kid` values. Inside
that minute the answer is `policy-fetch-failure` with `Retry-After`. Only
if the refreshed policy also lacks the `kid` is the answer
`unknown-key` (401). If the refresh fails, the answer is
`policy-fetch-failure` (503 with `Retry-After`), so the sender retries
instead of bouncing. A receiver that holds an administrator-pinned policy
(no fetch) answers `unknown-key` directly.

When a request has several faults, a receiver MAY report any one of them;
senders and test suites MUST NOT depend on an order between codes.

| `omxp` | HTTP | Meaning |
|---|---|---|
| `invalid-json` | 400 | Not valid JSON or not UTF-8 (section 5.1). |
| `too-large` | 413 | Document over its size limit (section 5.1), or a receipts body over its limits (section 4.6). |
| `too-deep` | 400 | Nesting over 32 levels. |
| `duplicate-key` | 400 | Duplicate object key. |
| `invalid-number` | 400 | Fraction, exponent or integer outside ±(2^53−1). |
| `invalid-string` | 400 | Lone surrogate, noncharacter or `\u0000`. |
| `schema` | 400 | Violates the schema or a field rule (including a timestamp not in UTC). |
| `invalid-address` | 400 | Address outside section 5.6. |
| `invalid-display-string` | 400 | Display string outside section 5.6. |
| `invalid-file-name` | 400 | File name outside section 5.6. |
| `dangling-cid` | 400 | `cid:` reference without a matching attachment (section 5.2). |
| `undeclared-blob` | 400 | Referenced and declared blobs differ (section 4.3). |
| `envelope-mismatch` | 400 | `from`, `class` or size differ between envelope and message, or between tunnel binding and message. |
| `tunnel-invalid` | 400 | Tunnel structure or binding invalid ([06-smtp-bridge.md §5](06-smtp-bridge.md#5-tunnelled-omxp)). |
| `tunnel-recipient` | 400 | Recipient not in the tunnel binding. |
| `bad-signature` | 401 | A signature does not verify. |
| `missing-signature` | 401 | Required signature, covered component or parameter missing (section 3.2). |
| `unknown-key` | 401 | `kid` not in the signer's policy, also after a successful refresh of it. |
| `retired-key` | 401 | Key retired for this purpose (section 3.4). |
| `revoked-key` | 401 | Key revoked (section 3.4). |
| `wrong-key-use` | 401 | Key `use` does not match the signature context (section 3.1). |
| `hop-clock-skew` | 401 | `created` more than 300 s off, or `expires` passed (section 3.2); also a direct-path candidate list outside its window ([10-reachability.md §4.4.2](10-reachability.md#442-candidate-list)). |
| `hop-replay` | 401 | Hop signature value already seen (section 3.2). |
| `digest-mismatch` | 401 | `Content-Digest` does not match the body. |
| `unauthorized` | 403 | Delivering domain or signer not allowed (sections 3.6, 3.7), also for a receipts body (section 4.6). |
| `no-omxp` | 403 | The domain does not use OMXP. |
| `not-found` | 404 | Unknown delivery or blob. |
| `conflict` | 409 | Wrong `Upload-Offset`, or delivery in the wrong state. |
| `size` | 413 | Over a declared or advertised size limit. |
| `stale` | 422 | `date` more than 7 days old (section 3.7). |
| `future` | 422 | `date` more than 24 hours ahead. |
| `loop` | 422 | Loop detected (section 5.5). |
| `message-id-mismatch` | 422 | Message hash differs from the envelope's `message` (section 4.3). |
| `idempotency-key` | 422 | Same `Idempotency-Key`, different body (section 4.2). |
| `all-rejected` | 422 | Every recipient rejected (sections 4.2, 4.5). |
| `incomplete` | 422 | Commit before message and blobs are complete. |
| `blob-mismatch` | 422 | Blob hash or size differs from the declaration. |
| `unsupported-extension` | 422 | A `critical` extension is not implemented (section 8.1). |
| `policy-fetch-failure` | 503 | The delivering domain's policy could not be fetched. |
| `policy-invalid` | 503 | That policy is invalid or fails continuity (section 3.4). |
| `key-change` | 503 | That domain's keys changed and are not yet verifiable (section 3.4). |
| `transparency-missing` | 503 | That domain's policy lacks valid log proofs from two operators, and the receiver refuses it: its `_omxp` is DNSSEC-validated without DANE, or the receiver pinned a policy with proofs ([12-transparency.md §5](12-transparency.md#5-accepting-a-policy)). Otherwise missing proofs are no error. |
| `transparency-invalid` | 503 | As `transparency-missing`, for a log proof that does not verify or does not cover the keys ([12-transparency.md §4.2](12-transparency.md#42-verification)). |
| `dnssec-bogus` | 503 | DNSSEC validation failed (section 2.3). |
| `address-not-allowed` | 503 | That domain's policy host resolves to a forbidden address (section 2.5). |
| `no-keys`, `sealed-invalid`, `sealed-mismatch`, `mls-epoch`, `mls-unknown-group`, `mls-auth` | 404, 400, 422, 409, 404, 403 | End-to-end encryption ([13-e2ee.md §12](13-e2ee.md#12-problem-codes-and-reasons)). |

`503` problems carry `Retry-After`.

| HTTP | Sender action |
|---|---|
| 409 (`conflict`) on an upload | Not a failure: re-read the offset with `HEAD` (section 4.4) and continue. |
| 404 on a repeated commit | Start over with a new create (section 4.5). |
| other 4xx except 408, 425, 429 | Permanent failure for all recipients of the delivery. Report to the author. |
| 408, 425, 429, 5xx, network error | Retry with exponential backoff (start 1 min, cap 1 h), honoring `Retry-After`. Give up after 5 days. Retries reuse the `Idempotency-Key`. |

There are no bounce messages. The author's server reports failures to the
author directly (as a local notification or a locally generated message).

If the policy stage is `testing`, the sender MAY switch to SMTP after OMXP
failed for a delivery. At stage ≥ `coexist` it MUST NOT.

## 5. Message format

### 5.1 Encoding

A message is a UTF-8 encoded JSON object. Its bytes are signed and hashed as
they are; senders SHOULD produce compact JSON without insignificant
whitespace. Every OMXP JSON document (messages, envelopes, policies,
receipts) MUST follow the I-JSON profile (RFC 7493) plus these rules, and
receivers MUST reject documents that do not:

- no byte order mark, valid UTF-8 only, no lone surrogates, no Unicode
  noncharacters, no `\u0000`,
- no duplicate object keys,
- numbers are integers within ±(2^53−1); OMXP defines no fractional numbers
  (amounts in [08-structured-content.md](08-structured-content.md) are decimal
  strings),
- nesting at most 32 levels; the top-level object or array is level 1, so
  32 nested arrays are allowed and 33 are not,
- messages at most 1 MiB (larger body content goes into blobs), policies
  at most 256 KiB (section 2.5), every other document (envelopes, receipt
  and report bodies) at most 1 MiB; receivers MUST accept documents up to
  these sizes (within their advertised limits, such as `maxRecipients`)
  and MAY reject larger ones with `too-large`,
- no unknown fields in the reserved namespace (keys without a `:`). Extension
  fields use `<extension>:<name>` keys and MUST be ignored if unknown.

Parsers MUST enforce the size and depth limits before building data
structures.

The **message ID** is `sha256:<hex>` of the message bytes. It is stable across
hops because the bytes never change.

### 5.2 Fields

```json
{
  "omxp": 1,
  "class": "personal",
  "from": { "address": "alice@example.com", "name": "Alice" },
  "to": [{ "address": "bob@example.net", "name": "Bob" }],
  "cc": [],
  "replyTo": [],
  "subject": "Holiday photos",
  "date": "2026-11-01T17:01:58Z",
  "nonce": "kq3Zr4lW0x8",
  "thread": "t_0193f2a4-6c1e-7b52-9a4d-8f1e2c3b4a5d",
  "inReplyTo": [],
  "body": [
    { "type": "text/plain", "content": "Hi Bob, here are the photos.", "lang": "en" },
    { "type": "text/html", "content": "<p>Hi Bob, here are the photos.</p>" }
  ],
  "attachments": [
    {
      "blob": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      "size": 2311040,
      "type": "image/jpeg",
      "name": "beach.jpg",
      "disposition": "attachment"
    }
  ]
}
```

| Field | Rules |
|---|---|
| `class` | REQUIRED. Message class, section 5.7. |
| `from` | REQUIRED. Exactly one mailbox. Its domain is the author domain. MAY carry `org` ([09-organizations.md §2](09-organizations.md#2-organisation-identity)) and `epoch` (section 5.6.1). |
| `to`, `cc`, `replyTo` | Lists of mailboxes. There is no `bcc` field. |
| `subject` | OPTIONAL, at most 998 characters, display string (section 5.6). |
| `date` | REQUIRED, RFC 3339, UTC. Freshness rules in section 3.7. |
| `tzOffset` | OPTIONAL. The author's UTC offset at `date` (`+01:00`), for display only. |
| `nonce` | REQUIRED, at least 64 random bits. Makes otherwise identical messages distinct. |
| `thread` | REQUIRED. See section 5.3. |
| `inReplyTo` | Message IDs this message replies to. |
| `body` | Alternatives, most preferred last. `text/plain` MUST be present. `lang` (BCP 47) is OPTIONAL. Large bodies MAY use `{"type": ..., "blob": ...}` instead of `content`. |
| `attachments` | Blob references with metadata. `disposition` is `attachment` or `inline`. `name` is a file name (section 5.6). In a sealed message each entry (and each blob body part) also carries `key` ([13-e2ee.md §5.4](13-e2ee.md#54-blobs)). |
| `auto` | `generated` or `replied` for messages not written by a person for this message (section 5.7). |
| `actor` | Who actually acted for `from` (section 5.8). |
| `list` | Mailing list / bulk metadata, see [04-first-contact.md](04-first-contact.md#21-list-field). |
| `verification` | Verification code payload, see [03-verification.md](03-verification.md). |
| `content` | Typed content objects, see [08-structured-content.md](08-structured-content.md). |
| `critical` | Extension IDs the receiver MUST implement to accept this message (section 8.1). |
| `supersedes` | Message ID of an earlier message with the same `from.address` and `class` whose content objects this message updates ([08-structured-content.md §4](08-structured-content.md#4-updates)). |
| `forwarded` | Wrapped original, section 5.5. |
| `sensitivity`, `retention` | Organisation markings, see [09-organizations.md](09-organizations.md). |
| `readReceipt` | OPTIONAL, only `requested`: the author asks every recipient for a read receipt (section 4.6.1). |
| `readConsents` | OPTIONAL, at most 40 read-consent statements for this message's `thread` and the author's current round, of addresses the message names (section 4.6.2). Not with `actor`. |

Inline images in HTML reference blobs as `cid:sha256:...`. Every `cid:`
target MUST appear in `attachments` with `disposition: inline`; receivers MUST
reject messages with dangling `cid:` references.

External resources (remote images, tracking pixels) are not forbidden by the
format, but clients SHOULD NOT load remote content by default and senders
SHOULD embed images as blobs. Receivers SHOULD inspect every body alternative,
not just the preferred one.

### 5.3 Threads

`thread` is an opaque identifier with at least 74 random bits (a random
UUIDv4 or UUIDv7 prefixed with `t_`; a UUIDv7 has 74 random bits). The author of the first message chooses
it, replies SHOULD copy it; a reply that does not simply starts a new thread.

A thread ID is a grouping hint, not a credential: anyone can copy it.
Clients SHOULD NOT merge a message into an existing thread unless its author
is already a participant of that thread or the message replies
(`inReplyTo`) to a message in the thread, and SHOULD otherwise start a new
thread in the client view. A client that merges on the ID alone lets
strangers slip messages into its user's conversations.

### 5.4 Blobs

- Blob IDs are `sha256:<lowercase hex>` of the raw bytes.
- A blob MAY be referenced by many messages; it is transferred once per
  delivery at most.
- Receivers store blobs for as long as any stored message references them.
- Blobs of sealed messages are encrypted, each with its own random key, so
  their IDs reveal nothing about the content
  ([13-e2ee.md §5.4](13-e2ee.md#54-blobs)).

### 5.5 Forwarding and mailing lists

A forwarder or mailing list does not modify the original message and does not
re-deliver it (section 3.7). It creates a **new** message, authored and signed
by its own domain, and attaches the original **as a blob** of type
`application/omxp-message+json`:

```json
{
  "omxp": 1,
  "class": "bulk",
  "from": { "address": "team@lists.example.org", "name": "Team list" },
  "list": { "id": "team.lists.example.org", "kind": "discussion", "post": "team@lists.example.org", "unsubscribe": true },
  "forwarded": {
    "kind": "omxp",
    "original": "sha256:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
    "signature": "s1=:BASE64:;kid=\"example.com#2026b\"",
    "chain": ["sha256:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"]
  }
}
```

(`date`, `nonce`, `thread` and `body` omitted for brevity.)

| Field | Rules |
|---|---|
| `kind` | `omxp` (original is an OMXP message), `smtp` (original is an RFC 5322 message, [06-smtp-bridge.md §6](06-smtp-bridge.md#6-converting-rfc-5322-to-omxp)), `omxp-sealed` (original is the decrypted inner message of a sealed message, its `signature` in context `sealed-inner`) or `sealed` (original is a sealed outer object, its `signature` in context `sealed`) ([13-e2ee.md §10.3](13-e2ee.md#103-forwarding-and-wrapped-originals), [§6.7](13-e2ee.md#67-encrypted-lists)). |
| `original` | Blob ID of the original bytes. Declared in the envelope like any blob, together with all blobs the original references. |
| `signature` | For `omxp`, `omxp-sealed` and `sealed`: the original's `OMXP-Signature` value. |
| `smtpAuth` | For `smtp`: the authentication result the forwarder saw ([06-smtp-bridge.md §6](06-smtp-bridge.md#6-converting-rfc-5322-to-omxp)). |
| `chain` | Message IDs of all wrapped messages, innermost first; the last entry is `original`. A wrapper of a wrapper copies the inner `chain` and appends the inner wrapper's ID. |
| `evidence` | OPTIONAL, only for `omxp`: blob ID of an evidence bundle for `original` ([09-organizations.md §11](09-organizations.md#11-evidence-bundles)), declared in the envelope like `original`. |

Receiver rules:

- The receiver verifies the wrapper as any message. It MUST verify the
  **outermost original** and SHOULD verify every deeper one, layer by layer
  within the limits of section 5.5.1: each original's signature with its
  author's keys (active keys, or retired keys whose validity window
  contains the original's `date`; such originals carry the `retired-key`
  warning of section 3.4 unless `forwarded.evidence` grades `dated`, and a
  revoked-key original verifies only if it grades `dated` or
  `dated-by-receipt`,
  [09-organizations.md §11](09-organizations.md#11-evidence-bundles)), and
  the chain rule: `chain[-1]` equals `original`; if the original itself has
  `forwarded`, the rest of `chain` equals the original's `forwarded.chain`,
  else `chain` has exactly one entry. The result of an original never
  rejects the delivery (section 5.5.1).
- **Loops.** `chain` MUST NOT have more than 8 entries; otherwise the receiver
  rejects with `reason: "loop"`. If any ID in `chain`, or the wrapper itself,
  is already stored for the recipient as a direct delivery or as a
  delivered wrapper (not merely as someone else's wrapped original), the
  receiver accepts the delivery
  with a `delivered` receipt carrying `duplicateOf` (section 4.6), does not
  store another copy, and MUST NOT apply forwarding rules to it again. This
  ends A→B→A loops on the second pass.
- Clients SHOULD show the original author with a note "via
  team@lists.example.org". The original's own freshness rule does not apply.
- The original gets its own provenance
  ([06-smtp-bridge.md §2.2](06-smtp-bridge.md#22-assignment)), but anyone who
  holds a signed message can wrap it and send it to anyone. A wrapped
  original therefore never acts with its author's authority: its content
  objects, `verification`, `supersedes` and actions are shown as quoted data
  only, without fixed chrome, side effects or autofill
  ([08-structured-content.md §2](08-structured-content.md#2-rendering-rules)).

Mailing lists put list information in the wrapper's `list` field (`post`,
`archive`, `footer`, `subjectPrefix`, see
[04-first-contact.md §2.1](04-first-contact.md#21-list-field)) so clients can
render footers and "Reply to list" separately from the untouched original.

#### 5.5.1 Verifying wrapped originals

A wrapper of a wrapper nests originals. **Layer 1** is the wrapper's
`forwarded.original`, layer *n*+1 is the `forwarded.original` of layer *n*.
The `forwarded` field of layer *n* (for layer 1: of the wrapper) carries
the ID, `signature` or `smtpAuth`, and `chain` of layer *n*+1, so the
`chain` of the delivered wrapper names every layer, innermost first. All
layers are blobs of the delivery (section 4.3).

**Steps per layer.** For an `omxp` layer *n*+1, with `f` the `forwarded`
field of layer *n*:

1. The blob `f.original` is present and its bytes hash to it
   (else `undeclared-blob` or `blob-mismatch`).
2. The bytes are a valid message (section 5.1, 5.2).
3. `f.signature` verifies as in section 3.3 and 3.5 for that message, with
   the key rule above and `pq-sig` stripping protection of its author
   domain. Delegate scopes are checked at the layer's `date`. Freshness
   does not apply (section 3.7 rule 3).
4. The chain rule above holds between `f.chain` and the layer's own
   `forwarded.chain` (else `schema`).

An `smtp` layer is labelled from `f.smtpAuth` and any tunnel it carries
([06-smtp-bridge.md §2.2](06-smtp-bridge.md#22-assignment)); it has no
deeper layers that can be verified.

**Result per layer.** Each layer gets exactly one result:

- **verified**: its provenance per
  [06-smtp-bridge.md §2.2](06-smtp-bridge.md#22-assignment) (`omxp` for an
  `omxp` layer that passed all steps);
- **not verified**, with a reason: the problem code of the step that
  failed (section 4.7, e.g. `bad-signature`, `missing-signature`,
  `unknown-key`, `revoked-key`, `unauthorized`, `schema`,
  `policy-fetch-failure`), `limit` (beyond the limits below), or
  `outer-unverified` (a layer above it is not verified).

Verification goes outermost first and stops at the first layer that is not
verified; every layer below it gets `outer-unverified`, or `limit` if the
stop was a limit. A layer below an unverified one is never shown as
verified, because the claim that its author's message was forwarded along
this path comes from the unverified layer. No result rejects the delivery:
the wrapper's own checks (signature, freshness, `chain` length) decide
that.

**Limits.** Receivers protect themselves from nested work. Per delivery a
receiver MUST NOT exceed, over all layers together:

| Limit | Maximum |
|---|---|
| Layers verified | 8 (the `chain` limit) |
| Layer bytes parsed | 4 MiB |
| Message signatures verified | 16 (each Ed25519 and ML-DSA-65 signature counts) |

A receiver MAY use lower limits, but not fewer than one layer. Policy
fetches for layer authors and signers are bounded by these limits (at most
two domains per layer) and follow the fetch rules of section 2.5; a policy
that cannot be fetched gives `policy-fetch-failure` for that layer, never
a retry of the delivery.

Evidence bundles in `forwarded.evidence` count against the same budget. Each
receipt and each RFC 3161 token checked counts as one message signature, and
policies for receipt domains are fetched for at most two receipt domains per
delivery; receipts of other domains count only if their policy is already
cached. Once the budget is spent, the remaining elements are ignored: the
bundle's grade can only get worse, never cause a rejection
([09-organizations.md §11](09-organizations.md#11-evidence-bundles)). The layer at which a limit is reached and all
layers below it get `limit`; they are quoted data without provenance, and
the delivery is accepted as usual.

**Display.** Recommended for clients:

- Show each verified layer's author with its provenance and the "via"
  path of the layers above it, outermost first; collapse deeper layers by
  default.
- Show a layer that is not verified as quoted data with its claimed
  author marked as unverified (with the reason, e.g. "could not be
  checked" for `limit`), never as mail from that author.
- Whatever the result, every layer's content objects, `verification`,
  `supersedes` and actions are quoted data only (section 5.5).

### 5.6 Addresses and display strings

**Addresses** have the form `local-part@domain`:

- `domain` is a lowercase A-label domain name (IDNA2008, RFC 5891) without a
  trailing dot. Clients display U-labels.
- `local-part` is 1 to 64 octets of UTF-8 (counted on the encoded bytes) in
  Unicode Normalization Form C, with the syntax of an RFC 5322 `dot-atom`
  (no leading, trailing or consecutive dots). ASCII characters MUST be
  `atext`; every non-ASCII code point MUST be valid in the PRECIS
  IdentifierClass (RFC 8264 §4.2). This excludes whitespace, controls,
  format characters (general category Cf, such as bidi controls, zero-width
  characters and tag characters), default-ignorable and unassigned code
  points, U+2028 and U+2029, and compatibility characters. There are no
  quoted local-parts and no comments. Receivers MUST reject addresses that
  violate these rules. (The schema pattern approximates them.)
- Domains compare case-insensitively (they are lowercase on the wire).
  Local-parts compare as exact strings; only the receiving domain may apply
  its own case folding or subaddress rules (`bob+shop@`) to its own addresses.
  Relationships ([04-first-contact.md §1.1](04-first-contact.md#11-relationship))
  are computed on the receiving domain's canonical mailbox, so `+tag` and
  aliases share one relationship.
- The whole address is at most 254 octets.

**Display strings** (`name` of mailboxes, `subject`, strings in content
objects, including every string value of embedded JSCalendar and JSContact
objects) MUST be NFC and MUST NOT contain C0 or C1 control characters, DEL
(U+007F), the
bidi embedding, override and isolate controls (U+202A–U+202E,
U+2066–U+2069), U+200B, U+2060–U+2064, U+FEFF, the line and paragraph
separators U+2028 and U+2029, or tag characters (U+E0000–U+E007F). U+200C
and U+200D stay allowed because scripts and emoji sequences need them. **File names** (`attachments[].name`, document names in
content objects) additionally MUST NOT contain U+200E, U+200F, U+061C, `/`,
`\` or leading dots. Receivers MUST reject messages that violate these rules.
Receivers SHOULD compare the declared `type` of a blob with its sniffed
content type and flag a mismatch to the client.

Display names are self-asserted; the signature covers the address, never the
name. For authors that are not known
([04-first-contact.md §1.1](04-first-contact.md#11-relationship)) clients
SHOULD show the address next to the name and apply the UTS #39 checks to the
local-part as well as the domain; further display recommendations are in
[04-first-contact.md §1.5](04-first-contact.md#15-display-rules).

### 5.6.1 Address epochs

When a domain gives an address to a new owner (a recycled address), the
address gets a new **epoch**: an integer that starts at 1 and grows by
one with every new owner. Epochs let correspondents tell a new owner from
the old one.

- A domain that reassigns an address MUST raise its epoch before the new
  owner receives or sends anything, and SHOULD NOT reassign an address
  within 12 months of closing it, so that mail meant for the old owner
  has stopped. This pause protects the old owner's mail only;
  correspondents never rely on it (self-protection below). The epoch is
  the domain's own
  statement; nobody else can check it. A domain that reassigns without
  raising it lets the new owner receive what the old owner's
  correspondents meant for the old one, and only harms its own users.
- The epoch appears where the domain speaks: `from.epoch` in messages
  (section 5.2, signed), `epoch` in receipts (section 4.6, signed) and in
  the create-delivery response (section 4.2), and `epoch` in user key
  records ([13-e2ee.md §4.3](13-e2ee.md#43-user-key-record)). Absent
  means epoch 1 everywhere: an address whose epoch was never stated is at
  its first owner, so a domain that starts stating epochs states `1` for
  such addresses and changes nothing for its correspondents. A domain
  that ever recycles addresses MUST state the epoch from the first
  recycling on, and SHOULD always state it.
- **Self-protection.** A party keys what it remembers about an address
  (relationships, contacts and allowlist entries,
  [04-first-contact.md §1.1](04-first-contact.md#11-relationship);
  read-receipt consent, section 4.6.2; key pins,
  [13-e2ee.md §4.6](13-e2ee.md#46-continuity-and-honest-modes)) by
  address **and** epoch, and keeps the highest epoch it saw for an
  address as long as it keeps anything about it. When it sees a higher
  epoch it MUST NOT carry anything of the old epoch over, however long
  ago it last saw the old owner: no relationship, contact or allowlist
  entry, read-receipt consent or round, key, pin or account key of the
  old epoch applies to the new one, neither before nor after the
  confirmation below. A new epoch is never taken silently: until the
  user confirms the new owner once for this address and epoch, the
  address counts as a stranger (mail from it goes to the request box,
  [04-first-contact.md §1.2](04-first-contact.md#12-request-box);
  nothing is sealed to it; a sender asks before uploading, section
  4.2). The confirmation only lets the address be used again; the new
  owner becomes known by the rules of
  [04-first-contact.md §1.1](04-first-contact.md#11-relationship) for
  the new epoch. A lower epoch than one already seen for the address is
  never used and SHOULD be reported to the administrator.
- Clients SHOULD show "This address now belongs to someone else" and ask
  for that one confirmation, whatever time has passed. Where an
  end-to-end key pin of the old epoch is still live (12 months,
  [13-e2ee.md §4.6](13-e2ee.md#46-continuity-and-honest-modes)), the
  epoch is only the domain's word against keys the user still trusts:
  clients then show the hedged notice of 13 §4.6 ("The provider says
  this address belongs to someone else, or its keys were replaced") and
  ask for a deliberate confirmation, not a plain acknowledgement.

### 5.7 Message classes and automatic messages

Every message declares its `class`:

| Class | Use | `list` | `auto` |
|---|---|---|---|
| `personal` | Written by a person for these recipients (incl. business correspondence). | MUST NOT | absent |
| `transactional` | Caused by a recipient's action: orders, receipts, bookings, invoices, account notices. | MAY | `generated` |
| `notification` | Service updates and alerts: social, SaaS, CI, monitoring. | MAY | `generated` |
| `bulk` | Same content to many recipients: newsletters, marketing, list traffic. | REQUIRED | `generated` or absent |
| `auto-reply` | Automatic answers: out-of-office, ticket acknowledgements. | MUST NOT | `replied` |
| `verification` | Codes and sign-in links ([03-verification.md](03-verification.md)). | MUST NOT | `generated` |

`list.kind` ([04-first-contact.md §2.1](04-first-contact.md#21-list-field))
refines `bulk`. Receivers MAY sort and batch by class without heuristics, and
keep reputation per class (section 6). Declaring a lower-volume class than the
content justifies is abuse and SHOULD lower the author domain's
reputation: bulk content as `personal`, and advertising as
`transactional` or `notification`, which would dodge the subscription
rules for `bulk`
([04-first-contact.md §2](04-first-contact.md#2-unsubscribe)). Receivers
cannot read intent, so they rely on what users do: a complaint
([04-first-contact.md §2.4](04-first-contact.md#24-complaints)) or an
unsubscribe ([04-first-contact.md §2.5](04-first-contact.md#25-unsubscribe-button))
against a `transactional` message without a content object
([08-structured-content.md](08-structured-content.md)) and without
`inReplyTo` counts as suspected misclassification for (author domain,
class), and so does a repeated unsubscribe against a message that
arrived only through the content-object exception of
[04-first-contact.md §2.5](04-first-contact.md#25-unsubscribe-button). Receivers MAY also count identical bodies across their own users
as a hint. Users can always mute a class of one sender, so a misclassified
sender loses its reach, not the user its real order mails
([04-first-contact.md §2.5](04-first-contact.md#25-unsubscribe-button)).

`auto` is the equivalent of `Auto-Submitted` (RFC 3834): `generated` for
messages produced by software without a person writing this message,
`replied` for automatic answers. Automatic responders (vacation, ticket
acknowledgement, agents) SHOULD:

- not answer messages that have `auto` set, have a `list` field, have a
  class other than `personal`, are wrapped by a list, or come from an author
  who is not known to the recipient,
- not answer the same author address more than once per 7 days and
  responder,
- send `class: auto-reply`, `auto: replied` and `inReplyTo`, and not quote the
  original.

A responder that ignores this loops with other responders and spends its
domain's reputation. Receivers do not depend on it: a receiver MAY discard
an `auto-reply` whose `inReplyTo` names a message of its own user that had
`auto` set, a `list` field or class `verification`, SHOULD never auto-answer
an `auto-reply` itself, and SHOULD rate limit `auto-reply` messages per
author address. An unmarked automatic answer is indistinguishable from
personal mail and is handled by the normal per-author limits (section 6.1).

### 5.8 Actors and delegation

`from` is the principal: whose mailbox, name and replies the message stands
for. When someone else actually wrote or sent the message (a member of a
shared mailbox, an assistant, an AI agent), the author domain declares it in
`actor`, an ordered chain:

```json
"actor": [
  { "type": "human", "address": "sam@example.com", "name": "Sam", "onBehalfOf": "boss@example.com", "grant": "g_7Q2K" },
  { "type": "agent", "id": "agent:scheduler", "name": "Scheduling agent", "onBehalfOf": "sam@example.com", "grant": "g_9X1M", "role": "drafted" }
]
```

| Field | Rules |
|---|---|
| `type` | `human`, `agent` (software that composes or decides content, including AI) or `service` (fixed automation such as a ticket system). |
| `address` / `id` | `address` for humans, `id` (`<namespace>:<name>`) or `address` for software. |
| `onBehalfOf` | Address or `id` this actor acted for. The first entry MUST name `from.address`; every further entry MUST name the `address` or `id` of an earlier entry. |
| `grant` | Opaque ID of the authorisation held by the author domain ([09-organizations.md §3](09-organizations.md#3-delegation-and-agents)). |
| `role` | `sent` (default) or `drafted` (prepared content that a person reviewed and sent). |

Rules:

- The chain has at most 4 entries.
- The author domain SHOULD sign an `actor` entry only when a current grant
  authorises it, and SHOULD include an entry for every agent that sent or
  drafted the message. Human send-as without an `actor` entry is an
  organisation's choice. Nobody outside the author domain can check either:
  `actor` is exactly as honest as the author domain, and a domain that hides
  agents misleads its own correspondents.
- `actor` is attested by the author domain's signature only. Receivers MAY
  display it (for example "Sam on behalf of Boss", "drafted by an AI agent")
  but MUST NOT treat it as a separate authentication of the actor.
- Replies go to `from` (or `replyTo`), never automatically to an actor.

## 6. Reputation, rate limits and abuse

### 6.1 Per-domain treatment

Because the delivering domain and the author domain are authenticated, a
receiver can apply limits and reputation per domain without guessing:

- Per delivering domain: requests per minute, deliveries per hour, bytes per day.
- Per author domain, **class and `list.id`**, so marketing cannot poison
  transactional and verification mail. A delegate signs with the customer's
  author domain, so reputation follows the customer, not the provider.
  Operators' tenants are kept apart the same way once established;
  new senders are also counted per registrable domain and operator
  (section 6.1.1).
- Per author address, so a compromised account at a large domain can be
  limited without blocking the domain; complaints
  ([04-first-contact.md §2.4](04-first-contact.md#24-complaints)) identify it.
- Per recipient across all authors, against subscription bombing
  ([04-first-contact.md §1.4](04-first-contact.md#14-per-recipient-caps)).
- Repeated invalid signatures, oversized uploads or size mismatches SHOULD
  lower the reputation of the delivering domain.

New and unknown domains are not rejected by default: they go to the request
box ([04-first-contact.md](04-first-contact.md)), optionally with proof of
work, and are slowed down by the warm-up of section 6.1.1.

#### 6.1.1 New senders

Domains are cheap and subdomains free, so limits that count per exact
domain can be dodged by rotation. Everything in this section is local
behaviour of the receiver for its own users; the wire does not change.

**New and established.** A sender is **new** to the receiver until it is
**established**: first seen at least 30 days ago, and messages of it
accepted, answered or subscribed to by several distinct users of the
receiver who are not new themselves (RECOMMENDED: at least 3 users whose
accounts are older than 30 days and who have sent mail of their own).
One sock-puppet account at a receiver with free sign-up then does not
establish a domain.

**Counting pots.** For a new sender, a receiver SHOULD count every limit
that applies to the author or delivering domain also in these pots, and
apply the worst of them:

- the exact domain,
- its registrable domain: the public suffix plus one label, per the
  Public Suffix List, the list DMARC already uses,
- its registrable domain per the ICANN section of the Public Suffix List
  only, so that the owner of a private suffix (a free subdomain or pages
  hoster) is one pot, however many subdomains it hands out,
- the delivering domain, and a tenant's `operator` (section 3.6),
- the delivering IP address prefix of the connection: /64 and /48 for
  IPv6, /24 for IPv4, as for fetch budgets (section 2.5). Prefixes cost
  more to rotate than domains, and a sender that omits `operator` gains
  nothing from it,
- MAY: each `message` key that appears in the policies of several
  domains.

Every pot a message was counted in is also credited with what it earns
(acceptances, replies, subscriptions), and debited with blocks and
complaints (warm-up, below). This holds for the warm-up below, the
`unknownSender` limits
([02-limits.md §2](02-limits.md#2-domain-limits)), the proof-of-work
trigger ([04-first-contact.md §1.3](04-first-contact.md#13-proof-of-work-optional)),
the verification fast lane
([03-verification.md §4](03-verification.md#4-receiver-behaviour)) and
the enumeration throttle ([07-security.md](07-security.md#recipient-enumeration)).
Once a sender is established it is counted per exact domain again, and a
tenant gets its own budget.

An operator's pot is not a fixed starting budget: it grows with the
history its tenants earned (acceptances, replies, few blocks and
complaints), so new tenants of an established operator share an earned
budget, and a tenant leaves the pot once it is established itself.
Hosters that give customers subdomains need an entry on the Public
Suffix List and an `operator` field, or their new customers share the
pots of the hoster's own domain; a hoster with abusive customers then
slows down its new honest ones too. That is intended. Self-hosters with
their own registrable domain are not affected.

**Warm-up.** A new sender identity, counted in the pots above, SHOULD
reach at most about 20 distinct recipients per day that do not know the
author (RECOMMENDED starting value). For this count only a relationship
the author can already see makes a recipient known: the recipient has
sent mail to the author address. Contacts, allowlists, accepted
requests, accounts and subscriptions
([04-first-contact.md §1.1](04-first-contact.md#11-relationship)) do not
count here, so that `deferred` against `delivered` does not reveal them
([02-limits.md §4](02-limits.md#4-privacy-rules)). The budget grows with
every accepted request, reply and subscription from a user, and shrinks
with blocks and complaints: blocks and complaints against `personal` and
`notification` mail from unknown authors count against the registrable
domain like misclassification (section 5.7), and RECOMMENDED: the budget
halves for each day on which blocks and complaints exceed acceptances.
Beyond the budget the receiver answers `deferred` with a growing
`retryAfter` (RECOMMENDED: doubling from 1 hour, at most 12 hours),
never `rejected`, and gives deferred deliveries priority over new ones
when budget frees up. The sum of waits then stays inside the sender's
retry window of 5 days (section 4.7); a delivery that is still over
budget after 5 days fails, which happens only to a sender that keeps
sending more than it earns. Honest new senders with many first contacts
(a new club, a shop launch) are slowed in their first days, not
refused. Without the counting pots the warm-up is worthless.

**Log confirmation.** A sender whose policy is not log-confirmed (warning
`not-log-confirmed`,
[12-transparency.md §5](12-transparency.md#5-accepting-a-policy)) SHOULD
be treated as new whatever its age, with half the warm-up budget, and
gets no verification fast lane
([03-verification.md §4](03-verification.md#4-receiver-behaviour)). The
receiver's own "first seen" time is enough; a policy field such as
"logged since" is not needed.

### 6.2 No greylisting, no in-transit modification

- Receivers SHOULD NOT greylist authenticated deliveries. Temporary refusals
  use `deferred` with `retryAfter` and a `reason` (section 4.2).
- Content filtering (spam, malware) stays possible and is outside this
  specification. Rejections after content inspection are reported with
  `reason: "policy"` in the receipt.
- A changed message no longer verifies, so receivers, gateways and filters
  SHOULD NOT change message bytes; otherwise their own later hops, clients and
  archives lose the signature. Warnings, banners, rewritten links and
  verdicts are stored as annotations next to the message (for example as
  JMAP properties) and rendered by the client.

### 6.3 SMTP spoofing of OMXP domains

Every received message carries a provenance assigned by the receiving server
for its own users ([06-smtp-bridge.md §2](06-smtp-bridge.md#2-provenance));
content objects count as verified only for `omxp` and `omxp-tunnelled`.
A receiver that wants to protect its users from spoofing of a domain at stage
≥ `enforce` rejects plain SMTP mail claiming it, regardless of SPF, DKIM or
DMARC, and flags such mail for stage `prefer`
([06-smtp-bridge.md §8.1](06-smtp-bridge.md#81-stages)). The domain cannot
force this on receivers; it protects its name only at receivers that
implement OMXP.

## 7. Reporting

A sender SHOULD send aggregate failure reports to the receiving domain if the
receiver's policy contains `reportTo`. Rules:

- `reportTo` MUST be under the policy's `endpoint` or on `omxp.<domain>`
  (section 2.5), so reports never go to third parties the domain did not
  name.
- Reports contain aggregate counts per day and result type only, no recipient
  or author addresses, no message IDs and no IP addresses.
- The format follows the TLS-RPT JSON format (RFC 8460) with OMXP result types
  (`policy-fetch-failure`, `signature-failure`, `downgrade-blocked`,
  `key-change`, `delegation-failure`, and the SMTP result types of
  [06-smtp-bridge.md §9.2](06-smtp-bridge.md#92-peer-reports)). Reports are
  sent as signed `POST` requests (section 3.2).
- Adoption figures for the public are a separate, optional document
  ([06-smtp-bridge.md §9.3](06-smtp-bridge.md#93-public-adoption-document)).

## 8. Versioning

- `omxp` in the policy document and in messages is the major version.
- New features are added as extensions (section 8.1), without a version
  bump.
- The API path contains the major version (`/omxp/v1`).
- Drafts before publication may change the format of version `1` without a
  bump. Draft 1.1 is not compatible with Draft 1 or Draft 0.
- The SMTP bridge profile is mandatory in OMXP/1. A later major version makes
  it optional once the sunset signals of
  [06-smtp-bridge.md §10](06-smtp-bridge.md#10-ecosystem-sunset) are met.

### 8.1 Extensions

An extension is a named feature on top of the core. Its ID is the prefix of
its namespaced fields (`<extension>:<name>`, section 5.1) and the value
listed in a policy's `extensions`.

**IDs.**

- `none` is reserved and is never an extension ID (section 8.2).
- Registered IDs match `[a-z][a-z0-9-]{0,31}`, do not start with `x-`, and
  are listed in [registry/extensions.json](../registry/extensions.json) with
  the document that defines them, the draft that added them and a status
  (`experimental`, `stable`, `deprecated`). An ID is never reused or
  renamed; a breaking change gets a new ID (for example `receipts2`).
- Private IDs start with `x-` followed by a label the author controls (for
  example `x-uwumail`). They need no registration and MUST NOT be marked
  critical towards domains that do not list them.
- A receiver MUST ignore IDs it does not know in a policy's `extensions`
  and fields of extensions it does not know (section 5.1), unless the
  extension is critical.

**Critical extensions.** An extension is critical when ignoring it would
change the meaning of a document, not just lose a feature (for example an
encrypted body or a required signature algorithm).

- A message MAY carry `critical`: an array of 1 to 16 extension IDs. A
  receiver that does not implement every listed ID MUST reject the delivery
  with `unsupported-extension` (422) and MUST NOT store or show a partial
  message.
- A sender MUST NOT list an ID in a message's `critical` unless the
  effective set (section 8.2) of every recipient domain of the message
  contains it, so that a critical extension never causes a bounce that the
  sender could have foreseen. If the recipient domains differ, the sender
  sends the message without the extension or as separate messages.
- A policy MAY carry `critical` the same way. A sender that does not
  implement every listed ID MUST NOT deliver to that domain over OMXP and
  treats it as a permanent failure (`unsupported-extension`). Every ID in a
  policy's `critical` MUST also be in its `extensions`.
- Core fields are never listed; they are always understood.


### 8.2 Negotiation per delivery

The policy says what a domain implements and may be cached for a long
time. A server instance says what it implements **right now** on every
exchange, so that new features take effect immediately and a large
provider can roll out a new version server by server.

- Every response of the API (section 4), success or problem, SHOULD carry
  `OMXP-Supports`, and every request a sender makes SHOULD carry it too: a
  Structured Field List of Tokens (RFC 8941) with the extension IDs
  (section 8.1) the answering or sending instance implements, for example
  `OMXP-Supports: limits, content, rendezvous`. An instance that implements
  no extension sends `OMXP-Supports: none` (RFC 8941 has no empty list);
  `none` next to other tokens makes the field unparsable. Unknown tokens are
  ignored; an unparsable field counts as absent.
- **Effective set.** For one delivery, the extensions a sender may rely on
  are those in the `OMXP-Supports` of the receiver's create response
  (section 4.2), or, without it, those in the policy's `extensions`. They
  hold for every request of that delivery ID, so a receiver behind a load
  balancer MUST serve the whole delivery with instances that support them.
  A sender MAY use an extension that the header lists and the policy does
  not yet list, including marking it `critical` (section 8.1), for that
  delivery. The fast path (section 4.5) has no create response; it uses
  the header of an earlier response or the policy.
- **Policy is the floor.** Negotiation never weakens what the policy
  requires: a sender MUST still meet the policy's `critical` and every
  security requirement of the policy, whatever the header says. A header
  that lists fewer extensions than the policy only means this instance
  cannot do more; the sender then uses only the intersection and MUST NOT
  treat the policy as changed.
- **Choosing variants.** Where an extension offers alternatives (for
  example signature algorithms), each side uses the strongest one both
  effective sets contain that is at least as strong as the policy demands.
- The header is protected by TLS to the authenticated endpoint
  (sections 2.5 and 3.2); it is not separately signed and never changes
  keys, endpoints, stages or delegations, which only the signed policy can.
- Receivers MUST NOT require a sender to send `OMXP-Supports`.
