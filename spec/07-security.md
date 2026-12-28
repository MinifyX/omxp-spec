# OMXP Security and Privacy Considerations

Status: **Draft 2.0** (unreleased).

## Trust model: what you can rely on

OMXP assumes that every other party does whatever it wants on its own
server ([01-core.md §1](01-core.md#1-introduction)). "Enforced by" says who
makes a guarantee hold: **cryptography** (signatures and hashes that any
verifier checks), **your own server** (or client: a check or behaviour of the
software you run for your users) or **nobody** (best effort; a remote party
can break it and you cannot tell).

| Guarantee | Enforced by | If another party misbehaves |
|---|---|---|
| Transport is encrypted and the delivering domain is authenticated | Cryptography (TLS 1.3, hop signature), checked by your own server | – |
| A domain's policy (keys, `endpoint`, `stage`, `delegates`, `operator`, `bridge`) is the domain's own | On first contact DANE for `omxp.<domain>` where the zone is signed (prevents), and log proofs from two operators in your own log list (detects, [12-transparency.md](12-transparency.md)); afterwards cryptography (signed policy, continuity rule), checked by your own server | Without DNSSEC a mis-issued certificate can still plant a policy. Without log proofs it is pinned for at most one day and every message on it carries the warning `not-log-confirmed` and gets no verified effects (no content objects, actions or verification autofill, [06-smtp-bridge.md §2.3](06-smtp-bridge.md#23-display-and-effects)); with proofs its keys are in public logs, and one honest log of the two suffices for the domain to see them. Exception: keys the domain itself logged as active in the last 90 days, such as a stolen key retired or revoked since, can be planted with their old proofs without a new log entry ([12-transparency.md §11](12-transparency.md#11-security-considerations)). A victim keeps the planted pin until its `maxAge` runs out |
| A message labelled `omxp` or `omxp-tunnelled` comes unchanged from its author domain or a scoped delegate | Cryptography, checked by your own server | A domain whose keys leak can be impersonated until it revokes them |
| A signed message is not replayed to other recipients | Your own server (delivering domain, recipient binding, freshness, deduplication) | Forwarders that do not wrap are rejected |
| No downgrade to SMTP towards a pinned domain | Your own server (pin, DNSSEC) | First contact without DNSSEC: nobody (TOFU, as MTA-STS) |
| Provenance labels | Your own server, for your users only | Nothing anyone sends can raise a label |
| Plain SMTP mail claiming a domain at stage ≥ `enforce` is rejected | Your own server, for your users | Other receivers: nobody; legacy receivers never check it |
| A verification code was issued for its `origin` | Cryptography plus your own server (origin binding) | A careless domain can endanger only its own origins |
| Autofill only on the matching origin | Your own client | Heuristic codes: nobody, no OMXP guarantee |
| `supersedes`, object merging and events (keyed by owner address and `uid`) stay with the author address; URLs count as the author's only on its domain or a scoped delegate | Cryptography, checked by your own server or client | – |
| A wrapped original does not act with its author's authority | Your own server and client (quoted data only) | – |
| Content objects rendered without code, network or side effects | Your own client | – |
| A receipt was issued by the receiving domain | Cryptography | Whether its statement is true: nobody; the signature makes the domain accountable |
| An unsubscribe is honoured | Your own server (rejects the list after 48 hours; holds until the user subscribes again in the client, links and mails never lift it); in device mode your own client after decrypting ([04-first-contact.md §2.2](04-first-contact.md#22-unsubscribe-request)) | The author may ignore it; complaints and reputation count against it |
| Mail without `list` can be muted per sender and class without losing order mails | Your own server (sorts out, lets content objects and replies through) and client (native button, [04-first-contact.md §2.5](04-first-contact.md#25-unsubscribe-button)) | – |
| `bulk` reaches the inbox only after a subscription confirmed in the client | Your own server (unsolicited area, [04-first-contact.md §1.1, §1.2](04-first-contact.md#11-relationship)) | Unconfirmed lists still cost storage in a collapsed area |
| Unsubscribing and complaining tell unknown senders nothing | Your own server (no request to authors unknown at the click, silent enforcement) | – |
| New senders cannot multiply limits with subdomains or tenants | Your own server (counting pots per registrable domain, owner of a private suffix, operator and delivering IP prefix, warm-up that shrinks with blocks, [01-core.md §6.1.1](01-core.md#611-new-senders)) | Customers of a hoster not on the Public Suffix List share one pot; a sender with many address prefixes still gets one budget per prefix |
| Proof of work stops bulk senders | Nobody: it slows occasional senders only ([04-first-contact.md §1.3](04-first-contact.md#13-proof-of-work-optional)) | – |
| Strangers cannot use the verification fast lane for clickable phishing with push | Your own server (only `otp`, plain text, tight limits, budget per domain, no `not-log-confirmed`) and client (nothing clickable but the code, [03-verification.md §4, §5](03-verification.md#4-receiver-behaviour)) | A lookalike domain can still push a code; it cannot be autofilled anywhere but its own origin, and autofilling it there makes the domain an account only for automatic mail, without fixed chrome, and not while it is confusable with a known author ([04-first-contact.md §1.1](04-first-contact.md#11-relationship)) |
| A re-registered domain does not inherit its old owner's relationships | Your own server (key memory after the pin expired, [01-core.md §3.4](01-core.md#34-policy-signatures-and-key-lifecycle)) | A domain that lost all its keys triggers one confirmation and starts over as unknown |
| Agents and delegates do not see verification codes | Your own server (redaction unless granted per origin, [09-organizations.md §3](09-organizations.md#3-delegation-and-agents)) | – |
| Bulk mail cannot hide from subscription rules by encryption | Your own server (no keys for domain allowlists, none after an unsubscribe) and whoever decrypts (sealed `bulk`/`list` invalid, [13-e2ee.md §5.6](13-e2ee.md#56-receiving-rules)) | – |
| Only a recipient's own domain unsubscribes or complains for it | The author's server (checks the `rcpt` domain against the hop-signing domain) | – |
| Your users' existence, relationships, quota and request-box state stay private | Your own server | Other receivers may leak their users' data, never yours |
| Read receipts only on request and with consent; a refusal tells the author nothing | Your own server (time of `declined` drawn at delivery) | Other receivers: nobody; an author checks only that each answer matches a request and its window |
| Mutual read receipts go only to those who agreed and are named in the message | Your own server (checks signed `on` statements and participants before sending and on receipt) | Whether the others really send `displayed`: nobody; cheating costs fairness, not privacy |
| `from` local-part, `actor` and `org` are honest | The author domain only | Nobody else can check; hold the whole author domain responsible |
| Display warnings (address, `replyTo` also for known authors and its change in a thread, confusables against all known authors, IBAN change, `seller-domain-changed`, `possible-new-owner`, `spf-only`, provenance markers) | Your own server and client | – |
| Automatic responders do not loop | Your own server (discard rules, rate limits) | Remote responders: nobody; per-author limits cap the damage |
| `smtpAuth` claimed by a forwarder or an inbound bridge | Nobody (best effort) | Capped at `smtp-authenticated` and shown "via" the claimant |
| Retention, legal hold, journaling, DLP | Your own server | A sender's `retention` and `sensitivity` are hints only |
| Recipients honour `sensitivity` labels | Nobody | Labels are informative ([09-organizations.md §8](09-organizations.md#8-dlp-and-sensitivity-labels)) |
| Tenant message keys are not shared by an operator | The tenant (what it publishes in `keys`) | – |
| Sealed mail is readable only by its parties and the servers that hold their keys | Cryptography (HPKE, MLS with hybrid X25519 + ML-KEM-768), checked by whoever decrypts ([13-e2ee.md](13-e2ee.md)) | A server-mode party's server reads; labels show it ([13-e2ee.md §11](13-e2ee.md#11-display)) |
| An address shown as "strictly private" really has keys only on its owner's devices | Your own client (account signature, log proofs, key pins that outlive `expires`, record continuity including epochs); the owner's clients, in both modes, monitor their log labels under every `vrf` key and the next epochs | A server that publishes false keys is visible in the logs and as an unconfirmed change; the first record seen is trust on first use until the owner's monitoring runs ([13-e2ee.md §4.4, §4.6](13-e2ee.md#46-continuity-and-honest-modes)) |
| No silent fallback from sealed to plain towards a known recipient | Your own server or client (record pin) | After a device-mode record expires, pinned senders keep sealing to it for a 30-day grace period ([13-e2ee.md §4.6, §16](13-e2ee.md#16-security-considerations)) |
| A planted pin that the logs exposed can be lifted | Cryptography plus your own server (pin override, [12-transparency.md §5.1](12-transparency.md#51-overriding-a-planted-pin)) | An attacker that lists the domain's real keys in its planted set blocks the log path; DANE or a manual drop remain |
| A recycled address is not taken for its old owner | Your own server or client (relationships and pins per address and epoch, nothing carried over, a new epoch confirmed once by the user, [01-core.md §5.6.1](01-core.md#561-address-epochs)) | A domain that recycles without raising the epoch: nobody; it harms only its own users |
| Correspondents cannot count a strictly private user's devices | The owner's devices (one virtual MLS client per address, [13-e2ee.md §6.2](13-e2ee.md#62-cipher-suite-and-credentials)) | The user's own server knows the devices, as it knows their sessions; a removed device shows in the record as a rotation of the account and client keys, unless the devices also rotate them without cause ([13-e2ee.md §6.2](13-e2ee.md#62-cipher-suite-and-credentials)) |

## Transport

- TLS 1.3 only. Certificates are validated against the WebPKI for the host
  in the URL: `omxp.<domain>` for the policy, the `endpoint` host for the
  API, except connections by address through a locator, a helper or a
  direct path, which are
  authenticated by `tlsKeys` of a valid cached policy
  ([10-reachability.md §2](10-reachability.md#2-tls-bound-to-the-domain-key)).
  The SVCB target is never used to authenticate anything. With DNSSEC,
  servers MUST validate the `_omxp` and `omxp.<domain>` answers and MUST
  apply DANE (RFC 7671) to `omxp.<domain>`; a TLSA mismatch or an
  unvalidated TLSA answer in a signed zone fails the fetch, there is no
  fallback to the WebPKI alone ([12-transparency.md §2](12-transparency.md#2-dane-for-omxpdomain)).
- Hop identity comes from HTTP Message Signatures, not from TLS
  ([01-core.md §3.2](01-core.md#32-hop-authentication)). A TLS-terminating
  proxy or security gateway therefore cannot impersonate a domain; it can
  hold a `receipt` key to sign receipts for its customer.

## Downgrade and unpinning

An attacker who can drop DNS answers can hide `_omxp` and force SMTP on the
first contact between two domains. DNSSEC closes this fully; policy pinning
closes it after the first successful contact, and learning policies from
inbound deliveries shrinks the window further
([01-core.md §2.3](01-core.md#23-downgrade-protection)). Blocking only the
policy fetch does not help the attacker: a sender that sees `_omxp` but
cannot fetch the policy defers instead of using SMTP. This is the same
trust model as MTA-STS.

The residual risk is precise: first contact without DNSSEC trusts the WebPKI
for `omxp.<domain>`. A party in transparency mode `enforce` pins such a
policy normally only if its keys are in public logs of two operators
([12-transparency.md §5](12-transparency.md#5-accepting-a-policy)), so a
planted policy with a long pin is published where the domain's monitor
finds it, unless it reuses keys the domain logged as active within the
last 90 days. A planted policy without proofs gets at most one day and a
visible warning (`not-log-confirmed`) on every message signed with its
keys, also as a delegate; such messages get no verified effects (06 §2.3),
so forged mail shows the warning and cannot fill in codes or carry
actions. With DANE it cannot
be planted with a mis-issued certificate at all. A DNS-only attacker can hide `_omxp` (forcing SMTP,
which provenance labels and stages then catch) but cannot plant a policy,
because the policy name is fixed under the domain and its certificate cannot
be obtained by answering DNS for `_omxp`. In mode `enforce` a first-contact
policy without valid log proofs is used over OMXP as not log-confirmed,
never as a reason to use SMTP, except where `_omxp` is DNSSEC-validated and
DANE did not authenticate the fetch: then it is a temporary failure
(12 §5). After the first contact the
continuity rule ([01-core.md §3.4](01-core.md#34-policy-signatures-and-key-lifecycle))
requires every changed policy to be signed with a key the peer already
holds.

A pin can also lock a domain out of its own mail if it stops running OMXP.
Stage `none` and the `maxAge` cap of one year bound this
([01-core.md §2.4](01-core.md#24-unpinning-and-shutdown)).

## SMTP bridge

The bridge ([06-smtp-bridge.md](06-smtp-bridge.md)) keeps SMTP's weaknesses
for SMTP traffic. The design goal is that they never raise trust: SMTP mail is
labelled, and stripping OMXP features only lowers the label.

- **Downgrade to SMTP.** Stripping `_omxp` (first contact) makes a sender
  treat the receiver as legacy and send clean SMTP mail without a tunnel
  ([06-smtp-bridge.md §5.3](06-smtp-bridge.md#53-sender-rules)). The
  OMXP-capable receiver then sees plain SMTP mail: `smtp-*` provenance at
  best, and rejection when the sender's domain is at stage ≥ `enforce`, so the
  downgrade fails visibly instead of silently. Pinned peers are not affected.
  Stripping the tunnel part has the same result.
- **Forwarder exception.** At `enforce` a receiver may accept plain SMTP mail
  that a trusted forwarder relayed with a valid DKIM2 or ARC chain
  ([06-smtp-bridge.md §8.1](06-smtp-bridge.md#81-stages)). This reopens the
  ARC trust problem for that receiver's list of forwarders only, and only up
  to `smtp-authenticated`; a forwarder on the list can inject mail labelled
  that way, never higher. The exception ends at `smtp-off`.
- **Stage downgrade.** Policies are signed and carry a signed `issued`
  time. A receiver holding a pin accepts a lower stage only from a policy
  signed with a key it already caches and issued no earlier than the
  cached one, so an attacker who can serve a forged policy or replay an
  older signed one (a compromised web host, a mis-issued certificate, or
  an operator answering batch refreshes) cannot lower the stage, add a
  delegate, operator or bridge, or swap keys before the pin expires
  ([01-core.md §3.4](01-core.md#34-policy-signatures-and-key-lifecycle)).
  Receivers use the cached policy when a refresh fails or is not
  continuous.
- **Tunnel replay.** A tunnel is a signed message plus a signed binding to the
  recipients of one SMTP transaction. A copy re-sent to other recipients fails
  the recipient binding; a copy re-sent to the same recipient is a duplicate;
  old copies fail the 7-day freshness window
  ([06-smtp-bridge.md §5.4](06-smtp-bridge.md#54-receiver-verification)).
  Only author, operator or signing-delegate keys may sign bindings, so a
  bridge or forwarder cannot create them.
- **Tunnel and legacy view mismatch.** The MIME legacy view is unsigned. A
  receiver that verified a tunnel shows the tunnelled message, never the
  legacy view, so an SMTP hop cannot alter what a verified message shows.
- **Provenance spoofing.** Provenance is assigned once at the receiving
  domain's border; incoming `OMXP-Provenance`, `Authentication-Results` with
  `omxp`, and all other `OMXP-*` header fields are stripped or ignored
  ([06-smtp-bridge.md §2.2](06-smtp-bridge.md#22-assignment)). Clients
  SHOULD show provenance outside the message body view, so a message cannot
  draw its own "verified" badge; this protects only users of clients that do.
- **Bridge as attack surface.** MIME, tunnel and conversion parsers take
  untrusted input; size limits apply before decoding (32 KiB binding, 1 MiB
  message), the I-JSON profile applies, and SMTP smuggling is rejected
  ([06-smtp-bridge.md §6](06-smtp-bridge.md#6-converting-rfc-5322-to-omxp)).
- **Bridge operators** see legacy mail in clear and can send SMTP mail as the
  domain to legacy receivers, but cannot produce `omxp` or `omxp-tunnelled`
  mail and hold no OMXP keys
  ([06-smtp-bridge.md §8.4](06-smtp-bridge.md#84-bridge-operators)).
- **SMTP off.** A notice host never accepts `DATA` and never sends mail, so it
  cannot be used for backscatter
  ([06-smtp-bridge.md §8.3](06-smtp-bridge.md#83-smtp-off)).
- **Adoption figures.** Public adoption documents contain rounded shares and a
  volume bucket only, and SHOULD NOT be published below 1000 messages per
  period ([06-smtp-bridge.md §9.3](06-smtp-bridge.md#93-public-adoption-document)).
  They are self-reported and unverifiable.

## SSRF and fetch amplification

Discovery fetches URLs derived from attacker-controlled names (`keyid`
domains, recipient domains). Without the rules of
[01-core.md §2.5](01-core.md#25-fetch-rules) a malicious domain could point
`_omxp` at internal addresses (loopback, private ranges, cloud metadata
services) or make a receiver fetch many policies per request. The rules:
global unicast addresses only, the policy at the fixed name
`omxp.<domain>`, no redirects, size and time caps, negative caching, and
fetch budgets per source address prefix (also per /48 and /16), per SMTP
client and per delivery, and a cap on concurrent fetches for domains
without a pin, so slow new domains cannot occupy every worker. The same
address rules apply to locator addresses and direct-path candidates, and
the same budget to helpers verifying CONNECT requests
([10-reachability.md §3, §4.3, §4.4](10-reachability.md#3-locator)).

## Replay

A signed message without recipient binding could be re-sent by anyone to
anyone, as with DKIM replay. OMXP prevents this by requiring that the
delivering domain is the author domain, its operator or the delegate that
signed the message, and that everyone else wraps
([01-core.md §3.7](01-core.md#37-replay-protection)). The hop-signed envelope
names the message ID and binds the recipients to it; `date` freshness and per-recipient deduplication handle
retries. Hop signatures carry `created` and are rejected outside a 300 second
window; receivers keep a replay cache.

## Key compromise and key continuity

A stolen domain key lets the attacker sign mail as that domain until the key is
revoked and peers refresh the policy (daily, as recommended in
[01-core.md §2.3](01-core.md#23-downgrade-protection), at the latest when
their cached copy expires). Recommendations:

- separate `hop`, `message` and `receipt` keys, so a compromised delivery host
  or gateway does not automatically hold the message key,
- short `maxAge` (one day) for domains that cannot react quickly,
- keys in an HSM or a separate signing service for large providers.

Keys are distributed in a policy fetched under the WebPKI name
`omxp.<domain>` (and DANE with DNSSEC). Whoever controls that name on first
contact can publish their own keys. Signed policies, endorsed rotation and
the key-continuity rule
([01-core.md §3.4](01-core.md#34-policy-signatures-and-key-lifecycle)) stop
a silent key swap at every peer holding a pin. Transparency logs
([12-transparency.md](12-transparency.md)) make every published key set
public, including those of an attacker who planted a policy with a long
pin or stole a key and rotated it in; a planted policy without proofs is
pinned for at most a day and marked `not-log-confirmed`, without verified effects (12 §5). A domain that monitors the logs (12 §8) finds such keys;
the logs do not revoke them. A stolen key the domain has since retired or
revoked needs no new entry: for up to 90 days after the domain last logged
it as active, old proofs still count (12 §4.2), so prompt re-logging after
a key change shortens that window. Logs are chosen by each verifier, need one
honest log among the two required operators, and forks are provable
(12 §7).

Retired private keys are often less protected than active ones. A retired
key can sign new messages with an old `date`, so a retired-key signature
never attests a date without independent evidence, and domains SHOULD
destroy retired private keys. Revocation carries `compromisedSince`, so
archived signatures with a receipt or timestamp from before the compromise
stay valid. Evidence bundles
([09-organizations.md §11](09-organizations.md#11-evidence-bundles)) carry
that evidence with forwarded and exported mail. They are unsigned and every
element is checked against keys and TSAs the verifier chooses, so whoever
hands one over can drop evidence but not forge it; receipts alone date a
signature only as far as their issuing domains are honest.

## Signature contexts

Message, policy, endorsement, receipt, tunnel-binding, locator and
direct-path signatures are made
over `"OMXP/1 " || context || 0x00 || payload`, and hop signatures carry
`tag="omxp-hop"` ([01-core.md §3.1](01-core.md#31-keys-and-encodings)). A
signature made for one purpose therefore never verifies as another, even if
two payload formats ever overlap or a parser is lax.

## Algorithm agility

Ed25519 is not quantum-safe. Receipts and archives must stay convincing for
a decade. Multiple signatures per slot
([01-core.md §3.5](01-core.md#35-multiple-signatures-and-algorithm-agility))
allow adding ML-DSA next to Ed25519 without a protocol break (extension
`pq-sig`). A domain that lists `pq-sig` as `critical` makes stripping the
post-quantum signature detectable for every verifier that implements it.
Verifiers that do not implement `pq-sig` still rely on Ed25519 alone, and
domains without `critical` stay strippable; archives SHOULD therefore add
RFC 3161 timestamps ([09-organizations.md §6](09-organizations.md#6-archive-integrity)).

## Delegation

- Unscoped delegates could sign any local-part and any class for a domain,
  including verification codes. Delegates are scoped by local-part, class and
  expiry, and `verification` must be granted explicitly
  ([01-core.md §3.6](01-core.md#36-delegates-and-operators)).
- A domain signature vouches for the local-part: submission servers should
  bind the authenticated user to the allowed `from` and `actor` before
  signing. Only the author domain can do this; receivers hold the domain
  responsible.
- `actor` is only as trustworthy as the author domain. Receivers display it
  but do not authenticate it separately.
- Grants should never allow changing recovery settings, forwarding or grants
  ([09-organizations.md §3](09-organizations.md#3-delegation-and-agents)).

## Recipient enumeration

`POST /deliveries` and `POST /limits` can be used to test whether addresses
exist.

- `/limits` SHOULD NOT reveal existence, also not through timing
  ([02-limits.md §4](02-limits.md#4-privacy-rules)). Only the answering
  receiver can ensure this, for its own users.
- `/deliveries` MAY answer `unknown-recipient`, as SMTP does today, but
  receivers SHOULD rate limit such answers per delivering domain, for new
  senders also in the counting pots of
  [01-core.md §6.1.1](01-core.md#611-new-senders) (registrable domain,
  operator, IP prefix), so that rotating domains does not reset the throttle. Beyond
  many probes per pot they SHOULD switch to accepting and discarding,
  with a stable fake `epoch` per (pot, address), so that repeated probes
  get the same answer. They SHOULD NOT give every new sender the same
  blanket answer, which would hurt honest first contacts.
- The key directory (`GET /keys`) answers only for addresses that count
  the asking address as known, and answers everything else with the same
  `404` `no-keys`, also in timing, and is rate limited per `for` and per
  asking domain ([13-e2ee.md §4.5](13-e2ee.md#45-key-directory)). The `epoch` in the
  create response (01 §4.2) is given only with `ok`, which already reveals
  that the address exists.

## Relationship and social graph

The `relationship` answer tells an author domain whether a recipient knows
one of its users. A large provider could otherwise map foreign users'
address books against its own users. Receivers therefore only reveal
relationships the author address could already observe and rate limit per
`from` ([02-limits.md §4](02-limits.md#4-privacy-rules)).

## End-to-end encryption

[13-e2ee.md §2](13-e2ee.md#2-threat-model) is the threat model and §16
the security considerations. In short: servers without keys see envelope
addresses, padded sizes, times, MLS group IDs and epochs; a strictly
private user's own server can withhold or delay mail but not read it or
swap keys unnoticed; first contact is not end-to-end encrypted by design
([13-e2ee.md §7](13-e2ee.md#7-first-contact)); OMXP signatures make
decrypted mail attributable, there is no deniability.

## Blob deduplication oracle

If a receiver omits a blob from `missingBlobs` because **any** sender delivered
it before, a sender can learn whether a given file exists on the server (for
example, whether someone received a specific document). Receivers SHOULD
therefore scope deduplication across the wire per delivering domain, and on
multi-tenant receivers also per author domain; a receiver that does not
exposes only its own users. Storage deduplication inside the server is
unaffected.

Content addressing also means that anyone who sees a message can confirm
whether a known file was attached. Sealed messages encrypt every blob
with its own random key, so their blob IDs reveal nothing and cannot be
confirmed ([13-e2ee.md §5.4](13-e2ee.md#54-blobs)).

## Resource exhaustion

- All sizes are declared before transfer and enforced while streaming; uploads
  exceeding the declaration MUST be aborted.
- Uncommitted deliveries expire (RECOMMENDED: 1 hour) and count against a
  per-domain limit of open deliveries.
- JSON parsing MUST enforce the I-JSON profile, size and depth limits before
  building data structures ([01-core.md §5.1](01-core.md#51-encoding)).
- First-contact limits keep unknown senders to small messages; see
  [04-first-contact.md](04-first-contact.md).
- Forwarding chains are limited to 8 levels and loops end on the second pass
  ([01-core.md §5.5](01-core.md#55-forwarding-and-mailing-lists)).

## Flooding and subscription bombing

Per-author limits do not stop floods spread over many domains or services.
Per-recipient caps deliver excess mail collapsed and silent, so alerts from
known authors stay visible ([04-first-contact.md §1.4](04-first-contact.md#14-per-recipient-caps)).
Over the cap the worst entries are collapsed first, so a flood cannot
hide a real first contact. Request-box entries cause no push at all, and
unconfirmed `bulk` goes to a separate area that does not count against
the cap ([04-first-contact.md §1.2](04-first-contact.md#12-request-box)).
New sender identities, counted per registrable domain, operator and IP prefix, reach
only a few unknown recipients per day at first
([01-core.md §6.1.1](01-core.md#611-new-senders)).

## Content and display spoofing

- OMXP does not make HTML safe and gives no guarantee about it. A client that
  renders HTML MUST sanitize it as today, and SHOULD NOT load remote content
  by default.
- Display names are self-asserted; lookalike domains are authentic but
  misleading. The signature cannot help here; it is up to the recipient's
  client to show addresses for unknown authors and warn on `replyTo` to
  other domains (for known authors too, against hijacked accounts) and
  on domains confusable with any known author's
  ([04-first-contact.md §1.5](04-first-contact.md#15-display-rules)).
- The request box shows no clickable links, phone numbers or IBANs and
  pushes nothing ([04-first-contact.md §1.2](04-first-contact.md#12-request-box)).
  Fixed chrome for security alerts needs more than an accepted request
  ([08-structured-content.md §5.7](08-structured-content.md#57-security-alert-fixed-chrome)).
- SMTP mail that passed DMARC only through SPF never counts as known
  ([06-smtp-bridge.md §2.3](06-smtp-bridge.md#23-display-and-effects)).
- Bidi, zero-width, format and control characters are rejected in
  local-parts, names and file names
  ([01-core.md §5.6](01-core.md#56-addresses-and-display-strings)), which
  stops `invoice‮fdp.exe`-style tricks and signed addresses that render as a
  different address.
- Gateways and filters annotate out of band and never modify bytes
  ([01-core.md §6.2](01-core.md#62-no-greylisting-no-in-transit-modification)).

## Structured content

Typed objects make mail more useful and therefore more attractive to imitate.
[08-structured-content.md §2](08-structured-content.md#2-rendering-rules)
separates what is cryptographically checkable from rendering advice. Checkable
by the recipient's own server or client, and required before treating an
object as the author's: provenance `omxp` or `omxp-tunnelled`, origin-bound
URLs, `supersedes` and merging only within the same author address and
class, events keyed by owner address and `uid`, responses as signed
messages, and content of wrapped originals as quoted data only. Recommended rendering: no code and
no network on render, nothing before request-box acceptance, fixed chrome
for security alerts. Invoice summaries can lie; the document wins and IBAN
changes are flagged by clients that follow the recommendation.

## AI agents and prompt injection

Mail is untrusted input. Agents that read mail can be steered by instructions
hidden in text. Agents get scoped access (`content-only`, drafts only),
treat content objects as data, and are disclosed in `actor` by author
domains that follow the recommendation when they send or draft. Recipients
cannot verify the disclosure ([09-organizations.md §3](09-organizations.md#3-delegation-and-agents)).

## Thread injection

Thread IDs are not secrets; see the client rule in
[01-core.md §5.3](01-core.md#53-threads).

## Receipts and metadata

- `delivered` receipts reveal only what SMTP `250` reveals today.
- Read receipts exist only on the author's request and with the
  recipient's consent ([01-core.md §4.6.1](01-core.md#461-read-receipts)).
  Every request ends with exactly one answer: `displayed` at once after
  consent, otherwise `declined`.
- Timing analysis: the time of `declined` is drawn at delivery from a
  CSPRNG over a fixed window (3 to 5 days), so it does not depend on
  whether, when or by whom the message was read, on settings or on
  blocks. An author who compares `declined` times across many messages
  sees only the uniform draw. `displayed` reveals the reading time, which
  is what the recipient agreed to. For sealed mail every direct delivery
  gets a drawn `declined`, request or not
  ([13-e2ee.md §10.2](13-e2ee.md#102-receipts-and-read-receipts)), so
  the answers do not reveal which messages carried a request or whether
  a device decrypted them.
- An author cannot shorten the windows: they are constants, and the author
  ignores answers outside them. It also cannot check that a receiver
  follows these rules; a receiver that answers early or without consent
  harms only its own users.
- Abuse: each request costs the receiver one stored entry and one later
  update, bounded by the stored message it belongs to (quota and
  first-contact caps). Receivers offer agreement for at most 100 requests
  per recipient and author address within 5 days; further ones still get
  `declined` at their drawn time. The cap counts deliveries, not consent,
  and only that author's own requests, so hitting it reveals nothing about
  the recipient or other users of the author domain, and one author cannot
  use up the cap for colleagues. Due answers for one author domain SHOULD
  go in one request; bundling never moves `at`.
- A request outlives its message: deleting it, closing the account or a
  restart does not cancel the drawn `declined`, so a missing answer does
  not reveal a deletion. Author servers SHOULD show "no read receipt" from
  the end of the answer window on, so `declined` and a lost answer look
  the same.
- Only the owner of the mailbox in person can ask, agree, end or change
  read-receipt settings; delegates (even with `send: as`) and agents
  cannot, and an agent fetching a message is not a display that triggers
  an answer. Asking is consent too, because it starts mutual read receipts.
- Mutual read receipts
  ([01-core.md §4.6.2](01-core.md#462-mutual-read-receipts-in-a-thread)):
  agreeing reveals one's reading times in the thread to the other members,
  as intended. Membership needs a signed `on` statement of the member's own
  domain and an invitation: an address becomes a participant only when a
  message whose author already is a participant names it. A message from
  anyone else, even a reply to a known message ID, adds no one and gets no
  mutual answers, so nobody can join by copying a thread ID or message ID
  or forging another's consent to read others' reading times without
  giving their own. A round starts only from the signed request a user
  agreed to or sent, never from whichever message with the thread ID
  arrived first, so a stranger who sends first cannot seed it.
- Rounds: every statement names the request that started its round. After
  an end, a new request starts a new round, and only those who agree to
  it again are members; an old `on` cannot be replayed into the new round
  and an old `off` cannot end it. Nothing depends on timestamps. A
  request that starts a new round, or comes from someone outside the
  consent set, is one-way only, so asking never gets a member's read time
  without that member agreeing by hand. A user who joins a running round
  counts a third party's `on` only once it came from that party's own
  domain, so copied statements cannot fake a member list.
  Automatic agreement by a setting answers one request and never starts
  or joins a round. Senders check membership before
  sending an answer and receivers check it again, so a misconfigured or
  hostile server cannot push read states to someone who did not agree.
- Whether a member really sends `displayed` cannot be checked. A server
  that does not looks like a user who does not read: it harms fairness
  only. Nobody ends mutual read receipts automatically for missing
  answers, since that end would reveal, also to those who did not agree,
  that someone did not read.
- Not agreeing opens no side channel: those who did not agree issue
  nothing and receive nothing, their answers keep the random `declined`
  time, and ending by someone else only turns open mutual requests into
  that same `declined`. Statements carry no time and name only addresses
  the message already names. The consent set itself is visible to all
  participants on purpose; since agreeing by hand happens while the
  message is open, everyone in the thread also sees that the one who
  agreed opened that message, at the latest by the next message carrying
  the `on`. Clients say so before the user agrees.
- Fan-out is bounded: mutual answers apply only to `personal` messages
  of participants naming at most 20 addresses, so one answer goes to at
  most 19 domains. Mutual requests count towards the per-author cap, and
  over it no mutual request opens and nothing goes to the audience, so
  one author can make each recipient send at most 100 mutual answers in
  5 days.
- Only the `readReceipt` of the delivered message counts. One inside a
  forwarded (wrapped) original is never a request, so forwarding does not
  tell the original author who read it, and its `readConsents` never
  count, so forwarding carries nobody's consent to new recipients.
- The receipt never tells whether a message went to the inbox, the request
  box or the hidden mailbox of a silent block. Receivers that offer silent
  blocks store blocked messages instead of dropping them and answer them
  exactly as unblocked ones, evidence and timing included
  ([09-organizations.md §9.1](09-organizations.md#91-evidence-and-silent-blocks)),
  so a blocked author cannot tell, not even from evidence that stops. This
  is the receiver's own protection of its users; authors need not
  cooperate.
- No OMXP object has a field for a client IP address. Converters SHOULD NOT
  add the submission IP; one that does exposes its own users
  ([06-smtp-bridge.md §4](06-smtp-bridge.md#4-converting-omxp-to-rfc-5322)).
- Aggregate reports contain counts only and go to the domain's own host
  ([01-core.md §7](01-core.md#7-reporting)). Complaints carry a recipient
  address only for list mail ([04-first-contact.md §2.4](04-first-contact.md#24-complaints)).

## Verification codes

- Only a `verification` field with a verified origin binding carries an
  OMXP guarantee. Autofill is a decision of the user's own client; the
  RECOMMENDED rule is origin-bound autofill for verified sources and no
  automatic autofill for `smtp-unauthenticated` mail or heuristically
  detected codes, which carry no guarantee
  ([03-verification.md §5](03-verification.md#5-client-behaviour)).
- Push payloads containing codes SHOULD be encrypted end to end, or the push
  provider sees them
  ([03-verification.md §5](03-verification.md#5-client-behaviour)).
- The fast lane past the request box is the one way a stranger reaches
  the user with push. It is limited to plain-text `otp` messages with a
  log-confirmed policy, a few per hour and recipient, and a budget per
  domain across all users; sign-in links from strangers go to the
  request box ([03-verification.md §4](03-verification.md#4-receiver-behaviour)).
- Codes can be talked out of users (real-time phishing); clients show
  the origin and "never pass it on" with every code
  ([03-verification.md §5, §7](03-verification.md#7-limits-of-this-feature)).
- Agents and delegates see codes only when granted per origin
  ([09-organizations.md §3](09-organizations.md#3-delegation-and-agents)).

## Archives and erasure

Journal and archive records contain Bcc recipients and every message of an
organisation; they need the same access control as the mailboxes. Signed
bytes cannot be edited, but erasure is possible: proof needs only receipts and
hashes ([09-organizations.md §7](09-organizations.md#7-retention-and-legal-hold)).

## Implementation hardening

New parsers that take untrusted input (JSON messages, content objects,
structured header fields, SVCB records, iCalendar and XRechnung documents,
upload handling, MIME and tunnel parts in the SMTP bridge) SHOULD be fuzzed and reviewed before deployment (guidance: an unfuzzed parser endangers only its own operator).
