# OMXP 12: Authenticated first contact (DANE and key transparency)

Status: **Draft 2.0** (unreleased). Depends on [01-core.md](01-core.md).

On first contact a party knows nothing about a domain except what
`https://omxp.<domain>/.well-known/omxp` returns (01 §2.2). After that, the
continuity rule (01 §3.4) stops silent key swaps. Before it, whoever holds a
certificate for `omxp.<domain>` (a mis-issued one, or one obtained by
hijacking DNS, the registrar or the web host) can plant a policy with its
own keys. This chapter closes that gap with two independent mechanisms:

- **DANE** (section 2) where the domain's zone is DNSSEC-signed: the TLS key
  of `omxp.<domain>` is pinned in DNS, so a mis-issued certificate is
  useless.
- **Transparency logs** (sections 3 to 9) everywhere: every key set a domain
  publishes is appended to public, append-only Merkle-tree logs in the style
  of Certificate Transparency (RFC 9162). A policy carries proofs that its
  keys are logged in at least two logs run by different operators. An
  attacker who plants a policy must therefore publish its keys where the
  domain's owner can see them.

There is no central instance. Each verifier picks its own list of logs
(section 6), anyone can run a log, and the guarantee holds as long as **one**
of the logs a planted policy names is honest. Proofs are carried inside the
policy, so a verifier never contacts a log while fetching a policy, and logs
do not learn who talks to whom (section 11).

All rules here only add checks; nothing changes for parties that skip
them, except that they get first-contact security of the WebPKI only.

## 1. Terms

| Term | Meaning |
|---|---|
| **Log** | An append-only Merkle tree of entries with a fixed Ed25519 key (section 3). |
| **Key-set entry** | A domain's published keys, as one log entry (section 3.1). |
| **Tree head** | A log's signed statement of its tree size, root hash and time (section 3.2). |
| **Log proof** | Inclusion receipt: an entry, its position, the inclusion path and a tree head (section 4). |
| **Log list** | A verifier's local list of logs it counts, with their operators (section 6). |
| **Operator** | The organisation that runs a log. Logs of one operator count once. |
| **Monitor** | Anyone who reads logs to find key sets for a domain (section 8). |

## 2. DANE for `omxp.<domain>`

The rules apply to the policy fetch from `omxp.<domain>` (01 §2.2). Senders
SHOULD apply them to the `endpoint` host too.

The **chain** is every answer on the way to the server's address:
`omxp.<domain>`, each CNAME after it, and the A/AAAA records of the final
target. It is **secure** if every answer in it validates as secure
(RFC 4035 §4.3). If any answer is provably **insecure** (it comes from an
unsigned zone with a validated proof of no DS, as when a signed customer zone
CNAMEs to a hoster's unsigned zone), DANE does not apply (RFC 7671 §7) and
rule 4 holds. An answer that is bogus or indeterminate is neither: rule 3.

1. **Secure chain with TLSA.** If the chain is secure and a validated TLSA
   RRset (RFC 6698) exists at `_443._tcp.omxp.<domain>` (after CNAMEs as in
   RFC 7671 §7, so a hosting provider's target host carries it), the
   client MUST authenticate the TLS
   server as RFC 7671 describes. It MUST support usages DANE-EE (3) and
   DANE-TA (2) with selectors 0 and 1 and matching types 0, 1 and 2; it MAY
   support PKIX-TA (0) and PKIX-EE (1). If usable records exist and none
   matches, the fetch fails (01 §2.3 rule 3). A valid WebPKI certificate
   does not override a DANE mismatch. With a matching DANE-EE record the
   WebPKI check MAY be skipped (RFC 7671 §5.1); servers SHOULD still present
   a WebPKI certificate for clients without DNSSEC.
2. **Secure chain, TLSA authentically absent.** A DNSSEC-validated
   NODATA/NXDOMAIN for the TLSA name means the domain uses the WebPKI only.
   Domains whose zone is signed SHOULD publish TLSA records; `3 1 1`
   (DANE-EE, SubjectPublicKeyInfo, SHA-256) is RECOMMENDED, with the
   next key's record published before a key change (RFC 7671 §8.1).
3. **Not validated.** If an answer of the chain, or the TLSA answer of a
   secure chain, is bogus or indeterminate, or the lookup fails (server
   failure, timeout), the fetch fails as a temporary failure (01 §2.3
   rule 3). The client MUST NOT continue with the WebPKI alone: otherwise
   an attacker who can drop DNS answers strips DANE. A provably insecure
   TLSA answer (the TLSA name lies in an unsigned zone) is not this case
   but rule 4.
4. **Unsigned zone or insecure chain.** WebPKI only (01 §2.2).

An attacker cannot remove a TLSA record from a signed zone without
validation failing (rule 3), and cannot make a signed zone look unsigned
without breaking the DS chain. A domain that removes its own TLSA records
or unsigns its zone is a legitimate change.

DANE moves trust from the certificate authorities to the DNS chain of the
domain. It does not help against a compromised registrar, DNS operator or
policy host; the logs cover those too. A policy fetched with DANE still
needs log proofs where section 5 requires them.

## 3. Logs

### 3.1 Key-set entries

A domain logs the keys it publishes as a key-set entry:

```json
{
  "omxp": 1,
  "type": "key-set",
  "domain": "example.com",
  "issued": "2026-11-02T08:00:00Z",
  "keys": [
    { "kid": "2026a", "alg": "Ed25519", "pub": "_FHNjmIYoaONpH7QAjDwWAgW7RO6MwOsXeuRFUiQgCU", "use": ["message", "hop"] },
    { "kid": "2026b", "alg": "Ed25519", "pub": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", "use": ["message", "hop"] },
    { "kid": "rcpt1", "alg": "Ed25519", "pub": "PUAXw-hDiVqStwqnTRt-vJyYLM8uxJaMwM1V8Sr0Zgw", "use": ["receipt"] }
  ]
}
```

| Field | Rules |
|---|---|
| `omxp` | REQUIRED. `1`. |
| `type` | REQUIRED. `key-set`. Logs also carry `user-keys` entries ([13-e2ee.md §4.4](13-e2ee.md#44-transparency-for-user-keys)) and `pin-override` entries (section 5.1), and MAY carry other types defined later; a policy proof (section 4) needs `key-set`. |
| `domain` | REQUIRED. Lowercase A-label (01 §5.6). |
| `issued` | REQUIRED. RFC 3339 UTC time the domain created the entry. It makes entries unique; it attests nothing. |
| `keys` | REQUIRED, at least one. Key objects with `kid`, `alg`, `pub` and `use` (01 §3.1); a key the domain publishes in `retired` also carries its `validFrom` and `validUntil`. No other members. |

A key set **covers** a policy if every key in the policy's `keys` appears in
`keys` of the entry with the same `kid`, `alg`, `pub` and set of `use`
values (including a `vrf` key, [13-e2ee.md §4.1](13-e2ee.md#41-key-kinds)) and without `validFrom` and `validUntil`, and every key in the
policy's `retired` appears with the same `kid`, `alg`, `pub`, set of `use`,
`validFrom` and `validUntil`. The entry thus records each key's state: a key
the domain has retired cannot be presented as active again with proofs of a
newer key set. `revoked` keys are not covered and not logged, so a
revocation never waits for a log; the next key set leaves them out.

Server software that publishes a domain's policy MUST log the domain's key
sets itself, without operator action, in logs of at least two operators,
and MUST add the proofs to the policy, the way ACME clients obtain and renew
certificates. A policy without proofs is still used, but only as "not
log-confirmed" (section 5), so this keeps that case rare.

Domains SHOULD log every key they will publish in `keys` or `retired`,
sorted by `kid`. They log a new key set before they publish a new key or
move a key to `retired` (01 §3.4 rotation; `validUntil` is known in
advance), and SHOULD log their current key set again at least every 30 days
and republish the policy with the fresh proofs, so that their proofs stay
within the 90 days of section 4.2 and revoked or removed keys drop out of
every proof that still counts.

The leaf data of an entry is its JCS serialisation (RFC 8785).

### 3.2 Tree and tree heads

A log is a Merkle tree as defined in RFC 9162 §2.1.1: SHA-256, leaf hash
`SHA-256(0x00 || leaf data)`, node hash `SHA-256(0x01 || left || right)`.
Inclusion proofs are those of RFC 9162 §2.1.3 and consistency proofs those
of §2.1.4.

A tree head is signed by the log:

```json
{
  "log": "Pg6x4ssxEkG2QJ1oFl6Q_Jm2h7HDZtcuyXv5LKbaUTI",
  "treeSize": 48211,
  "rootHash": "x1v6VnpWb3n0hnE4m3mI1t2C4n9eQ3dD8Mv5pBNaE3M",
  "timestamp": "2026-11-02T09:00:00Z",
  "sig": "BASE64URL..."
}
```

| Field | Rules |
|---|---|
| `log` | REQUIRED. Log ID (section 3.3). |
| `treeSize` | REQUIRED. Number of leaves, at least 1. |
| `rootHash` | REQUIRED. Root hash, 32 bytes, base64url without padding. |
| `timestamp` | REQUIRED. RFC 3339 UTC time the log signed the head. |
| `sig` | REQUIRED. Ed25519 signature in context `tree-head` (01 §3.1) over JCS of the tree head without `sig`, by the log key. |

A log MUST NOT sign two tree heads with the same `treeSize` and different
`rootHash`, and every tree head MUST be consistent with every earlier one
(RFC 9162 §2.1.4). Either violation is proof that the log forked (section
7). A log's `timestamp` values never decrease.

### 3.3 Log identity and keys

A log has one Ed25519 key for its whole life. Its **log ID** is the
base64url (no padding) SHA-256 of the raw 32-byte public key. To change the
key, an operator starts a new log and freezes the old one (section 9.3).
Logs are named by URL in log lists; the URL is not part of the ID.

## 4. Log proofs

### 4.1 Format

A log proof is the inclusion receipt for one entry. It is self-contained: a
verifier needs only the log's public key.

```json
{
  "entry": { "omxp": 1, "type": "key-set", "domain": "example.com", "issued": "2026-11-02T08:00:00Z", "keys": [] },
  "leafIndex": 48190,
  "path": ["BASE64URL...", "BASE64URL..."],
  "treeHead": { "log": "...", "treeSize": 48211, "rootHash": "...", "timestamp": "2026-11-02T09:00:00Z", "sig": "..." }
}
```

| Field | Rules |
|---|---|
| `entry` | REQUIRED. The logged entry (section 3.1, or a `user-keys` or `pin-override` entry). |
| `leafIndex` | REQUIRED. Index of the entry in the tree, below `treeHead.treeSize`. |
| `path` | REQUIRED. Inclusion path (RFC 9162 §2.1.3.1), each hash base64url without padding, at most 64. |
| `treeHead` | REQUIRED. A tree head (section 3.2) of a tree that contains the entry. |

A policy carries its proofs in `transparency` (01 §2.2): 1 to 8 log proofs,
inside the signed document. Domains SHOULD carry proofs from at least three
logs of three operators, so that the loss of one log (section 9.3) leaves
two.

### 4.2 Verification

A log proof is **valid** for a verifier if:

1. `treeHead.log` names a log in the verifier's log list that is not
   `retired` (section 6), and `treeHead.timestamp` is at most 90 days
   before the verifier's clock. Proofs from other logs, and older proofs,
   are ignored, neither valid nor invalid.
2. `treeHead.sig` verifies with that log's key (context `tree-head`).
3. `treeHead.timestamp` is not more than 300 seconds ahead of the
   verifier's clock.
4. The inclusion proof verifies (RFC 9162 §2.1.3.2) for the leaf hash of
   `entry` at `leafIndex` in a tree of `treeSize` with root `rootHash`.

A proof from a listed log that fails 2 to 4 is **invalid**. For a policy,
the proof additionally needs an `entry` of type `key-set` whose `domain`
equals the policy's `domain` and whose key set covers the policy (section
3.1); otherwise it is invalid.

Verification needs no network access. A proof counts for 90 days after its
tree head: it shows that a key set was logged once, not that it is still the
domain's current one, and the limit bounds how long a key set the domain has
since replaced (a key retired, revoked or removed) can be passed off with its
old proofs (section 11). The limit applies when a policy is accepted
(section 5); an accepted policy stays cached for its `maxAge`.

### 4.3 Log proofs as time evidence

A valid log proof shows that the entry was in the log no later than
`treeHead.timestamp`, as the log asserts. It never shows that the entry did
not exist earlier. A single log may lie about time; valid proofs for the
same entry from logs of two operators bound the time by the **later** of
their two timestamps, which holds as long as one of the two logs is honest.

A log proof dates the **key set**, not signatures. Every legitimate key is
logged before it is retired or revoked, so a proof of its key set says
nothing about when a signature by that key was made: whoever holds the old
private key can sign new bytes at any time. Log proofs therefore never date
a message signature; evidence bundles use RFC 3161 timestamps and receipts
([09-organizations.md §11](09-organizations.md#11-evidence-bundles)). An
entry type that commits to the hash of a message and its signature could
date signatures; none is defined yet.

## 5. Accepting a policy

A party in mode `audit` or `enforce` (section 10) runs this **transparency
check** on every policy it is about to accept: on first contact, on every
refresh, for policies learned from inbound deliveries (01 §2.3 rule 4) and
from batched refreshes ([11-scaling.md §2](11-scaling.md#2-batched-policy-refresh-extension-policy-batch)):

1. Every proof in `transparency` that section 4.2 rule 1 does not ignore
   (listed, non-retired log, tree head at most 90 days old) MUST be valid
   (section 4.2). One invalid proof fails the check
   (`transparency-invalid`).
2. The valid proofs MUST come from logs of at least **two distinct
   operators** in the verifier's log list. Otherwise the check fails
   (`transparency-missing`).

OMXP never needs SMTP to reach a domain that publishes a valid policy, so a
failed check never leads to SMTP. In mode `enforce` a party handles a
policy that fails the check as follows:

- **First contact** (the party holds no unexpired policy of the domain):
  the party uses the policy, over OMXP, as **not log-confirmed**:
  - It pins the policy for at most **86 400 seconds** (one day) after the
    fetch, whatever its `maxAge` says (01 §2.3 rule 2). A later policy
    that passes the check is pinned for its full `maxAge`.
  - Outbound, it SHOULD tell the author that the recipient domain is not
    confirmed by logs (for example `logConfirmed: false` in
    [05-jmap.md §1.1](05-jmap.md#11-recipientlimits)). Inbound, it stores
    the warning `not-log-confirmed` with every message (and wrapped
    original) where the policy of the author domain or of any domain whose
    keys verified the signature, such as a signing delegate, is not
    log-confirmed; a policy it does not hold counts as not log-confirmed
    ([05-jmap.md §4](05-jmap.md#4-capability-urnomxpparamsjmapfirst-contact)).
    Such a message gets no verified effects: no content objects or
    actions, no verification autofill, `actor`, `org` and `class` only as
    hints ([06-smtp-bridge.md §2.3](06-smtp-bridge.md#23-display-and-effects)).
    Display is local (RECOMMENDED: "sender not confirmed by logs" next to
    the provenance marker).
  - It SHOULD refresh the policy at least every 12 hours, so that proofs
    the domain adds are picked up while the short pin still holds.

  **Exception:** if the `_omxp` answer was DNSSEC-validated and the fetch
  was not authenticated by DANE (section 2 rules 2 and 4), the failure is a
  failed fetch (01 §2.3 rule 3): a temporary failure, retried, and a
  receiver answers deliveries from that domain with `503`
  `transparency-missing` or `transparency-invalid`. There, DNSSEC already
  prevents hiding `_omxp`, and an attacker with a mis-issued certificate
  must not get a policy accepted by leaving out the proofs. The sender
  retries; it does not switch to SMTP.
- **Refresh** (the party holds an unexpired policy):
  - If the cached policy passed the check, it stays in force, as for a
    continuity failure (01 §3.4): keys that are only in the fresh policy
    are not used, and the party SHOULD alert its administrator. A receiver
    answers a delivery signed with such a key with `503`
    `transparency-missing` or `transparency-invalid` (the check's code),
    not `key-change`. A policy
    without valid proofs never replaces a pin taken with them (no
    downgrade, below). Once the cached copy expires, the next fetch is a
    first contact.
  - If the cached policy is itself not log-confirmed, the fresh one
    replaces it under the continuity rule (01 §3.4) and is again pinned for
    at most one day.

The cap is what keeps this safe without SMTP. An attacker with a mis-issued
certificate for a domain without DNSSEC can plant a policy without proofs,
but gets a pin of at most one day, and every message on it carries the
warning. To get a longer pin it must log its keys, and then the domain's
monitor sees them (section 8).

A refused policy (the DNSSEC exception, or a refresh over a pin with
proofs) is cached and retried like a failed fetch (01 §2.5), so requests
that name such a domain do not cause a fetch each.

In mode `audit` the party accepts the policy with its normal pin, without
the warning, but SHOULD record and report the failure (01 §7).

**No downgrade.** Once a party in mode `audit` or `enforce` has accepted a
policy for a domain that passed the check, every later policy of that
domain must pass it too, in mode `audit` and `enforce`, for as long as the
party holds an unexpired pin (01 §3.4 continuity rule 4). A domain cannot
leave the logs by dropping `transparency`, and an attacker cannot strip it.
A party that switches to mode `off` either keeps applying the rule to the
pins it took with a passing check until they expire, or drops those pins on
purpose, so the next fetch is a first contact; it never keeps such a pin
while accepting refreshes without the check.

The check is independent of DANE: a policy fetched with a matching TLSA
record still needs its proofs.

### 5.1 Overriding a planted pin

Logs make a planted policy visible, but a victim that pinned it rejects the
real policy under the continuity rule (01 §3.4) until the planted `maxAge`
runs out. A domain that finds a key set it did not log (section 8) can
lift such pins with a **pin override** in its policy:

```json
"pinOverrides": [
  {
    "target": "BASE64URL(leaf hash of the planted key-set entry)",
    "issued": "2026-12-19T12:00:00Z",
    "kid": "2026b",
    "signerProofs": [ { "entry": { "type": "key-set", "...": "..." }, "leafIndex": 48190, "...": "..." } ],
    "proofs": [ { "entry": { "omxp": 1, "type": "pin-override", "domain": "example.com", "override": "sha256:...", "issued": "2026-12-19T12:00:00Z" }, "...": "..." } ],
    "sig": "BASE64URL..."
  }
]
```

| Field | Rules |
|---|---|
| `target` | REQUIRED. RFC 9162 leaf hash, base64url, of the planted `key-set` entry. |
| `issued` | REQUIRED. RFC 3339 UTC. |
| `kid` | REQUIRED. The domain's active `message` key in this policy that signs the override. |
| `signerProofs` | 2 to 8 log proofs, each of the domain's last `key-set` entry before the target in that log, in which `kid` is active (rule 3a). |
| `proofs` | REQUIRED. 2 to 8 log proofs of a `pin-override` entry whose `override` is `sha256:` of JCS of this object without `proofs`. |
| `sig`, `altSigs` | REQUIRED `sig`: signature by `kid` in context `pin-override` over JCS of the object without `sig`, `altSigs` and `proofs` (01 §3.1, §3.5). |

A party that holds a pinned policy `P_old` and fetches a policy `P_new`
that fails continuity (01 §3.4) MUST still refuse `P_new` unless `P_new`
carries an override that meets all of:

1. `P_new` passes the transparency check (section 5), and `P_old` was
   accepted with a passing check whose proofs name the entry `target`.
   A pin without proofs needs no override: it lasts one day at most.
2. `sig` (and `altSigs`, with the rules of 01 §3.5 and `pq-sig`) verifies
   with `kid`, an active `message` key of `P_new`; `P_new` itself verifies.
3. One of:
   - a. **Key of the predecessor.** In logs of at least two operators,
     `signerProofs` hold valid proofs (section 4.2) of the **predecessor**
     of the target: the domain's `key-set` entry with the highest
     `leafIndex` below the target's in the same log (as shown by `P_old`'s
     proofs), checked against the log's list of the domain's key-set
     entries (`GET {url}/domains/{domain}/key-sets`, section 9.1). `kid`
     is active in the predecessor, and the target shares no key (by `alg` and
     `pub`, in `keys` or `retired`) with its predecessor. A real key set
     always overlaps with the set before it (01 §3.4); a planted one does
     not.
   - b. **DANE.** The domain's zone is DNSSEC-signed, `P_new` was fetched
     with DANE authentication (section 2) and `P_old` was not.
4. No key of the target entry (by `alg` and `pub`) is in `keys` or
   `retired` of `P_new` (rule 3a only): the target is wholly foreign. A
   real rotation always overlaps with its predecessor and never needs an
   override.
5. `proofs` hold valid proofs from logs of at least two operators, so the
   override itself is public and the domain's monitor sees every override
   in its name.
6. The party accepted no other override for the domain in the last 24
   hours.

On acceptance the party replaces the pin with `P_new`, stops using every
key of the target entry, SHOULD mark stored messages, receipts and user key
records that verified only with those keys with the warning `planted-key`
([05-jmap.md §4](05-jmap.md#4-capability-urnomxpparamsjmapfirst-contact)),
and SHOULD alert its administrator. The override continues the key memory
of 01 §3.4: the domain is not treated as a possible new owner, and its
relationships stay.

**Why this adds no downgrade.** An override can only replace a key set
that broke continuity with the set logged right before it. A real key set
never does: it overlaps with its predecessor (01 §3.4), so rule 3a fails
for it whatever key the attacker holds. An old key the domain stopped
listing long ago (even one dropped from `retired`) does not help either:
it is not active in the predecessor of the current set. Rule 3b needs control of the DNSSEC zone, which is
control of the domain. Rule 5 makes every override visible. A log that
leaves an entry out of its per-domain list could make a later set look
like the predecessor; this needs logs of two operators to lie, and the
omission is visible to anyone who reads `entries`.

`retired` and `revoked` of `P_old` play no part: `P_old` is the planted
policy, its `revoked` list is not logged (section 3.1), and an attacker
could list every real key there to block rule 3a unseen.

**What it does not do.** An attacker that foresees recovery can list the
domain's real keys inside its planted key set; rule 4 then fails, and only
rule 3b or a manual drop by the victim's administrator (section 11) lifts
the pin. Such a planted set is itself in the logs and shows the intent.
Overrides do not undo what was accepted under the planted pin; the warning
does.

An override needs a key that was active in the set before the planted
one and is still active in `P_new`. A domain that has rotated all those
keys since cannot override by rule 3a; its monitor (section 8) sees a
planted set within a day, which leaves time before a 90-day rotation.

Domains SHOULD keep an override in their policy for the largest `maxAge`
that the planted policy carried, at most one year.

## 6. Log lists

Each verifier decides which logs it counts. Nobody else can make it count a
log. A log list is local configuration; its interchange format is:

```json
{
  "updated": "2026-12-01T00:00:00Z",
  "logs": [
    { "operator": "Example Log Operator A", "url": "https://log1.example.org/omxp-log/v1", "alg": "Ed25519", "key": "BASE64URL...", "state": "usable" },
    { "operator": "Example Log Operator B", "url": "https://log.example.net/omxp-log/v1", "alg": "Ed25519", "key": "BASE64URL...", "state": "usable" }
  ]
}
```

| Field | Rules |
|---|---|
| `operator` | REQUIRED. Name of the organisation running the log. Logs with the same `operator` count as one operator in section 5. |
| `url` | REQUIRED. `https` base URL of the log API (section 9.1). |
| `alg` | REQUIRED. `Ed25519`. |
| `key` | REQUIRED. Raw public key, base64url without padding. The log ID is derived from it. |
| `state` | REQUIRED. `usable` (counts, accepts entries), `readonly` (frozen: counts, accepts no new entries), `retired` (does not count). |

The JSON schema is [`schemas/transparency.schema.json`](../schemas/transparency.schema.json).

It is RECOMMENDED to follow a publicly maintained log list, but no list is
authoritative and none is required: a verifier MAY add or remove logs, and
SHOULD list logs of at least three operators that are independent of each
other and of its own organisation. Lists SHOULD say who maintains them and
why a log was added, frozen or retired.

## 7. Consistency and split views

A dishonest log could show one tree to the domain's monitor and another,
containing a planted key set, to its victim (a split view). Tree heads are
signed, so a split view is provable once two views meet. Verifiers SHOULD
make them meet:

- **Keep tree heads.** For each listed log a verifier keeps the largest
  tree head it has seen, from policies (every policy proof carries one), from
  the log itself and from peers.
- **Compare.** Two tree heads of the same log with the same `treeSize` and
  different `rootHash` prove a fork. For different sizes the verifier
  fetches a consistency proof from the log (section 9.1) and verifies it
  (RFC 9162 §2.1.4.2). A proof that fails proves a fork. Verifiers request
  consistency only between published tree heads (section 9.1), preferably
  through gossip, and otherwise batched and delayed, so a request is not
  tied to the policy just processed (section 11).
- **No answer is not a fork.** If the log does not answer, the verifier
  marks the tree head "consistency unchecked", keeps counting the log's
  proofs and retries. If the log stays silent beyond its merge delay
  (section 9.1), the verifier SHOULD alert its administrator and report it
  (01 §7). Only a provable fork ends counting; otherwise a log outage, or
  an attacker who blocks the verifier's requests, could disable an honest
  log.
- **On a fork** the verifier MUST stop counting proofs from that log,
  SHOULD publish the two signed tree heads (they need no further evidence)
  to the maintainers of the log lists it follows, and SHOULD re-check its
  cached policies that relied on that log.
- **Gossip (extension `log-gossip`).** A receiver that lists `log-gossip`
  in `extensions` answers `GET {endpoint}/tree-heads` (hop-signed as every
  request, 01 §3.2) with `{ "treeHeads": [ … ] }`: the largest tree head it
  holds per log, at most 64, each as in section 3.2. Peers compare them with
  their own. The answer is public data that needs no trust in the peer:
  every tree head is signed by its log.

Policies carry tree heads anyway, so every verifier sees the views of many
domains without extra requests; consistency proofs cost one small request
per log and tree size, and gossip one request per peer.

## 8. Monitoring

A domain SHOULD monitor the logs of the widely used log lists for entries
with its `domain` (section 9.1 `entries`), or use a monitor that does.
A `pin-override` entry the domain did not make is an incident like a
foreign key set. Owners of strictly private addresses monitor their own
`user-keys` labels ([13-e2ee.md §4.4](13-e2ee.md#44-transparency-for-user-keys)). A
key set the domain did not log is an incident: someone has obtained or
tried to obtain the ability to serve a policy for it. The domain SHOULD
then find the cause (certificate, DNS, registrar, host), have mis-issued
certificates revoked, and warn its correspondents. A domain SHOULD also
check that the tree heads in its own proofs are consistent with what its
monitor sees (section 7).

Anyone MAY run a monitor for any domain; logs are public. Monitoring finds
attacks, it does not undo pins that victims already hold (section 11).

## 9. Running a log

### 9.1 API

A log serves JSON over HTTPS (TLS 1.3) under its `url`. Responses follow
the I-JSON profile of 01 §5.1; errors are `application/problem+json`.

| Request | Answer |
|---|---|
| `POST {url}/add-key-set` with `{ "entry": …, "signatures": [ { "kid", "sig" } ] }` | `202` with `{ "leafHash": "…" }` once the log has accepted the entry. |
| `GET {url}/proof?leafHash=<base64url>` | A log proof (section 4.1) against the latest published tree head, `404` while the entry is not yet in it. |
| `GET {url}/tree-head` | The latest published tree head. |
| `GET {url}/consistency?first=<m>&second=<n>` | `{ "path": [ … ] }`, the RFC 9162 consistency proof between sizes `m` and `n`. |
| `GET {url}/entries?start=<i>&end=<j>` | `{ "entries": [ … ] }`, leaves `i` to `j` inclusive, at most 1000 per request. |
| `POST {url}/add-entry` with `{ "entry": …, "signatures": [ … ] }` | As `add-key-set`, for `user-keys` and `pin-override` entries. |
| `GET {url}/labels/{label}` | `{ "leaves": [ <i>, … ] }`, the indices of all `user-keys` entries with that `label`, at most 1000, oldest first; `404` if none. |
| `GET {url}/domains/{domain}/key-sets?before=<i>` | `{ "leaves": [ <i>, … ] }`, the indices of the domain's `key-set` entries below index `i` (all if `before` is absent), newest first, at most 1000; `404` if none. Used to find the predecessor of an entry (section 5.1). |

A log MUST include an accepted entry in its tree within its merge delay of
at most 24 hours and MUST NOT remove entries. It publishes tree heads at
fixed times: at least one every 24 hours, and SHOULD NOT publish more than
one per hour. `proof` and `tree-head` answer with the latest published tree
head, never with one signed for a single request, so that many domains'
proofs share each tree size. Its `entries` are public. Logs SHOULD keep serving
`proof`, `consistency` and `entries` for all of their life, including when
`readonly`.

### 9.2 Admission

A log accepts only well-formed `key-set` entries (section 3.1),
`user-keys` entries
([13-e2ee.md §4.4](13-e2ee.md#44-transparency-for-user-keys)) and
`pin-override` entries (section 5.1), each signed like a key set
(`signatures` in context `key-set` over JCS of the entry). A log
SHOULD also check that the submitter speaks for the domain: `signatures`
holds signatures in context `key-set` (01 §3.1) over JCS of `entry`, and
at least one verifies with an active `message` key of the policy the log
fetches itself from `https://omxp.<domain>/.well-known/omxp` (a second
vantage point), or, if the domain serves no policy yet, with a `message`
key of the entry. Logs SHOULD rate-limit entries per domain and per
registrable domain (the public suffix plus one label, per the Public
Suffix List, and once more per the list's ICANN section only, so that
free subdomains of a private suffix share one budget), and per
submitting IP address prefix, so that thousands of throwaway subdomains
cannot flood the log.

Admission is a courtesy against spam, not a security property: an attacker
who can plant a policy can also submit its key set, and the point of the
log is that the entry is then public.

### 9.3 Key changes, freezing and retirement

- A log's key never changes (section 3.3). An operator that wants a new key
  starts a new log and freezes the old one.
- A **frozen** (`readonly`) log signs no further tree heads with larger
  sizes and accepts no entries, but its proofs keep counting.
- Log list maintainers SHOULD keep a log `readonly` for at least one year
  (the largest `maxAge`, 01 §2.2) before marking it `retired`, so domains
  can log their key sets elsewhere and republish. A log whose key is
  compromised or which forked is `retired` at once.

### 9.4 Outages

Verification never contacts a log (section 4.2), so a log outage does not
stop mail. It stops new entries in that log: a domain that rotates or adds
keys needs two other logs of distinct operators. Removing or revoking keys
needs no new entry. A domain that must replace a lost key waits for the
merge delay of the logs; until then peers keep its cached policy, and
first contacts use its policy as not log-confirmed (section 5). That cost
is deliberate: accepting unlogged keys as confirmed during an outage would
give attackers a switch.

## 10. Phase-in

A verifier runs in one of three modes, which it chooses itself and which no
remote party can change:

| Mode | Behaviour |
|---|---|
| `off` | No check. First contact trusts the WebPKI (or DANE). |
| `audit` | Check, accept, report failures. The no-downgrade rule applies. |
| `enforce` | Check; failing policies are used only as not log-confirmed: short pin, warning, never over a pin with proofs (section 5). |

Rollout follows the stages of [06-smtp-bridge.md §8](06-smtp-bridge.md#8-migration-stages):

| Domain stage | Domain publishes proofs | Verifiers |
|---|---|---|
| `testing` | MAY | `audit` RECOMMENDED |
| `coexist`, `prefer` | SHOULD | `audit` RECOMMENDED |
| `enforce`, `smtp-off` | SHOULD, and keeps them (no-downgrade rule) | A verifier whose own domain is at stage ≥ `enforce` SHOULD run `enforce`. |

In mode `enforce` a domain that does not publish proofs yet is not locked
out: it is reached over OMXP as not log-confirmed (section 5, with the
DNSSEC exception there), never pushed to SMTP. Verifiers SHOULD move to
`enforce` as soon as their correspondents publish proofs; their own reports (01 §7) show when that is. The next major version
(OMXP/2, together with the sunset of
[06-smtp-bridge.md §10](06-smtp-bridge.md#10-ecosystem-sunset)) makes
`enforce` the required mode. Moving forward never weakens anything: a
domain that publishes proofs stays reachable for verifiers in every mode,
and once a verifier has seen proofs for a domain it requires them
(section 5).

## 11. Security considerations

- **What is protected.** DANE prevents planted policies by mis-issued
  certificates where the zone is signed. Logs detect planted policies from
  any cause, because the attacker's keys must be published in logs of two
  operators; only a fork of every one of those logs hides them, and forks
  are provable (section 7).
- **Remaining window.** A planted policy can also reuse keys the domain
  itself logged as active. Whoever steals a key that the domain has since
  retired, revoked or removed, and can also plant a policy (mis-issued
  certificate, DNS or registrar hijack), can present it with proofs of an
  older key set for at most 90 days after the domain last logged it as
  active (section 4.2). No new entry appears, so monitors see nothing. The
  window is shorter where the domain re-logs its key set promptly after a
  change (section 3.1); DANE closes it where the zone is signed.
- **Planted policies without proofs.** Without DNSSEC a mis-issued
  certificate lets an attacker plant a policy without proofs on first
  contact. A verifier in mode `enforce` pins it for at most one day and
  marks every message `not-log-confirmed` (section 5). Marked messages get
  no verified effects (no content objects, actions or verification
  autofill), so the planted keys cannot make forged mail count as
  verified; the attacker gets at most mail shown with the warning. Once the attacker
  loses the certificate or DNS, the real policy takes over within a day at
  the latest. It never replaces a pin with proofs.
- **What is not.** Detection is not prevention. A victim that pinned a
  planted policy whose keys the attacker did log rejects the real domain's
  policy (01 §3.4) until the domain publishes a pin override (section
  5.1) or the planted `maxAge` runs out, at most one year. The attacker's
  keys are then in the logs, and the victim's administrator can also drop
  the pin by hand once the domain reports the incident.
- **Log operators.** Requiring two operators means two colluding operators
  are needed for a hidden planted key set. Verifiers choose operators that
  are independent; operators that are one organisation SHOULD appear under
  one `operator` name, and list maintainers SHOULD merge them otherwise.
- **Privacy.** Key sets are public anyway (the policy is). Verifiers do not
  ask logs about domains. A consistency request names a tree size, and a
  size that only one domain's proof uses would tell the log whose policy
  the verifier just processed. Logs therefore publish tree heads only at
  fixed times, which many domains' proofs share (section 9.1), and
  verifiers request consistency only between published heads, preferably
  through gossip or batched and delayed (section 7). A log that signs a
  head for a single domain can still learn that one verifier saw that
  domain's policy. Monitors reveal which domains they watch to the logs
  they query.
- **Resource use.** At most 8 proofs per policy with at most 64 path hashes
  each, inside the 256 KiB limit of 01 §2.5. Verifying is a few hashes and
  one Ed25519 signature per proof.
- **Clock.** Tree heads more than 300 seconds in the future are invalid;
  policy proofs older than 90 days do not count (section 4.2); for
  consistency checks old tree heads are fine.
