# omxp-ref: Rust reference implementation

`reference/` is a standalone Cargo workspace (crate `omxp`, edition 2024),
independent of UwUMail. It targets **Draft 2.0** (unreleased) and exists to check the spec
for implementability and to produce the [test vectors](../test-vectors/).
It is not a production server: messages are kept in memory (read-receipt
and status-update state optionally in SQLite, the transparency log
`omxp-log` and the keys and policy of `omxp-server` on disk), one domain
per server.

```sh
cd reference
cargo test --locked             # all tests, one integration binary
cargo test --locked --features mls   # with MLS groups (openmls)
cargo run --bin gen-vectors     # regenerate test-vectors/
cargo run --bin omxp-demo       # two servers and two logs to try by hand
cd demo && docker compose up --build   # the same as separate processes
```

Readings of unclear Draft 1.1 text found while building it are resolved in
Draft 1.2 ([CHANGELOG.md](../CHANGELOG.md)). The three unclear points of 01 §4.6/§4.6.2
found with the later-status route (body size, who may post, `on` after the
end of a round) are resolved in Draft 1.6.

## Covered

| Area | Module | Notes |
|---|---|---|
| Models | `model` | All wire objects with strict parsing (`deny_unknown_fields`); `<ext>:<name>` extension fields are stripped before the typed parse; absent-not-null rules; address, domain, display-string and file-name checks |
| I-JSON, JCS | `ijson`, `jcs` | Streaming check: depth ≤ 32, duplicate keys, integer range, forbidden code points, size limits; RFC 8785 canonicalisation (integers only) |
| Keys | `keys` | Ed25519, base64url `pub`, signature contexts, endorsements, policy self-signatures, lifecycle (active/retired/revoked with `compromisedSince`), continuity check |
| Hybrid signatures | `keys`, `msgsig`, `hopsig`, `receipt` | Extension `pq-sig` (01 §3.5): ML-DSA-65 (crate `ml-dsa`, FIPS 204 pure mode, empty context, hedged; TEST ONLY keys deterministic) as companion of an Ed25519 key in policies, `OMXP-Signature`, receipts/tunnel `altSigs` and a second hop signature `alg="ml-dsa-65"`; every signature verified, one Ed25519 required, stripping protection for domains with `pq-sig` in `critical` (also in key continuity, for the receiver's own policy, for wrapped originals and for every hop request of a delivery whose author domain requires it); HTTP/2 header list raised to 64 KiB |
| Message signatures | `msgsig` | `OMXP-Signature`, signer authorisation (author, operator, delegates with local-part/class scope and expiry) |
| Wrapped originals | `wrapped` | Every layer of nested forwards (01 §5.5.1): blob hash, signature with keys valid at the layer's `date`, chain rule, one result per layer with its own `not-log-confirmed` flag (author and verifying signers, a policy missing from the cache counts as not confirmed), limits of 8 layers, 4 MiB and 16 signatures; stored with the message at commit. Tunnels inside forwarded SMTP originals are not verified |
| Hop signatures | `hopsig` | RFC 9421 + RFC 9530, `tag="omxp-hop"`, skew window and replay cache |
| Receipts | `receipt` | Signing and verification with `receipt` keys, `duplicateOf` |
| Read receipts | `read_receipt`, `status`, `store` | 01 §4.6.1: the receiver registers requests at commit and draws the `declined` time from the OS CSPRNG; cap of 100 per recipient and author address; author-side `Outbox` accepts one answer per request inside its window and counts unanswered requests as declined after 10 days. 01 §4.6.2: per user and thread a `Mutual` view (rounds, seed, invitation, consent set, ending); the server puts `readConsents` into its users' messages, opens mutual requests for the audience and fans answers out. Recipient API on `Server` (callers check that the mailbox owner acts in person): `agree_read_receipt`, `display` (first display: mutual answers and automatic agreement), `end_mutual`, `set_read_settings` (decline all, decline per author/domain, auto-agree per author/domain), `set_server_declines`; author view `read_state`, `read_by`, `mutual_members`, `bridge_status`. State is pruned after `AUTHOR_WAIT` and the answer windows and stored durably in SQLite (`Server::open`, rusqlite bundled) or in memory |
| Later status | `status`, `server` | 01 §4.6: hop-signed `POST <endpoint>/receipts` with `receipts` and `readConsents`; bodies over 200 receipts, 40 statements, 8 `by` domains or 1 MiB get `too-large`; every receipt verified against its `by` domain, which must be the sending domain or name it as `operator` (else `unauthorized`); statements only from the participant's own domain (an operator's are ignored); an `on` for an ended round counts only for a `declined` in the same body; answers the author or mutual rules ignore are dropped with 204. Outgoing queue: `displayed` at once, `declined` at the drawn time, bridge updates via `Server::queue_update`, bundled per target domain (at most 200 receipts and 40 statements per body; queued `on` of a round ended since is dropped unless next to a `declined`), retried with backoff and `Retry-After` for 5 days; driven by `Server::tick(now)`, `Server::spawn_status_task` runs it on the real clock |
| Evidence bundles | `evidence` | 09 §11: grading `valid`/`dated`/`dated-by-receipt`/`undated`/`revoked`/`invalid` from receipts of other domains (retired receipt keys only with their own `tst`) and bundle timestamps; key states from the verifier's policies; `forwarded.evidence` declared as a blob. bundles over 64 receipts or 16 timestamps are `invalid`. RFC 3161 tokens are checked by a caller-supplied function (no CMS/X.509 parser) |
| Discovery | `discovery` | Resolver trait whose answers carry a DNSSEC status (secure, insecure, bogus, indeterminate; RFC 4035 §4.3) for SVCB, the CNAME/address chain and TLSA, with an in-memory fake and, behind the default feature `dns`, `DnsResolver` (module `dns`) on hickory-resolver: local DNSSEC validation against the IANA root KSKs, system or configured upstreams, statuses from hickory's per-record proofs (SERVFAIL and timeouts indeterminate); AliasMode (an alias to `.` means no service), `.well-known/omxp` fetch (TLS 1.3, no redirects, SSRF guard), negative cache, pinning, stages and SMTP fallback decisions |
| DANE | `dane`, `discovery` | 12 §2 for `omxp.<domain>` and the `endpoint` host (TLSA at `_<port>._tcp`): secure chain with usable TLSA → the server is authenticated only by TLSA (DANE-EE `3 x x`, DANE-TA `2 x x` with selectors 0/1 and matching types 0/1/2, TA from the server's chain or a full `2 0 0` certificate, then PKIX path and name check below it) in a rustls verifier; TLSA at the CNAME target first, then at `omxp.<domain>` (RFC 7671 §7); bogus or indeterminate chain or TLSA answer fails the fetch; insecure chain or TLSA answer → WebPKI. PKIX-TA/PKIX-EE count as unusable |
| Delivery API | `server`, `client` | axum server and client: create/message/blobs/commit, fast path, resumable blob upload, idempotency keys, limits, freshness, rule 1 (who may deliver), deduplication |
| Key transparency | `transparency`, `discovery` | 12: key-set entries, Merkle tree hashes, inclusion and consistency proofs (RFC 9162 §2.1), Ed25519 tree heads in context `tree-head`, log lists, key states (`validFrom`/`validUntil` of retired keys) in entries, proofs older than 90 days ignored, the policy check of 12 §5 on every fetch when a log list is set (a failing policy is cached as not log-confirmed with a one-day pin and routed over OMXP; over a pin with proofs it is refused, negative-cached and the cached policy kept), the DNSSEC exception (`_omxp` secure and the fetch not authenticated by DANE: refused like a failed fetch, `transparency-missing`/`-invalid`, retry), modes `off`/`audit`/`enforce` (12 §10) with the no-downgrade rule for every pin taken with a passing check, consistency tracking of seen tree heads (same size and root mismatch, consistency proofs fetched in batches by `Discovery::check_logs`, a forked log becomes `retired` locally), gossip (`log-gossip`: `GET /tree-heads` hop-authenticated, `Client::gossip`), an in-memory log for tests and vectors |
| Transparency log | `log`, bin `omxp-log` | 12 §9: HTTP API (`add-key-set`, `proof`, `tree-head`, `consistency`, `entries`), admission (well-formed entry, signature in context `key-set` by an active `message` key of the policy the log fetches itself, or of the entry if it gets no policy), append-only store (`entries.jsonl`, `heads.jsonl`, fsync per append, torn last line cut on open, tree rebuilt from the entries), tree heads at fixed multiples of the interval (merge delay, at most 24 h; a head without new entries every 24 h), proofs only against the latest published head. Domain side `Logger`: logs the published key set in every usable log on change and every 30 days, collects proofs and republishes the signed policy; monitor reads `entries`, checks them against the signed tree head and the heads of its own proofs, and alarms on key sets for the own domain with keys it never published |
| SMTP tunnel | `tunnel` | Binding creation and verification (recipient binding, retired keys valid at `created`), MIME build and parse, stage verdicts |
| Direct path | `direct` | Candidate lists of 10 §4.4.2: create, sign (`hop` key, context `direct-path`), verify (schema, signer is the authenticated peer, `peer` and TLS-exporter `session` binding, expiry with 300 s skew), address filter (01 §2.5, port rule, priority order). No QUIC, no punching, no `/rendezvous/candidates` route |
| Domain server | `node`, bin `omxp-server` | TOML configuration (domain, listener, TLS files, key directory, SQLite file, mailboxes, stage, transparency mode and log list, DNS upstreams, trust anchor, test CA, allowed addresses); keys created on first start (seed files, mode 0600) and the published policy saved and re-signed with a later `issued` on restart; status task, `Logger` and a local admin API (plain HTTP, loopback only, bearer token from a file, constant-time compare) for send with attachments and read-receipt request, reply, mailbox, read (= first display), agree, end a round, read status, policy, key rotation and retirement |
| Key rotation | `server`, `node` | `Server::rotate_key` stages a new key endorsed by the current one and signed by every own key; the `Logger` logs the staged key set first and publishes it once its proofs pass the transparency check (two operators), the old policy and proofs stay live meanwhile (at once without a log list); the new key signs messages and hop requests from then on; `Server::retire_key` stages an old key in `retired` with its window the same way; one key change at a time; the `Logger` signs with the server's own keys |
| End-to-end encryption | `e2ee`, `e2ee::record`, `e2ee::server`, `e2ee::device` | 13 §4 and §5: X-Wing keys (crate `hpke`, KEM 0x647a), wraps with the OMXP `info`, sealed outer objects (Padmé, AES-256-GCM via `ring`), `sealed` and `sealed-inner` signatures, RFC 8188 blobs, user key records (server and device mode, account key, endorsement on rotation, at most one `clients` entry), ECVRF labels (`vrf-rfc9381`), `user-keys` log entries and their proofs, pins and the continuity rules of 13 §4.6 (a higher epoch is unconfirmed after a pin of any age, `Server::confirm_new_owner` drops the old epoch's pin; the 30-day grace period seals to the pinned record kept with the pin), a drawn `declined` for every direct `hpke` and MLS application delivery (13 §10.2, `Server::decline_at`), the key directory with the first-contact gate, sealing in `Server::send` for recipients with keys (mixed deliveries for the rest, `key-change` on an unconfirmed change), door checks and server-mode decryption, device-side checks of rule 6, recovery key, key backup with rollback check, archive keys. `Net::e2ee_node` starts a node with a `vrf` key and server-mode keys for every mailbox |
| MLS (feature `mls`) | `e2ee::mls`, `e2ee::home` | 13 §6: `openmls` with suite 0x0011 only, `omxp_group` binding, credentials named by address, epoch and client (not checked, see below), commit-auth keys from the exporter, commit order at the home domain (`POST /mls/commits`, `/mls/commits/fetch`, acceptances in context `mls-commit`), Commits that change `omxp_group` rejected before the merge, Welcome/Commit/application messages as sealed deliveries, group IDs checked at upload. The home-domain part is independent of the feature |
| Pin overrides | `transparency`, `discovery`, `log` | 12 §5.1 rules 1 to 6; the predecessor comes from the log's `key-sets` route |
| Test harness | `testing` | In-process nodes on `127.0.0.1:0` with a throwaway CA (TEST ONLY) |
| Test DNS | bin `omxp-testdns` (feature `testdns`) | TEST ONLY: test CA and certificates, one DNSSEC-signed zone from a zone file with its own trust anchor (DNSKEY file) over UDP and TCP, for the Compose demo |

Tests: one integration binary (`omxp/tests/integration/`), covering an
end-to-end exchange with a blob and a signed receipt, and negative cases
(tampered message, wrong hop key, replay to another recipient, stale/future
dates, oversize, idempotency conflicts, stage downgrade, discontinuous keys,
tunnel recipient binding), plus the test vectors. The resolver is tested
offline against an in-process DNSSEC-signed zone (hickory-server, own trust
anchor: secure, NODATA, CNAME, insecure delegation, bogus DS); one test
against real DNS is `#[ignore]`d.

## Not covered

- Structured content objects (08) and the verification object (03) are not typed, only passed through
- First contact, request box, proof of work, unsubscribe and complaints (04); for E2EE only the "known" relation of 04 §1.1 exists (`Server::accept_contact`, and every address a user writes to)
- E2EE shortcuts: no timing equalisation or rate limits on the key directory; `POST /keys/key-packages` and JMAP `UserKeys`/`MlsGroup` are not served (members exchange KeyPackages directly in tests); mutual read receipts, threads and the outbox of sealed mail are left to clients, and the per-author cap of 01 §4.6.1 rule 6 does not count requests inside sealed mail; the "keys not confirmed for a while" and "belongs to someone else" notices are left to clients; device mode's virtual MLS client (13 §6.2, draft-ietf-mls-virtual-clients) is not implemented, tests use one `openmls` client per address; 13 §5.6 rule 3 (epoch, and group membership for `mls`) runs per delivery at upload, so a failing recipient fails the whole delivery with `sealed-mismatch` instead of getting `rejected` `e2ee`; MLS deliveries do not count against `unknownSender` limits and are never `deferred`; credentials and leaf keys of KeyPackages, Adds and Updates are not checked against the `clients` of a verified record (13 §6.2 Authentication Service); the home domain does not require `clientSig` for `list` and `mailbox` groups (13 §6.4); sealed forwarding (13 §10.3), sealed tunnels and delegates signing sealed mail are refused; the inner `e2ee:account` pin is taken by devices only; blob padding stays within the last RFC 8188 record; MLS handshake messages land in the mailbox instead of going to an MLS client, server-mode MLS membership, Remove, external-commit refusal and the `managers` rule are not implemented; owner monitoring of labels is not automated; DANE rule 3b of pin overrides and `planted-key` marking are missing
- E2EE crates: `openmls` is a release candidate (0.10.0-rc.3), the first with suite 0x0011; X-Wing (KEM 0x647a) and suite 0x0011 are provisional code points
- Limits preflight (02) and `unknownSender` limits
- Bridge operator role: the server never issues `relayed` itself (it only accepts the later `delivered`/`rejected` for a recorded `relayed` and can queue one with `Server::queue_update`)
- A real submission API (JMAP, 05) and user accounts: `omxp-server` has a local admin API whose token holder acts for every user; messages are in memory only
- Hybrid (`pq-sig`) keys in `Server::rotate_key`; the waiting time of `maxAge` before `retire_key` is the operator's job
- Shared mailboxes, request box and silent blocks for read receipts (01 §4.6.1 rules 4/5); `Server::send` has no `bcc` and no delivery retry
- Archive records (09 §5); RFC 3161 parsing for evidence bundles
- Receiver-side grading of `forwarded.evidence`
- PKIX-TA/PKIX-EE (TLSA usages 0 and 1, MAY in 12 §2): such records count as unusable
- Transparency: audit failures are not reported (01 §7); no alert when a log stays silent beyond its merge delay; cached policies that relied on a forked log are not re-checked; no per-domain rate limit in the log; log state (frozen/`readonly`) is not served by `omxp-log`; the `Logger` keeps its state in memory; a staged key change is lost on restart
- Fetch budgets and per-IP rate limits
- IDNA validity of `xn--` labels; PRECIS is approximated
- JMAP extensions (05)

## Running a transparency log

```sh
cd reference
cargo run --release --bin omxp-log -- \
  --dir /var/lib/omxp-log --url https://log.example.org/omxp-log/v1 \
  --cert fullchain.pem --key privkey.pem --listen 0.0.0.0:443
```

| Option | Meaning |
|---|---|
| `--dir DIR` | Store (`entries.jsonl`, `heads.jsonl`) and log key `log.key` (64 hex characters, created on first run, mode 0600). The log key never changes (12 §3.3): back it up. |
| `--url URL` | Public `https` base URL; the API is served under its path. |
| `--cert`, `--key` | TLS certificate chain and PKCS#8 key (PEM) for the URL's host. |
| `--listen IP:PORT` | Default `0.0.0.0:443`. |
| `--interval SECS` | Tree head interval and merge delay, 3600 to 86400 (default 3600); below 3600 only for demos (12 §9.1: at most one head per hour). |
| `--operator NAME` | Operator name in the printed log list entry. |
| `--dns IP:PORT` | Upstream DNS for the admission policy fetch, repeatable. |
| `--trust-anchor FILE` | DNSKEY records replacing the root trust anchors (test zones). |
| `--test-ca FILE.pem` | TEST ONLY: a CA replacing the web PKI roots. |
| `--allow-ip IP` | Non-global address the policy fetch may use, repeatable. |
| `--info FILE` | Also writes the log list entry (JSON) to `FILE`. |

On start it prints its log ID and the log list entry (12 §6) to hand to
list maintainers. A domain server logs itself with `omxp::log::Logger`
(`Logger::new(list, vec![]).spawn(server, every)`, signing with the
server's own keys), which also runs the monitor and the consistency checks;
`omxp-server` does that.

## The whole flow

The integration test `full_flow` (`tests/integration/full_flow.rs`, about
1.5 s) runs the protocol end to end between two logs and two servers
(`a.example`, `b.example`) over HTTPS on 127.0.0.1 with the in-memory test
DNS, without SMTP:

1. Each server logs its own key set in both logs (`Logger`) and publishes
   the proofs in its policy; both enforce transparency.
2. First contact: a message with an attachment (blob) and a read-receipt
   request; the receiver stores it log-confirmed and returns a signed
   `delivered` receipt.
3. The recipient agrees; `displayed` reaches the author over
   `POST .../receipts`, and both join a mutual round.
4. A reply in the thread carries the consent set; each first display sends
   `displayed` to the other side.
5. The recipient forwards the message to a third user, who forwards it on:
   the last server checks each wrapped layer and its log confirmation.
6. Key rotation by the running server: the author domain stages a new key,
   which is published and signs only once both logs hold the new key set
   (with one log merged, the old policy and key stay); the receiver accepts it log-confirmed and finds
   no fork. The old key then retires and the policy signed by the new key
   alone is accepted log-confirmed.

## Trying it by hand

`omxp-demo` starts the same setup in one process (logs, servers, test CA and
DNS all in memory, deterministic insecure keys, nothing reachable from
outside) and reads commands from stdin:

```sh
cd reference
cargo run --bin omxp-demo
> ask alice@a.example bob@b.example Hello Bob
> inbox bob@b.example
> agree bob@b.example 1
> reply bob@b.example 1 Hi Alice
> read alice@a.example 1
> forward bob@b.example 1 carol@a.example
> forward carol@a.example 1 dave@b.example
> inbox dave@b.example
> quit
```

`help` lists the commands (`send`, `ask`, `inbox`, `agree`, `read`,
`reply`, `forward`, `readby`). Commands can be piped in as well. Users are
alice, bob, carol, dave and erin on both domains.

## Separate processes (Compose)

[`reference/demo/`](../reference/demo/) runs the test DNS, two `omxp-log`
and two `omxp-server` processes in an internal Docker network: DNSSEC
against the zone's own trust anchor, DANE-TA for every HTTPS host, both
key sets logged. Commands such as `docker compose exec a omxp-server send
…` go to the admin API. See its README. Not run in CI; the test `node`
checks configuration, restart and the admin API in-process.

## Running a domain server

```sh
cargo run --release --bin omxp-server -- -c server.toml          # serve
cargo run --release --bin omxp-server -- -c server.toml inbox alice@a.example
```

The configuration fields are documented on `omxp::node::Config`;
[`demo/a.toml`](../reference/demo/a.toml) is an example. `logs` takes the
log list entries `omxp-log --info` writes. `transparency` is `off`,
`audit` or `enforce` (12 §10).
