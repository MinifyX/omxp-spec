# Changelog

## Draft 2.0 (unreleased)

Not wire-compatible with Draft 1.6 where marked: sealed envelopes and
tunnel bindings carry `sealed` instead of `class`.

### End-to-end encryption (new chapter 13, extension `e2ee`)

- **Two modes.** Server mode (default): the user's own server holds the
  user's keys; other servers, relays, logs and bridges read nothing, the
  own server can still filter, search and journal. Device mode ("strictly
  private"): keys only on the user's devices, the own server reads nothing
  either (§4.2).
- **User key records** (§4.3): per address and epoch, `mode`, X-Wing
  encryption keys, MLS client keys, in device mode an account key that
  signs the record before the domain does. New schema
  `user-keys.schema.json`.
- **Transparency for user keys** (§4.4): records are logged as
  `user-keys` entries under VRF labels (RFC 9381), so logs do not publish
  user lists; owners' devices monitor their own label daily. Domains
  publish a `vrf` key.
- **Key directory** (§4.5): `GET /keys?address=&for=` and
  `POST /keys/key-packages`, answered only for authors the owner knows,
  `404` `no-keys` otherwise.
- **Honest modes** (§4.6): record continuity (account key, no downgrade
  without the owner's devices, log-confirmed only replaced by
  log-confirmed); "strictly private" is shown only when checked; an
  unconfirmed key change needs the author's decision, never a silent
  fallback to plaintext.
- **Sealed messages** (§5): the whole inner message (every field) is
  encrypted with AES-256-GCM under a random content key; the key is
  wrapped per recipient with HPKE base mode, KEM `MLKEM768-X25519`
  (X-Wing), and carried in the hop-signed envelope. Outer object with
  `from`, `date`, `inner`, `ct` only, signed in context `sealed`; inner
  message signed by the domain in context `sealed-inner` over
  `{ from, message }`, so device-mode servers sign without seeing
  content. Padmé padding. New schema `sealed.schema.json`, media type
  `application/omxp-sealed+json`.
- **Encrypted blobs** (§5.4): RFC 8188 with a random key per blob; blob
  IDs reveal nothing (keyed blob IDs of the roadmap).
- **MLS groups** (§6): suite 0x0011
  `MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519` for `devices`,
  `mailbox`, `list` and optional `thread` groups; random group IDs with an
  `omxp_group` binding; the home domain orders commits
  (`POST /mls/commits`, signed acceptance in context `mls-commit`);
  Welcome, Commit and application messages as sealed deliveries; agents
  never become members of device-mode mailboxes.
- **First contact** (§7): never end to end; goes to the recipient's
  server and request box; sealed mail from unknown authors is rejected.
- **Recovery** (§9): 160-bit recovery key, no password recovery;
  encrypted key backup with rollback protection (`key-backup.schema.json`);
  device linking through the user's `devices` group; archive copies for
  group mail.
- **Interplay** (§10): receipts on the outer ID; `declined` drawn for every
  directly delivered `hpke` and MLS application message (not commits,
  welcomes or list posts) so device-mode servers keep read-receipt timing
  private;
  forwarding with `forwarded.kind` `omxp-sealed` and `sealed`; tunnels
  carry sealed messages, bridges cannot convert them; organisations
  choose which mailboxes may use device mode (journaling, legal hold, DLP
  and agents need server mode); spam handling on metadata for known
  authors, reporting with the inner signature; no deniability by design.
- **Problem codes** `no-keys`, `sealed-invalid`, `sealed-mismatch`,
  `mls-epoch`, `mls-unknown-group`, `mls-auth`; rejection reason `e2ee`.

### Security review of the E2EE draft (chapter 13 and 12 §5.1)

- **Device-mode clients check the envelope** (13 §5.6 rule 6): outer and
  hop signature over the stored envelope with the wraps, delivering
  domain, own address in the signed `rcpt` (the only proof of a Bcc), and
  wrap `kid` in a record the devices signed. A server can no longer re-wrap
  a message it read to the device key. The stored envelope form is fixed
  (13 §5.3, 05 `Email/omxpSealed`).
- **Records that are not log-confirmed count as server mode** for the
  sender (13 §4.4, §5.5 rule 4): never strictly private, never a pin.
- **Owner monitoring in both modes, without trusting the own server**
  (13 §4.4): labels for every logged `vrf` key and for the next three
  epochs, alarms for refused proofs, foreign records, future-epoch
  entries, a stale record served, or a record not re-logged before
  `expires`.
- **VRF details**: at most two `vrf` keys, 35 days overlap;
  `ECVRF_validate_key` required; label = first 32 bytes of `beta`;
  `vrfKid` in log entries and directory answers.
- **Pins outlive `expires`** (13 §4.6): account key, current mode,
  log-confirmed flag and highest `issued` kept 12 months; after a
  device-mode pin, `404`, a dropped `e2ee`, a higher epoch or an older
  `issued` are unconfirmed key changes. Device-mode clients hold their
  pins themselves. Inner field `e2ee:account` lets correspondents pin
  without the directory.
- **Epochs**: `fromEpoch` in the outer object, `forEpoch` in directory and
  KeyPackage requests; a higher epoch after a recent or device-mode pin
  needs the author's decision; 01 §4.2 stop is a MUST for sealed sends.
- **Removing a device or mailbox member rotates keys** (13 §4.7, §6.8):
  new endorsed account key, new first encryption key with old ones dropped,
  new archive key, new backup; honest window for cached records.
- **Recovery**: recovery key rotation (13 §9.1); record names the backup
  `version` and `hash`; recovering devices take the newest logged record;
  no external commits (13 §6.6), recovered devices are re-added by
  members; backup holds pins, contacts and group list.
- **MLS commit order** (13 §6.4): commit requests signed with a per-epoch
  key from the MLS exporter (context `mls-commit-auth`); the home domain
  stores accepted Commits and serves them via `POST /mls/commits/fetch`;
  handshake deliveries over limits are `deferred`; MLS messages for
  unknown groups are rejected (`MlsGroup/set`).
- **Groups**: Welcome/GroupInfo with another suite or without
  `omxp_group` rejected; `managers` in the account-signed record of a
  mailbox or list; strictly private groups only with device-mode leaves;
  first-contact rules apply to the inner `from` of group messages;
  messages to some members only go by HPKE or show that all can read.
- **Privacy**: read receipts reported to the own server only on consent;
  directory rate limits; mode switches after fresh authentication and a
  waiting period (SHOULD); forwards' shared blob IDs named as metadata.
- **Organisations**: no MUST on local admin policy any more; legal hold
  row names crypto-shredding.
- **Pin override rule 3a** (12 §5.1): `kid` must be active in the
  target's immediate predecessor and the target must share no key with
  it, checked with the new log endpoint
  `GET /domains/{domain}/key-sets`. An old key dropped from `retired` can
  no longer override a real pin.

### Second review of the E2EE draft

- **Commit stalls** (13 §6.4): `list` and `mailbox` commit requests carry
  `clientSig` by a client of the address or of `managers` (which now name
  the client's `pub`); the home domain refuses others with `mls-auth`. A
  group stuck on a Commit its members reject is replaced by a new group
  ID. New §16 item.
- **Downgrade clears the account key** (13 §4.6 rule 2, §8): a `server`
  record accepted with the owner's `accountSig` drops the account key
  from the pin, so the server reissues alone; the account key never goes
  to the server.
- **Device records are re-signed every 30 days** (13 §4.2, §4.3); an
  expired one is an unconfirmed change, documented in §16.
- **Shared mailboxes** (13 §6.8): the account key is held only by the
  address's clients and managers, sent sealed to them, and rotated with
  endorsement when one of them is removed.
- **No sealed verification mail** (13 §5.6 rules 4 and 5, §13): an inner
  `class: verification` fails the check; verification is exempt from
  "require sealed" and from `e2ee` in `critical`, which also overrides an
  author's "send unencrypted".
- **Delegates send unencrypted** (13 §5.1): the directory does not answer
  them.
- **Pin override rule 3a** (12 §5.1): no longer depends on `retired` and
  `revoked` of the planted policy, which an attacker controls unlogged.
- **Smaller fixes**: account keys Ed25519 only (schema and §4.1); server
  mode `clients` absent or exactly one; an absent epoch is 1 everywhere
  (01 §5.6.1); context `key-set` covers every log entry (01 §3.1);
  `user-keys.schema.json` gains `$defs/directoryAnswer`.

### Decisions on the E2EE draft

- **Recycled addresses are never taken silently** (01 §5.6.1, 13 §4.6,
  §10.8, 04 §1.1): the 12-month condition for higher epochs is gone. A
  party that remembers an earlier epoch (pin of any age, relationship,
  contact, read-receipt consent) MUST NOT carry anything over, and treats
  the new epoch as a stranger (request box, nothing sealed) until the
  user confirmed the new owner once; clients show "This address now
  belongs to someone else". The highest epoch seen is kept as long as
  anything about the address.
- **Mode switch waiting period 24 hours** instead of 72 (13 §4.2): the
  owner's clients check daily.
- **Grace period for expired device-mode records** (13 §4.3, §4.6, §5.5
  rule 3, §16): a sender with a log-confirmed device-mode pin may seal to
  the pinned record for 30 days after its `expires` while the directory
  answers `404`, shown as "keys not confirmed for a while"; new
  correspondents get no keys; a `404` before `expires` gets no grace.
  §16 names the cost: a stolen key stays usable up to 65 days behind a
  withholding server.
- **One MLS client per address** (13 §4.1–4.3, §4.5, §4.7, §6.2, §6.6,
  §8, §9.2): `clients` is absent or exactly one entry in both modes. In
  device mode the devices emulate that client as a virtual client
  (draft-ietf-mls-virtual-clients, the `devices` group as emulation
  group), so correspondents and group members cannot count devices or see
  one being added; removing a device replaces the signature key and
  updates the leaf. Chosen over padding `clients` to 8: see §16.
- **`declined` for every sealed delivery is a MUST** (01 §4.6.1, 13
  §10.2, 07): in either mode, one drawn answer per direct `hpke` or MLS
  application delivery, bundled per author domain.
- **Clarified**: `e2ee` in `critical` is a local bounce (13 §13).

### Core (01)

- **Address epochs (§5.6.1).** A recycled address gets a new epoch,
  stated in `from.epoch`, receipts, the create-delivery response and user
  key records; relationships, read-receipt consent and key pins are kept
  per address and epoch.
- New signature contexts `sealed`, `sealed-inner`, `user-keys`,
  `user-keys-account`, `account-endorsement`, `mls-commit`,
  `mls-commit-auth` and `pin-override`; key `use` `vrf`; `receipt` keys also sign MLS commit
  acceptances.
- Policy field `pinOverrides`; the continuity rule yields to a valid pin
  override.
- Envelope: `sealed` instead of `class` for sealed messages; attachments
  and blob body parts of sealed messages carry `key`.

### Transparency (12)

- **Planted-pin recovery (§5.1).** A domain lifts a planted pin that the
  logs exposed with a logged, signed pin override: signed by a key active
  in the domain's key set logged right before the planted entry (and not
  retired or revoked in the planted policy), with a target that shares no
  key with that predecessor nor with the new policy, or authenticated by
  DANE where the planted pin was not. At most one override per domain per
  day; overridden keys mark affected messages `planted-key`.
- Log entry types `user-keys` and `pin-override`; log API
  `POST /add-entry`, `GET /labels/{label}` and
  `GET /domains/{domain}/key-sets`.

### Other chapters

- 04: relationships per address and epoch; E2EE gated on known authors.
- 05: capability `urn:omxp:params:jmap:e2ee`; warnings `planted-key`,
  `new-epoch`, `key-change-unconfirmed`, `owner-monitor-alert`.
- 06: tunnels with sealed messages; conversion only by a decrypting party.
- 07: trust-model rows for E2EE, strictly private, pin overrides and
  epochs; encrypted blob IDs close the confirmation oracle.
- 09: journaling of sealed messages (`inner`), DLP before encryption,
  admin setting for device mode, shared mailboxes as MLS groups.
- Registry: `e2ee` (experimental, critical-capable); `critical: true`
  marks IDs with a defined meaning in `critical`.
- Research: [research/e2ee.md](research/e2ee.md).
- Validation: new examples and negative cases for the new schemas.

### Abuse resistance (bulk, newsletter, spam, scam)

From the audit in [research/abuse-audit-2026-12.md](research/abuse-audit-2026-12.md).
Every rule is enforced by the receiver's own server or client; the wire
changes only where marked.

- **New senders** (01 §6.1.1): a sender is new until messages of it
  were accepted, answered or subscribed by several users who are not new
  themselves. Limits for new senders count per exact domain, registrable
  domain (Public Suffix List, and per its ICANN section for owners of
  private suffixes), delivering domain or operator, and delivering IP
  prefix (/64, /48, /24), worst pot wins, credits and debits go to every
  pot; new tenants share the budget their operator earned (01 §3.6).
  Warm-up: about 20 distinct recipients per day who never wrote to the
  author (other relationships do not count, so `deferred` reveals none),
  growing with acceptances, replies and subscriptions, halving when
  blocks and complaints exceed acceptances; `deferred` beyond with
  `retryAfter` capped at 12 hours and priority for deferred deliveries.
  `not-log-confirmed` counts as new and loses the fast lane.
- **Fetch budgets** (01 §2.5): also per /48 and /16, and a cap on
  concurrent fetches for unpinned domains.
- **Drop-catching** (01 §3.4): receivers remember a domain's last
  accepted keys after the pin expired; a policy that does not chain to
  them (an old key only in `retired` does not count) is a possible new
  owner, warning `possible-new-owner`, strangers until the user confirms.
  The confirmation restores no earlier relationship, contact, allowlist
  entry, account or subscription; blocks and unsubscribes stay. A pin
  override continues the chain.
  Chains of endorsements over several rotations count. No RDAP lookups.
- **Newsletters need a click** (04 §1.1, §1.2): `bulk` counts as known
  only through `Contact/confirmSubscription` or a domain allowlist, per
  (author domain, `list.id`); a known address no longer covers `bulk`;
  "a confirmation the recipient's server observed" is removed.
  Unconfirmed `bulk` goes to a collapsed "unsolicited bulk" area
  (mailbox role `unsolicited`) without push or preview, outside the
  request-box cap.
- **Unsubscribe button** (04 §2.5): native button on every message but
  `personal` and `verification`; without `list` the server mutes
  (author address, class) and sorts further mail into `muted`;
  `transactional` still arrives with a content object or as a reply.
  Unsubscribes last until the user subscribes again; links and mails
  never lift them; "no more bulk mail from this domain" (04 §2.2), which
  spares `mandatory` lists. A second mute of an address covers all its
  automatic classes, domain-level relationships get a domain scope, and a
  repeated mute on mail that passed by the content-object or `inReplyTo`
  exception removes the exception; `inReplyTo` must name a message the
  user sent to the author domain. Service notices SHOULD be
  `notification`; `bulk` + `mandatory` stays allowed, needs a confirmed
  subscription like all `bulk`, and is collected silently when muted.
- **Nothing to unknown senders** (04 §2.2, §2.4): no `/unsubscribe` or
  `/complaints` to authors unknown at the click; enforcement is silent.
- **Wire:** `/complaints` and `/unsubscribe` accept `rcpt` without
  `list` for classes other than `personal`; `/unsubscribe` then carries
  `class`. `complaint.schema.json` replaces `dependentRequired` with a
  `personal` check. A complaint against `verification` is no mute.
  **Breaking:** an `hpke`-sealed message with class `bulk` or a `list`
  field, valid in Draft 1.6, is now invalid (13 §5.6 rule 5). Helpers
  accept the new block value `{"from": "*unpinned"}` (10 §4.5).
- **API** (05): new methods `Contact/confirmSubscription`,
  `Contact/unsubscribe` (scopes `list`, `domain-bulk`, `sender`,
  `sender-all`, `sender-domain`), `Contact/unmute`,
  `Contact/approveInvoiceIssuer`, `VerificationCode/used`; properties
  `omxpSubscription`, `omxpInvoiceApproval`, `omxpRequestPush`; mailbox
  roles `unsolicited` and `muted`; `omxpWarnings` values
  `reply-to-changed`, `seller-domain-changed`, `possible-new-owner`,
  `spf-only`. Verification pushes only for messages that reach the
  inbox (05 §3.3).
- **Misclassification** (01 §5.7): advertising as `transactional` or
  `notification` is abuse; complaints and mutes against `transactional`
  without a content object count as suspicion.
- **Request box** (04 §1.2, §1.4): no push (per-mailbox opt-in
  `omxpRequestPush`), no clickable links, phone numbers or IBANs; over
  the cap the worst entries collapse first.
- **Proof of work** (04 §1.3): stated honestly as a brake on occasional
  senders only; not made harder.
- **Verification fast lane** (03 §4, §5): for unknown authors only
  `kind: otp`, `text/plain` only, nothing clickable but the code, no
  `not-log-confirmed`, 3 to 5 per recipient and domain per hour, about
  100 distinct recipients per hour per domain without a relationship;
  `kind: link` from strangers goes to the request box. Only messages that
  reach the inbox are pushed. Notifications show origin, purpose and
  "never pass it on".
- **Accounts** (04 §1.1, 03 §5): an `otp` code autofilled on its exact
  origin makes the domain known for `transactional`, `notification` and
  `verification` (`VerificationCode/used`); not by opening a link, not
  for `personal`, not while the domain is `confusable` with a known
  author, and never with fixed chrome or keys.
- **Lookalikes and BEC** (04 §1.5): `replyTo` warning for known authors
  too, new `reply-to-changed`; confusables against all known authors;
  IBAN detection in text and attachments MAY. Fixed chrome for security
  alerts only for contacts, sent mail and admin allowlists (08 §5.7). A
  known contact in `cc` no longer raises request-box priority (04 §1.4).
- **Invoices** (08 §5.2, 09 §4): `seller-domain-changed` per invoice
  whenever the seller data is new for this author domain, no direct
  acceptance for it (request box if unknown, approval if known); direct acceptance makes nobody known; invoices of a
  new issuer need a person's approval before export or agents
  (`omxpInvoiceApproval`, `Contact/approveInvoiceIssuer`).
- **SMTP** (06 §2.3): only aligned DKIM or DKIM2 makes an author known;
  SPF-only goes to the request box with `spf-only`; "via SMTP" always
  shown when the author wrote over OMXP before.
- **E2EE** (13 §4.5, §5.6, §6.7): domain allowlists and accounts give no
  keys; an unsubscribe ends the keys for the list address; `hpke`-sealed
  `bulk` or `list` mail is invalid; device-mode clients sort after
  decrypting (rule 9).
- **Agents** (09 §3, 05 §6): no read grant includes verification codes
  unless granted per origin; redacted otherwise.
- **Other**: helper slots and `*unpinned` block (10 §4.5); log admission
  per registrable domain (12 §9.2); enumeration throttle per pot with a
  stable fake epoch (07); 07 trust-model rows.

### Reference

- **End-to-end encryption (13)**, module `e2ee`: sealed `hpke` messages
  with X-Wing wraps (crate `hpke` 0.15, KEM 0x647a, HKDF-SHA256,
  AES-256-GCM), Padmé-padded plaintext, outer and `sealed-inner`
  signatures, RFC 8188 blobs with a random key per blob (keyed blob IDs),
  user key records in server and device mode with account signatures,
  ECVRF labels (crate `vrf-rfc9381`, checked against RFC 9381 B.3) logged
  as `user-keys` entries, the key directory `GET /keys` behind the
  first-contact gate (`no-keys`), sender pins with the continuity rules of
  13 §4.6 (`key-change` instead of a silent fallback to plaintext), the
  receiving rules of 13 §5.6 (`rejected` with reason `e2ee`,
  `sealed-mismatch`), server-mode decryption before the commit answer,
  device-mode storage of the signed create request and the device-side
  checks of rule 6 (`e2ee::device::Device`, including
  `owner-monitor-alert`), recovery keys and key backups.
- **MLS** behind the Cargo feature `mls` (crates `openmls` 0.10.0-rc.3,
  `openmls_rust_crypto` and `openmls_basic_credential` 0.7.0-rc.3): suite
  0x0011 only, `omxp_group` in the GroupContext, credentials naming
  address, epoch and client, commit-auth keys from the exporter, the home
  domain's `POST /mls/commits` and `/mls/commits/fetch` with signed
  acceptances, Welcome, Commit and application messages as sealed
  deliveries, group membership checked at upload. Commits that change
  `omxp_group` are rejected before the merge, acceptances only count from
  the group's home domain, and `omxp_group` lengths are TLS varints.
- **Pin overrides (12 §5.1)**: `pinOverrides` in policies, rules 1 to 6
  with the predecessor looked up through `GET /domains/{domain}/key-sets`;
  the log also serves `POST /add-entry` (`user-keys`, `pin-override`) and
  `GET /labels/{label}`.
- **Address epochs (01 §5.6.1)**: `from.epoch` on sent mail, `epoch` in
  the create-delivery response and in `delivered` receipts, contacts and
  pins per address and epoch, and a sealed upload stops on an epoch other
  than the record's (13 §5.5 rule 7).
- **Vectors**: `test-vectors/e2ee/` (record, VRF label, sealed message,
  wrap, blob, key backup, four positive continuity checks) and eight
  negatives (moved wrap, X25519-only enc, tampered ciphertext, sealed
  verification message, mode downgrade with and without an endorsed
  account key, higher epoch, older record); continuity vectors state
  `pinnedLogConfirmed`/`freshLogConfirmed`. `full_flow` ends with sealed
  mail after an accepted first contact.
- **Review fixes**: devices refuse an author policy of another domain
  than the outer `from`; relationships without an epoch count as epoch 1;
  recovery keys accept O/I/L also in the check characters; CI also runs
  clippy without features.
- **Decisions on the E2EE draft**: `clients` holds at most one entry;
  higher epochs are unconfirmed after a pin of any age
  (`Server::confirm_new_owner`); `Verdict::Grace` seals to the record kept
  with the pin for 30 days after its `expires`; every direct sealed
  delivery draws a `declined` (`Inbox::on_sealed`, `Server::decline_at`).
  New vectors `e2ee/check-continuity-grace.json` and
  `negative/e2ee-grace-ended.json` (`e2ee-continuity` gains `fresh: null`
  and `at`).

### Reference not yet updated

- Sealed `hpke` inner messages with `class: bulk` or `list` are not
  rejected (`e2ee` checks only `verification`, 13 §5.6 rule 5).
- No counting pots, warm-up, /48 fetch budgets or key memory after pin
  expiry, including multi-step endorsement chains (01 §2.5, §3.4,
  §6.1.1).
- No subscription state, unsolicited or muted mailboxes, mutes or
  unsubscribe button; complaints and unsubscribes without `list` are not
  sent or accepted (04 §1.2, §2).
- The key directory does not yet stop answering list addresses after an
  unsubscribe (13 §4.5).
- Verification fast lane, invoice approval, new warnings and agent
  redaction are not implemented (03, 05, 08, 09).

## Draft 1.6 (2026-12-19)

### Core (01)

- **Receipts body limits (§4.6).** `POST .../receipts` carries at most
  200 receipts, 40 statements in `readConsents` and receipts of 8
  distinct `by` domains within 1 MiB (each domain costs a policy fetch);
  receivers
  MUST accept that and MAY answer larger bodies with `too-large` (413);
  senders MUST split.
- **Who may post receipts (§4.6).** The hop signer MUST be the `by` domain
  of every receipt or its declared `operator`, else `unauthorized` (403)
  and nothing is taken. Statements count only from their participant's
  domain or its operator.
- **`on` after the end (§4.6.2).** Once a round is known as ended, a body
  carries an `on` for it only next to the `declined` still due by rule 3.
  Receivers use such an `on` only to check those answers in the same body;
  it never changes the consent set or the end.

### Reference

- **Receipts clarifications.** `POST .../receipts` answers `too-large`
  (413) over 200 receipts, 40 statements, 8 `by` domains (was 4, with
  `schema`) or 1 MiB (was `size` for bytes only); the queue splits bodies
  at 40 statements as well and drops queued `on` statements of rounds that
  ended before a retry, except next to a `declined`; a `Mutual` view takes
  an `on` for its ended round (`ended-round`) only for a `declined` in the
  same body. New vectors `read-receipt/mutual-on-after-end` and
  `read-receipt/mutual-declined-after-end`.
- **Domain server binary.** New `omxp-server` (module `node`): TOML
  configuration, keys created on first start, the policy saved and
  re-signed on restart, status task and automatic logging, and a local
  admin API with token (loopback only) for sending with attachments and a
  read-receipt request, replies, mailbox, reading, agreeing, ending a round
  and read status, as commands of the same binary.
- **Key rotation without restart.** `Server::rotate_key` stages an
  endorsed key; the `Logger` logs the new key set first and publishes it
  once proofs from two operators pass (12 §3.1, §5 rule 2), then the key
  signs. `Server::retire_key` retires the old one the same way, and its
  key file is deleted only after the retirement is saved. The `Logger` signs with the server's own keys, and its
  monitor counts a key logged while active and retired since as own after
  a restart. `full_flow` rotates through the server.
- **Compose demo.** `reference/demo/`: test DNS (new binary
  `omxp-testdns`, feature `testdns`: test CA, DNSSEC-signed zone with its
  own trust anchor, DANE-TA records), two logs and two servers as separate
  processes. `omxp-log` takes `--trust-anchor`, `--test-ca`, `--allow-ip`,
  `--info`, and intervals below an hour for demos.
- **The whole flow as one test.** `full_flow` runs logging, first contact
  with a blob, `delivered`, read receipt on request, a reply with mutual
  read receipts, a forward over two layers and a logged key rotation
  between two servers and two logs over HTTPS, without SMTP.
- **Demo.** New binary `omxp-demo`: two logs and two servers on 127.0.0.1
  with commands to send, read, answer and forward by hand.
- **Attachments from the server.** `Server::send_with_blobs` uploads blobs
  (attachments, wrapped originals) with a message; `Server::send` had none.

- **Later status over HTTP (01 §4.6).** New route
  `POST <endpoint>/receipts` with the author-side checks of 01 §4.6.1 and
  §4.6.2 (ignored answers do not fail the request) and an outgoing queue:
  `displayed` at once, `declined` at the drawn time, bridge updates,
  bundled per domain, retried with backoff for 5 days. Driven by
  `Server::tick(now)` or a background task.
- **Mutual read receipts in the server (01 §4.6.2).** Rounds, seed,
  invitation, `readConsents` in messages and bodies, fan-out to the
  audience, ending; recipient API for agreeing, first display, ending and
  settings (server switch, decline lists, automatic agreement per author).
- **Durable requests (01 §4.6.1 rule 2).** Requests with their drawn
  `declined` time, the queue, mutual state and the author's answers live in
  SQLite (`Server::open`) and survive a restart; state is pruned after the
  answer and retry windows. A running round keeps only its seed, the
  messages that add participants and recent ones; an ended round goes once
  its messages are past the answer window. A failed write stays queued for
  the next one.
- **Hardening of the receipts route.** Statements need a valid thread and
  round and are kept only for a round a local view knows; at most 4 signing
  domains per body; `Retry-After` is capped by the retry window; bundles
  stay under half the body limit and a refused bundle is retried item by
  item; a setting that declines an author also declines mutual answers to
  them.
- **Transparency log (12 §9).** New module `log` and binary `omxp-log`:
  the HTTP API of 12 §9.1 with admission (12 §9.2), a persistent
  append-only store rebuilt on restart, the log key from a file and tree
  heads at fixed times (merge delay configurable, at most 24 hours).
- **Automatic logging and monitoring (12 §3.1, §8).** `Logger` submits the
  domain's key set to every usable log on change and every 30 days, puts
  the proofs into the signed policy and monitors the logs for foreign key
  sets of the own domain and for forks.
- **Consistency and gossip (12 §7).** Verifiers keep the tree heads they
  see, fetch consistency proofs in batches and stop counting a forked log;
  extension `log-gossip` (`GET /tree-heads`).
- **Modes (12 §10).** `off`, `audit` and `enforce`; the no-downgrade rule
  (01 §3.4 rule 4) holds for every pin taken with a passing check, in
  `audit` as in `enforce`.
- **Hardening of the log and the logger.** The logger re-signs with the
  keys that signed the published policy (rotation), checks the result and
  never overwrites a policy published meanwhile; the monitor compares key
  states, not public keys, pages around oversized answers and reports a log
  it cannot read; `entries` answers are capped at 1 MiB; entries with a
  `kid` twice are refused and admission checks each signature against one
  key; heads of retired logs are no fork evidence.

## Draft 1.5 (2026-12-16)

### Read receipts only on request

- **Request field (01 §4.6.1, §5.2).** New message field
  `readReceipt: "requested"`, inside the signed message. Without it a
  receiver never sends `displayed`. The author can only ask: there is no
  field for deadlines or required answers.
- **Exactly one answer (01 §4.6.1).** Every open request (a `delivered`
  receipt without `duplicateOf`, time `D`) gets one later status update:
  `displayed`, sent at once when the recipient agrees inside the decision
  window `D` to `D` + 3 days, or the new status `declined` (no `reason`,
  no `evidence`). Never both, never two.
- **`declined` carries no information (01 §4.6.1, 07).** Its time is drawn
  at delivery from a CSPRNG, uniform over `D` + 3 days to `D` + 5 days,
  and nothing later moves it: a "no" click, no reaction, a never-opened
  message, server or user settings, silent blocks (09 §9.1) and the request
  box (04 §1.2) all end in the same `declined`.
- **Settings (01 §4.6.1 rule 5, 05 §2.3).** Administrators can decline all
  requests; users can decline all requests or those of chosen authors. The
  former per-author `displayed` opt-in becomes automatic agreement to
  requests of chosen authors, sent on first display, off by default.
- **Abuse cap (01 §4.6.1 rule 6, 07).** Agreement is offered for at most
  100 requests per recipient and author address within 5 days; further
  requests still get `declined` at their drawn time. The cap counts
  deliveries, not consent, and only that author's own requests.
- **Requests outlive messages (01 §4.6.1 rules 2/3, 05 §2.2).** Requests
  and their drawn time are stored durably and apart from the message;
  deletion, request-box expiry, silent blocks, account closure and restarts
  do not cancel `declined`. Author servers SHOULD show "no read receipt"
  from `D` + 5 days and still accept a later answer.
- **Who agrees (01 §4.6.1 rule 5, 05 §2.3, 09 §3).** Only the recipient or
  a person with `send: as`; agent tokens get `forbidden`. "First displayed"
  means a client shows the message to the recipient, not agent fetches,
  notifications, filters or rules.
- **Wrapped originals (01 §4.6.1).** Only the delivered message's
  `readReceipt` counts, never one inside a forwarded original.
- **Author checks (01 §4.6.1).** The author's server ignores answers
  without an open request, second answers, `displayed` outside the
  decision window and `declined` outside the answer window, and counts a
  request without an answer after `D` + 10 days as declined. Author
  clients show `declined` neutrally ("no read receipt").
- **JMAP (05 §2).** `EmailSubmission/omxpReadReceipt` to ask,
  `deliveryStatus[].omxpReadReceipt` for the state, read-only
  `Email/omxpReadReceipt`, `Email/agreeReadReceipt` and the singleton
  `ReadReceiptSettings`. `declined` maps to `displayed: unknown`.
- **ETSI mapping (09 §9).** `displayed` keeps `handover` (E.1) and now
  needs a request; `declined` maps to no event, since E.2 would claim the
  recipient did not take the message.
- **Schemas, examples, vectors.** `readReceipt` in the message schema,
  `declined` in the receipt schema (without `evidence` and `reason`),
  `examples/receipt-declined.json`, vectors in `test-vectors/read-receipt/`.
- **Reference.** Module `read_receipt`: receiver schedules `declined` at
  commit, agreement API, author-side checks. Vectors for the exact edges
  of the answer window.

### Mutual read receipts in a thread

- **Asking is an offer, agreeing is for the thread (01 §4.6.2).** Whoever
  asks also gives read receipts in the thread. A recipient who agrees by
  hand agrees for the whole thread in both directions: every later
  `personal` message between those who agreed gets `displayed` on first
  display or the usual random `declined`, without a new request. One
  answer per message and recipient stays.
- **Group threads (01 §4.6.2).** Answers go to every member of the consent
  set that the message names, not only to the author ("read by"). Those
  who did not agree give nothing and see only who agreed; since agreeing
  by hand happens with the message open, that also shows they opened it
  (said before agreeing, 05 §2.3).
- **Signed consent set (01 §3.1, §4.6.2, §5.2).** New read-consent
  statement (`thread`, `round`, `participant`, `state` `on`/`off`, no time), signed
  by the participant's domain with a `receipt` key in the new context
  `read-consent`. Carried in the new message field `readConsents` and in
  the body of `POST .../receipts`. Participants grow by invitation: only
  a message whose author already is a participant names new ones, so a
  reply to a known message ID from an outsider adds no one and gets no
  mutual answers. Senders check the audience before sending; receivers
  ignore answers from or to non-members, after the end and outside
  [`date` − 1 day, `date` + 12 days].
- **Ending (01 §4.6.2).** Any member can end it, for everyone and for good;
  open mutual requests then end in `declined` at their drawn time; one
  that also carried `readReceipt` is answered to the author only.
- **Rounds, restart and seed (01 §4.6.2, 05 §2.2–2.4, 07).** Mutual read
  receipts run in rounds. A request without its author's `on` starts one,
  named by its message ID; read-consent statements carry the new required
  field `round`, so an old `on` never counts in a later round and an old
  `off` never ends one, without trusting any timestamp. After an end, a
  new request in the thread starts a new round in which only those who
  agree again are members. Each user takes part in one round at a time;
  its seed is the signed request the user agreed to by hand or sent, not
  the first message that arrived with the thread ID, so a stranger with a
  copied thread ID who sends first never counts. Participants grow from
  the seed by invitation only. Automatic agreement answers one request and
  neither starts nor joins a round.
- **Limits (01 §4.6.2).** Only messages naming at most 20 addresses take
  part; mutual requests count towards the per-author cap, and over it no
  mutual request opens (no fan-out). No automatic end
  for members who never answer (it would leak to non-members).
- **Wrapped originals (01 §4.6.2).** Their `readConsents` never count.
- **Owner only (01 §4.6.1, 05 §2, 09 §3).** Asking, agreeing, ending and
  settings are for the mailbox owner in person; `send: as` no longer
  agrees. A message with `actor` carries neither `readReceipt` nor
  `readConsents`. Shared mailboxes never agree.
- **Changing the answer (01 §4.6.1).** A "no" is local and can become a
  "yes" inside the decision window; a sent answer is final; automatic
  agreement and later opt-ins apply to future requests only and never start
  mutual read receipts. Author display: "no read receipt" from `D` + 5
  days, answers accepted until `D` + 10 days.
- **JMAP (05 §2.4).** `Email/omxpMutualReadReceipts`, `Email/omxpReadBy`,
  `Email/endMutualReadReceipts`; new texts before asking and agreeing.
- **ETSI mapping (09 §9).** Mutual answers to non-authors map to no event.
- **Schemas, examples, vectors.** `schemas/read-consent.schema.json`,
  `readConsents` in the message schema, `examples/read-consent.json`,
  vectors `test-vectors/read-receipt/mutual-*.json` (including
  `mutual-reply-outsider`, `mutual-early-stranger`,
  `mutual-replayed-old-consent`, `mutual-restart`,
  `mutual-new-round-from-non-member` and `mutual-parallel-rounds`).
- **Rounds, review fixes (01 §4.6.2, 05 §2.2).** A request of another
  round or from outside the consent set opens no mutual request (one-way
  only). A current round in which only the user agreed never blocks:
  agreeing by hand to another round leaves it with an `off` to its
  participants. With a seed that joins a running round, a third party's
  `on` counts only once it came from that party's own domain.
- **Reference.** `read_receipt::Mutual` (rounds, seed, participants,
  consent set, end, audience, receiver checks; `agree` for agreement by
  hand, `asking` for the author's own request, `on_body_consent` for
  statements from a receipts body), mutual requests in `Inbox`
  with fan-out and `end_round`, `sign_consent`/`verify_consent` with
  `round`.

### Reference

- **DNSSEC-validating resolver (`omxp-ref`).** New module `dns`
  (`DnsResolver`, default feature `dns`) on hickory-resolver implements the
  resolver trait for the real network: SVCB, the CNAME/address chain and
  TLSA with a status per answer (secure, insecure, bogus, indeterminate;
  SERVFAIL and timeouts indeterminate), validated locally against the
  IANA root KSKs; upstreams from the system configuration or `--dns`. The
  conformance tool uses it unless `--connect` is given, so it now tests
  the `_omxp` record and DANE of the target. DANE (12 §2) also
  authenticates the `endpoint` host. An SVCB alias to `.` means no OMXP.
  PKIX-TA/PKIX-EE stay unsupported.

## Draft 1.4 (2026-12-15)

OMXP works completely without SMTP: no step of a first contact needs it.

### First contact without log proofs

- **Not log-confirmed instead of SMTP (12 §5, 01 §2.3).** In mode
  `enforce`, a first-contact policy without valid log proofs is no longer
  treated as "domain without OMXP" and reached over SMTP. It is used over
  OMXP as **not log-confirmed**: pinned for at most 86 400 seconds whatever
  its `maxAge`, refreshed at least every 12 hours, and marked in both
  directions. A later policy with proofs gets the normal pin. A policy
  without proofs never replaces an unexpired pin taken with proofs (no
  downgrade, 01 §3.4 rule 4). Mode `audit` is unchanged.
- **DNSSEC exception kept (12 §5).** Where `_omxp` is DNSSEC-validated and
  DANE did not authenticate the fetch, a policy without proofs is still a
  failed fetch: temporary failure and retry.
- **No SMTP for a rejected own policy.** The rule that let a sender switch
  to SMTP when a receiver answered `transparency-missing` or
  `transparency-invalid` about its own policy is gone. Receivers send these
  codes only in the DNSSEC case and for a refresh over a pin with proofs;
  the sender retries (01 §4.7).
- **Display and effects (05, 06 §2).** New `omxpWarnings` value
  `not-log-confirmed` for messages (and wrapped originals) where the
  policy of the author domain or of a signing delegate is not
  log-confirmed, and `logConfirmed` in `Recipient/limits` for the sending
  side. Provenance stays as it is; the warning is shown next to the
  provenance marker (RECOMMENDED: "sender not confirmed by logs"). Such
  messages get no verified effects: no content objects, actions or
  `supersedes`, no verification autofill, `actor`, `org` and `class` only
  as hints. They still count as known authors.
- **Code for a refresh without proofs (01 §3.4, §4.7, 12 §5).** A
  delivery signed with a key that is only in a fresh policy without
  proofs, over a pin with proofs, is answered with `transparency-missing`
  or `transparency-invalid`, not `key-change`.
- **Automatic logging (12 §3.1).** Server software that publishes a policy
  MUST log the domain's key sets itself in logs of two operators and add
  the proofs, like ACME for certificates, so the not log-confirmed case
  stays rare.
- **Security (07, 12 §11, roadmap).** A planted policy without proofs gets
  at most one day and a visible warning. The known issue "Planted pins
  outlive detection" now covers only planted policies whose keys the
  attacker logged.
- **Reference.** `Discovery` returns policies that fail the check with the
  failure, caches them with `log_confirmed: false` and a one-day pin
  (`UNCONFIRMED_PIN`), refuses them over a pin with proofs, and routes such
  domains over OMXP. Stored messages carry `log_confirmed`, taken at
  upload from the policies of the author and every signer (a policy
  missing from the cache counts as not confirmed). New integration tests
  for both directions, the no-downgrade rule and an unlogged delegate of
  a logged author.
- **Reference: warning per wrapped layer.** Every verified wrapped
  original carries its own `log_confirmed`, from the policies of its
  author and every verifying signer (missing = not confirmed). Test
  vectors `wrapped/*.json` gain `logConfirmed` per layer and the optional
  input `notLogConfirmed` (`true` for a verified SMTP layer, which has no
  policy); new vector `wrapped/unconfirmed-inner.json`.
- **Reference: DNSSEC status, DANE and the DNSSEC exception.** DNS answers
  of the resolver trait carry a validation status (secure, insecure, bogus,
  indeterminate); `Resolver` gains `chain` and `tlsa`. The policy fetch
  applies 12 §2 (DANE-EE and DANE-TA in a rustls verifier, CNAME targets
  first, bogus or indeterminate answers fail the fetch) and the exception
  of 12 §5 (`_omxp` secure without DANE: a policy without proofs is
  refused with `transparency-missing`/`-invalid` and retried). The
  reference still ships no validating resolver for the real network.

### Direct path

- **Provisional timing (10 §4.4.4).** The candidate lifetime (300 s), 5
  punch datagrams, 10 s limit and one-hour back-off are marked
  provisional, to be calibrated with real-world NAT measurements. Roadmap:
  "Calibrate direct-path timing".

## Draft 1.3 (2026-12-15)

Authenticated first contact with DANE and key transparency logs (new
chapter 12), evidence bundles, verification of nested wrapped originals, the
direct-path exchange for hole punching, and a check of the legal references.
A review of these changes found 14 issues; their fixes are listed at the end.

### Legal check

- **German retention notes checked (09 §7).** The footnotes are checked
  against the statute texts as of 15 December 2026 (§ 257 HGB, § 147 AO,
  § 14b and § 27 Abs. 40 UStG, Art. 95 EGHGB, Art. 97 § 19a EGAO) and now
  give the exact Satz. Banks, insurers and Wertpapierinstitute keep
  Buchungsbelege for 10 years (§ 257 Abs. 4 Satz 2 HGB, Art. 97 § 19a Abs. 3
  EGAO). For their invoices, § 27 Abs. 40 Satz 2 UStG only delays the 8
  years to 1 January 2026; how that fits with the AO is stated as open.
- **ETSI mapping checked against V1.3 (09 §9).** Checked against draft
  EN 319 522-1 V1.3.0 and EN 319 532-1 V1.1.1; the event names are
  unchanged. New row: RelayFailure (B.3). Under note 4 of the V1.3.0 draft,
  D.1 and E.1 do not occur in the same flow, so a QERDS policy picks either
  `consignment` or `handover` to close delivery.
- **Address vectors.** New `test-vectors/address/valid.json`, plus negative
  vectors the schema pattern cannot catch: a tag character, a non-NFC
  local-part, a local-part over 64 octets and an address over 254 octets.
  The text of 01 §5.6 stays normative.

### Nested wrapped originals

- **Every layer is verified (01 §5.5.1).** Receivers verify the outermost
  original (MUST) and every deeper one (SHOULD), outermost first: blob hash,
  message, signature with keys valid at the layer's `date` (including
  `pq-sig` stripping protection), chain rule. One result per layer: its
  provenance, or not verified with a reason (problem code, `limit`,
  `outer-unverified`). Verification stops at the first unverified layer; no
  result rejects the delivery. Receiver self-protection limits: 8 layers,
  4 MiB of layer bytes, 16 message signatures; layers beyond them are quoted
  data without provenance. New `omxpVia.layers` (05); 06 §2.2 labels deeper
  layers the same way. New vectors `wrapped/two-layers`,
  `wrapped/tampered-inner`, `wrapped/forged-outer`, `wrapped/limit`.
- **`pq-sig` on every hop request.** `omxp-ref` now enforces an author
  domain's critical `pq-sig` on every hop request of a delivery (message,
  blobs, commit), also for operators and delegates, not only on create
  (01 §3.5).

### Hole punching

- **Direct path after introduction (10 §4.4, extension `direct-path`).**
  The address exchange format for hole punching is now specified. A
  recipient opts in by listing `direct-path` in its policy `extensions`.
  - Candidate lists (1 to 8 `host`/`reflexive` addresses with priority, at
    most 300 s valid) are signed with a `hop` key in the new context
    `direct-path` (01 §3.1).
  - They are bound to the end-to-end TLS connection inside the helper
    stream by a TLS exporter (`session`), so they cannot be replayed into
    another rendezvous or reflected back to their signer.
  - Lists are exchanged via hop-signed `POST {endpoint}/rendezvous/candidates`
    inside that stream; the helper never sees them. A helper MAY report the
    reflexive address it sees (`OMXP-Rendezvous-Seen`); no STUN or TURN is
    needed.
  - Candidates must pass the address rules of 01 §2.5 (ports below 1024
    other than 443 are skipped). The new connection is checked against
    `tlsKeys`, and QUIC's address validation applies (RFC 9000 §8). The
    recipient sends at most 5 punch datagrams of up to 64 bytes per
    candidate. If no direct connection is up within 10 s, the helper path
    stays in use; deliveries never wait for the direct path.
  - New problem code `direct-path:session`, schema `candidates`, and vectors
    `direct-path/candidates.json`, `direct-path-wrong-session`,
    `direct-path-expired` and `direct-path-tampered`.

### Key transparency (new chapter 12)

- **Authenticated first contact.** Where the zone of `omxp.<domain>` is
  DNSSEC-signed, DANE (RFC 7671) is now MUST (was SHOULD). A TLSA mismatch
  or an unvalidated TLSA answer fails the fetch, with no fallback to the
  WebPKI (01 §2.2, 12 §2).
- **Key transparency logs.** Domains log their key sets as `key-set` entries
  in Merkle-tree logs in the style of RFC 9162 (12 §3). Logs sign tree heads
  with Ed25519 in the new context `tree-head` (01 §3.1).
  - A policy carries log proofs (inclusion receipts) in the new field
    `transparency` (01 §2.2, 12 §4).
  - Verifiers check them against their own log list and require valid
    proofs from at least two distinct operators (12 §5, §6).
  - On first contact a policy that fails the check is never used; the
    domain is treated as one without OMXP (see the review fixes). On
    refresh the cached policy stays.
  - New problem codes `transparency-missing` and `transparency-invalid`,
    both 503 (01 §4.7).
- **No downgrade.** Continuity rule 4: once a policy has passed the
  transparency check, every later policy of that domain must pass it too
  (01 §3.4). Rotation logs the new key set before publishing the new key.
- **Split views, monitoring, operating logs.**
  - Consistency proofs and provable forks (12 §7); new extension
    `log-gossip` (`GET {endpoint}/tree-heads`).
  - Monitoring by domain owners (12 §8).
  - Log API, admission, freezing and retiring logs, and outages (12 §9).
  - Phase-in with verifier modes `off`/`audit`/`enforce` along the stages
    (12 §10).
- **Schemas, examples, reference, vectors.**
  - New `schemas/transparency.schema.json` and `examples/log-list.json`;
    `policy.schema.json` gets `transparency`.
  - New `omxp-ref` module `transparency`.
  - New vectors in `test-vectors/transparency/` and negative vectors
    `transparency-*`.

### Evidence

- **Evidence bundles (09 §11, new).** An unsigned document
  `application/omxp-evidence+json` (`schemas/evidence.schema.json`) dates an
  original's signature with receipts from other domains and RFC 3161
  timestamps over `{"message","signature"}`. Verifiers take key states only
  from their own policies and grade each element on its own: `valid`,
  `dated`, `dated-by-receipt`, `undated`, `revoked` or `invalid`. Whoever
  hands over a bundle can drop evidence but not forge it. Forwarders carry a
  bundle in `forwarded.evidence` (01 §5.5). The `retired-key` warning is
  dropped for `dated` (05 §4).
- **Silent blocks stay invisible with evidence (09 §9.1, new).** Receivers
  store silently blocked messages in a hidden mailbox (JMAP role `blocked`,
  05 §4) instead of dropping them, and answer them like unblocked
  deliveries, with the same evidence and the same timing. A blocked author
  therefore no longer notices that evidence stops. `consignment` now covers
  the hidden mailbox (09 §9, 04 §1.2, 07).
- **Reference.** Module `evidence` (building and grading bundles; RFC 3161
  checked through a caller-supplied function), `forwarded.evidence`,
  11 vectors in `test-vectors/evidence/`.

### Review fixes

- **Log proofs no longer date signatures (09 §11, 12 §4.3).** A log proof
  shows that a key set was logged, which holds for every legitimate key, so
  whoever holds an old or stolen key could sign new bytes with an old `date`
  and still get `dated`. Bundles lose `transparency`; only RFC 3161 tokens
  over `{message, signature}` give `dated`. 12 §4.3 now says that log
  proofs date key sets, not signatures.
- **Stale key sets (12 §3.1, §4.2, §11, 07).** Key-set entries now record
  the state of retired keys (`validFrom`, `validUntil`), and "covers"
  requires the same state, so a retired key cannot be presented as active
  again. A policy proof counts for 90 days after its tree head; domains
  re-log their key set at least every 30 days. The remaining window for a
  stolen key retired or revoked since is named in 12 §11 and in 07.
- **No lockout during phase-in (12 §5, §10, 01 §2.3, 07).** In mode
  `enforce`, a first-contact policy without valid proofs is treated like a
  domain without OMXP: SMTP with provenance labels is allowed, and a sender
  whose own policy is refused MAY use SMTP. Exception: where `_omxp` is
  DNSSEC-validated and DANE did not authenticate the fetch, it stays a
  temporary failure. With a pin, a failed check never leads to SMTP.
- **An unanswering log is not a fork (12 §7).** It is marked "consistency
  unchecked", keeps counting and is reported; only a provable fork ends
  counting.
- **Consistency requests and privacy (12 §7, §9.1, §11).** Logs publish
  tree heads at fixed times (at most one per hour) and answer `proof` only
  against the latest published head; verifiers request consistency only
  between published heads, preferably through gossip, batched and delayed.
- **Evidence budget (01 §5.5.1, 09 §11).** Receipts and timestamps of
  `forwarded.evidence` count against the 16-signature budget, and receipt
  policies are fetched for at most two receipt domains per delivery.
  Elements beyond the budget are ignored, never a rejection.
- **DANE with an insecure CNAME target (12 §2).** "Signed" now means a
  secure chain (`omxp.<domain>`, CNAMEs, A/AAAA). A provably insecure link,
  such as a hoster's unsigned zone, means WebPKI only (RFC 7671 §7); only
  bogus or indeterminate answers fail the fetch.
- **No-downgrade and mode `off` (12 §5).** The rule applies in `audit` and
  `enforce`; a party switching to `off` keeps applying it to its existing
  transparency pins until they expire, or drops them on purpose.
- **Direct-path clock window (10 §4.4.2).** A candidate list outside its
  300 s window is `hop-clock-skew` (401), not the message codes `stale` or
  `future`; vector `direct-path-expired` updated.
- **Reference `omxp-ref`.**
  - A failed transparency check is negative-cached like a failed fetch, so
    unauthenticated requests naming such a domain do not cause a fetch each;
    on first contact routing returns SMTP.
  - Evidence bundles over 64 receipts or 16 timestamps are `invalid` before
    any work.
  - Wrapped-original layers are looked up only among the blobs declared in
    the delivery's envelope (`undeclared-blob` otherwise), never in blobs
    of other deliveries.
  - Key-set entries carry retired keys' windows; proofs older than 90 days
    are ignored.
- **More transparency vectors.** Positive `transparency/check-*.json`
  (unlisted log ignored, `readonly` log counts, consistency 4 → 7) and
  negative `transparency-retired-log`, `-expired-proof`,
  `-future-tree-head`, `-wrong-domain`, `-wrong-type`,
  `-retired-key-as-active` and `-inconsistent-sizes`.

## Draft 1.2 (2026-12-15)

Ambiguities found while building the reference implementation
([implementations/omxp-ref.md](implementations/omxp-ref.md)). Each
resolution follows what `omxp-ref` already did. Not wire-compatible with
Draft 1.1 senders that omit the hop `nonce`.

- **Hop `nonce` and replay cache.** RFC 9421 `nonce` (at least 64 random
  bits, fresh per request and retry) is REQUIRED on hop signatures;
  receivers MUST reject a signature value seen in the last 600 s with
  `hop-replay` (01 §3.2). New negative vector `hop-missing-nonce`.
- **Resumable uploads.** The unit of resumption is one complete,
  digest-checked `PUT`/`PATCH`; a request cut off mid-body is discarded,
  wrong `Upload-Offset` is `409` (01 §4.4).
- **Empty body.** A zero-length body counts as no body for the covered
  components; a present `Content-Digest` is still checked (01 §3.2).
- **Problem codes.** Normative table of `omxp` codes with HTTP status
  (01 §4.7); the negative vectors use it.
- **Policy fetch fails, `_omxp` present, no pin.** Temporary failure, never
  SMTP fallback, so blocking the fetch cannot downgrade (01 §2.3 item 3,
  06 §3, 07).
- **Tunnel MIME.** `Content-Disposition` sits on the binding part; both
  inner parts are base64; receivers find the tunnel by the `type`
  parameter (06 §5.1).
- **`@target-uri` behind proxies.** Rebuilt from the receiver's advertised
  `endpoint` plus the relative path and query (01 §3.2).
- **Fast path with rejected recipients.** They get signed `rejected`
  receipts in the commit response, or `422 all-rejected` (01 §4.5).
- **UTC timestamps.** `Z` or `+00:00`; senders SHOULD write `Z` (01 §1.1).
- **DEL.** U+007F is forbidden in display strings, as the schema already
  said (01 §5.6).
- **Nesting depth.** The top-level container is level 1 (01 §5.1).
- **Hop keys of delegates and operators.** Always from the delivering
  domain's own policy; the author domain does not list them (01 §3.6).
- **Foreign recipient domains.** Answered like an unknown recipient
  (01 §4.2).

### Extensions

- **Extension registry and critical extensions (01 §8.1).** Registered IDs
  in [registry/extensions.json](registry/extensions.json), private IDs with
  `x-`. New `critical` in messages and policies: a receiver that does not
  implement a listed extension rejects with `unsupported-extension` (422)
  instead of showing a partial message; a sender that does not implement a
  policy's critical extension does not deliver. Senders mark an extension
  critical only if the recipient's policy lists it. New negative vector
  `unsupported-critical`.

- **Negotiation per connection (01 §8.2).** `OMXP-Supports` (RFC 8941 list
  of extension IDs) on requests and responses says what an instance
  implements now; senders use the header's set on that connection, the
  policy stays the floor for `critical` and security requirements.

### Conformance

- **Conformance suite.** New [conformance/](conformance/README.md):
  `omxp-conformance` tests a live receiver as a sending domain (hop
  signatures, nonce, replay, digest, freshness, size, message ID, critical
  extensions, problem details, `OMXP-Supports`). The reference passes it in
  CI.

### Post-quantum and scaling

- **Hybrid post-quantum signatures (01 §3.5, extension `pq-sig`).**
  ML-DSA-65 (FIPS 204, pure, empty context) next to Ed25519, never instead.
  Listing `pq-sig` as `critical` makes stripping detectable and requires
  senders to add an ML-DSA-65 hop signature. Receivers accept header
  sections of at least 16 KiB.
- **`pq-sig` in `omxp-ref`.** Implemented in the reference with new
  vectors (`policy/pq.test.json`, `message/pq-*`, `hop/pq-request.json`,
  negatives `pq-tampered-ml-dsa`, `pq-stripped-message`, `pq-stripped-hop`,
  `pq-stripped-policy`), cross-checked against OpenSSL 3.5. Clarified: a
  receiver that lists `pq-sig` as critical rejects hop requests without an
  ML-DSA-65 signature, and key continuity with such a cached policy needs an
  ML-DSA-65 signature by a cached key (01 §3.5).
- **Scaling (new chapter 11).** Optional `endpoints` with priority and
  weight, batched policy refresh for operators (`policy-batch`, refreshes
  of pinned domains only), one delivery for several tenant domains on the
  same endpoint (`multi-domain`), backpressure rules and the new limit
  `maxConcurrent`.

### License

- Specification text CC BY 4.0 (`LICENSE-SPEC`), code Apache-2.0
  (`LICENSE-CODE`).

### Reachability (new chapter 10)

- **Dynamic addresses and CGNAT.** New [spec/10-reachability.md](spec/10-reachability.md):
  IPv6 preferred but optional; `tlsKeys` in the policy bind TLS to the
  domain key; a signed `locator` (new signature context) is pushed to known
  correspondents when the address changes; recipients without inbound
  reachability list self-chosen `rendezvous` helpers that only splice end-to-end
  TLS. Helpers verify a hop-signed CONNECT before forwarding, accept
  registrations only with the domain's `hop` key, and limit per domain,
  address, stream and target. Pull models and a central relay are rejected
  ([research/reachability.md](research/reachability.md)).

### Full review (2026-12-15)

52 findings of a full review of the specification, each confirmed by a second reviewer.

- Verification: request-box exemption only for small, inert messages that qualify for the fast lane (03 §4, 04 §1.2).
- Verification: autofill only on the exact `origin` host, as in WebOTP (03 §5).
- Verification: delegation-based origin binding checks only domain/classes/expires, localParts ignored (03 §3, 01 §3.6).
- Verification: `Verification-Info` is an RFC 8941 Dictionary of Strings; multiple fields are ignored and signers SHOULD oversign (03 §6.1).
- Verification: `kind` and `purpose` REQUIRED, `origin` is a normalized A-label domain, `expiresAt` must use `Z` (03 §2, verification schema).
- Limits: subscriptions reported as `unknown` in preflight; privacy claim corrected (02 §1, §4).
- First contact: PoW `bits` limited to 1–24, sender caps solved challenges, retry semantics clarified (04 §1.3).
- JMAP: `autofill` rule spelled out per source; `omxpClass`/`omxpContent` immutable, settable only on draft create (05 §3.1, §5).
- **Origin-bound URLs (08 §2 rule 4).** A URL counts as the author's only on the author domain or a subdomain, or on a listed delegate domain or a subdomain whose scope covers the message. Registrable-domain matching was removed, so it now matches §5.7.
- **Events keyed by owner and uid (08 §5.1).** The owner must equal `from` or be inside the signing delegate's scope together with `from`. Binding a uid to whoever sends it first is removed, so a known uid can no longer be squatted.
- **`document` objects (08 §5.8).** They are no longer styled as official because a domain declares `evidence`. An official look is only allowed via a local allowlist or an attestation. Acknowledgement is a `response` with `choice: ["acknowledge"]`, and that response is the acceptance evidence. `acceptance` is removed from the receipt `evidence` enum (09 §9).
- **Invoices (08 §5.2).** The B2B MUST on EN 16931 formats is now SHOULD/MAY guidance and the schema no longer rejects `pdf`. New optional `document.profile` for ZUGFeRD; MINIMUM and BASIC-WL do not count as EN 16931.
- **Responses (08 §3).** A response applies only to the state in `to.message`. Superseded states do not carry responses over, the latest response per address wins, and late responses SHOULD be ignored.
- **Archive integrity (09 §6).** Offline verification only proves authenticity relative to the archived policy. Records that claim 'unchanged' SHOULD carry `tst` or another outside anchor.
- **Journaling multi-domain deliveries (09 §5, 11 §3).** A tenant's record keeps an envelope filtered to its own recipients, and the operator keeps the full body for auditors.
- **Archive record `hop` (09 §5).** `keyid` is removed (keyids come from `signatureInput`, which also covers `pq-sig`), and the example now includes the REQUIRED `nonce`.
- Registry: added `organizations`, and `evidence` now points to 09 §9. 08 §5.7 grant rule aligned with 09 §3 (SHOULD NOT). Corrected the AO citation in 09 §7 (Nr. 4a is customs). Roadmap and README updated to the Draft 1.2 status.
- Rendezvous (10 §4.2–4.3): the recipient opens accept streams in advance (extended CONNECT to /rendezvous/accept) and the helper pairs them with sender CONNECTs, because in HTTP/2 and HTTP/3 a server cannot open streams. :protocol is omxp-rendezvous. CONNECT signatures cover @target-uri as in 01 §3.2. Helpers apply the 01 §2.5 pre-verification fetch budget.
- Reachability (10 §2–3): tlsKeys and locators use any valid cached policy instead of a 'pinned' one. Locator pushes are stored only for already-cached domains, without fetching. Locator addresses follow the 01 §2.5 address rules, with port 443 or the endpoint port only. SNI is the endpoint host. omxp.<domain> must stay reachable.
- Security (07): WebPKI exception for connections by address through a locator or helper (tlsKeys). SSRF rules cover locators and helpers. The tunnel binding limit is now 32 KiB.
- Scaling (11 §1): endpoints share delivery and upload state as well as idempotency state. A 404 after failover counts as temporary. @target-uri is rebuilt from the URL the instance serves (also stated in 01 §3.2).
- Scaling (11 §3): with multi-domain, each recipient is checked against its own domain's limits and critical set. Hop signatures meet the union of all domains' requirements. maxRecipients is the smallest value among the domains.
- SMTP bridge (06 §2.2): originals of forwarded.kind smtp, and always those from a declared inbound bridge, get the §8.1 stage check on their From domain.
- SMTP bridge (06 §3): routing-tree branch for a cached testing policy without an _omxp record (SMTP fallback with tunnel).
- SMTP bridge (06 §4–5): blob Content-ID is now <HEX@blob.omxp.invalid> (valid msg-id syntax), and the legacy HTML cid: is rewritten to match. The binding limit is 32 KiB.
- Policy documents carry a REQUIRED signed `issued` time. Key continuity gains rule 3: an older policy, or a different one with the same `issued`, is refused, so a stored signed policy cannot be served again (wire change, test vectors regenerated, new negative vector `continuity-older-policy`).
- Batched policy refresh (11 §2): senders fetch each policy directly at least once per `maxAge`; a batch answer never extends the cache.
- Parties SHOULD refresh pinned policies at least daily, so revocations no longer wait for `maxAge`.
- Policy size limit raised from 64 KiB to 256 KiB to fit retired ML-DSA-65 keys, with a size budget. Other JSON documents (envelopes, receipt and report bodies) are limited to 1 MiB.
- `pq-sig` critical on an author domain now also binds its delegates' message signatures and its operator's or delegates' hop signatures and tunnel bindings.
- Forced policy refreshes for unknown `kid`s are limited per signer domain (RECOMMENDED one per minute); the pre-verification fetch budget is counted per address prefix.
- Domain and `kid` from untrusted input (`keyid`, addresses) are syntax-checked before any fetch; `Content-Digest` must carry `sha-256`; the RFC 9421 `expires` parameter is defined.
- Only `tag="omxp-hop"` signatures count as hop signatures; all signatures of one slot must name the same domain (`bad-signature`).
- Uploads: a short `PUT` starts a chunked upload. 409 on upload and 404 on a repeated commit are no longer permanent failures. Receivers answer repeated commits until `expires`.
- Extension negotiation is per delivery (create response), not per connection; message `critical` needs every recipient domain's effective set.
- Loop check counts only direct deliveries and delivered wrappers; thread IDs need 74 random bits (UUIDv7-compatible).

## Draft 1.1 (2026-12-14)

Security review of Draft 1. Not wire-compatible with Draft 1. IDs refer to
the review findings (C = critical, H = high, M = medium, L = low).

### Discovery and keys

- **Policy origin (C1).** The policy moves to
  `https://omxp.<domain>/.well-known/omxp` with a certificate for
  `omxp.<domain>` (MTA-STS style). The `_omxp` SVCB record only announces
  support; `endpoint` may be on any host. DNSSEC-signed zones MUST be
  validated, DANE for `omxp.<domain>` is RECOMMENDED (01 §2, 07 Transport).
- **Signed policies and continuity (C2).** New REQUIRED `signatures` (by
  the domain's own `message` keys). A cached, unexpired policy is replaced
  only by one signed with a cached key whose new keys are all cached or
  endorsed; this protects keys, `endpoint`, `stage`, `delegates`,
  `operator`, `bridge` and `revoked` (01 §3.4). 06 §8.1 and 07 corrected.
- **Signature contexts (H8).** All non-hop signatures are made over
  `"OMXP/1 " || context || 0x00 || payload`; hop signatures carry
  `tag="omxp-hop"`. Receipts are signed with `receipt` keys only (01 §3.1).
- **Retired and revoked keys (H3).** Retired-key signatures attest no date
  (`retired-key` warning); retired private keys SHOULD be destroyed;
  `revoked` entries are key objects with `compromisedSince` (01 §3.4).
- **Encodings (M12, L10).** `pub` is the raw key in base64url; JSON
  signatures and `tst` are base64url; RFC 9421 `alg="ed25519"` REQUIRED;
  `OMXP-Signature` members map to keys by a unique `kid`; `kid`s are unique
  per policy and never reused after revocation.

### Delivery

- **Envelope names the message (H1).** New REQUIRED envelope `message`;
  the upload must hash to it. Archive `hop` stores method, target URI, full
  signature fields and the signed body blob.
- **Delivering domain (M16).** A delegate may deliver only messages it
  signed itself.
- **Proof of work (H6).** Work over `seed || 0 || from || 0 || rcpt || 0 ||
  nonce`, answered with `POST /deliveries/{id}/pow`; envelope `pow` removed;
  seeds single-use.
- **Deduplication (M2).** Only direct copies suppress a later delivery.
- **Receipts (H5, M3, M5, L9).** `sig` excludes `tst`, `tst` covers `sig`;
  new `duplicateOf`; new status `relayed` for bridge operators with later
  updates; status updates go to the author domain's endpoint.
- **Hygiene (L3, L4, L5).** Same Idempotency-Key with another body → `422`;
  hop signatures cover `content-type` and `idempotency-key`; declared blobs
  must equal referenced blobs.

### Messages and content

- **Local-parts (H4).** Dot-atom plus PRECIS IdentifierClass; display
  strings additionally reject U+200B, U+2060–U+2064, U+FEFF, U+2028/9 and
  tag characters; UTS #39 also on local-parts.
- **Wrapped originals (M1, M13).** Quoted data only (no objects,
  verification, `supersedes` or chrome); defined chain rule; only the
  outermost original is verified; fetch budget per delivery.
- **`supersedes` and merging (H2).** Scoped to the same `from.address` and
  `class`; event `uid` bound to the organizer address; IBAN check on every
  superseded state.
- **Origin-bound URLs (M10).** Only the author's registrable domain or a
  delegate scoped to this `from`/class; other URLs shown as foreign;
  JSCalendar URL properties listed; shipment tracking links are foreign.
- **Verification origin (M11).** `origin` must be the author domain or a
  subdomain, or delegated by the origin's organizational domain (RFC 9989
  tree walk).
- **Security alerts (M14), documents (L12), vendor types (L13).** Checkable
  conditions.
- **Schemas (M9, L6–L8).** Extension fields accepted everywhere; schemas for
  `reservation`, `signature-request`, `ticket`, `contact`, `subscription`,
  `document`; event `sequence` required; `verification` only in class
  `verification`; no `null` for absent `list`/`verification`.

### First contact, bridge, organisations

- **Unsubscribe and complaints (H7).** The author checks that the `rcpt`
  domain is the hop-signing domain or names it as operator.
- **Inbound bridge relationship (M6)** computed on the original `From`.
- **Tunnel bindings (M7)** at most 25 recipients and 16 KiB; retired keys
  accepted when retired after `created` (L11).
- **Sender rules (M17)** phrased as conditions. **`auto` in envelope (M8)**
  removed from 03. **Preflight (L2)** aligned with operators. **Fetch
  budget for SMTP `From` lookups (L1).**
- **Evidence (M4)** is the receiver's option; discards get `delivered`
  without evidence.
- **Archive records (M15)** for SMTP use `smtpEnvelope`.
- **Fact-check.** ETSI EN 319 522-1 V1.2.1 event names (RelayRejection,
  RelayToNonERDS, ConsignmentAcceptance, …; AcceptanceByRecipient removed);
  German retention 6, 8 or 10 years with sources; JSCalendar RFC 8984 plus
  calext drafts as work in progress; DMARC is RFC 9989.
- **Examples (L14).** `policy-smtp-off.json` splits the receipt key;
  `delegated-message.json` drops `sensitivity: internal`. New
  `receipt-relayed.json`.

## Draft 1 (2026-12-12)

See [spec/roadmap.md](spec/roadmap.md#draft-1-2026-12-12).

## Draft 0 (2026-11-01)

See [spec/roadmap.md](spec/roadmap.md#draft-0-2026-11-01).
