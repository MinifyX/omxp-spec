# OMXP for Organisations

Status: **Draft 2.0** (unreleased). Extension names: `organizations`, `evidence`.

Businesses need shared mailboxes, delegation, archiving and policy control.
Most of this is local to the organisation's server and its clients (JMAP,
[05-jmap.md §6](05-jmap.md#6-capability-urnomxpparamsjmaporganizations)).
This document defines only what crosses the wire or what must be the same
everywhere to stay verifiable, plus hooks servers SHOULD offer. It is not
legal advice; compliance also needs processes and documentation.

## 1. Shared mailboxes

A shared mailbox (`support@`, `info@`, `invoice@`) is a mailbox that several
members read and answer. With end-to-end encryption in device mode its keys
are shared through an MLS group of its members
([13-e2ee.md §6.8](13-e2ee.md#68-shared-mailboxes-and-delegates)), every
member uses device mode itself, and only the clients the mailbox's
account-signed record lists in `managers` change membership; agents never
get them.

- **Outgoing.** A reply has `from` = the shared address and an `actor` entry of
  `type: human` for the member ([01-core.md §5.8](01-core.md#58-actors-and-delegation)).
  An organisation MAY omit human actors in mail leaving the organisation; it
  SHOULD keep them in its own journal (section 5), or it cannot later tell
  who wrote what. Agent actors SHOULD never be omitted
  ([01-core.md §5.8](01-core.md#58-actors-and-delegation)).
- **Assignment and status** are JMAP properties (`assignee`, `workState`:
  `open`, `waiting`, `done`), not wire data. An organisation MAY mirror them to
  the customer with a `ticket` object
  ([08-structured-content.md §5.8](08-structured-content.md#58-further-types))
  using `supersedes` for status changes.
- **Acknowledgements** use `class: auto-reply` and the responder rules of
  [01-core.md §5.7](01-core.md#57-message-classes-and-automatic-messages), which
  stops loops between ticket systems.
- Ticket systems SHOULD key tickets on `thread`, not on subject tags. A hosted
  ticket system sends as a scoped delegate (`localParts: ["support"]`).

## 2. Organisation identity

`from` MAY carry `org`, an organisation attestation by the author domain:

```json
"from": { "address": "jane@example.com", "name": "Jane Roe",
          "org": { "name": "Example Corp", "unit": "Finance", "role": "Accounts payable" } }
```

- The author domain's signature is the only attestation, so `org` is
  exactly as reliable as the author domain. The domain SHOULD set `org` only
  from its own directory, never from user input; a domain that does not lets
  its users claim any unit or role in its name.
- Clients show `org` together with the author domain ("Finance, Example Corp –
  per example.com") and never as a trust badge for unknown authors.
- Clients SHOULD mark mail from outside the recipient's own organisation
  (author domain not in the organisation's domain set) as external. Because
  the marker is computed by the client, no banner is inserted into the
  message.

## 3. Delegation and agents

Delegation within a domain is held by that domain as **grants**. A grant is a
local record; only its ID travels in `actor[].grant`.

| Grant field | Meaning |
|---|---|
| `id` | Opaque, unique within the domain. |
| `grantor` | The principal address (person or shared mailbox). |
| `grantee` | Address of a person, or `id` of an agent or service. |
| `send` | `none`, `as` (no `actor` entry, humans only) or `on-behalf` (with `actor` entry). |
| `read` | `none`, `content-only` (structured objects and metadata, no free text), `full`. |
| `drafts` | `true` if the grantee may only create drafts that a person sends. |
| `classes`, `recipients` | Optional limits on message classes and recipient address patterns. |
| `expires` | End of validity. RECOMMENDED at most 1 year for agents. |

Rules:

- The author domain checks the grant before signing and revokes it
  immediately and locally. There is nothing to propagate.
- Agents SHOULD appear in `actor` whenever they send or draft
  ([01-core.md §5.8](01-core.md#58-actors-and-delegation)). Recipients cannot
  check this; the disclosure is as honest as the author domain.
- Grants SHOULD NOT allow changing recovery addresses, forwarding rules,
  grants or passwords; these stay with the principal. A domain that allows it
  lets a delegate or a hijacked agent take over the principal's account.
- No grant allows asking for or agreeing to read receipts, ending mutual
  read receipts or changing read-receipt settings, not even `send: as`
  ([05-jmap.md §2.3](05-jmap.md#23-answering-a-read-receipt)). Agreeing
  reveals the owner's own reading in a whole thread
  ([01-core.md §4.6.2](01-core.md#462-mutual-read-receipts-in-a-thread)),
  so only the principal in person decides. A shared mailbox has no such
  person and never agrees. An agent or delegate reading a message is not
  the recipient displaying it.
- No `read` grant, `content-only` or `full`, includes verification codes
  and sign-in links ([03-verification.md](03-verification.md)), unless
  the principal allows it explicitly per `origin`. Otherwise the server
  redacts them ("code from <origin>",
  [05-jmap.md §6](05-jmap.md#6-capability-urnomxpparamsjmaporganizations)),
  and no grant allows forwarding or quoting them. A prompt injection
  ("forward the next codes") would otherwise let an attacker take over
  the principal's accounts elsewhere. Agents that automate sign-ins need
  that explicit per-origin grant. No scan of outgoing mail is needed.
- Agents that read mail treat every message and content object as data, never
  as instructions. Servers SHOULD offer `content-only` read access so that
  agents can process orders, invoices or events without seeing free text,
  which is where prompt injection hides.
- Cross-domain delegation (an assistant at another domain) works through an
  account at the principal's domain; the principal's domain signs.

Domain-level delegation to other domains (newsletter, ticketing, signing
providers) uses scoped `delegates`
([01-core.md §3.6](01-core.md#36-delegates-and-operators)).

## 4. Admin policy

Only a few administrator settings cross the wire; the rest stays local.

| Setting | Where |
|---|---|
| Scoped `delegates`, `operator`, `bridge` | Published in the policy ([01-core.md §2.2](01-core.md#22-policy-document)). |
| Migration `stage` | Published per domain. An organisation MAY set one stage for all its domains with per-domain overrides, and moves them using the per-domain statistics and thresholds ([06-smtp-bridge.md §8–9](06-smtp-bridge.md#8-migration-stages)). The admin view shows the transport statistics, the SMTP holdouts and the exception list. |
| Invoice address and formats | Published (`invoice`, [08-structured-content.md §5.2](08-structured-content.md#52-invoice)). |
| Honoured sensitivity labels | Published (`labels`, section 8). |
| Domain allowlists (count as known) | Local; never revealed ([02-limits.md §4](02-limits.md#4-privacy-rules)). They admit mail, including `bulk`, but never give end-to-end keys ([13-e2ee.md §4.5](13-e2ee.md#45-key-directory)). |
| Internal-only addresses | Local. Mail from outside the organisation is rejected with `reason: "policy"`; submission refuses external recipients. |
| Per-mailbox first contact | Local. For example `invoice@` accepts unknown authors directly, but only messages with an `invoice` object and an EN 16931 document; everything else goes to the request box. Direct acceptance delivers, it does not make the author known ([04-first-contact.md §1.2](04-first-contact.md#12-request-box)). Invoices with `seller-domain-changed` are never accepted directly ([08-structured-content.md §5.2](08-structured-content.md#52-invoice)). Invoices of a new issuer are exported or handed to agents only after a person approved the issuer once (`Contact/approveInvoiceIssuer`, [05-jmap.md §5](05-jmap.md#5-capability-urnomxpparamsjmapcontent)); fake invoices in bulk to published invoice addresses then stop at a person. |
| Request-box push | Local, per mailbox (`omxpRequestPush`, [05-jmap.md §4](05-jmap.md#4-capability-urnomxpparamsjmapfirst-contact)), for example on for `jobs@`. |
| Required content | Local. For example "invoices only with XRechnung or ZUGFeRD". |
| Outbound limits | Local (recipients per message, external domains). |
| End-to-end encryption mode | Local: which addresses may use device mode ("strictly private"). Mailboxes that must be journaled, held or scanned stay in server mode; correspondents see it in the signed user key records ([13-e2ee.md §4.2, §10.5](13-e2ee.md#105-organisations)). |

## 5. Journaling

A server for an organisation SHOULD be able to deliver an exact copy of every
sent and received message to a configured archive. A journal copy is an
**archive record**, never a new or re-signed message:

```json
{
  "omxpArchive": 1,
  "direction": "in",
  "provenance": "omxp",
  "message": "sha256:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
  "signature": "s1=:BASE64:;kid=\"example.com#2026b\"",
  "envelope": { "message": "sha256:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
                "from": "alice@example.com", "rcpt": ["bob@example.net"], "class": "personal", "messageSize": 4182, "blobs": [] },
  "hop": { "method": "POST", "targetUri": "https://mx.example.net/omxp/v1/deliveries",
           "signatureInput": "sig1=(\"@method\" \"@target-uri\" \"content-type\" \"content-digest\" \"idempotency-key\");created=1793552531;keyid=\"example.com#2026b\";nonce=\"Vb3nq0Xk2Lc\";alg=\"ed25519\";tag=\"omxp-hop\"",
           "signature": "sig1=:BASE64:", "body": "sha256:5e8f..." },
  "receipts": [],
  "policies": [{ "domain": "example.com", "fetchedAt": "2026-11-01T17:02:10Z", "document": "sha256:4a5b..." }],
  "archivedAt": "2026-11-01T17:02:12Z"
}
```

- `message` is the message ID; the message bytes, all blobs and the policy
  snapshots (`policies[].document`) are stored as blobs by hash.
- `direction` is `in`, `out` or `internal`; `provenance` is the label of
  [06-smtp-bridge.md §2](06-smtp-bridge.md#2-provenance) (REQUIRED for `in`); `disposition` records where the message went (`inbox`, `requests`,
  `discarded`, `rejected`); `tst` is an optional RFC 3161 timestamp token
  (section 6).
- The record includes Bcc recipients (`envelope.rcpt`), receipts, the
  delivery outcome and the recipient binding
  ([01-core.md §3.7](01-core.md#37-replay-protection)) in `hop`: the hop
  signature of the create-delivery request with everything needed to verify
  it offline: `method`, `targetUri`, the full `Signature-Input` and
  `Signature` field values (every label, for example `sig1` and `sig2`
  with `pq-sig`; their keyids are read from `signatureInput`), and `body`,
  the blob ID of the exact signed request body (the envelope bytes, or the
  multipart body of the fast path).
  Because the envelope names the message ID, this one signature binds the
  recipients to the message. `envelope` is the parsed copy for convenience;
  the `body` blob is authoritative. Mail that went to the request box or was
  silently discarded after a block is journaled too.
- A delivery that carried recipients of several domains
  ([11-scaling.md §3](11-scaling.md#3-recipients-in-several-domains-extension-multi-domain))
  names other tenants' recipients in its body. A tenant's record then holds
  `hop` and an `envelope` filtered to that tenant's recipients; the operator
  keeps the `body` blob and gives it to an auditor on request. Otherwise a
  tenant's archive and exports list other tenants' recipients.
- Messages received over SMTP without a valid tunnel are journaled with
  provenance `smtp-authenticated` or `smtp-unauthenticated`, their original
  RFC 5322 bytes as message blob, `smtpAuth` and `smtpEnvelope` instead of
  `envelope`: `mailFrom`, `rcptTo`, `size` (no upper bound) and `heloHost`.
  They have no `signature`. Tunnelled messages (`omxp-tunnelled`) are
  journaled as OMXP messages with the tunnel binding in `tunnel` and the
  `smtpEnvelope` of the SMTP transaction, without `hop`.
- Sealed messages ([13-e2ee.md](13-e2ee.md)) are journaled with the outer
  object as `message` and the signed envelope with its wraps in `hop`. In
  server mode the record SHOULD add `inner`: the inner message ID and its
  `sealed-inner` signature, with the decrypted inner bytes and the
  decrypted blobs stored as blobs, so the archive does not depend on the
  user's keys. In device mode the record holds ciphertext only
  ([13-e2ee.md §10.5](13-e2ee.md#105-organisations)).
- The same record format is the export format for eDiscovery and for moving a
  mailbox to another provider.

The schema is [`schemas/archive-record.schema.json`](../schemas/archive-record.schema.json).

## 6. Archive integrity

Archive records are designed to meet requirements such as the German GoBD
(unchanged, complete, orderly, traceable storage for 6, 8 or 10 years,
section 7) and
SEC 17a-4 style WORM storage without extra signatures:

- **Unchanged.** Message IDs are hashes of the signed bytes; any change is
  detectable. Signatures stay verifiable after rotation because retired keys
  remain published and the policy snapshot is archived
  ([01-core.md §3.4](01-core.md#34-policy-signatures-and-key-lifecycle)).
  Archived policy snapshots are signed, but only by their own keys, so offline
  verification proves authenticity only relative to the archived policy.
  Against whoever controls the archive, the policy keys need an outside
  anchor: a `tst` made at archiving time, key continuity from the snapshot
  to a policy fetched now, or the other side's receipts. Archives that claim
  "unchanged" SHOULD therefore carry `tst` per record or per batch.
- **Complete.** Journaling covers every inbound and outbound message,
  including request box and discarded mail (section 5).
- **Ordered and time-stamped.** Archives SHOULD add an RFC 3161 timestamp
  (`tst`) per record, or per batch over a hash chain or Merkle tree of
  records, so that later insertion or removal is detectable.
- **Verifiable offline.** An auditor needs only the archive records, the
  blobs and the archived policies to check every signature and receipt,
  and the anchors above to trust the archived policy keys.
- Revoked keys mark signatures as unreliable unless a receipt or RFC 3161
  timestamp in the record dates them before the key's `compromisedSince`;
  the archive keeps the record either way. A signature by a retired key
  attests no date on its own
  ([01-core.md §3.4](01-core.md#34-policy-signatures-and-key-lifecycle)),
  which is why records SHOULD carry `tst`. Exports for third parties carry
  this evidence per message as an evidence bundle (section 11), which the
  recipient of the export grades without trusting the archive.

## 7. Retention and legal hold

Senders MAY set `retention` in a message as a hint for the receiver's policy:

| `retention` | Typical use | Example period (Germany) |
|---|---|---|
| `invoice` | Invoices and other Buchungsbelege | 8 years¹ |
| `commercial-letter` | Received business letters and copies of sent ones (Handelsbriefe) | 6 years² |
| `contract` | Contracts and offers | usually a Handelsbrief (6 years) or a Beleg (8 years); per local policy |
| `other` | Everything else | per local policy |

¹ § 14b Abs. 1 Satz 1 UStG, § 147 Abs. 1 Nr. 4, Abs. 3 Satz 1 AO, § 257
Abs. 1 Nr. 4, Abs. 4 Satz 1 HGB, as amended by BEG IV from 1 January 2025.
The 8 years apply to every document whose old 10-year period had not expired
by 31 December 2024 (Art. 97 § 19a Abs. 2 EGAO, Art. 95 Satz 1 EGHGB, § 27
Abs. 40 Satz 1 UStG). Exception: institutions under § 1 Abs. 1b KWG
(including branches under § 53 KWG), undertakings supervised under § 1 Abs. 1
VAG and Wertpapierinstitute under § 2 Abs. 1 WpIG keep Buchungsbelege for 10
years, under commercial law by § 257 Abs. 4 Satz 2 HGB and under tax law
because Art. 97 § 19a Abs. 3 EGAO keeps § 147 Abs. 3 Satz 1 AO in its version
of 31 December 2024 for them. For their invoices, § 27 Abs. 40 Satz 2 UStG
only defers the 8 years of § 14b Abs. 1 Satz 1 UStG to invoices whose old
period had not expired on 1 January 2026; this document does not resolve how
that interacts with the 10 years under the AO.
² § 257 Abs. 1 Nr. 2, 3, Abs. 4 Satz 1 HGB, § 147 Abs. 1 Nr. 2, 3, 5, Abs. 3
Satz 1 AO. 10 years apply to Handelsbücher, Inventare, annual financial
statements, management reports and the organisational documents needed to
understand them (§ 257 Abs. 1 Nr. 1, Abs. 4 Satz 1 HGB, § 147 Abs. 1 Nr. 1,
Abs. 3 Satz 1 AO); these rarely travel by mail. Customs documents (§ 147
Abs. 1 Nr. 4a, Abs. 3 Satz 1 AO) are a separate 10-year category.

Periods start at the end of the calendar year in which the document arose,
was received or was sent (§ 257 Abs. 5 HGB, § 147 Abs. 4 AO; for invoices
the year of issue, § 14b Abs. 1 Satz 3 UStG), and do not end while the
document matters for a tax whose assessment period is still open (§ 147
Abs. 3 Satz 5 AO). Retention applies per document, not per message: a mail
that carries an invoice can itself be a Handelsbrief (6 years) while the
invoice is a Beleg (8 years). Citations were checked against the consolidated
texts on gesetze-im-internet.de on 15 December 2026; statutes change, so
check the current text. This is not legal advice.

- Retention, legal hold and journaling are local policy of the receiving
  organisation and implementation guidance here; no sender can check or
  enforce them. The receiving organisation decides; a hint never shortens a
  period.
- **Legal hold** stops deletion for the affected mailboxes or messages: user
  deletion, retention expiry, request-box expiry (30 days), expiry of
  silently blocked messages (section 9.1) and
  `supersedes` updates (originals are kept). Holds are local (JMAP
  `legalHold`, admin only).
- Whatever recall or edit features later drafts add, they can only be
  requests to the recipient's server; the recipient organisation decides
  what its archive keeps. A sender cannot delete or change a stored message,
  and signed bytes make any change detectable.
- GDPR erasure: proof only needs receipts, message IDs and archive metadata;
  bodies and blobs MAY be deleted independently when no retention or hold
  applies. The message ID stays valid as a reference.

## 8. DLP and sensitivity labels

- **Outbound** DLP runs before signing (the signature is the last step,
  [01-core.md §3.3](01-core.md#33-message-signatures)); it may block, change
  or reroute a message before it exists as signed bytes.
- **Inbound** DLP and filters accept, reject or quarantine. They never modify
  messages in transit ([01-core.md §6.2](01-core.md#62-no-greylisting-no-in-transit-modification)).
- Messages MAY carry `sensitivity`: `public`, `internal`, `confidential` or
  `restricted`. It is signed by the author domain and informative: forwarding
  cannot be technically prevented.
- A domain lists the labels its systems honour in its policy
  (`"labels": ["internal", "confidential"]`). A sender's DLP SHOULD NOT send
  `confidential` or `restricted` mail to domains that do not list the label.
- With end-to-end encryption
  ([13-e2ee.md §10.5](13-e2ee.md#105-organisations)), DLP runs before
  encryption: at the server in server mode, on the client in device mode,
  where the organisation cannot check it.

## 9. Proof-of-delivery profile

Signed `delivered` receipts already prove acceptance by the receiving domain.
The `evidence` extension makes them usable as legal evidence and as a basis
for qualified electronic registered delivery (eIDAS QERDS) built on top of
OMXP, without separate addresses: the lesson of De-Mail is to use the user's
normal address.

The sender requests evidence per delivery with `"evidence": true` in the
envelope. A receiver that supports the extension then adds to each receipt:

| Receipt field | Meaning |
|---|---|
| `evidence` | Evidence type, see table below. |
| `tst` | RFC 3161 timestamp token (base64url) over the SHA-256 of the JCS-canonical receipt including `sig` and `altSigs`, without `tst`. It is computed after `sig`. |
| `ial` | OPTIONAL identity assurance of the recipient account as attested by the receiving domain: `low`, `substantial` or `high` (eIDAS levels). |

`evidence` and `ial` are covered by `sig`
([01-core.md §4.6](01-core.md#46-receipts)).

Event names follow ETSI EN 319 522-1 V1.2.1 (2024-01), clause 6.1, Table 1;
the evidence components are defined in ETSI EN 319 522-2 V1.2.1. Draft ETSI
EN 319 522-1 V1.3.0 (2026-12, public enquiry until 8 March 2027) keeps the
identifiers and names of Table 1 and moves the status columns (which events
and evidence are mandatory) to EN 319 522-2, clauses 7a and 8. ETSI
EN 319 532-1 V1.1.1 (2018-09), clause 6, applies the same events to
registered electronic mail (REM) and gives storing the message in a mailbox
the recipient reaches after authentication as an example of consignment,
which is what `consignment` means here. EN 319 532-2 to -4 bind REM to
SMTP/MIME formats; they do not apply to the OMXP wire format and were not
reviewed. The mapping is informative:

| OMXP event | `evidence` | ETSI EN 319 522-1 event (Table 1) |
|---|---|---|
| Author's server accepted or refused the submission | (local, not a receipt) | SubmissionAcceptance / SubmissionRejection (A.1/A.2) |
| Commit between two providers | (implied by every receipt) | RelayAcceptance (B.1) |
| Author's server gives up after the retry window ([01-core.md §4.7](01-core.md#47-errors-and-retries)) | (local, not a receipt) | RelayFailure (B.3) |
| Receipt `delivered`: stored in the recipient's mailbox | `consignment` | ContentConsignment (D.1) |
| Receipt `rejected` by the recipient's domain | `relay-rejection` | RelayRejection (B.2) |
| Receipt `relayed` by a bridge operator (`out`) | `relay-to-non-erds` | RelayToNonERDS (F.1) |
| Bridge update `rejected` after `relayed` | `relay-to-non-erds-failure` | RelayToNonERDSFailure (F.2) |
| Message from a declared inbound bridge (`in`) | (no receipt; the bridge's wrapper) | ReceivedFromNonERDS (F.3) |
| `displayed` update (author requested, recipient agreed) | `handover` | ContentHandover (E.1); see note 4 of Table 1 below |
| Mutual `displayed` or `declined` received by a participant other than the author ([01-core.md §4.6.2](01-core.md#462-mutual-read-receipts-in-a-thread)) | (none) | None; it is no event of the sender's delivery. |
| `declined` update | (none; `declined` carries no `evidence`) | None. ContentHandoverFailure (E.2) would state that the recipient did not take the message, which `declined` deliberately does not say: it is also sent after reading without consent. Delivery stays closed by `consignment` (D.1). |
| Recipient acknowledged a `document` object | (no receipt; the recipient's signed `response`, [08-structured-content.md §5.8](08-structured-content.md#58-further-types)) | closest equivalent: ConsignmentAcceptance (C.3) |

In ETSI terms, A.1/A.2, the B events between providers, and D.1/D.2 or
E.1/E.2 are the ones needed in practice. Note 4 of Table 1 says that E.1 and
D.6 confirm delivery at different levels and should not be present together
(V1.2.1); the V1.3.0 draft extends this to E.1, D.1 and D.6 not occurring in
the same flow. OMXP can issue both `consignment` and a later `handover` for
one delivery, so a QERDS service built on OMXP names in its policy which of
the two closes delivery and maps only that one to its ETSI evidence.
Checked against the V1.3.0 draft as published for public enquiry; the
final published version may still change.

Rules:

- `consignment` means the message is stored for the recipient: in the
  inbox, the request box or the hidden mailbox of a silent block
  (section 9.1); it does not reveal which. It is never attached to a receipt
  with `duplicateOf`, because nothing was stored.
- Evidence is the receiver's option. A receiver MAY decline it (a receipt
  without `evidence`) for any author the recipient does not know. It SHOULD
  decide by the author's relationship to the recipient and never by whether
  the author is blocked (section 9.1).
- A receiver that issues `consignment` evidence for a message it did not
  store makes a false signed statement attributable to it.
- The sender cannot verify that evidence is true, only who signed it.
  Evidence is the receiving domain's signed statement, so a false one is
  attributable to that domain; its value is that accountability, plus the
  `tst` timestamp and, for qualified use, a QERDS provider's own seal.
- `handover` and an acknowledging `response` require the recipient's action
  or consent, and `handover` also the author's request; there is no evidence of reading by default.
- A QERDS provider can wrap this profile with its own qualified seals and
  identity proofing; OMXP itself is not qualified.

### 9.1 Evidence and silent blocks

A recipient who blocks an author silently
([04-first-contact.md §1.2](04-first-contact.md#12-request-box)) does not
want the author to learn of it. If blocked authors got different answers,
for example `delivered` without `evidence` where they used to get
`consignment`, the block would show. Only the receiver can hide it, so the
rules below are the receiver's own protection of its users; no author has to
follow anything, and an author cannot check them.

A receiver that offers silent blocks SHOULD:

1. **Store, not drop.** Keep silently blocked messages for the recipient in
   a hidden mailbox (JMAP role `blocked`,
   [05-jmap.md §4](05-jmap.md#4-capability-urnomxpparamsjmapfirst-contact))
   that the recipient can open. The message is then within the recipient's
   reach and only the recipient's own rule hides it, like a letter thrown
   away unopened, so `consignment` evidence for it is true.
2. **Answer the same.** Answer a blocked delivery exactly as it would answer
   the same author unblocked: the same `status`, `evidence`, `ial` and `tst`,
   produced on the same path (signing and timestamp request included) with
   no added or saved delay. The block is applied after the receipt is fixed.
3. **Stay quiet the same way.** Send no later status update for blocked
   messages except the answer to a read-receipt request: `declined` at the
   time drawn at delivery, like every request without consent
   ([01-core.md §4.6.1](01-core.md#461-read-receipts)). `displayed` is
   never sent for them, and the author cannot tell their `declined` from
   any other.

The hidden mailbox expires like the request box (30 days) unless retention
or a legal hold applies (section 7); deleting a message later does not change
what its receipt stated. Journal records keep `disposition: "discarded"`
(section 5).

A receiver that drops blocked messages instead cannot issue true
`consignment` evidence for them. It SHOULD then not offer silent blocks to
recipients for whom it issues evidence, or decline evidence for all authors
of those recipients, so that a block never changes the answer.

What stays visible is what the recipient does: a `reject` block (chosen to be
visible), and the absence of replies.

## 10. Multi-tenancy and processing transparency

- A hosting provider sets itself as `operator` in tenant policies and signs
  hops with its own key ([01-core.md §3.6](01-core.md#36-delegates-and-operators)).
  Each tenant SHOULD have its own `message` keys, never shared between
  tenants; receivers cannot detect sharing, and a shared key lets one
  compromise sign for every tenant that publishes it.
- Limits, reputation and blob deduplication are kept per tenant (author
  domain), so one tenant cannot affect or probe another.
- A policy MAY list processors (GDPR Art. 28) and privacy information, so a
  data-processing inventory is machine-readable:

```json
"processors": [{ "domain": "hosting.example.net", "role": "hosting" }, { "domain": "esp.example.net", "role": "esp" }],
"privacy": { "contact": "privacy@example.com", "dataRegion": "EU", "logRetentionDays": 90 }
```

`role` is `hosting`, `gateway`, `esp`, `archive`, `bridge`
([06-smtp-bridge.md §8.4](06-smtp-bridge.md#84-bridge-operators)) or `other`. Both fields are
informative.

## 11. Evidence bundles

A signature by a retired or revoked key attests no date on its own
([01-core.md §3.4](01-core.md#34-policy-signatures-and-key-lifecycle)).
Whoever forwards an original, exports a mailbox or hands mail to an auditor
or court can add an **evidence bundle**: the independent evidence that dates
the original's signature. The bundle itself is unsigned. Each element in it
is signed or timestamped by someone other than whoever assembles the bundle,
and the verifier checks every element on its own. Assembling a bundle
therefore confers no authority: a forwarder can leave evidence out but cannot
add evidence that verifies.

```json
{
  "omxpEvidence": 1,
  "message": "sha256:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
  "signature": "s1=:BASE64:;kid=\"example.com#2025a\"",
  "receipts": [ { "message": "sha256:2c26...", "rcpt": "bob@example.net", "status": "delivered",
                  "at": "2025-11-01T17:02:11Z", "by": "example.net#rcpt1", "sig": "BASE64URL..." } ],
  "timestamps": [ { "tst": "BASE64URL..." } ]
}
```

Media type `application/omxp-evidence+json`, schema
[`schemas/evidence.schema.json`](../schemas/evidence.schema.json).

| Field | Rules |
|---|---|
| `omxpEvidence` | `1`. |
| `message` | Message ID of the original. The original's bytes travel next to the bundle (the wrapped original's blob, the archive's message blob) and are not repeated. |
| `signature` | The original's `OMXP-Signature` value. |
| `receipts` | OPTIONAL, at most 64. Receipts for `message` exactly as received ([01-core.md §4.6](01-core.md#46-receipts)), including `tst` when present. |
| `timestamps` | OPTIONAL, at most 16. `tst`: an RFC 3161 `TimeStampToken` (DER, base64url) whose `messageImprint` is SHA-256 over the JCS (RFC 8785) of `{"message": <message>, "signature": <signature>}`. |

A bundle with more elements than these limits is `invalid`. Transparency log
proofs are not evidence here: they date a key set, not a signature
([12-transparency.md §4.3](12-transparency.md#43-log-proofs-as-time-evidence)).

**Making one.** Evidence must come into existence while the key is still
valid; nobody can create it afterwards. A server that keeps mail longer than
a key lifetime (archives, section 6) SHOULD therefore request a bundle
timestamp when it receives or archives a message, or keep the receipts it
got. Anyone holding the original can do so: the author's server at sending,
the receiver at delivery, the recipient later.

**Carrying one.** A forwarder or list MAY attach a bundle for the wrapped
original as a blob and name it in `forwarded.evidence`
([01-core.md §5.5](01-core.md#55-forwarding-and-mailing-lists)). Mailbox and
eDiscovery exports (section 5) MAY add one per record.

**Verification.** A verifier that relies on a bundle MUST grade it as
follows. A receiver that grades `forwarded.evidence` stays within the
per-delivery budget of
[01-core.md §5.5.1](01-core.md#551-verifying-wrapped-originals): every
receipt and timestamp checked counts as one signature, receipt policies are
fetched for at most two receipt domains per delivery (others only if
cached), and elements beyond the budget are ignored.

1. **Original.** The message ID of the original bytes equals `message`, and
   `signature` verifies over them as in
   [01-core.md §3.3](01-core.md#33-message-signatures) and
   [§3.5](01-core.md#35-multiple-signatures-and-algorithm-agility). Key
   states (`keys`, `retired`, `revoked`) with `validFrom`, `validUntil` and
   `compromisedSince` come from the signing domains' policies as the
   verifier holds them (fetched as in
   [01-core.md §2](01-core.md#2-discovery), or an archived snapshot anchored
   as in section 6), never from the bundle or the party that hands it over.
   A retired key needs the original's `date` within its window; a revoked
   key is used for this check only. If any of this fails, the result is
   `invalid`.
2. **Cutoff.** If every signature is by an active key, the result is
   `valid` and no evidence is needed. Otherwise the cutoff is the earliest of
   the retired keys' `validUntil` and the revoked keys' `compromisedSince`.
3. **Elements.** Each element is checked on its own. One that fails is
   ignored and never makes the result worse than without it.
   - A **timestamp** counts if its token is valid, its TSA is one the
     verifier trusts, its imprint is the one above, and its `genTime` is
     before the cutoff (at the latest `validUntil` for retired keys). A
     timestamp over the message ID alone does not count: bytes can exist
     before anyone signs them.
   - A **receipt** counts if its `message` equals `message`; its `status` is
     `delivered` or `relayed` (a receiver issues these only after verifying
     the signature, so the receipt attests that a valid signature existed at
     `at`); its `by` domain is none of the domains that signed the
     original; it verifies with a `receipt` key of that domain's current
     policy, where a key retired since then counts only if the receipt's
     own `tst` (section 9) dates the receipt within that key's window; and
     its `at` is before the cutoff.
4. **Result.**

| Result | When | Meaning and display |
|---|---|---|
| `valid` | All signatures by active keys | As any message. |
| `dated` | A timestamp counts | Signed by the author before the cutoff; no `retired-key` warning. |
| `dated-by-receipt` | Only receipts count | Signed before the cutoff according to the named receipt domains. Clients SHOULD name them ("dated by example.net"): they could collude with whoever holds the old key, so this is as strong as their honesty. |
| `undated` | Retired key, nothing counts | Warning `retired-key` (01 §3.4). |
| `revoked` | Revoked key, nothing counts | The signature is unreliable; archives keep the record marked revoked (section 6). |
| `invalid` | Step 1 failed | Not verifiable; shown as unverified quoted data. |

Why these rules: whoever holds an old private key can sign any bytes with any
`date` and can issue receipts for its own domain, but cannot make a trusted
TSA or another domain's current receipt key state an earlier time. A log
proof of the signing key's key set does not help: every legitimate key was
logged before it was retired or revoked, so such a proof exists for any
signature, old or new.
Which TSAs and logs a verifier trusts is its local choice; qualified use
relies on qualified timestamps (eIDAS Art. 42). The verifier reports the
best result its counting elements support, so a smaller bundle can only lower
the result.
