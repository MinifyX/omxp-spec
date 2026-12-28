"""Validate examples/*.json against schemas/*.schema.json (requires `jsonschema`)."""
import json, pathlib, sys
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

root = pathlib.Path(__file__).resolve().parent.parent
schemas = {p.name: json.loads(p.read_text()) for p in (root / "schemas").glob("*.schema.json")}
registry = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in schemas.values())
pairs = {
    "message.json": "message", "verification-message.json": "message", "forwarded-message.json": "message",
    "invoice-message.json": "message", "event-message.json": "message", "shipment-message.json": "message",
    "delegated-message.json": "message", "policy.json": "policy", "envelope.json": "envelope",
    "receipt.json": "receipt", "receipt-evidence.json": "receipt", "limits-response.json": "limits",
    "complaint.json": "complaint", "archive-record.json": "archive-record",
    "policy-smtp-off.json": "policy", "tunnel.json": "tunnel", "envelope-bridge.json": "envelope",
    "archive-record-tunnelled.json": "archive-record", "adoption.json": "adoption",
    "receipt-relayed.json": "receipt", "candidates.json": "candidates", "log-list.json": "transparency",
    "evidence-bundle.json": "evidence", "receipt-declined.json": "receipt",
    "read-consent.json": "read-consent",
    # Draft 2.0: end-to-end encryption (13), pin overrides (12 §5.1)
    "user-keys.json": "user-keys", "user-keys-server.json": "user-keys", "sealed-message.json": "sealed",
    "sealed-commit.json": "sealed", "envelope-sealed.json": "envelope", "key-backup.json": "key-backup",
    "policy-override.json": "policy",
}
missing = {p.name for p in (root / "examples").glob("*.json")} - pairs.keys()
for name in sorted(missing):
    print(f"{name}: not mapped to a schema")
failed = len(missing)
for example, schema in pairs.items():
    validator = Draft202012Validator(schemas[f"{schema}.schema.json"], registry=registry)
    errors = list(validator.iter_errors(json.loads((root / "examples" / example).read_text())))
    for e in errors:
        print(f"{example}: {e.json_path}: {e.message}")
    failed += bool(errors)

# Mutations of valid examples that the schemas must reject.
def load(name):
    return json.loads((root / "examples" / name).read_text())
def mutate(name, fn):
    doc = load(name); fn(doc); return doc
negative = [
    ("bidi override in file name", "message", mutate("message.json", lambda d: d["attachments"][0].update(name="invoice\u202efdp.exe"))),
    ("bulk without list", "message", mutate("forwarded-message.json", lambda d: d.pop("list"))),
    ("personal with auto", "message", mutate("message.json", lambda d: d.update(auto="generated"))),
    ("uppercase domain", "envelope", mutate("envelope.json", lambda d: d.update({"from": "alice@Example.com"}))),
    ("unknown ZUGFeRD profile", "message", mutate("invoice-message.json", lambda d: d["content"][0]["document"].update(format="zugferd", profile="comfort"))),
    ("forward chain too deep", "message", mutate("forwarded-message.json", lambda d: d["forwarded"].update(chain=d["forwarded"]["chain"] * 9))),
    ("verification inside content", "message", mutate("message.json", lambda d: d.update(content=[{"type": "verification", "id": "x"}]))),
    ("complaint rcpt for personal", "complaint", mutate("complaint.json", lambda d: d["complaints"][2].update(rcpt="bob@example.net"))),
    ("pinned stage with short maxAge", "policy", mutate("policy.json", lambda d: d.update(maxAge=3600))),
    ("legacy mode field", "policy", mutate("policy.json", lambda d: d.update(mode="enforce"))),
    ("legacy smtpSend field", "policy", mutate("policy.json", lambda d: d.update(smtpSend=False))),
    ("unknown stage", "policy", mutate("policy.json", lambda d: d.update(stage="smtp-only"))),
    ("bridge without directions", "policy", mutate("policy-smtp-off.json", lambda d: d["bridge"].pop("directions"))),
    ("tunnel without recipients", "tunnel", mutate("tunnel.json", lambda d: d.update(rcpt=[]))),
    ("tunnel without binding signature", "tunnel", mutate("tunnel.json", lambda d: d.pop("sig"))),
    ("inbound record without provenance", "archive-record", mutate("archive-record.json", lambda d: d.pop("provenance"))),
    ("tunnelled record without tunnel", "archive-record", mutate("archive-record-tunnelled.json", lambda d: d.pop("tunnel"))),
    ("tunnelled record with hop", "archive-record", mutate("archive-record-tunnelled.json", lambda d: d.update(hop=load("archive-record.json")["hop"]))),
    ("SMTP record without smtpAuth", "archive-record", mutate("archive-record-tunnelled.json", lambda d: (d.pop("tunnel"), d.update(provenance="smtp-authenticated")))),
    ("adoption share above 100", "adoption", mutate("adoption.json", lambda d: d["inbound"].update(omxp=101))),
    ("adoption with exact count", "adoption", mutate("adoption.json", lambda d: d.update(messages=12345))),
    ("read receipt request with another value", "message", mutate("message.json", lambda d: d.update(readReceipt="required"))),
    ("declined receipt with evidence", "receipt", mutate("receipt-declined.json", lambda d: d.update(evidence="handover"))),
    ("declined receipt with reason", "receipt", mutate("receipt-declined.json", lambda d: d.update(reason="policy"))),
    ("read consent with unknown state", "read-consent", mutate("read-consent.json", lambda d: d.update(state="maybe"))),
    ("read consent with a time", "read-consent", mutate("read-consent.json", lambda d: d.update(at="2026-11-05T09:41:27Z"))),
    ("read consent without round", "read-consent", mutate("read-consent.json", lambda d: d.pop("round"))),
    ("read consent with a thread as round", "read-consent", mutate("read-consent.json", lambda d: d.update(round=d["thread"]))),
    ("read request in a message with actor", "message", mutate("delegated-message.json", lambda d: d.update(readReceipt="requested"))),
    ("read consents in a message with actor", "message", mutate("delegated-message.json", lambda d: d.update(readConsents=[load("read-consent.json")]))),
    ("41 read consents", "message", mutate("message.json", lambda d: d.update(readConsents=[load("read-consent.json")] * 41))),
    ("rejected receipt without reason", "receipt", mutate("receipt.json", lambda d: d.update(status="rejected"))),
    # Draft 1.1
    ("envelope without message ID", "envelope", mutate("envelope.json", lambda d: d.pop("message"))),
    ("legacy pow field in envelope", "envelope", mutate("envelope.json", lambda d: d.update(pow={"bob@example.net": "abc"}))),
    ("policy without signatures", "policy", mutate("policy.json", lambda d: d.pop("signatures"))),
    ("policy without issued", "policy", mutate("policy.json", lambda d: d.pop("issued"))),
    ("Ed25519 key as SPKI DER", "policy", mutate("policy.json", lambda d: d["keys"][0].update(pub="MCowBQYDK2VwAyEA"))),
    ("revoked kid without compromisedSince", "policy", mutate("policy.json", lambda d: d.update(revoked=["2025z"]))),
    ("active key with compromisedSince", "policy", mutate("policy.json", lambda d: d["keys"][0].update(compromisedSince="2026-12-01T00:00:00Z"))),
    ("zero-width space in local-part", "envelope", mutate("envelope.json", lambda d: d.update({"from": "al\u200bice@example.com"}))),
    ("bidi override in local-part", "message", mutate("message.json", lambda d: d["from"].update(address="ali\u202ece@example.com"))),
    ("consecutive dots in local-part", "envelope", mutate("envelope.json", lambda d: d.update({"from": "a..b@example.com"}))),
    ("zero-width space in display name", "message", mutate("message.json", lambda d: d["from"].update(name="Al\u200bice"))),
    ("line separator in subject", "message", mutate("message.json", lambda d: d.update(subject="a\u2028b"))),
    ("tunnel with 26 recipients", "tunnel", mutate("tunnel.json", lambda d: d.update(rcpt=[f"u{i}@example.org" for i in range(26)]))),
    ("legacy consignment-failure evidence", "receipt", mutate("receipt-evidence.json", lambda d: d.update(evidence="consignment-failure"))),
    ("duplicate receipt with evidence", "receipt", mutate("receipt-evidence.json", lambda d: d.update(duplicateOf=d["message"]))),
    ("SMTP record with OMXP envelope", "archive-record", mutate("archive-record-tunnelled.json", lambda d: (d.pop("tunnel"), d.update(provenance="smtp-authenticated", smtpAuth={"method": "dmarc", "result": "pass", "domain": "example.com", "at": "2026-12-12T09:00:03Z"}, envelope=load("envelope.json"))))),
    ("hop data without signed body", "archive-record", mutate("archive-record.json", lambda d: d["hop"].pop("body"))),
    ("list null on personal message", "message", mutate("message.json", lambda d: d.update(list=None))),
    ("verification field outside class verification", "message", mutate("message.json", lambda d: d.update(verification=load("verification-message.json")["verification"]))),
    ("event without sequence", "message", mutate("event-message.json", lambda d: d["content"][0]["event"].pop("sequence"))),
    ("bidi override in event title", "message", mutate("event-message.json", lambda d: d["content"][0]["event"].update(title="sync\u202e"))),
    ("candidate list with 9 candidates", "candidates", mutate("candidates.json", lambda d: d.update(candidates=[{"type": "host", "address": f"[2001:db8::{i}]:4433", "priority": i} for i in range(9)]))),
    ("candidate with unknown type", "candidates", mutate("candidates.json", lambda d: d["candidates"][0].update(type="relay"))),
    ("candidate with host name", "candidates", mutate("candidates.json", lambda d: d["candidates"][0].update(address="mx.example.org:4433"))),
    ("candidate list without session", "candidates", mutate("candidates.json", lambda d: d.pop("session"))),
    # Draft 1.2: key transparency (12)
    ("log proof without tree head", "policy", mutate("policy.json", lambda d: d["transparency"][0].pop("treeHead"))),
    ("logged key with endorsement", "policy", mutate("policy.json", lambda d: d["transparency"][0]["entry"]["keys"][0].update(endorsement={"kid": "2026a", "sig": "AAAA"}))),
    ("nine log proofs", "policy", mutate("policy.json", lambda d: d.update(transparency=d["transparency"] * 5))),
    ("log with ML-DSA-65 key", "transparency", mutate("log-list.json", lambda d: d["logs"][0].update(alg="ML-DSA-65"))),
    ("log in unknown state", "transparency", mutate("log-list.json", lambda d: d["logs"][0].update(state="frozen"))),
    ("evidence bundle without signature", "evidence", mutate("evidence-bundle.json", lambda d: d.pop("signature"))),
    ("evidence timestamp with extra field", "evidence", mutate("evidence-bundle.json", lambda d: d["timestamps"][0].update(at="2025-11-01T17:02:12Z"))),
    ("evidence bundle with transparency proofs", "evidence", mutate("evidence-bundle.json", lambda d: d.update(transparency=[{}]))),
    ("logged key with validUntil only", "policy", mutate("policy.json", lambda d: d["transparency"][0]["entry"]["keys"][1].update(validUntil="2027-01-01T00:00:00Z"))),
    ("forwarded evidence that is not a blob ID", "message", mutate("forwarded-message.json", lambda d: d["forwarded"].update(evidence="bundle.json"))),
    ("ticket with unknown status", "message", mutate("delegated-message.json", lambda d: d["content"][0].update(status="maybe"))),
    # Draft 2.0: end-to-end encryption (13)
    ("device record without account", "user-keys", mutate("user-keys.json", lambda d: (d.pop("account"), d.pop("accountSig")))),
    ("account without accountSig", "user-keys", mutate("user-keys.json", lambda d: d.pop("accountSig"))),
    ("device record with two clients", "user-keys", mutate("user-keys.json", lambda d: d["clients"].append({"id": "x", "alg": "Ed25519", "pub": d["clients"][0]["pub"]}))),
    ("device mailbox record with managers and clients", "user-keys", mutate("user-keys.json", lambda d: d.update(managers=[{"address": "mod@example.net", "client": "c1", "pub": d["clients"][0]["pub"]}]))),
    ("server record with managers", "user-keys", mutate("user-keys-server.json", lambda d: (d.pop("clients"), d.update(managers=[{"address": "mod@example.net", "client": "c1", "pub": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}])))),
    ("record with empty clients", "user-keys", mutate("user-keys.json", lambda d: d.update(clients=[]))),
    ("server record with two clients", "user-keys", mutate("user-keys-server.json", lambda d: d["clients"].append({"id": "x", "alg": "Ed25519", "pub": d["clients"][0]["pub"]}))),
    ("record with five keys", "user-keys", mutate("user-keys-server.json", lambda d: d.update(keys=d["keys"] * 3))),
    ("record with X25519-only key", "user-keys", mutate("user-keys.json", lambda d: d["keys"][0].update(alg="X25519", pub=d["clients"][0]["pub"]))),
    ("record without epoch", "user-keys", mutate("user-keys.json", lambda d: d.pop("epoch"))),
    ("record with unknown mode", "user-keys", mutate("user-keys.json", lambda d: d.update(mode="escrow"))),
    ("device record without backup", "user-keys", mutate("user-keys.json", lambda d: d.pop("backup"))),
    ("log entry without vrfKid", "user-keys", mutate("user-keys.json", lambda d: d["transparency"][0]["entry"].pop("vrfKid"))),
    ("sealed outer with epoch 0", "sealed", mutate("sealed-message.json", lambda d: d.update(fromEpoch=0))),
    ("sealed outer with extension field", "sealed", mutate("sealed-message.json", lambda d: d.update({"x-test:hint": 1}))),
    ("sealed outer with subject", "sealed", mutate("sealed-message.json", lambda d: d.update(subject="Holiday photos"))),
    ("sealed outer with class", "sealed", mutate("sealed-message.json", lambda d: d.update({"class": "personal"}))),
    ("hpke outer without inner", "sealed", mutate("sealed-message.json", lambda d: d.pop("inner"))),
    ("mls commit with inner", "sealed", mutate("sealed-commit.json", lambda d: d.update(inner=load("sealed-message.json")["inner"]))),
    ("welcome with commit", "sealed", mutate("sealed-commit.json", lambda d: d.update(sealed="mls-welcome"))),
    ("sealed envelope with class", "envelope", mutate("envelope-sealed.json", lambda d: d.update({"class": "personal"}))),
    ("plain envelope without class", "envelope", mutate("envelope.json", lambda d: d.pop("class"))),
    ("hpke envelope without wraps", "envelope", mutate("envelope-sealed.json", lambda d: d["sealed"].pop("wraps"))),
    ("mls envelope with wraps", "envelope", mutate("envelope-sealed.json", lambda d: d["sealed"].update(kind="mls"))),
    ("wrap with short encapsulation", "envelope", mutate("envelope-sealed.json", lambda d: d["sealed"]["wraps"]["bob@example.net"][0].update(enc="AAAA"))),
    ("backup with password KDF", "key-backup", mutate("key-backup.json", lambda d: d.update(kdf="argon2id"))),
    ("backup without version", "key-backup", mutate("key-backup.json", lambda d: d.pop("version"))),
    ("epoch zero in receipt", "receipt", mutate("receipt.json", lambda d: d.update(epoch=0))),
    ("pin override with one proof", "policy", mutate("policy-override.json", lambda d: d["pinOverrides"][0].update(proofs=d["pinOverrides"][0]["proofs"][:1]))),
    ("pin override without signature", "policy", mutate("policy-override.json", lambda d: d["pinOverrides"][0].pop("sig"))),
    ("tunnel binding without class or sealed", "tunnel", mutate("tunnel.json", lambda d: d.pop("class"))),
    ("vrf key with second use", "policy", mutate("policy.json", lambda d: d["keys"].append({"kid": "vrf1", "alg": "Ed25519", "pub": d["keys"][0]["pub"], "use": ["vrf", "message"]}))),
]

# Extension fields (<ext>:<name>) MUST be accepted everywhere (01-core.md §5.1).
positive = [
    ("extension field in envelope", "envelope", mutate("envelope.json", lambda d: d.update({"x-test:hint": 1}))),
    ("extension field in receipt", "receipt", mutate("receipt.json", lambda d: d.update({"x-test:hint": 1}))),
    ("extension field in content object", "message", mutate("shipment-message.json", lambda d: d["content"][1].update({"x-test:hint": 1}))),
    ("forwarded original with evidence bundle", "message", mutate("forwarded-message.json", lambda d: d["forwarded"].update(evidence="sha256:" + "5" * 64))),
    ("message with read request and consent", "message", mutate("message.json", lambda d: d.update(readReceipt="requested", readConsents=[load("read-consent.json")]))),
    ("extension field in tunnel", "tunnel", mutate("tunnel.json", lambda d: d.update({"x-test:hint": 1}))),
    # Draft 2.0
    ("author with epoch", "message", mutate("message.json", lambda d: d["from"].update(epoch=2))),
    ("receipt with epoch and reason e2ee", "receipt", mutate("receipt.json", lambda d: d.update(status="rejected", reason="e2ee", epoch=3))),
    ("attachment with blob key", "message", mutate("message.json", lambda d: d["attachments"][0].update(key="AAAAAAAAAAAAAAAAAAAAAA"))),
    ("forward of a sealed inner message", "message", mutate("forwarded-message.json", lambda d: d["forwarded"].update(kind="omxp-sealed"))),
    ("policy with vrf key", "policy", mutate("policy.json", lambda d: d["keys"].append({"kid": "vrf1", "alg": "Ed25519", "pub": d["keys"][0]["pub"], "use": ["vrf"]}))),
    ("mls welcome", "sealed", mutate("sealed-commit.json", lambda d: (d.pop("commit"), d.update(sealed="mls-welcome")))),
]
for label, schema, doc in positive:
    if not Draft202012Validator(schemas[f"{schema}.schema.json"], registry=registry).is_valid(doc):
        print(f"positive case rejected: {label}")
        failed += 1
for label, schema, doc in negative:
    if Draft202012Validator(schemas[f"{schema}.schema.json"], registry=registry).is_valid(doc):
        print(f"negative case accepted: {label}")
        failed += 1
print("ok" if not failed else f"{failed} example(s) invalid")
sys.exit(failed)
