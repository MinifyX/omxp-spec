# OMXP conformance suite

Tests a **live** OMXP receiver over the network: the suite acts as a sending
domain, delivers real test messages and sends deliberately broken requests.
The test vectors in [../test-vectors/](../test-vectors/) cover offline
parsing only; this suite covers the delivery API end to end.

Code: [reference/omxp/src/conformance.rs](../reference/omxp/src/conformance.rs)
(checks) and
[reference/omxp/src/bin/omxp-conformance.rs](../reference/omxp/src/bin/omxp-conformance.rs)
(command line). CI runs every check against the reference server in process
(`reference/omxp/tests/integration/conformance.rs`).

## Running

```sh
cd reference
cargo run --release --bin omxp-conformance -- \
  --target example.net --rcpt conformance@example.net \
  --sender conformance.example.com --listen 0.0.0.0:8443
```

| Option | Meaning |
|---|---|
| `--target DOMAIN` | Domain under test (required). |
| `--rcpt ADDRESS` | Existing mailbox at the target; it receives two test messages (required). |
| `--sender DOMAIN` | Sending domain of the suite (default `conformance.test`). |
| `--connect IP:PORT` | Lab mode: reach every host name of the target at this address instead of DNS, assume `_omxp.<target>` exists and every zone is unsigned. Also allowlists that address (01 §2.5). |
| `--dns IP:PORT` | Upstream DNS resolver, repeatable. Default: the system configuration. DNSSEC is validated locally (IANA root KSKs), so the upstream must return DNSSEC records (DO bit); a stub that strips RRSIGs makes signed zones fail. |
| `--ca FILE.pem` | Trust only these roots for the target (test CAs). Default: web PKI. |
| `--listen IP:PORT` | Where the sender policy is served (default `0.0.0.0:8443`). |
| `--seed-file FILE` | Sender key seed, created on first run (default `omxp-conformance.seed`). Keep it, so the target's cached sender policy stays valid across runs (key continuity, 01 §3.4). |
| `--no-wait` | Run at once instead of waiting for Enter. |

The target has to verify the suite's hop and message signatures, so it must
get the sender policy. On start the suite serves it at
`https://omxp.<sender>/.well-known/omxp` on `--listen`, signed by a CA it
generates for this run, and prints the policy and the CA certificate. Then
either

- make `omxp.<sender>` resolve to the suite's host, forward port 443 to
  `--listen` and add the printed CA to the target's trust store, or
- load the printed policy into the target as an administrator-pinned policy
  for `<sender>`,

and press Enter. The table lists each check with `PASS`, `FAIL` or `SKIP`;
the exit code is `1` if any check failed.

### Limitations

- Without `--connect` the suite uses a DNSSEC-validating resolver: the
  `policy` check fails for a target without `_omxp` SVCB record ("SMTP")
  and for a bogus or indeterminate answer, and DANE (12 §2) applies to
  `omxp.<target>` and the `endpoint` host. Downgrade rules (pins, stages)
  are not tested; with `--connect` no DNS rule is.
- The CA changes every run; a target that fetches the policy needs the new
  CA each time. A pinned policy only changes if the seed file does.
- With a pinned policy the target answers `unknown-key` directly; with a
  fetched policy it refreshes first and answers `unknown-key` only if the
  refresh succeeds (01 §4.7).
- Only the receiving side is tested. Sending behaviour, later receipts,
  resumable uploads, delegates, tunnels and rate limits are not.

## Checks

Every negative check expects `application/problem+json` with the given HTTP
status and `omxp` code (01 §4.7).

| Check | Spec | Sends | Expects |
|---|---|---|---|
| `policy` | 01 §2.2, §2.5, §3.4 | Fetch of the target's policy | Valid, self-signed policy; otherwise all other checks are skipped |
| `delivery-fast-path` | 01 §4.5, §4.6 | Signed message via `POST /deliveries?commit=1` | One `delivered` receipt signed with a `receipt` key of the target |
| `delivery-with-blob` | 01 §4.2–§4.6 | Create, upload message, upload blob, commit | As above |
| `missing-signature` | 01 §3.2, §4.7 | Create without `Signature`/`Signature-Input` | 401 `missing-signature` |
| `missing-nonce` | 01 §3.2 | Valid hop signature without `nonce` | 401 `missing-signature` |
| `bad-signature` | 01 §3.2, §4.7 | Hop signature by another private key under the sender's `kid` | 401 `bad-signature` |
| `unknown-key` | 01 §3.1, §4.7 | Hop signature with a `kid` not in the sender policy | 401 `unknown-key` |
| `hop-clock-skew` | 01 §3.2 | `created` one hour ago | 401 `hop-clock-skew` |
| `hop-replay` | 01 §3.2 | The same signed create request twice | 201, then 401 `hop-replay` |
| `digest-mismatch` | 01 §3.2, §4.7 | Body other than the one `Content-Digest` was computed for | 401 `digest-mismatch` |
| `stale` | 01 §3.7 rule 3 | Message dated 8 days ago | 422 `stale` |
| `size` | 01 §4.2, §5.1 | Envelope with `messageSize` 1 MiB + 1 | 413 `size`/`too-large`, or the recipient rejected with `reason: "size"` (201 or 422) |
| `message-id-mismatch` | 01 §3.7 rule 2, §4.3 | Envelope `message` of other bytes | 422 `message-id-mismatch` |
| `unsupported-extension` | 01 §8.1 | Message with `critical: ["x-conformance-unimplemented"]` | 422 `unsupported-extension` |
| `problem-details` | 01 §4.7 | Commit of an unknown delivery | 404 `not-found` |
| `omxp-supports` | 01 §8.2 | Any API request | If present, `OMXP-Supports` is an RFC 8941 List of Tokens; `SKIP` if absent |
