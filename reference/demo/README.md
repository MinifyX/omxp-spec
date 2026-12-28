# OMXP demo with separate processes (TEST ONLY)

Two domain servers (`a.example`, `b.example`), two transparency logs and a
DNSSEC-signed test zone, each in its own container on an internal Docker
network (`198.51.100.0/24`, a documentation range, no internet access).
Everything here is for trying OMXP out: a throwaway CA, a zone signed with
a key of its own, ports and addresses that only exist inside the network.

| Service | Binary | Address | Role |
|---|---|---|---|
| `init` | `omxp-testdns certs` | – | Test CA and TLS certificates (volume `certs`), once |
| `dns` | `omxp-testdns serve` | 198.51.100.53 | Zone `example.` from [`zone.txt`](zone.txt): SVCB `_omxp`, A, DANE-TA TLSA for every HTTPS host; writes its trust anchor |
| `log1`, `log2` | `omxp-log` | .11, .12 | Transparency logs, a tree head every 10 s |
| `a`, `b` | `omxp-server` | .21, .22 | Domain servers ([`a.toml`](a.toml), [`b.toml`](b.toml)), users alice, bob, carol |

The servers resolve over the test zone with DNSSEC validation against its
trust anchor, authenticate each other by DANE, log their key sets in both
logs (`transparency = "enforce"`) and keep read-receipt state in SQLite.

## Run

```sh
cd reference/demo
docker compose up --build -d
docker compose exec a omxp-server policy   # wait until "logProofs": 2 (about 15 s)
```

Commands go to the server's admin API on `127.0.0.1:8025` inside its
container (token in `/data/admin.token`), so they run with `docker compose
exec`:

```sh
docker compose exec a omxp-server send alice@a.example bob@b.example "Hallo Bob" --ask --attach /demo/a.toml
docker compose exec b omxp-server inbox bob@b.example
docker compose exec b omxp-server agree bob@b.example 1          # displayed goes to alice
docker compose exec a omxp-server status alice@a.example <id>     # read by bob
docker compose exec b omxp-server reply bob@b.example 1 "Danke"  # in the mutual round
docker compose exec a omxp-server read alice@a.example 1          # answers bob at once
docker compose exec b omxp-server end bob@b.example 1             # ends the round
```

`docker compose exec a omxp-server --help` lists every command. Output is
the JSON of the admin API.

## Key rotation without restart

```sh
docker compose exec a omxp-server rotate      # adds k2, endorsed by k1
docker compose exec a omxp-server policy      # "pending" until both logs hold k2, then "current" is k2
docker compose exec a omxp-server retire k1   # k1 moves to retired, its key file is deleted
```

The new key set is logged first and published only with proofs from both
logs; until then the old policy stays live and `k1` signs, so peers that
pinned the policy with proofs accept every step. `retire` waits the same
way; the key file is deleted once the retirement is published. In production, retire the old key only
`maxAge` (one day here) after the rotation (01 §3.4): a peer whose cached
policy never showed the new key refuses a policy signed by it alone. In
the demo `b` fetches the new policy as soon as it sees a message signed by
`k2`, so retiring right away works.

## Stop

```sh
docker compose down -v   # also deletes keys, logs and mail
```

Messages live in memory: `docker compose restart a` keeps keys, the policy
and read-receipt state, but empties the mailboxes of `a`.
