# cordn-go

Go port of the [Cordn](https://github.com/Cordn-msg/cordn) MLS delivery
coordinator, targeting parity with the
[Rust implementation](https://github.com/Cordn-msg/cordn-rs). The coordinator
does not perform MLS encryption: clients own MLS state and the server stores
and delivers opaque key packages, welcomes, join requests and group messages.

The reusable runtime and `cmd/cordn` entrypoint compose SQLite storage, the
coordinator, all eleven tools, MCP/JSON-RPC, encrypted ContextVM handling, and
the reconnecting Nostr relay pool. All tools publish input/output schemas and
machine-readable `structuredContent`.

**Status:** ready for host integration (Hushwire Pro embeds it in production),
but **not yet certified for standalone production release**. Encrypted tool and
SQLite parity checks against TypeScript 0.6.2 pass, and Go ↔ Rust/TypeScript
database cross-reads are verified in both directions. Remaining gates before a
production claim: the full Rust core/storage matrix, a host-verified
backup/restore procedure and power-loss validation, broader load testing, and
an actual private-relay integration run. See `INTEROP.md` for parity
evidence.

## Install

```sh
go get github.com/bitkarrot/cordn-go@latest
```

Use `github.com/bitkarrot/cordn-go/runtime` for `NewEmbedded`. Releases are Git
tags; no registry upload is needed. Pin a tag for reproducible builds rather
than tracking `latest`. Go 1.26 or later is required.

## Run standalone

Point the server at your relay and a durable SQLite file:

```bash
export CORDN_SERVER_PRIVATE_KEY="<64-character hex private key>"
export CORDN_RELAY_URLS="ws://127.0.0.1:7777"
export CORDN_STORAGE_BACKEND="sqlite"
export CORDN_SQLITE_PATH="./data/cordn.sqlite"
go run ./cmd/cordn
```

The command loads `.env` and then `.env.local` without overriding variables
already present in the process. It waits for the configured relay
subscriptions to reach EOSE before logging readiness, and shuts down on SIGINT
or SIGTERM. `CORDN_RELAY_AUTH=true` enables NIP-42 using the server's
configured private key; the relay-auth identity is therefore the same as the
ContextVM server.

## Embed

A host application can own the lifecycle without duplicating relay/storage/
server wiring:

```go
cfg := cordnruntime.DefaultConfig()
cfg.ServerPrivateKey = serverPrivateKey
cfg.RelayURLs = []string{"ws://127.0.0.1:7777"}
cfg.Storage.SQLitePath = "/var/lib/hushwire/cordn.sqlite"

server, err := cordnruntime.NewEmbedded(cfg)
if err != nil {
	return err
}
if err := server.StartAndWaitReady(ctx); err != nil {
	return err
}
defer server.Close()
```

`NewEmbedded` requires an explicit stable server key and loopback relay URLs.
SQLite must have an explicit path unless the host injects storage; embedded
SQLite defaults to `FULL` synchronous mode. The runtime takes ownership of an
injected `cordn.Storage`. `Start` is non-blocking;
`WaitReady`/`StartAndWaitReady` wait for relay EOSE. `Close` is idempotent.
`ReadConfig` is pure and does not read or mutate process-global environment;
only the standalone command loads dotenv files.

The host may set `cfg.AuthorizeRequest` to a generic callback that receives
the verified inner signer, MCP method, and tool name. This keeps employee and
organization policy in the host application while allowing it to reject
requests before adapter work runs.

## Deployment boundaries

- ContextVM transport requires encrypted Nostr gift-wrap events. Plaintext
  requests are rejected; there is no optional or disabled-encryption mode.
- No public-relay fallback is configured. Set `CORDN_RELAY_URLS` explicitly.
  `runtime.NewEmbedded` accepts only loopback relay hosts; embedded
  deployments should connect to the relay component running alongside the host.
- SQLite is the durable default. `CORDN_STORAGE_BACKEND=memory` selects an
  independent process-local in-memory backend and is intentionally
  non-persistent; it retains group messages for the process lifetime and is
  intended for tests or ephemeral deployments, not durable production use.
- Set a stable `CORDN_SERVER_PRIVATE_KEY` before deployment. Standalone mode
  generates a development identity when omitted; `NewEmbedded` rejects a
  missing key so the host cannot silently change coordinator identity on
  restart.
- Public ContextVM announcements are not implemented. `CORDN_ANNOUNCED=true`
  fails startup rather than silently claiming discovery support.
- The runtime does not embed or configure LiveKit or any call/media service.
- No request-level logs are emitted. The CLI logs one startup line; rejection
  logging remains disabled even if the legacy `CORDN_LOG_ABUSE_REJECTIONS`
  setting is present.

## Storage durability

`CORDN_SQLITE_SYNCHRONOUS=normal|full` controls commit durability.
Standalone mode defaults to `NORMAL` for throughput; `NewEmbedded` defaults
to `FULL` for organization deployments. `NORMAL` can lose the latest
committed transactions on sudden power loss; `FULL` syncs every commit. Hosts
may explicitly choose `NORMAL` for embedded mode when that durability
trade-off is acceptable. The runtime creates missing parent directories.

There is no online backup API yet. For an offline snapshot, stop the runtime
and copy the SQLite database only after it closes; do not copy just the main
`.db` file while the WAL may still contain committed records. Offline
close/copy/restore and recovery after a writer process is killed
mid-transaction are tested, but online backup and power-loss recovery are
not.

## Verification

```bash
gofmt -l .
go mod verify
go vet ./...
go build ./...
go test -count=1 ./...
go test -race -count=1 ./...
./interop/run.sh
./interop/run.sh -race
./interop/crossread/run.sh
```

The encrypted client proof uses a disposable loopback relay and both the
historical pinned TypeScript 0.5.6 client and the 0.6.2 parity source identified
by `cordn-rs`. For the parity source, point `CORDN_TS_SOURCE_DIR` at an exact
checkout/archive and set
`CORDN_TS_REVISION=d4f50a14a2d81b50a40f41aec11d474d37da7127` when running
`./interop/run.sh`. For a non-git archive, also set
`CORDN_TS_SOURCE_REVISION` to that same SHA.

`interop/crossread/run.sh` verifies all five tables in both directions:
Go-written data is read by the Rust and TypeScript SQLite implementations, and
Rust-written data is read by Go. It also serially appends through Rust and
TypeScript to a Go-written database, then reopens it in Rust and Go to verify
all records and cursors. The 0.6.2 run uses the same pinned revision override.
The runner uses disposable databases under a new temporary directory and
retains them for inspection. Offline close/copy/restore and process-crash
recovery tests pass. No online backup API exists; hosts can use a quiesced
stop/copy procedure. Real power-loss recovery remains unverified. Go's own
cross-process cursor-allocation test passes, but is not a recommendation for
multiple implementations to co-write a live database.

## Links

- [cordn](https://github.com/Cordn-msg/cordn) — protocol specification and
  TypeScript reference implementation
- [cordn-rs](https://github.com/Cordn-msg/cordn-rs) — Rust port (parity
  target)
- `INTEROP.md` — encrypted-wire and cross-database parity evidence
