# Encrypted ContextVM interoperability and parity evidence

This directory contains the wire proof for `cordn-go`: an unmodified
TypeScript `cordnClient` talking over a loopback Nostr relay to the Go
`server.MCPServer`, `server.Adapter`, `server.ContextVMServer`, the production
relay pool and SQLite. It constructs the same `runtime.NewEmbedded` stack
intended for Hushwire Pro. The loopback relay and TypeScript orchestration are
test-only; application dispatch, encrypted envelope handling, CEP-22/CEP-41
state, readiness and shutdown use the reusable Go runtime packages.

## Reproduce

Requirements: Go, Node.js, pnpm, and checkouts of the public
[Cordn-msg/cordn](https://github.com/Cordn-msg/cordn) and
[Cordn-msg/cordn-rs](https://github.com/Cordn-msg/cordn-rs) repositories.
Clone `cordn` as a sibling directory of this repo (or set `CORDN_TS` /
`CORDN_TS_SOURCE_DIR` to its path); `cordn-rs` is needed only for the
cross-read runner.

```bash
./interop/run.sh           # encrypted proof against the pinned 0.5.6 client
./interop/run.sh -race
./interop/crossread/run.sh  # Go/Rust/TypeScript SQLite cross-read proof

# Use an exact TypeScript 0.6.2 source checkout or source archive:
CORDN_TS_SOURCE_DIR=/path/to/cordn-at-d4f50a \
CORDN_TS_REVISION=d4f50a14a2d81b50a40f41aec11d474d37da7127 \
CORDN_TS_SOURCE_REVISION=d4f50a14a2d81b50a40f41aec11d474d37da7127 \
  ./interop/run.sh
CORDN_TS_SOURCE_DIR=/path/to/cordn-at-d4f50a \
CORDN_TS_REVISION=d4f50a14a2d81b50a40f41aec11d474d37da7127 \
CORDN_TS_SOURCE_REVISION=d4f50a14a2d81b50a40f41aec11d474d37da7127 \
  ./interop/ts-test.sh
CORDN_TS_SOURCE_DIR=/path/to/cordn-at-d4f50a \
CORDN_TS_REVISION=d4f50a14a2d81b50a40f41aec11d474d37da7127 \
CORDN_TS_SOURCE_REVISION=d4f50a14a2d81b50a40f41aec11d474d37da7127 \
  ./interop/crossread/run.sh

go test ./...              # coordinator, storage, parser and envelope tests
```

`run.sh` archives the pinned client revision into `.interop/`, installs its
production dependencies with the upstream pnpm lockfile, and leaves the source
checkout unchanged. Git checkouts must contain the requested commit. For
non-git source snapshots, `CORDN_TS_SOURCE_REVISION` must explicitly match
`CORDN_TS_REVISION`; `.interop/` is gitignored and disposable.

The parity proof uses:

- `cordn` `d4f50a14a2d81b50a40f41aec11d474d37da7127` (current parity source)
  - `@cordn/cli` 0.12.0, `@cordn/core` 0.8.0,
    `@cordn/coordinator` 0.6.2, `@cordn/server` 0.6.3
  - `@contextvm/sdk` 0.14.4, `@contextvm/mcp-sdk` 1.30.0
  - `ts-mls` 2.0.0-rc.12
- Historical client regression at `bc2c33344f9ee952067775e24a2616bacc83b237`
  - `@cordn/cli` 0.8.0, `@cordn/core` 0.5.6,
    `@cordn/coordinator` 0.5.5, `@cordn/server` 0.5.8,
    `@cordn/test-utils` 0.5.5
  - `@contextvm/sdk` 0.14.2, `@contextvm/mcp-sdk` 1.30.0
  - `ts-mls` 2.0.0-rc.12
- `cordn-rs` `bf9530bdc5bc6cbcb5dc13f3c14927f8b9b50b3f` for parser and
  TS-written SQLite fixtures
- Go 1.27.1, Node.js 25.8.2, pnpm 10.33.0 on darwin/arm64
- `modernc.org/sqlite` v1.64.0 links SQLite 3.54.1 (requires Go 1.26+)

Representative passing output from the ordinary run:

```text
PASS signed ts-mls publication, identity rejection, verified one-time take
PASS all key-package, welcome and join-request tools through stable/ephemeral clients
PASS encrypted post/fetch, Bob decrypted Alice's MLS message
PASS encrypted CEP-22 fragmented request and response
PASS concurrent CEP-41 backlog/live, independent cursors, abort and resume
PASS SQLite restart, persisted MLS bytes/cursors, and stored offline cancellation
wire: kind 21059 only, 50 client and 68 server events; 46 duplicates ignored;
3 streams aborted; oversized response chunks=9 inbound chunks=9 reassembled=1;
1 stored cancellation replayed
```

The output above was observed against both the current 0.6.2 parity source and
the historical 0.5.6 client. The same assertions pass with `-race`. The final
ordinary and race runs
observed 68 server events each because a final stream response
can still be in flight when the test samples relay counters. Event and chunk
counts are observations, not protocol constants; chunk counts may change with
payload or SDK chunk sizing.

The current TypeScript 0.6.2 workspace also passes its own full test suite
(35 files, 422 tests) and `pnpm run typecheck`. The encrypted Go harness passes
against both client revisions in ordinary and race-enabled runs.
The Rust 0.6.3 reference workspace also passes the full locked suite
(119 unit/integration tests) with `cargo test --workspace --locked`; Cargo used
a temporary target directory outside the read-only sibling checkout.

## What the test proves

### 1. Encrypted ContextVM envelopes, with no plaintext fallback

The client is constructed with `transportEncryption: "required"`. The relay
rejects every live client/server event whose outer kind is not ephemeral gift
wrap 21059, so a plaintext kind-25910 fallback would fail the test. All live
requests and responses were therefore kind 21059 on the wire.

`internal/contextvm` implements the ContextVM-specific wrapping shape used by
the TypeScript SDK:

1. validate the outer event destination, ID and Schnorr signature;
2. NIP-44-decrypt the outer content;
3. parse the plaintext as the fully signed inner kind-25910 event;
4. validate the inner destination, ID and signature;
5. use only the inner signer as the caller identity.

There is no intermediate NIP-59 kind-13 seal. Unit tests cover round-trip,
plaintext rejection, wrong-recipient rejection and tampered-inner rejection.
Responses are signed inner events, correlated with `p` and `e` tags, encrypted
and wrapped again.

The stock Cordn client selects ephemeral kind 21059 for required encryption.
The server also mirrors stored kind 1059 responses; unit tests cover both
wrap kinds. This TypeScript interoperability run uses ephemeral 21059 only.

### 2. Stable and ephemeral client identities remain distinct

The harness checks that the stable signer used for `kp_publish` differs from
the ephemeral signer used for a subsequent `msg_post` by the same actor. This
matches `cordnClient`'s transport split. Do not “simplify” the server by
assuming every tool is called by a stable employee key.

### 3. Real ts-mls key-package publication and consumption

The TypeScript harness generates real member artifacts with `ts-mls`. Bob
publishes a real key package; Alice cannot publish it because the MLS
BasicCredential identity does not match her inner-event signer; Bob publishes
it successfully; Alice consumes it once and a second consume returns null.

The consumed record returns the exact signed inner publication event. The
unmodified client verifies it with `parseConsumedKeyPackage` and recomputes
the same `kp_ref`. The Go parser reads only structure, credential identity and
the last-resort marker; it does not become an MLS implementation.

`internal/mls` is additionally checked against all three captured Rust/ts-mls
fixtures (`regular_alice`, `last_resort_bob`, `bogus_appdata_carol`) plus
truncation and trailing-data rejection.

The client additionally calls all eleven tool names, including legacy
`kp_list`, `kp_remove`, `welcome_store`, `welcome_take`,
`join_request_store` and `join_request_take_many`. It checks ownership
rejection, welcome idempotency, caller-only inbox reads and explicit
acknowledgments. Each tool now dispatches through `server.MCPServer` and
`server.Adapter` into real SQLite records. The harness observes the production
`ContextVMServer` results to assert the stable/ephemeral caller split; it does
not substitute a second implementation of event authentication or dispatch.
`tools/list` advertises input and output JSON schemas for all eleven tools,
and tool calls return `structuredContent`. An optional host authorization
callback receives the verified inner signer and tool name; an encrypted
ContextVM test confirms denial happens before coordinator storage work.

### 4. Real encrypted group-message interoperability

Alice and Bob post opaque MLS application messages through the Go
coordinator into SQLite. Fetching preserves independent per-group cursors.
Most importantly, the unmodified TypeScript
test fixture decrypts Alice's fetched application message inside Bob's real
MLS state and obtains `hello from alice`. The coordinator remains opaque; this
assertion is entirely client-side proof that the transported bytes were not
re-encoded or corrupted.

### 5. Bidirectional CEP-22 oversized transfer

The harness posts one 49,152-byte opaque message. Its base64 form makes the
request and later fetch response exceed the single-event threshold.

- The TypeScript client fragmented the request into 9 encrypted progress-frame
  chunks.
- Go reassembled those chunks, checked byte count and SHA-256 digest, and
  dispatched the reconstructed `tools/call` using the end frame's event ID for
  correlation.
- Go fragmented the large fetch response into 9 encrypted chunks.
- The unmodified client reassembled it and returned the exact large message.

The wire run follows one ordered loopback relay and does not deliberately
reorder or delay chunks. The reusable receiver separately enforces byte/chunk
caps, bounded out-of-order windows, digest and length checks, per-caller/global
reservations, expiration, aborts and cleanup; those conditions have Go unit
tests rather than a TypeScript-client network stress test.

### 6. Concurrent CEP-41 subscriptions and resume

The test runs concurrent subscribers with independent group cursors. It holds
backlog unread while a publisher posts another message, then verifies the
backlog-before-live order. It checks two groups with independent cursors,
abort handling for three streams, disconnecting a client, reconnecting with a
fresh ephemeral transport and resuming from explicit cursors without replaying
already-consumed records.

The TypeScript wire run exercises `start`, `chunk` and client `abort`; it does
not exercise ping/pong keepalives, probe timeout or graceful `close` on that
client. Go tests cover those production writer paths, the final stream result,
caller/token isolation, shutdown and the 32 MiB unread budget. The encrypted
subscription drains the same coordinator backlog/live path used by the
standalone and embedded runtime.
The adapter writes one complete newline-delimited record per stream write.
The ContextVM transport alone splits an oversized write into UTF-8-safe
CEP-41 chunks bounded by `OpenStreamChunkBytes`, matching the 0.6.2 SDK
writer's layering.

### 7. Duplicate relay delivery is deduplicated

The loopback relay intentionally duplicates every server-bound live event, as
if the client publication reached the coordinator through more than one relay.
The Go ContextVM server ignored 46 duplicate signed inner events while still
returning one response per logical request. This validates server-side
event-ID dedup only; it does not induce or prove client-side duplicate-response
handling.

### 8. Stored offline cancellation does not poison a fresh server

A signed cancellation wrapped in stored kind 1059 is inserted into relay
storage while the Go runtime is offline. On restart it is replayed before
EOSE; the fresh ContextVM server treats it as a harmless stale notification.
It then reopens the same SQLite file, fetches existing opaque MLS bytes and
group cursors, appends cursor 6 to the original group, and starts a different
group at cursor 1. This reproduces the lifecycle failure class that previously
motivated the upstream ContextVM handshake fix and demonstrates local SQLite
restart persistence.

Go storage tests also open a disposable copy of the committed TypeScript
`better-sqlite3` database, verify every table against its manifest, append
with Go, and reopen. They test legacy column migrations, join-request
refresh/cap, key-package ordering, cursor concurrency and deletion-safe
insertion-sequence page primitives. Reverse cross-implementation reads are
verified by the runner below.

## Reverse SQLite cross-read

`./interop/crossread/run.sh` creates a Go-written database by copying the
TypeScript fixture into a disposable source file and rewriting every record
through Go storage. Rust reopens it, verifies every base record and appends an
opaque message; TypeScript reopens it, verifies both writers' records and
appends its own opaque message; Rust and Go then reopen it and verify all three
implementations' rows and cursors. The same script writes the base manifest
through Rust storage in a fresh database and verifies all five tables with Go.

The latest run passed against `cordn-rs` at `bf9530b` and the TypeScript
0.6.2 parity source at `d4f50a1`; the historical 0.5.6 fixture/source was also
used in earlier cross-read runs. It confirms reverse reads and serial
cross-implementation append/reopen. Offline close/copy/restore and recovery
after a writer process is killed mid-transaction pass, including under
`-race`; the online backup API is not implemented, and real power-loss
recovery remains unverified. The embedded runtime now defaults to SQLite
`FULL` synchronous mode; standalone defaults to `NORMAL`. A separate Go-only
test concurrently allocates cursors from two processes against one file; this
verifies SQLite locking but does not recommend multiple implementations
sharing a live database. The script stages TypeScript dependencies under the
gitignored `.interop/` directory and retains the generated databases in a fresh
temporary directory for inspection.

## Storage-only benchmark sample

`go test ./storage -run '^$' -bench '^BenchmarkSQLite(HotGroupAppend|AppendAcrossGroups)(Full)?$' -benchmem -benchtime=2s`
measured a single Go SQLite writer on Darwin/arm64 (Apple M2), Go 1.27.1,
`modernc.org/sqlite` 1.64.0 / SQLite 3.54.1, with 1 KiB opaque payloads:

```text
NORMAL hot group:    58.5 us/op, 17.5 MB/s, 2.9 KiB/op, 49 allocs/op
NORMAL 100 groups:   69.0 us/op, 14.9 MB/s, 2.9 KiB/op, 47 allocs/op
FULL hot group:      84.9 us/op, 12.1 MB/s, 2.9 KiB/op, 49 allocs/op
FULL 100 groups:     98.6 us/op, 10.4 MB/s, 2.9 KiB/op, 47 allocs/op
```

`FULL` is the embedded Hushwire default. This is a short local average, not a
deployment capacity claim or a durable-storage benchmark across hardware. It
was about 45% slower for one hot group and 43% slower across 100 groups than
`NORMAL` on this host. It does not include encryption, relay I/O, fan-out,
p95/p99 latency, long-running load or a same-workload Rust comparison.

## Non-goals and remaining gaps

Do not cite these tests as production parity. Specifically still open:

- A test-by-test mapping of all Rust 0.6.3 core/storage cases to Go tests.
  `storage.Memory` is now an independent synchronized backend; shared Go
  contract tests run against both it and SQLite, covering package/queue
  ordering, snapshots, acknowledgments, caps, retention, byte ownership and
  per-group cursors. Hushwire's durable path remains file-backed SQLite.
- Broader Rust adapter cases beyond the targeted Go matrix, plus long-running
  network/resource stress. The Go suite covers bounded backlog replay, live
  buffering during replay, multi-subscriber fan-out, group isolation, relay
  reconnect, cross-process cursor locking, and mid-transaction process failure.
- An online backup API and real power-loss recovery test. Offline clean-copy
  restore and process-crash recovery are covered; Hushwire's v1 plan allows a
  quiesced, cleanly closed SQLite copy. Go-written -> Rust/TypeScript,
  Rust-written -> Go and serial cross-implementation append/reopen are
  verified by `interop/crossread/run.sh` against the 0.6.2 source; Go-only
  cross-process cursor allocation is separately covered.
- Public ContextVM announcement events; private runtime configurations reject
  `CORDN_ANNOUNCED=true`. Required encryption is implemented; plaintext modes
  are intentionally unsupported.
- The wire interop test for an oversized `kp_publish`. Fragmented calls do not
  retain the original signed inner publication event, so the adapter rejects
  this case rather than synthesizing a signature.
- Multi-relay stress, reconnect storms, adverse network conditions, and
  client-side duplicate-response behavior.
- A Hushwire Pro deployment against its actual private relay. The current
  encrypted proof uses a disposable loopback NIP-01 relay, not the future
  unified deployment's relay process.
- Long-running load/resource tests, p50/p95/p99 reporting and same-workload
  Rust performance comparison.

## Implementation notes for the port

- Keep ContextVM transport separate from coordinator logic. The reusable
  server exposes the verified inner event and caller to the adapter while
  retaining request correlation and outer wrap kind for encrypted responses.
- Store the exact signed publication event as opaque JSON. Do not synthesize
  or re-sign client events.
- The relay pool uses `coder/websocket` directly and `go-nostr` for Nostr
  events, signatures and NIP-44 primitives. This avoids the high-level
  `go-nostr Relay.Close` race observed in the original proof harness.
- Response fragmentation uses a conservative plaintext budget before
  encryption, not dynamic measurement of each final signed envelope. Limits
  are bounded and verified with the pinned client; relay-specific envelope
  sizing remains a compatibility/stress-test item.
- Transport buffers, transfers, event deduplication and stream sessions have
  count, byte and lifetime bounds. The runtime exposes relay and ContextVM
  stats/error channels without emitting request-level logs.

## File map

- `internal/contextvm/` — minimal authenticated gift-wrap primitives
- `internal/mls/` — minimal key-package reader and fixture tests
- `coordinator.go`, `records.go` — embeddable core slice and typed records
- `server/` — reusable adapter, MCP JSON-RPC handlers, encrypted
  `ContextVMServer`, CEP-22/CEP-41 state machines and tests
- `transport/relay/` — bounded NIP-01 relay pool with readiness, reconnect,
  NIP-42 authentication, event verification, publish fan-out and shutdown
- `runtime/` — explicit configuration, shared construction, readiness,
  retention cleanup, embedded lifecycle and standalone environment parsing
- `cmd/cordn/` — standalone entrypoint with signal-driven shutdown
- `storage/sqlite.go` — five-table SQLite storage with migrations and pages
- `storage/memory.go` — independent process-local storage backend
- `storage/parity_test.go` — shared storage-contract suite run against both backends
- `storage/testdata/` — copied TS-written cross-read fixtures, with provenance
- `interop/relay_test.go` — loopback NIP-01 relay used only by tests
- `interop/server_test.go` — test observer around the production ContextVM
  handler; it does not implement transport framing
- `interop/client.mjs` — unmodified TypeScript client harness
- `interop/interop_test.go` — orchestration and assertions
- `interop/run.sh` — pinned, disposable client staging and test entrypoint
- `interop/crossread/` — Go/Rust/TypeScript SQLite read-compatibility runner
