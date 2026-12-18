# cordn-go: Rust coordinator port handoff

Target: an importable Go module plus a standalone `cmd/cordn`. Hushwire Pro
embeds the module and connects it to its private relay over loopback. Keep
the coordinator independent of HTTP routing, organization membership,
Blossom, Hushwire, LiveKit and clients. No FFI, external database service
or Rust process required at runtime. This is not an MLS client.

## Start here

1. Read `../cordn-rs/AGENTS.md` and `../hushwire-pro/PLAN.md`. Work in
   `cordn-go`; keep the sibling projects unchanged. No copying live keys,
   writing production databases or connecting to public relays in tests.
2. Run the proof described in `INTEROP.md`. The encrypted TypeScript proof
   constructs `runtime.NewEmbedded` and exercises all eleven tools over a
   loopback relay, including bidirectional CEP-22 and CEP-41 streaming. The
   relay and client orchestration are test-only; the coordinator, server,
   ContextVM, relay pool and lifecycle are the reusable Go implementation.
   Read the remaining-gaps section before treating this as release parity.
3. Port behavior in vertical slices. For every change, compare the Rust
   behavior and matching TS contract, run focused Go tests, then run the
   relevant interop or database checks. Record any discrepancies explicitly.

### Baselines under `~/ngit`

- `cordn-rs` at `bf9530b` (0.6.3) is the port target. `crates/cordn-core/src`
  owns contracts, records, storage, coordinator, parser and rate limiting.
  `crates/cordn-server/src` owns the adapter, MCP tools, config and lifecycle.
  Use both crates' `tests/` and inline tests as the behavior checklist.
- `cordn` at `d4f50a14a2d81b50a40f41aec11d474d37da7127` is the current
  read-only parity source: CLI 0.12.0, core 0.8.0, coordinator 0.6.2,
  server 0.6.3, ContextVM SDK 0.14.4. The workspace root version is misleading.
  The encrypted tool proof, 35-file/422-test TypeScript suite, typecheck and
  SQLite cross-read runner all pass against this source.
- The historical `cordn` client at `bc2c33344f9ee952067775e24a2616bacc83b237`
  (CLI 0.8.0, core 0.5.6, server 0.5.8) remains a compatibility regression
  target; the encrypted proof passes against it too. Both references are
  read-only. Use an exact Git commit or source archive with `CORDN_TS_REVISION`
  when reproducing the 0.6.2 run; non-git archives also require
  `CORDN_TS_SOURCE_REVISION` to state the matching SHA.
- Preserve both legacy unbounded calls and the current bounded `limit`/`next`
  surface. The 0.6.2 parity source and Rust 0.6.3 tests are the source of truth.
- `newlay/docs/CORDN.md` and `newlay/cordn/src/commonMain/.../cordn/` give a
  second implementation of the transport. Do not copy its public relay policy.
- Preserve license notices when porting code. Pin Go dependencies. Keep test
  fixture provenance and commands in this repo, not in ignored sibling trees.

## 1. Prove encrypted transport first

Use a loopback Nostr WebSocket relay and an unmodified TS `cordnClient` with
`transportEncryption: "required"`. No TS server, mock client, plaintext
fallback or external keys. Verify the wire, not just returned values.

- [x] Validate envelope ID, signature and destination before decryption;
  verify the signed inner kind 25910 and use its author as caller. The
  ContextVM SDK wraps the **signed inner JSON directly** with NIP-44, not a
  generic NIP-59 seal/rumor. The stock CLI uses 21059. Return signed,
  correlated responses and progress with `p` and `e` tags.
- [x] Mirror the inbound outer wrap kind for stored 1059 and ephemeral 21059
  responses; reject plaintext rather than downgrading. Encryption is
  intentionally required-only for the private runtime; optional/disabled modes
  are not implemented. The TypeScript wire proof covers 21059; Go tests cover
  both response wrap kinds.
- [x] Two clients publish/take a generated ts-mls package. Verify the exact
  original signed event, credential, bytes and one-time consumption.
- [x] Post, fetch, subscribe and resume by independent group cursors.
  Include posts overlapping backlog, concurrent subscribers, duplicate relay
  delivery, abort and a fresh server receiving an offline cancellation.
- [x] Record command, revisions, observed behavior and untested cases.
  The encrypted matrix now passes against both the TypeScript 0.6.2 parity
  source and historical client 0.5.6, including race-enabled runs. A narrow
  loopback proof still is not production deployment validation.

## 2. Build the reusable core

Suggested layout: root `cordn` package for types/coordinator, `storage/` for
the two backends, `internal/mls/` for the reader, `transport/` for ContextVM,
`server/` for wiring and `cmd/cordn/` for env and signals. Keep dependency
direction acyclic: put storage contracts and records together; inject a store
into the coordinator. Inject time for deterministic allocation/cleanup.

- [x] Port `types.rs`, `contracts.rs`, and coordinator behavior.
  Use exact JSON names, casing, base64, null vs omitted values, empty arrays,
  integer millisecond times and stable error shapes. Never treat a global
  row ID as a group's cursor. Preserve incoming opaque bytes verbatim.
  Typed records, single-group fetch/subscribe inputs and dedicated multi-group
  methods are implemented. `storage.Memory` is an independent synchronized
  process-local backend; `runtime.StorageMemory` selects it rather than
  creating SQLite `:memory:`.
- [x] Port the minimal MLS key-package reader and token-bucket rate limiter.
  The Go reader validates the ts-mls variable-length structure, credential
  identity, leaf source and last-resort dictionary without validating MLS
  signatures or implementing an MLS engine. The server adapter applies the
  request and inbound-byte buckets.
- [x] Port the bounded replay/live subscription path, per-group cursor
  deduplication, slow-reader abort, cancellation and active-subscription
  counting. The shared runtime owns a cancellable six-hour welcome/join-request
  cleanup loop with the Rust 30-day default. Go tests cover queue/backlog
  behavior and runtime cleanup. Broader stress/parity cases remain under the
  release gate.

## 3. SQLite and cross-read gate

- [x] Port `storage/sqlite.rs` migrations and indexes for
  `key_packages`, `welcomes`, `join_requests`, `group_messages` and
  `group_routing`. WAL on local disk, serialized writer, foreign keys,
  5000 ms busy timeout, configurable `NORMAL`/`FULL` on every connection.
  The five-table schema, migration branches and per-connection pragmas use
  `modernc.org/sqlite` v1.64.0 (SQLite 3.54.1, requiring Go 1.26+).
- [x] Increment `last_message_cursor` and insert the message atomically,
  unique `(group_id,cursor)`, commit before response/fan-out. Preserve
  `publication_event_json`, BLOBs, integer booleans and nullable
  `join_after_cursor`. Never write to an original fixture or user database.
- [x] Verify SQLite cross-reads and serial cross-implementation append/reopen.
  Go reads a TypeScript-written fixture and appends/reopens a copy;
  `interop/crossread/run.sh` writes Go records, appends through Rust and
  TypeScript, then reopens in Rust and Go to compare values and cursors. It
  also confirms Rust-written -> Go reads.
- [x] Verify offline close/copy/restore and recovery after a writer process
  dies inside an uncommitted transaction, including under `-race`.
- [x] Implement an independent process-local in-memory backend and run shared
  Storage-contract parity tests against it and SQLite. SQLite remains the
  durable Hushwire deployment path.
- [ ] Verify the host's offline stop/copy/restore procedure and real power-loss
  behavior. An online backup API is optional for v1 if the host quiesces the
  runtime and copies a cleanly closed database. Do not use cross-implementation
  concurrent writers as a deployment model. A Go-only two-process
  cursor-allocation test verifies SQLite locking without implying that
  multiple implementations should share a live database.
  Both TS-written SQLite and ts-mls fixtures have been copied into this repo
  with provenance so the Go checks do not depend on sibling directories.

## 4. Adapter and wire acceptance matrix

Follow `cordn-server/src/{adapter,methods}.rs` and `tests/adapter.rs`.
The rmcp-free Go `server.Adapter` now implements all eleven application
methods, boundary validation, caller binding, key-package quotas, request and
byte limits, and bounded continuations. The encrypted TypeScript harness now
dispatches through the adapter using the shared `runtime.NewEmbedded` runtime.
Standalone Rust adapter cases have targeted Go coverage for ownership,
pagination snapshots, byte caps and acknowledgements. The hand-written peer is
now only a test observer; complete Rust test-matrix parity remains open.

| Tool | Contract behavior to keep verifying |
| --- | --- |
| `kp_publish` | Verified event signer = caller = BasicCredential; reject absent/malformed input, enforce quotas, never synthesize an event. |
| `kp_list` | Canonical identity search; newest-first bounded pages vs legacy insertion order. |
| `kp_take` | Ordinary FIFO before reusable last-resort; return signed event or null. |
| `kp_remove` | Ownership checks before removal; bound reference counts. |
| `welcome_store` | Idempotent retries, distinct timestamps, optional join cursor. |
| `welcome_take` | Caller-only queue, explicit acknowledgments, stable pages. |
| `join_request_store` | Package ownership, refresh repeated requests, cap 100 pending per group on insert. |
| `join_request_take_many` | Group-scoped acknowledgments only on first page; preserve unreached groups. |
| `msg_post` | Opaque bytes, decoded-size and rate budgets, atomic per-group ordering. |
| `msg_fetch_many` | Independent `after`, consistent high-water snapshot including unreached groups. |
| `msg_sub_many` | Only wire subscription; backlog then live, one complete adapter write per record, transport-level CEP-41 chunking and final result. |

For bounded reads keep deletion-safe continuations, page byte and item
limits, no skipped oversized record. Reads alone do not retire pending
records. Age cleanup covers welcomes and join requests, not chat history.
Preserve stable vs ephemeral callers: **not every tool uses an employee key**.

- [x] Add `server/Adapter` and route the encrypted integration harness through
  its eleven operations.
- [x] Exercise signed key-package publication, credential/caller binding,
  owner-only removal, ordinary and reusable last-resort packages, welcome and
  join-request acknowledgements, message cursors, rate/byte rejection, and
  bounded page continuations in Go tests.
- [x] Add targeted Go coverage for the current Rust 0.6.3 adapter matrix,
  including ownership failures, pagination snapshots, duplicate groups,
  payload limits, stream framing and acknowledgments.
- [x] Compare the eleven-tool encrypted client matrix with TypeScript 0.6.2;
  both ordinary and race-enabled runs pass. The full 0.6.2 TypeScript suite
  passes (35 files, 422 tests) with typecheck, and its SQLite implementation
  passes the cross-read runner.
- [x] Verify the Rust 0.6.3 reference baseline with
  `cargo test --workspace --locked` (119 tests), using a temporary Cargo
  target directory outside the read-only sibling checkout.
- [x] Add shared Storage-contract tests for package/queue ordering, snapshots,
  acknowledgments, caps, retention, byte ownership and per-group message
  cursors; run them against both SQLite and independent `storage.Memory`.
- [ ] Complete a test-by-test comparison with every Rust 0.6.3 core/storage
  case, and broaden long-running load and adversarial relay/network testing.
- [ ] Complete long-running load tests, adversarial network/relay-failure
  stress and an actual Hushwire private-relay host integration.

## 5. Production transport and lifecycle

- [x] Add an rmcp-free MCP handler with initialize version negotiation,
  input/output schemas for all eleven JSON-RPC tools, structured results,
  authenticated caller context, an optional host authorization callback, and
  caller-scoped `notifications/cancelled` handling. The encrypted harness
  routes requests through this handler.
- [x] Add the production-oriented `server.ContextVMServer` and
  `transport/relay.Pool`: authenticated event handling, response correlation,
  capability tags, structured errors, required encryption, stored/ephemeral
  wrap mirroring, bounded deduplication, stale-cancellation handling,
  reconnect, readiness, NIP-42 auth, fan-out and shutdown. Public announcements
  and optional/plaintext modes are intentionally unsupported.
- [x] Implement bounded CEP-22 reassembly/fragmentation and CEP-41 stream
  lifecycle, including integrity and byte/count/time bounds, out-of-order
  windows, accept/abort, keepalive, close, cancellation and shutdown cleanup.
  Unit tests cover failure paths; exact encrypted-envelope size budgeting,
  oversized `kp_publish`, and broader network stress remain.
- [x] Expose shared `runtime.Config`, pure environment parsing, injected
  storage, SQLite opening, cancellable retention cleanup, readiness and
  idempotent shutdown. `runtime.NewEmbedded` requires an explicit stable
  server key, explicit loopback relay URLs and an explicit SQLite path (unless
  storage is injected); embedded SQLite defaults to `FULL`. Standalone
  defaults to `NORMAL`. `cmd/cordn` loads dotenv files and handles signals.
- [x] Run the encrypted TypeScript tool matrix through `runtime.NewEmbedded`.
  The test relay is loopback-only; it does not replace the production server
  components. Hushwire Pro still needs to wire its actual private relay and
  run the host-level integration. Broader stress, backup procedure and real
  power-loss recovery remain release gates.

The Go runtime intentionally uses SQLite by default rather than Rust's
memory-first default. Standalone SQLite defaults to `NORMAL`; embedded SQLite
defaults to `FULL` for organization deployments. `NewEmbedded` fails closed
without an explicit stable `CORDN_SERVER_PRIVATE_KEY`, loopback relay URL and
SQLite location (unless a store is injected). `CORDN_RELAY_URLS` has no public
fallback. The Hushwire Pro host must configure its organization relay and
database path; the runtime emits no request-level logs.

## Release checks

`gofmt -l .` (empty), `go mod verify`, `go vet ./...`, `go test -count=1 ./...`,
`go test -race ./...`, `go build ./...` plus the encrypted proof and DB matrix.
The 0.6.2 source suite is reproduced with `interop/ts-test.sh` from an exact
checkout/archive, not by running tests in the read-only reference tree.
Profile on-disk hot-group writes, multiple groups, fan-out, reconnect storms
and encrypted end-to-end latency separately. Report p50/p95/p99, memory,
durability and load settings; `:memory:` throughput is not disk capacity.
Short fuzz smoke runs are available for MLS key-package parsing and CEP-22
receiver state/accounting:

```bash
go test ./internal/mls -run '^$' -fuzz '^FuzzInspect$' -fuzztime=15s -parallel=1
go test ./server -run '^$' -fuzz '^FuzzOversizedTransferReceiver$' -fuzztime=15s -parallel=1
```

Both passed locally (about 747k parser and 106k transfer operations). These
short runs only check parser robustness and transfer accounting invariants;
they are not a security audit or a long fuzz/soak qualification.
See `../hushwire-pro/PLAN.md` for the benchmark matrix. Publish a pinned
module only after the CLI and embedded entry points pass the same tests.
