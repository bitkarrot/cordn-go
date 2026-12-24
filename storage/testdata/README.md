# Fixture provenance

`ts_written.db` and `ts_written.manifest.json` were copied unchanged from
`cordn-rs/crates/cordn-core/tests/fixtures/` at commit
`bf9530bdc5bc6cbcb5dc13f3c14927f8b9b50b3f`.

The database was created by TypeScript `SqliteCoordinatorStorage` using
`better-sqlite3`; the manifest documents its rows. The source repository is
MIT-licensed (see `../../LICENSE` for this module). Tests always copy the
database to a temporary directory before opening it, so migrations and
SQLite WAL sidecars never modify this committed fixture.

If the TypeScript schema changes, regenerate both files together using the
fixture generation procedure documented in `cordn-rs/AGENTS.md`, then rerun
`go test ./storage -run TestReadTypeScriptDatabaseAndAppend` and
`./interop/crossread/run.sh`.
