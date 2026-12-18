#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
ts_source="${CORDN_TS_SOURCE_DIR:-${CORDN_TS:-$root/../cordn}}"
ts_revision="${CORDN_TS_REVISION:-bc2c33344f9ee952067775e24a2616bacc83b237}"
ts_stage="$root/.interop/crossread-$ts_revision"
manifest="$root/storage/testdata/ts_written.manifest.json"
appends="$root/interop/crossread/appends.json"
ts_database="$root/storage/testdata/ts_written.db"
rust_manifest="$root/interop/crossread/rust/Cargo.toml"
cd "$root"

if [[ ! -f "$ts_stage/.crossread-ready-v2" ]]; then
    mkdir -p "$ts_stage"
    if [[ ! -f "$ts_stage/package.json" ]]; then
        if git -C "$ts_source" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
            if ! git -C "$ts_source" cat-file -e "$ts_revision^{commit}" 2>/dev/null; then
                echo "TypeScript checkout does not contain pinned revision $ts_revision" >&2
                exit 1
            fi
            git -C "$ts_source" archive "$ts_revision" packages package.json pnpm-lock.yaml pnpm-workspace.yaml |
                tar -x -C "$ts_stage"
        else
            if [[ "${CORDN_TS_SOURCE_REVISION:-}" != "$ts_revision" ]]; then
                echo "Set CORDN_TS_SOURCE_REVISION=$ts_revision for a non-git source snapshot" >&2
                exit 1
            fi
            tar -C "$ts_source" -cf - packages package.json pnpm-lock.yaml pnpm-workspace.yaml |
                tar -x -C "$ts_stage"
        fi
    fi
    pnpm --dir "$ts_stage" --filter @cordn/coordinator --filter @cordn/core \
        install --prod --frozen-lockfile
    touch "$ts_stage/.crossread-ready-v2"
fi

tmp="$(mktemp -d "${TMPDIR:-/tmp}/cordn-crossread.XXXXXX")"
go_database="$tmp/go-written.db"
rust_database="$tmp/rust-written.db"

go run ./interop/crossread/write-go "$ts_database" "$manifest" "$go_database"
CARGO_TARGET_DIR="$tmp/cargo-target" cargo run --quiet --locked \
    --manifest-path "$rust_manifest" --bin append -- "$go_database" "$appends"
node "$root/interop/crossread/read-ts.mjs" "$ts_stage" "$go_database" "$manifest" "$appends"
CARGO_TARGET_DIR="$tmp/cargo-target" cargo run --quiet --locked \
    --manifest-path "$rust_manifest" --bin cordn-go-crossread -- "$go_database" "$manifest" "$appends"
go run ./interop/crossread/read-go "$go_database" "$manifest" "$appends"

CARGO_TARGET_DIR="$tmp/cargo-target" cargo run --quiet --locked \
    --manifest-path "$rust_manifest" --bin write -- "$rust_database" "$manifest"
go run ./interop/crossread/read-go "$rust_database" "$manifest"

printf 'Cross-read databases retained at %s\n' "$tmp"
