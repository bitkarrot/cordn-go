#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
source_dir="${CORDN_TS_SOURCE_DIR:-${CORDN_TS:-$root/../cordn}}"
revision="${CORDN_TS_REVISION:-d4f50a14a2d81b50a40f41aec11d474d37da7127}"
stage="$root/.interop/ts-test-$revision"

if [[ ! -f "$stage/.test-ready" ]]; then
    mkdir -p "$stage"
    if [[ ! -f "$stage/package.json" ]]; then
        if git -C "$source_dir" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
            if ! git -C "$source_dir" cat-file -e "$revision^{commit}" 2>/dev/null; then
                echo "TypeScript checkout does not contain pinned revision $revision" >&2
                exit 1
            fi
            git -C "$source_dir" archive "$revision" packages package.json pnpm-lock.yaml pnpm-workspace.yaml |
                tar -x -C "$stage"
        else
            if [[ "${CORDN_TS_SOURCE_REVISION:-}" != "$revision" ]]; then
                echo "Set CORDN_TS_SOURCE_REVISION=$revision for a non-git source snapshot" >&2
                exit 1
            fi
            tar -C "$source_dir" -cf - packages package.json pnpm-lock.yaml pnpm-workspace.yaml |
                tar -x -C "$stage"
        fi
    fi
    pnpm --dir "$stage" install --frozen-lockfile
    touch "$stage/.test-ready"
fi

pnpm --dir "$stage" run test
pnpm --dir "$stage" run typecheck
