#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
source_dir="${CORDN_TS_SOURCE_DIR:-${CORDN_TS:-$root/../cordn}}"
revision="${CORDN_TS_REVISION:-bc2c33344f9ee952067775e24a2616bacc83b237}"
stage="$root/.interop/interop-$revision"

# Install from the real client's lockfile without modifying its checkout.
if [[ ! -f "$stage/.ready" ]]; then
    mkdir -p "$stage"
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
    pnpm --dir "$stage" --filter @cordn/cli --filter @cordn/core --filter @cordn/test-utils \
        install --prod --ignore-scripts --frozen-lockfile
    touch "$stage/.ready"
fi

cd "$root"
CORDN_CLIENT_DIR="$stage/packages/cli" go test -v -count=1 -timeout=60s "$@" ./interop
