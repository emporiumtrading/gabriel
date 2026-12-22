#!/usr/bin/env bash
set -euo pipefail
umask 077
report_root="${1:?Provide an evidence directory}"
mkdir -p "$report_root"
report_root="$(cd "$report_root" && pwd)"
work_dir="$(mktemp -d)"
export GABRIEL_IDENTITY_SECRET_DIR="$work_dir/secrets"
export GABRIEL_BROWSER_LAB_UID="$(id -u)"
python3 tooling/scripts/gabriel_identity_prepare.py "$GABRIEL_IDENTITY_SECRET_DIR"
project="gabriel-browser-check-$$-${RANDOM}"
compose=(docker compose --project-name "$project" -f compose.gabriel-identity.yml -f compose.gabriel-browser-lab.yml)
cleanup() {
    status=$?
    "${compose[@]}" --profile browser-lab down --volumes --remove-orphans >/dev/null 2>&1 || true
    exit "$status"
}
trap cleanup EXIT
git rev-parse HEAD > "$report_root/source-sha.txt"
"${compose[@]}" --profile browser-lab config --format json > "$report_root/browser-compose.json"
"${compose[@]}" --profile browser-lab build browser-lab
docker image inspect gabriel-browser-lab:dev --format '{{.Id}}' > "$report_root/browser-image-id.txt"
"${compose[@]}" up -d --wait identity-db
# Each real browser gets a fresh X display, profile and the original bounded
# container entry point. Only report success after checking both result files.
for family in chrome brave; do
    client_dir="$(mktemp -d "$report_root/client-$family.XXXXXX")"
    "${compose[@]}" --profile browser-lab run --rm --no-deps -T \
        -v "$client_dir:/evidence" browser-lab /evidence --browser "$family"
    python3 - "$client_dir/$family.json" "$family" <<'PY'
import json, sys
from pathlib import Path
result=json.loads(Path(sys.argv[1]).read_text())
if (result.get('status')!='PASS' or result.get('browser_family')!=sys.argv[2]
        or not result.get('monitoring_checks') or not result.get('limit_checks')):
    raise SystemExit('Missing required browser journey')
PY
    for item in "$client_dir"/*; do
        target="$report_root/${item##*/}"
        if [[ -e "$target" ]]; then
            # Both packages and their metadata must match byte for byte.
            cmp "$target" "$item"
            rm -- "$item"
        else
            mv -- "$item" "$target"
        fi
    done
    rmdir "$client_dir"
done
printf '%s\n' 'PASS: actual Chrome for Testing and Brave generated-console extension/TLS/evidence journeys'
