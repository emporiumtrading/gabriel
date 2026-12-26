#!/usr/bin/env bash
# Run after building gabriel-browser-workbench from the same checkout.
set -euo pipefail
umask 077
python_bin="${1:?supply the Python executable with Playwright}"
browser="${2:?supply the Chrome or Brave executable}"
work_dir=$(mktemp -d "${TMPDIR:-/tmp}/gabriel-page-audit-XXXXXXXX")
project="gabriel-pages-$(basename "$work_dir" | tr 'A-Z' 'a-z')"
compose=(docker compose --project-name "$project" -f compose.gabriel-identity.yml -f "$work_dir/over.yml")
cleanup() {
    if [[ -f "$work_dir/over.yml" ]]; then
        "${compose[@]}" --profile test --profile operator down --volumes >&2
    fi
    rm -rf -- "$work_dir"
}
trap cleanup EXIT
export GABRIEL_IDENTITY_SECRET_DIR="$work_dir/secrets"
export GABRIEL_PROVIDER_KEY_DIR="$work_dir/provider"
export GABRIEL_EVIDENCE_KEY_DIR="$work_dir/evidence"
"$python_bin" tooling/scripts/gabriel_identity_prepare.py "$GABRIEL_IDENTITY_SECRET_DIR" >&2
"$python_bin" tooling/scripts/gabriel_provider_keys.py "$GABRIEL_PROVIDER_KEY_DIR" >&2
"$python_bin" tooling/scripts/gabriel_evidence_keys.py "$GABRIEL_EVIDENCE_KEY_DIR" >&2
mkdir "$work_dir/pages"
docker build -f gabriel/identity/Dockerfile --target test -t gabriel-browser-page-tests . >&2
cat > "$work_dir/over.yml" <<'YML'
services:
  identity-db:
    image: postgres:16-alpine@sha256:1d5b02d3a9941fbd52437db4107f8c52d6297dac553ca1e5c299ebb3756b4857
  identity-admin:
    image: gabriel-browser-workbench
  identity-tests:
    image: gabriel-browser-page-tests
YML
"${compose[@]}" up --no-build -d --wait identity-db >&2
"${compose[@]}" run --rm --no-deps -T identity-admin migrate >&2
"${compose[@]}" run --rm --no-deps -T --user "$(id -u):$(id -g)" \
    -e GABRIEL_GENERATED_PAGE_AUDIT=1 -e REDAMON_TEST_FILE_TIMEOUT=1200 \
    -v "$work_dir/pages:/generated-pages" --entrypoint python identity-tests \
    tooling/scripts/pytest_isolated.py all testing/gabriel_identity/test_workbench_integration.py \
    --strict --parallel 1 --report /generated-pages/integration.json >&2
baseline=()
if [[ -n "${GABRIEL_VISUAL_BASELINE_CSS:-}" ]]; then
    baseline=(--baseline-css "$GABRIEL_VISUAL_BASELINE_CSS" --baseline-revision "${GABRIEL_VISUAL_BASELINE_REVISION:?missing exact baseline revision}")
fi
"$python_bin" testing/gabriel_acceptance/audit_workbench.py "$work_dir/pages" "$browser" "${baseline[@]}"
