#!/usr/bin/env bash
set -euo pipefail
umask 077
image_id=${1:?Exact locally built image ID required}
[[ $image_id =~ ^sha256:[a-f0-9]{64}$ ]] || exit 2
report=${2:?New report directory required}
mkdir -m 700 "$report"
report=$(realpath "$report")
vex_mount=()
vex_args=()
if [[ -n ${3:-} ]]; then
    vex=${3}
    [[ -f $vex ]] || exit 2
    cp "$(realpath "$vex")" "$report/assessed-findings.openvex.json"
    vex_mount=(-v "$report/assessed-findings.openvex.json:/policy/assessed-findings.openvex.json:ro")
    vex_args=(--vex /policy/assessed-findings.openvex.json)
fi
cache=$(mktemp -d)
syft_cache=$(mktemp -d)
syft_temp=(--tmpfs /tmp:rw,nosuid,nodev,size=1g,mode=1777)
# The required Hermes image includes upstream browser/tool dependencies. Disk
# scratch avoids exhausting the small RAM filesystem while scanning its layers.
if [[ ${GABRIEL_SCAN_DISK_CACHE:-0} == 1 ]]; then
    syft_temp=(-v "$syft_cache:/tmp:rw")
fi
trap 'rm -f "$report/core.tar"; rm -rf "$cache" "$syft_cache"' EXIT
git rev-parse HEAD > "$report/source-sha.txt"
docker image inspect "$image_id" --format '{{.Id}}' > "$report/image-id.txt"
docker save "$image_id" -o "$report/core.tar"
sha256sum "$report/core.tar" > "$report/image-archive.sha256"
# Pull immutable scanner digests rather than resolving a mutable tag after the
# fact. Record the exact input before use so the report cannot drift from it.
scanners=(
    anchore/syft@sha256:4cc92b64ca74ffca4c94d4c8fcc01f217731375300be14d0b6eeb2e82eaa110a
    anchore/grype@sha256:621d56d1d68106b787022c81546f7e0a36202a25d1239f0c20195fab8c16f7ea
    ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f
)
for scanner in "${scanners[@]}"; do
    printf '%s\n' "$scanner" >> "$report/scanners.txt"
    docker image inspect "$scanner" >/dev/null 2>&1 || docker pull "$scanner" >/dev/null
done
scanner=$(sed -n '1p' "$report/scanners.txt")
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    --pids-limit 128 --memory 2g --cpus 2 --user "$(id -u):$(id -g)" \
    "${syft_temp[@]}" -e XDG_CACHE_HOME=/tmp -e SYFT_CHECK_FOR_APP_UPDATE=false \
    -v "$report/core.tar:/image/core.tar:ro" \
    "$scanner" docker-archive:/image/core.tar -o syft-json > "$report/sbom.json"
scanner=$(sed -n '2p' "$report/scanners.txt")
vulnerabilities=0
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
    --pids-limit 128 --memory 2g --cpus 2 --user "$(id -u):$(id -g)" \
    --tmpfs /tmp:rw,nosuid,nodev,size=256m,mode=1777 -e XDG_CACHE_HOME=/cache -e GRYPE_CHECK_FOR_APP_UPDATE=false \
    -v "$cache:/cache" -v "$report/sbom.json:/image/sbom.json:ro" "${vex_mount[@]}" \
    "$scanner" sbom:/image/sbom.json "${vex_args[@]}" -o json --fail-on high > "$report/vulnerabilities.json" || vulnerabilities=$?
scanner=$(sed -n '3p' "$report/scanners.txt")
secrets=0
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    --pids-limit 128 --memory 512m --cpus 1 --user "$(id -u):$(id -g)" \
    --tmpfs /tmp:rw,nosuid,nodev,size=64m,mode=1777 -v "$PWD/gabriel:/source:ro" \
    -v "$report:/reports" "$scanner" dir /source --redact=100 \
    --report-format json --report-path /reports/secrets.json || secrets=$?
python3 - "$report" "$vulnerabilities" "$secrets" <<'PY'
from collections import Counter
from pathlib import Path
import json,sys
root=Path(sys.argv[1]);scan=json.loads((root/'vulnerabilities.json').read_text())
counts=dict(Counter(row['vulnerability']['severity'] for row in scan['matches']))
result=dict(scan_exit=int(sys.argv[2]),secret_exit=int(sys.argv[3]),severity_counts=counts,
    source_secret_matches=len(json.loads((root/'secrets.json').read_text())),
    production_admitted=False,independent_security_review='pending')
(root/'summary.json').write_text(json.dumps(result,sort_keys=True)+'\n')
print(json.dumps(result,sort_keys=True))
PY
[[ $vulnerabilities == 0 && $secrets == 0 ]]
