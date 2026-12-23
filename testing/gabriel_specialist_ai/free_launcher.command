#!/bin/bash
# Packaged next to a read-only snapshot of the approved evaluation input.
set -euo pipefail
umask 077
export PATH=/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin
cd "$(dirname "$0")"
[[ -f release.sha256 ]] || { echo 'Open the installed Gabriel Free AI Only package.'; exit 1; }
shasum -a 256 -c release.sha256 >/dev/null
image=$(cat image.id)
seal=$(cat source.seal)
case "${1:-}" in
  --check) action=verify; provider=${2:?} ;;
  --score) action=score; provider=${2:?} ;;
  '') action=live
      [[ -t 0 && -t 1 ]] || { echo 'Use a private Terminal.'; exit 1; }
      echo 'Gabriel R1 • Free AI Only • E2 / 13 specialists'
      echo '1  Groq Free          2  Cloudflare Workers Free          Return  Exit'
      read -r -p 'Choose one provider: ' selection
      case "$selection" in 1) provider=groq;; 2) provider=cloudflare;; *) exit 0;; esac ;;
  *) exit 2;;
esac
case "$provider" in groq|cloudflare) ;; *) exit 2;; esac
approval=$(cat "$provider/approval.sha256")
args=(--rm --read-only --log-driver none --security-opt no-new-privileges --cap-drop ALL
      --tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m --pids-limit 64 --memory 512m --cpus 1)
runner=(--user "$(id -u):$(id -g)" -v "$PWD/runner:/suite:ro" -v "$PWD/source:/source:ro"
        -v "$PWD/$provider:/results:rw" -e PYTHONPATH=/app:/suite --entrypoint python "$image" -B)
options=("$provider" --seal "$seal" --approval "$approval")
docker run "${args[@]}" --network none "${runner[@]}" /suite/free_only.py verify "${options[@]}"
if [[ $action == score ]]; then
  docker run "${args[@]}" --network none "${runner[@]}" /suite/free_only.py score "${options[@]}"
  exit
fi
job="gabriel-free-$(uuidgen | tr 'A-Z' 'a-z')"
net="$job-private"
proxy="$job-proxy"
docker network create --internal "$net" >/dev/null
cleanup(){
  docker rm -f "$proxy" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
}
trap cleanup EXIT
docker run -d "${args[@]}" --name "$proxy" --network bridge --user 10001:10001 \
  --entrypoint python "$image" -B -m gabriel.identity.ai_egress_proxy --free-only "$provider" >/dev/null
docker network connect --alias ai-egress-proxy "$net" "$proxy"
for i in {1..12}; do
  if docker exec "$proxy" python -B -m gabriel.identity.ai_egress_proxy health; then break; fi
  sleep 1
done
private=(--network "$net" -e GABRIEL_AI_EGRESS_PROXY=ai-egress-proxy:8085 -e "GABRIEL_FREE_PROVIDER=$provider")
docker run "${args[@]}" "${private[@]}" "${runner[@]}" /suite/check_free_network.py "$provider"
[[ "$action" != verify ]] || exit 0
echo 'The selected provider will process up to 260 minimized requests across 13 specialists.'
echo 'Only use a dedicated Free account. No automatic retry or paid fallback.'
docker run -it "${args[@]}" "${private[@]}" "${runner[@]}" /suite/free_only.py live "${options[@]}"
echo 'All responses saved. Review the private worksheets and reconcile zero billing.'
