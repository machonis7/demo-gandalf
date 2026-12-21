#!/bin/bash
# scan.sh PACKAGE/VARIANT [JOBS]: full scan; every variant has its own workspace (parallel scans do not share build output)
here="$(cd "$(dirname "$0")" && pwd)"; v="$1"; ws="${here}/ws/${v}"
mkdir -p "${ws}"; t=$SECONDS
"${here}/../cli/gandalf" run "${here}/${v}" --workspace "${ws}" --image "${BENCH_IMAGE:-ghcr.io/machonis7/demo-gandalf:latest}" \
  --full --jobs "${2:-4}" > "${ws}/scan.log" 2>&1
echo "${v} rc=$? $((SECONDS-t))s $(grep '##### Done' "${ws}/scan.log")"
