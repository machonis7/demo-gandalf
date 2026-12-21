#!/bin/bash
# codeql.sh PACKAGE/VARIANT [THREADS [RAM_MB]]: CodeQL on the same code as the scanner, for comparison only.
# The package is built in its build environment without ccache (CodeQL records compiler calls), then analyzed with the
# largest standard suites (security and quality, experimental security). Result: ws-codeql/PACKAGE/VARIANT/GANDALF/codeql/run/codeql.sarif, read
# by BENCH_WS=ws-codeql compare.py. CodeQL may be used without a licence on open source code only.
# Needs the docker volume codeql-2.27.7 with the CodeQL bundle unpacked at codeql/ (github.com/github/codeql-action
# releases, codeql-bundle-linux64.tar.gz) and the build environment image of the package (gandalf-buildenv-PACKAGE).
set -u
cd "$(dirname "$0")" || exit 1
v="$1"; threads="${2:-8}"; ram="${3:-14000}"; pkg="${v%%/*}"
out="${PWD}/ws-codeql/${v}/GANDALF/codeql/run"; mkdir -p "${out}"; rm -f "${out:?}"/*
image="$(docker images "gandalf-buildenv-${pkg}" --format '{{.Repository}}:{{.Tag}}' | head -1)"
t=$SECONDS
docker run --rm -v "${PWD}/${v}:/in:ro" -v codeql-2.27.7:/opt/cq:ro -v codeql-db:/db -v "${out}:/out" \
  -e T="${threads}" -e RAM="${ram}" -e DB="/db/${v//\//-}" --entrypoint bash "${image}" -c '
  set -e
  mkdir -p /workdir/src /tmp/home; export HOME=/tmp/home DEB_BUILD_OPTIONS="parallel=${T} nocheck nodoc" CCACHE_DISABLE=1
  (cd /in && tar cf - --exclude ./.git .) | tar xf - -C /workdir/src; cd /workdir/src
  fakeroot debian/rules clean > /out/clean.log 2>&1
  rm -rf "${DB}"; s=$SECONDS
  /opt/cq/codeql/codeql database create "${DB}" --language=cpp --source-root=/workdir/src --threads="${T}" --ram="${RAM}" \
    --command="debian/rules build-arch" > /out/create.log 2>&1 || { tail -30 /out/create.log; exit 1; }
  echo "create $((SECONDS-s)) s"; s=$SECONDS
  /opt/cq/codeql/codeql database analyze "${DB}" codeql/cpp-queries:codeql-suites/cpp-security-and-quality.qls \
    codeql/cpp-queries:codeql-suites/cpp-security-experimental.qls \
    --format=sarif-latest --output=/out/codeql.sarif --threads="${T}" --ram="${RAM}" > /out/analyze.log 2>&1 \
    || { tail -30 /out/analyze.log; exit 1; }
  echo "analyze $((SECONDS-s)) s, $(python3 -m zipfile -l "${DB}/src.zip" | grep -cE "workdir/src/.*\.(c|cc|cpp) " || true) C/C++ files of the package"
' > "${out}/run.log" 2>&1
rc=$?
if [ "${rc}" -eq 0 ]; then python3 codeql-levels.py "${out}/codeql.sarif" >> "${out}/run.log" 2>&1 || rc=1; fi
echo "#### ${v} ${image} rc=${rc} $((SECONDS-t)) s"; tail -32 "${out}/run.log"
exit "${rc}"
