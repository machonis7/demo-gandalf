#!/bin/bash
# prepare.sh PACKAGE SOURCE_DIR: two checkouts, PACKAGE/fixed (as in Debian) and PACKAGE/vuln (security patches reversed).
# PACKAGE/reversed.txt lists the patches that could be reversed.
set -eu
pkg="$1"; src="$2"; here="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "${here}/${pkg}"; cd "${here}/${pkg}"
if [ ! -d fixed ]; then cp -R "${src}" fixed; rm -rf fixed/.pc fixed/.git; fi  # kept: it may be in use by a scan
rm -rf vuln; mkdir vuln; (cd fixed && tar cf - --exclude ./.git .) | tar xf - -C vuln
: > reversed.txt; : > failed.txt
# The whole series is reversed from its end down to the oldest security patch: leaving out the patches in between
# gives a tree that does not build. reversed.txt lists the security patches only.
mapfile_series() { grep -v '^#' fixed/debian/patches/series | awk '{print $1}' | grep -v '^$'; }
oldest="$(mapfile_series | grep -inE 'cve|ghsa' | head -1 | cut -d: -f1)"
mapfile_series | tail -n "+${oldest}" | awk '{l[NR]=$0} END {for (i = NR; i > 0; i--) print l[i]}' | while read -r p; do
  if ! patch -d vuln -p1 -R --dry-run -f -s < "fixed/debian/patches/${p}" >/dev/null 2>&1; then
    echo "${p}" >> failed.txt; break
  fi
  patch -d vuln -p1 -R -f -s < "fixed/debian/patches/${p}" >/dev/null 2>&1
  if grep -qiE 'cve|ghsa' <<< "${p}"; then echo "${p}" >> reversed.txt; fi
done
find vuln -name '*.orig' | while read -r f; do [ -e "fixed/${f#vuln/}" ] || rm "$f"; done
for v in fixed vuln; do
  [ -d $v/.git ] && continue
  git -C $v init -q -b main; git -C $v add -A -f
  git -C $v -c user.name=bench -c user.email=bench@example.com commit -q -m "$v"
done
echo "${pkg}: reversed $(wc -l < reversed.txt) failed $(wc -l < failed.txt)"
