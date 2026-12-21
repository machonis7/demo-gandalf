#!/bin/bash
# codeql-all.sh: CodeQL and the scanner on both versions of every package, then the comparison with the security patches.
# The two versions of a package run side by side with half of the CPUs each; nothing else does.
cd "$(dirname "$0")" || exit 1
pair() { "$@" fixed & local a=$!; "$@" vuln & local b=$!; wait "${a}" "${b}"; }
cq() { bash codeql.sh "$1/$3" 4 "$2"; }
own() { bash scan.sh "$1/$2" 4; }
for p in jq expat tiff; do pair cq "${p}" 6000; done
pair cq imagemagick 7000
for p in jq expat tiff; do pair own "${p}"; done
own imagemagick vuln; own imagemagick fixed
python3 compare.py jq expat tiff imagemagick > results/result-gandalf.txt 2>&1
BENCH_WS=ws-codeql python3 compare.py jq expat tiff imagemagick > results/result-codeql.txt 2>&1
for f in results/result-gandalf.txt results/result-codeql.txt; do
  echo "===== ${f}"; grep -E '^==|^TOTAL|: (error|warning)$|^ +(error|warning) ' "${f}" | cut -c1-230
done
