#!/usr/bin/env bash
# Fetch the authoritative NIST ACVP FIPS 205 SLH-DSA vectors at the pinned commit.
set -e
SHA=c719d09ba78c58c8a2083f0967c23fafb2e088bc
base="https://raw.githubusercontent.com/usnistgov/ACVP-Server/$SHA/gen-val/json-files"
mkdir -p nist
for g in keyGen sigGen sigVer; do
  curl -sL --retry 15 --retry-delay 2 --retry-all-errors --max-time 900 \
    -o "nist/$g.json" "$base/SLH-DSA-$g-FIPS205/internalProjection.json"
  node -e "JSON.parse(require('fs').readFileSync('nist/$g.json'))" && echo "$g.json ok"
done
