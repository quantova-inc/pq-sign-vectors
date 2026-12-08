#!/usr/bin/env bash
# SLH-DSA FIPS 205 performance benchmark via the OpenSSL C implementation
set -e
SECS="${1:-2}"
SETS="SLH-DSA-SHA2-128s SLH-DSA-SHA2-128f SLH-DSA-SHA2-192s SLH-DSA-SHA2-192f SLH-DSA-SHA2-256s SLH-DSA-SHA2-256f SLH-DSA-SHAKE-128s SLH-DSA-SHAKE-128f SLH-DSA-SHAKE-192s SLH-DSA-SHAKE-192f SLH-DSA-SHAKE-256s SLH-DSA-SHAKE-256f"
openssl version
printf "%-24s %10s %10s %10s %10s %10s %10s\n" parameterSet keygen sign verify keygen/s sign/s verify/s
for ps in $SETS; do
  line=$(openssl speed -seconds "$SECS" -signature-algorithms "$ps" 2>/dev/null | grep -E "^ *$ps ")
  echo "$line"
done
