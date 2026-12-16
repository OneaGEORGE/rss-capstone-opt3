#!/usr/bin/env bash
# Lab-only client PKI for the mutual-TLS variant of S2: a lab CA and one client certificate per sensor
# (CN = device name, RSA-2048 like the course server cert). Written to keys/mtls/ (0700 dir, 0600 keys),
# which is never zipped or committed. Run: bash tools/gen_mtls_certs.sh
set -euo pipefail
D="$(cd "$(dirname "$0")/.." && pwd)/keys/mtls"
mkdir -p "$D"; chmod 700 "$D"; cd "$D"; umask 077
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 30 -subj "/CN=rss-lab-sensor-ca" 2>/dev/null
for dev in sensor-A sensor-B; do
  openssl req -newkey rsa:2048 -nodes -keyout "$dev.key" -out "$dev.csr" -subj "/CN=$dev" 2>/dev/null
  printf 'basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n' > ext.cnf
  openssl x509 -req -in "$dev.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -out "$dev.crt" -days 30 -extfile ext.cnf 2>/dev/null
  rm -f "$dev.csr" ext.cnf
done
chmod 600 ./*
ls "$D" | tr '\n' ' '; echo
