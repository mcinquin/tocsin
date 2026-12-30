#!/bin/sh
# Generates a throw-away CA and a server certificate for the integration-test OpenLDAP (LDAPS).
# Output: test/integration/tls/out/{ca.pem,server.pem,server.key} (git-ignored: *.pem, *.key).
# Idempotent: existing files that are still valid for 7 days are kept.
set -eu

DIR="$(cd "$(dirname "$0")" && pwd)/out"
mkdir -p "$DIR"
cd "$DIR"

if [ -f ca.pem ] && [ -f server.pem ] && [ -f server.key ] && openssl x509 -checkend 604800 -noout -in server.pem >/dev/null 2>&1; then
  echo "TLS fixtures already present in $DIR"
  exit 0
fi

openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=tocsin integration test CA" \
  -keyout ca.key -out ca.pem 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" -keyout server.key -out server.csr 2>/dev/null
printf 'subjectAltName=DNS:localhost,DNS:openldap,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -extfile server.ext -out server.pem 2>/dev/null
rm -f server.csr server.ext ca.srl ca.key
# slapd runs as an unprivileged user inside the container: the test-only key must be readable.
chmod 644 server.key server.pem ca.pem
echo "TLS fixtures written to $DIR"
