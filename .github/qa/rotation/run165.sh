#!/bin/bash
set -euo pipefail
umask 077
ulimit -c 0
export DOTNET_ROOT=$PWD/sdk PATH=$PWD/sdk:$PATH DOTNET_CLI_HOME=$PWD/cli DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false XDG_DATA_HOME=$PWD/xdg
export QA_CERT_PASSWORD=$(openssl rand -hex 20)
export QA_TLS_DIR=$(mktemp -d "$PWD/qa-tls-XXXXXX")
trap 'rm -rf "$QA_TLS_DIR"' EXIT
pushd "$QA_TLS_DIR" >/dev/null
openssl req -x509 -newkey rsa:2048 -noenc -days 1 -subj '/CN=CistaNAS isolated QA CA' -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' -keyout ca.key -out ca.pem
openssl req -new -newkey rsa:2048 -noenc -subj '/CN=localhost' -keyout server.key -out server.csr
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.pem -days 1 -extfile <(printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n')
openssl pkcs12 -export -inkey server.key -in server.pem -out local.pfx -passout env:QA_CERT_PASSWORD
popd >/dev/null
timeout -k 40s 540s python3 -u case165.py
