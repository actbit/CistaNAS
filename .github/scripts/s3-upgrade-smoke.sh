#!/usr/bin/env bash
# Runs only against disposable Compose projects on the CI runner.
set -euo pipefail
mode=${1:?Use seaweedfs or rustfs}
case "$mode" in
  seaweedfs) project=cistanas-ci-gate-seaweed; provider=seaweedfs; overlay=docker-compose.seaweedfs.yml; args=(); ready=seaweedfs-ready; endpoint=http://seaweedfs:8333 ;;
  rustfs) project=cistanas-ci-gate-rust; provider=rustfs; overlay=docker-compose.s3.yml; args=(--profile s3); ready=rustfs-init; endpoint=http://rustfs:9000 ;;
  *) exit 2 ;;
esac

scratch=$(mktemp -d)
export ADMIN_PASSWORD="qa-$(openssl rand -hex 16)"
export JWT_SIGNING_KEY=$(openssl rand -base64 48)
export SEAWEEDFS_ACCESS_KEY="qa-$(openssl rand -hex 12)" SEAWEEDFS_SECRET_KEY=$(openssl rand -hex 24)
export RUSTFS_ACCESS_KEY="qa-$(openssl rand -hex 12)" RUSTFS_SECRET_KEY=$(openssl rand -hex 24)
export QA_PG_PASSWORD=$(openssl rand -hex 24)
export QA_APP_IMAGE=cistanas:ci
if [[ "$mode" == rustfs ]]; then export QA_APP_IMAGE=cistanas:upgrade-base; fi

cat > "$scratch/pg.yml" <<'YAML'
services:
  cistanas:
    image: ${QA_APP_IMAGE:?}
    environment:
      CistaNas__Database__Provider: postgresql
      CistaNas__Database__ConnectionString: 'Host=pg;Database=cistanas;Username=qa;Password=${QA_PG_PASSWORD:?};Timeout=5;Command Timeout=30'
      CistaNas__Volume__ChunkStorage: auto
    depends_on:
      pg:
        condition: service_healthy
  pg:
    image: postgres:17-alpine
    environment:
      POSTGRES_DB: cistanas
      POSTGRES_USER: qa
      POSTGRES_PASSWORD: ${QA_PG_PASSWORD:?}
    healthcheck:
      test: ["CMD", "pg_isready", "-U", "qa", "-d", "cistanas", "-h", "127.0.0.1"]
      interval: 2s
      timeout: 3s
      retries: 25
    volumes:
      - gate-pg:/var/lib/postgresql/data
volumes:
  gate-pg:
YAML
# Reuse the legacy overlay and connection as shipped. Only the harness substitutes
# a published client image for the old one-shot initializer's invalid :2 tag.
if [[ "$mode" == rustfs ]]; then
  cat >> "$scratch/legacy-init.yml" <<'YAML'
services:
  rustfs-init:
    image: amazon/aws-cli:2.44.3
YAML
  args+=(-f "$scratch/legacy-init.yml")
fi
compose=(docker compose -p "$project" -f docker-compose.yml -f "$overlay" -f "$scratch/pg.yml" "${args[@]}")
cleanup() {
  if [[ "$?" != 0 ]]; then "${compose[@]}" logs --tail 100 cistanas "$provider" pg >&2 || true; fi
  "${compose[@]}" down --volumes || true
  rm -rf -- "$scratch"
}
trap cleanup EXIT

pg_query() {
  "${compose[@]}" exec -T pg psql -X -qAt -U qa -d cistanas -v ON_ERROR_STOP=1 -c "$1"
}
app_id() { "${compose[@]}" ps -q cistanas; }
snapshot() {
  "${compose[@]}" run --rm --no-deps "$ready"     "aws --endpoint-url $endpoint s3api list-objects-v2 --bucket cistanas --prefix upgradegate/ --output json" > "$1"
}

"${compose[@]}" up -d --no-build
python3 .github/scripts/s3-upgrade-smoke.py seed
pg_query 'select current_setting('"'"'server_version'"'"'), current_setting('"'"'fsync'"'"'), current_setting('"'"'synchronous_commit'"'"')' | grep -E '^17\..*\|on\|on$'
test "$(pg_query 'select count(*) from "Users"')" = 1
before_app=$(app_id)
before_store=$("${compose[@]}" ps -q "$provider")
before_pg=$("${compose[@]}" ps -q pg)
before_pg_start=$(pg_query 'select pg_postmaster_start_time()')
snapshot "$scratch/before.json"

if [[ "$mode" == seaweedfs ]]; then
  "${compose[@]}" stop cistanas pg
  "${compose[@]}" up -d --no-build --force-recreate "$provider"
  "${compose[@]}" run --rm --no-deps "$ready"
  "${compose[@]}" up -d --wait pg
  test "$(pg_query 'select pg_postmaster_start_time()')" != "$before_pg_start"
  test "$("${compose[@]}" ps -q "$provider")" != "$before_store"
fi

export QA_APP_IMAGE=cistanas:ci
"${compose[@]}" up -d --no-build --no-deps --force-recreate cistanas
test "$before_app" != "$(app_id)"
test "$(pg_query 'select count(*) from "Users"')" = 1
if [[ "$mode" == rustfs ]]; then
  test "$("${compose[@]}" ps -q "$provider")" = "$before_store"
  test "$("${compose[@]}" ps -q pg)" = "$before_pg"
  test "$(pg_query 'select pg_postmaster_start_time()')" = "$before_pg_start"
fi

python3 .github/scripts/s3-upgrade-smoke.py verify
snapshot "$scratch/after.json"
python3 - "$scratch" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
def objects(label):
    docs = json.loads((root / (label + ".json")).read_text())
    return {o["Key"]: (o["Size"], o["ETag"]) for o in docs["Contents"]}
before, after = objects("before"), objects("after")
keys = {k for k in before if k.startswith("upgradegate/chunks/")}
assert len(keys) >= 2, sorted(before)
assert all(after.get(k) == before[k] for k in keys), (before, after)
print(f"S3: {len(keys)} referenced chunk objects retained with the same lengths and ETags")
PY
