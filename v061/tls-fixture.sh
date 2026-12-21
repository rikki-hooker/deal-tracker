#!/usr/bin/env bash
# Only the ephemeral GitHub Actions service container. No external network or host DB.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${TEST_DATABASE_URL:-}" == postgresql://postgres:fictional-test-only@localhost:5432/tracker_test ]]
[[ "${TEST_POSTGRES_CONTAINER:-}" =~ ^[a-f0-9]{12,64}$ ]]
d="$(mktemp -d)"; trap 'rm -rf "$d"' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=db.fixture.example -addext 'subjectAltName=DNS:db.fixture.example,DNS:localhost,IP:127.0.0.1' -keyout "$d/key.pem" -out "$d/cert.pem" 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=wrong.fixture.example -keyout "$d/wrong-key.pem" -out "$d/wrong.pem" 2>/dev/null
printf '127.0.0.1 db.fixture.example wrong.fixture.example\n' | sudo tee -a /etc/hosts >/dev/null
docker cp "$d/key.pem" "$TEST_POSTGRES_CONTAINER:/tmp/v052-key.pem"
docker cp "$d/cert.pem" "$TEST_POSTGRES_CONTAINER:/tmp/v052-cert.pem"
docker exec -u root "$TEST_POSTGRES_CONTAINER" sh -c 'chown postgres:postgres /tmp/v052-key.pem /tmp/v052-cert.pem && chmod 600 /tmp/v052-key.pem'
for statement in "ALTER SYSTEM SET ssl_cert_file='/tmp/v052-cert.pem'" "ALTER SYSTEM SET ssl_key_file='/tmp/v052-key.pem'" "ALTER SYSTEM SET ssl=on" "SELECT pg_reload_conf()"; do
 docker exec "$TEST_POSTGRES_CONTAINER" psql -U postgres -v ON_ERROR_STOP=1 -c "$statement" >/dev/null
done
for attempt in {1..15}; do
 if [[ "$(docker exec "$TEST_POSTGRES_CONTAINER" psql -U postgres -Atc 'SHOW ssl')" == on ]]; then break; fi
 sleep 1
done
[[ "$(docker exec "$TEST_POSTGRES_CONTAINER" psql -U postgres -Atc 'SHOW ssl')" == on ]]
docker exec "$TEST_POSTGRES_CONTAINER" createdb -U postgres -T tracker_test tracker_staging
TEST_TLS_CERT="$d/cert.pem" TEST_WRONG_CERT="$d/wrong.pem" node v061/tls-test.js
