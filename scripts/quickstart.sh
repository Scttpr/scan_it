#!/usr/bin/env bash
# Run scanit in containers with one command. Needs only Podman or Docker
# (with the compose plugin).
#
#   scripts/quickstart.sh up [--demo]   build, start, create the admin account
#   scripts/quickstart.sh demo          load the generated demo site
#   scripts/quickstart.sh sample        enrol a collector container, import a recorded nmap scan
#   scripts/quickstart.sh token [site] [zone] [modes]   one-time enrolment token
#   scripts/quickstart.sh status | logs
#   scripts/quickstart.sh down          stop; data is kept
#   scripts/quickstart.sh destroy       stop and DELETE the database, the CA and the secrets
#
# Environment: SCANIT_ENGINE (podman or docker), SCANIT_USER_PORT (8080),
# SCANIT_COLLECTOR_PORT (8443), SCANIT_COLLECTOR_ADDR, SCANIT_TLS_HOSTS,
# COMPOSE_PROJECT_NAME (scanit; another name runs a separate stack with its
# own volumes).
#
# This is a trial setup: the admin password is generated and kept in
# deploy/secrets/admin_password. For a real deployment read docs/deployment.md.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
secrets="$root/deploy/secrets"
admin_user="admin"
server_bin="/usr/local/bin/scanit-server"
collector_image="localhost/scanit-collector:dev"
collector_volume="${COMPOSE_PROJECT_NAME:-scanit}-quickstart-collector"

die() { echo "quickstart: $*" >&2; exit 1; }

# N random bytes as hexadecimal, without depending on openssl.
random_hex() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; echo; }

engine="${SCANIT_ENGINE:-}"
if [ -z "$engine" ]; then
  if command -v podman >/dev/null 2>&1; then
    engine=podman
  elif command -v docker >/dev/null 2>&1; then
    engine=docker
  else
    die "neither podman nor docker was found"
  fi
fi

version="$(git -C "$root" describe --tags --always --dirty 2>/dev/null || echo dev)"
user_port="${SCANIT_USER_PORT:-8080}"
collector_port="${SCANIT_COLLECTOR_PORT:-8443}"

compose() { "$engine" compose -f "$root/deploy/compose.yaml" "$@"; }
server() { compose exec -T "${exec_env[@]}" server "$server_bin" "$@"; }
exec_env=()

make_secrets() {
  if [ ! -s "$secrets/db_password" ] || [ ! -s "$secrets/database_url" ]; then
    (
      umask 077
      random_hex 32 >"$secrets/db_password"
      printf 'postgres://scanit:%s@db:5432/scanit?sslmode=disable\n' \
        "$(cat "$secrets/db_password")" >"$secrets/database_url"
    )
    # See deploy/secrets/README.md: the directory is private, the files are
    # readable by the non-root users inside the containers.
    chmod 0700 "$secrets"
    chmod 0644 "$secrets/db_password" "$secrets/database_url"
    echo "quickstart: created the database secrets in deploy/secrets/"
  fi
}

wait_healthy() {
  printf 'quickstart: waiting for the server'
  for _ in $(seq 1 60); do
    if server healthcheck >/dev/null 2>&1; then
      echo " ready"
      return 0
    fi
    printf '.'
    sleep 2
  done
  echo
  compose logs --tail 30 server >&2 || true
  die "the server did not become healthy; see the log above"
}

ensure_admin() {
  [ -s "$secrets/admin_password" ] && return 0
  local pw
  pw="$(random_hex 12)"
  exec_env=(-e SCANIT_PASSWORD)
  if ! SCANIT_PASSWORD="$pw" server admin create-user --username "$admin_user" --role admin >/dev/null 2>&1; then
    # The account is left from an earlier run whose password file is gone.
    SCANIT_PASSWORD="$pw" server admin set-password --username "$admin_user" >/dev/null ||
      { exec_env=(); die "could not create or reset the '$admin_user' account"; }
  fi
  exec_env=()
  (umask 077 && printf '%s\n' "$pw" >"$secrets/admin_password")
}

fingerprint() {
  compose logs server 2>/dev/null | grep -o '"ca_fingerprint_sha256":"[^"]*"' | tail -n 1 | cut -d'"' -f4
}

summary() {
  cat <<EOF

scanit is running.

  Web app        https://localhost:$user_port
  Sign in        $admin_user / $(cat "$secrets/admin_password")
                 (kept in deploy/secrets/admin_password)
  Collector API  https://localhost:$collector_port (mTLS)
  CA fingerprint $(fingerprint)

The browser will warn about the certificate: it is issued by scanit's own
internal CA. Accept it for a trial, or import the CA:
  $engine compose -f deploy/compose.yaml cp server:/var/lib/scanit/ca.crt ./scanit-ca.crt

Next:
  scripts/quickstart.sh demo      load a generated demo site
  scripts/quickstart.sh sample    push a recorded nmap scan through a real collector
  scripts/quickstart.sh down      stop (data is kept)
EOF
}

cmd_up() {
  local demo=0
  for arg in "$@"; do
    case "$arg" in
      --demo) demo=1 ;;
      *) die "unknown option for up: $arg" ;;
    esac
  done
  make_secrets
  VERSION="$version" compose up -d --build
  wait_healthy
  ensure_admin
  [ "$demo" = 1 ] && cmd_demo
  summary
}

cmd_demo() {
  server seed-demo --reset
}

cmd_token() {
  server admin create-token --site "${1:-Lab}" --zone "${2:-office}" --create \
    --modes "${3:-scan,netgear,import}"
}

# A real collector in a container: enrols against the running server with a
# one-time token and the pinned CA fingerprint, then imports a recorded nmap
# scan. Nothing is sent to any network: "import" only reads the file.
cmd_sample() {
  local fp token enrolment sample="$root/internal/collector/nmap/testdata/lan_os_detection.xml"
  server healthcheck >/dev/null 2>&1 || die "the server is not running; run: scripts/quickstart.sh up"
  fp="$(fingerprint)"
  [ -n "$fp" ] || die "could not read the CA fingerprint from the server log"
  "$engine" build -q -f "$root/deploy/container/Containerfile.collector" \
    --build-arg VERSION="$version" -t "$collector_image" "$root" >/dev/null
  run_collector() {
    "$engine" run --rm --network host --read-only --cap-drop ALL \
      --security-opt no-new-privileges -v "$collector_volume:/var/lib/scanit" "$@"
  }
  # "status" prints the enrolment when the state volume already holds one.
  enrolment="$(run_collector "$collector_image" status 2>/dev/null || true)"
  if ! grep -q "^collector:" <<<"$enrolment"; then
    token="$(cmd_token "Quickstart Lab" office import 2>/dev/null)"
    SCANIT_TOKEN="$token" run_collector -e SCANIT_TOKEN "$collector_image" enroll \
      --server "https://localhost:$collector_port" --ca-fingerprint "$fp" --modes import
  fi
  run_collector -v "$sample:/sample.xml:ro" "$collector_image" import --nmap-xml /sample.xml
  echo "quickstart: imported; open https://localhost:$user_port and pick the site \"Quickstart Lab\""
}

cmd_destroy() {
  if [ "${1:-}" != "--yes" ]; then
    printf 'This deletes the scanit database, the internal CA and the generated secrets. Type "yes" to continue: '
    read -r answer
    [ "$answer" = "yes" ] || die "nothing was deleted"
  fi
  compose down --volumes --remove-orphans
  "$engine" volume rm -f "$collector_volume" >/dev/null 2>&1 || true
  rm -f "$secrets/db_password" "$secrets/database_url" "$secrets/admin_password"
  echo "quickstart: removed"
}

case "${1:-}" in
  up) shift; cmd_up "$@" ;;
  demo) cmd_demo ;;
  sample) cmd_sample ;;
  token) shift; cmd_token "$@" ;;
  status) compose ps; [ -s "$secrets/admin_password" ] && summary ;;
  logs) shift; compose logs "${@:---tail=100}" ;;
  down) compose down ;;
  destroy) shift; cmd_destroy "$@" ;;
  *) sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
