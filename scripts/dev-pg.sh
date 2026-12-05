#!/usr/bin/env bash
# Start (or stop) a throwaway PostgreSQL for development and tests.
# No password, loopback TCP only. Never use for real data.
#
#   scripts/dev-pg.sh start [port] [datadir]   -> prints the DATABASE_URL
#   scripts/dev-pg.sh stop  [datadir]
#
# Run several instances side by side by giving each its own port and datadir.
set -euo pipefail

cmd="${1:-start}"
case "$cmd" in
  start)
    port="${2:-54329}"
    dir="${3:-${TMPDIR:-/tmp}/scanit-pg-$port}"
    if [ ! -f "$dir/PG_VERSION" ]; then
      mkdir -p "$dir"
      initdb -D "$dir" -U scanit --auth=trust -E UTF8 >/dev/null
    fi
    if ! pg_ctl -D "$dir" status >/dev/null 2>&1; then
      pg_ctl -D "$dir" -w -l "$dir/log" \
        -o "-p $port -c listen_addresses=127.0.0.1 -c unix_socket_directories=''" start >/dev/null
    fi
    createdb -h 127.0.0.1 -p "$port" -U scanit scanit 2>/dev/null || true
    echo "postgres://scanit@127.0.0.1:$port/scanit?sslmode=disable"
    ;;
  stop)
    dir="${2:-${TMPDIR:-/tmp}/scanit-pg-54329}"
    pg_ctl -D "$dir" -m fast stop >/dev/null 2>&1 || true
    ;;
  *)
    echo "usage: $0 start [port] [datadir] | stop [datadir]" >&2
    exit 2
    ;;
esac
