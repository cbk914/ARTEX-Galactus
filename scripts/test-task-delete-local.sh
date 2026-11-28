#!/bin/sh
# Run the task-file rollback regression against disposable socket-only PostgreSQL.
set -eu
source_dir=$(realpath "${1:?pass the source directory}")
base=$(mktemp -d /tmp/artex-delete-check.XXXXXX)
case "$base" in /tmp/artex-delete-check.*) ;; *) exit 90 ;; esac
chown postgres:postgres "$base"
cd "$base"
cleanup() {
    runuser -u postgres -- /usr/lib/postgresql/15/bin/pg_ctl -D "$base/data" -m immediate stop >/dev/null 2>&1 || true
    case "$base" in /tmp/artex-delete-check.*) rm -rf -- "$base" ;; esac
}
trap cleanup EXIT HUP INT TERM
runuser -u postgres -- /usr/lib/postgresql/15/bin/initdb -A trust -D "$base/data" --no-instructions >/dev/null
runuser -u postgres -- /usr/lib/postgresql/15/bin/pg_ctl -D "$base/data" \
    -o "-c listen_addresses= -c unix_socket_directories=$base -p 55493" -w start >/dev/null
cd "$source_dir"
ARTEX_PG_DSN="postgres://postgres@localhost/artex_delete_check?host=$base&port=55493&sslmode=disable" \
    GOPROXY=off GOSUMDB=off go test -race -v ./server \
    -run '^TestManagerDeleteTaskRestoresFilesAndTrafficWhenPostgresDeleteFails$' \
    -count=1 -timeout=180s
