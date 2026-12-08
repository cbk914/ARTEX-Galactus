#!/usr/bin/env bash
# Checks that each Dockerfile which copies the source selectively copies every
# package of this module that its "go build" targets import. A missing COPY
# only shows up when the image is built, which CI does not do on every change;
# the runner image broke that way when sandbox/ started importing netroute/.
#
# Needs Go. Exit status: 0 when every Dockerfile is complete, 1 otherwise.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

module=$(go list -m)
status=0
for f in Dockerfile*; do
  # A Dockerfile that copies the whole tree needs no check.
  grep -qE '^COPY \. ' "$f" && continue
  # Packages built: every ./path argument of a go build line (continuations joined).
  targets=$(tr -d '\r' < "$f" | awk '{ if (sub(/\\$/, "")) { buf = buf $0; next } print buf $0; buf = "" }' |
    grep -E 'go build' | grep -oE ' \./[A-Za-z0-9_./-]+' | sed 's/^ //' | sort -u || true)
  [ -n "$targets" ] || continue
  # Directories copied into the build context: "COPY <dir>/ ..." sources.
  copied=$(tr -d '\r' < "$f" | grep -E '^COPY [^-]' | awk '{for (i = 2; i < NF; i++) print $i}' | grep '/$' | sed 's#/$##' || true)
  for t in $targets; do
    while IFS= read -r pkg; do
      dir=${pkg#"$module"}
      dir=${dir#/}
      [ -n "$dir" ] || continue
      ok=false
      for c in $copied; do
        case "$dir/" in "$c"/*) ok=true; break ;; esac
      done
      if ! $ok; then
        echo "$f: $t imports $dir/, which the Dockerfile does not COPY"
        status=1
      fi
    done < <(go list -deps -f '{{if not .Standard}}{{.ImportPath}}{{end}}' "$t" | grep -E "^${module}(/|\$)")
  done
done
[ "$status" -eq 0 ] && echo "Every selective Dockerfile copies the packages it builds."
exit "$status"
