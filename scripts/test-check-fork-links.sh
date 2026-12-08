#!/usr/bin/env bash
# Tests scripts/check-fork-links.sh in a throwaway repository.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
git init -q .
mkdir -p scripts docs
cp "$here/check-fork-links.sh" scripts/

fail() { echo "FAIL: $*" >&2; exit 1; }

cat > docs/a.md <<'MD'
git clone https://github.com/BaaRai/ARTEX.git
curl -fsSLO https://raw.githubusercontent.com/BaaRai/ARTEX/main/.env.example
image: ghcr.io/baarai/artex:latest
image: ghcr.io/baarai/artex-runner:v1
gh attestation verify x.zip --repo BaaRai/ARTEX
See [PR #764](https://github.com/BaaRai/ARTEX/pull/764) and [#5](https://github.com/BaaRai/ARTEX/issues/5).
Fork of [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) <!-- fork-links: upstream -->
Uses github.com/BaaRai/Norma and https://github.com/BaaRai/ARTEX-Pro.
MD
printf 'Read https://github.com/BaaRai/ARTEX for help.\n' > docs/b.md
printf 'Upstream: https://github.com/BaaRai/ARTEX\n' > CHANGELOG.md
git add -A

out=$(bash scripts/check-fork-links.sh 2>&1) && fail "check passed with upstream links: $out"
for want in "docs/a.md:1:" "docs/a.md:2:" "docs/a.md:3:" "docs/a.md:4:" "docs/a.md:5:" "docs/b.md:1:"; do
  grep -qF "$want" <<<"$out" || fail "missing $want in: $out"
done
for skip in "docs/a.md:6:" "docs/a.md:7:" "docs/a.md:8:" "CHANGELOG.md"; do
  grep -qF "$skip" <<<"$out" && fail "unexpected $skip in: $out"
done

out=$(bash scripts/check-fork-links.sh --fix 2>&1) && fail "--fix left docs/b.md but passed: $out"
grep -qF "docs/b.md:1:" <<<"$out" || fail "--fix should leave the bare repository link: $out"
grep -qF "docs/a.md" <<<"$out" && fail "--fix left links in docs/a.md: $out"
expected='git clone https://github.com/cbk914/ARTEX-Galactus.git
curl -fsSLO https://raw.githubusercontent.com/cbk914/ARTEX-Galactus/main/.env.example
image: ghcr.io/cbk914/artex-galactus:latest
image: ghcr.io/cbk914/artex-galactus-runner:v1
gh attestation verify x.zip --repo cbk914/ARTEX-Galactus
See [PR #764](https://github.com/BaaRai/ARTEX/pull/764) and [#5](https://github.com/BaaRai/ARTEX/issues/5).
Fork of [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) <!-- fork-links: upstream -->
Uses github.com/BaaRai/Norma and https://github.com/BaaRai/ARTEX-Pro.'
[ "$(cat docs/a.md)" = "$expected" ] || fail "unexpected rewrite: $(cat docs/a.md)"
grep -qF "https://github.com/BaaRai/ARTEX" CHANGELOG.md || fail "allowed file was rewritten"

printf 'Read https://github.com/cbk914/ARTEX-Galactus for help.\n' > docs/b.md
bash scripts/check-fork-links.sh >/dev/null || fail "check failed on a clean tree"
echo "check-fork-links: ok"
