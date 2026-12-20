#!/usr/bin/env bash
# Fetch the pinned Aether and Psiphon helper sources into .work/src and
# verify them. Fails closed on any pin mismatch. No credentials are used:
# both repositories are public and the build embeds no Psiphon config.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck disable=SC1091
set -a; . ./pins.env; set +a
DEST="${1:-.work/src}"
mkdir -p "$DEST"

fetch_pinned() { # repo commit dir
  local repo="$1" commit="$2" dir="$3"
  if [ -d "$dir/.git" ]; then
    local head; head="$(git -C "$dir" rev-parse HEAD)"
    if [ "$head" = "$commit" ] && [ -z "$(git -C "$dir" status --porcelain)" ]; then
      echo "fetch: $dir already at $commit"; return 0
    fi
    echo "fetch: $dir is dirty or at $head, expected clean $commit" >&2; exit 1
  fi
  rm -rf "$dir"; git init --quiet "$dir"
  git -C "$dir" config core.longpaths true
  git -C "$dir" fetch --quiet --depth 1 "$repo" "$commit"
  git -C "$dir" checkout --quiet FETCH_HEAD
  local head; head="$(git -C "$dir" rev-parse HEAD)"
  [ "$head" = "$commit" ] || { echo "fetch: $dir HEAD $head != pin $commit" >&2; exit 1; }
  echo "fetch: $dir @ $commit"
}

fetch_pinned "$AETHER_REPO" "$AETHER_COMMIT" "$DEST/aether"
fetch_pinned "$PSIPHON_REPO" "$PSIPHON_COMMIT" "$DEST/psiphon-tunnel-core"

# The helper pin must be the one the pinned Aether expects, not our guess:
# Aether's own psiphon-build.sh hard-codes repo + commit.
grep -Fq "repo=\"$PSIPHON_REPO\"" "$DEST/aether/psiphon-build.sh" || {
  echo "fetch: Aether psiphon-build.sh repo disagrees with pins.env" >&2; exit 1; }
grep -Fq "commit=\"$PSIPHON_COMMIT\"" "$DEST/aether/psiphon-build.sh" || {
  echo "fetch: Aether psiphon-build.sh commit disagrees with pins.env" >&2; exit 1; }
grep -Fq "version = \"$AETHER_VERSION\"" "$DEST/aether/aether/Cargo.toml" || {
  echo "fetch: Aether Cargo.toml version != $AETHER_VERSION" >&2; exit 1; }
# Tor must stay an opt-in, non-default feature in the pinned source.
grep -Fq 'default = []' "$DEST/aether/aether/Cargo.toml" || {
  echo "fetch: Aether default features changed; re-audit Tor exclusion" >&2; exit 1; }
echo "fetch: pins verified (aether $AETHER_VERSION, helper matches Aether's own script)"
