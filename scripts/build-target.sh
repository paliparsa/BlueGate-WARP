#!/usr/bin/env bash
# Build one target end-to-end: pinned sources -> aether (no Tor) +
# psiphon-tunnel-core helper -> staging -> deterministic archive.
# Usage: scripts/build-target.sh <target-id> [outdir]   (see scripts/targets.json)
# Requires: git, python3, cargo/rustup, go, cmake, C/C++ compiler;
# Android also: NDK (ANDROID_NDK_HOME) + cargo-ndk; Windows: NASM + MSVC.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck disable=SC1091
set -a; . ./pins.env; set +a
export SOURCE_DATE_EPOCH ZERO_AR_DATE=1
TARGET_ID="${1:?usage: build-target.sh <target-id> [outdir]}"
OUT="${2:-dist}"
eval "$(python3 - "$TARGET_ID" <<'PY'
import json, shlex, sys
ts = {t["id"]: t for t in json.load(open("scripts/targets.json"))["targets"]}
t = ts.get(sys.argv[1]) or sys.exit(f"unknown target {sys.argv[1]}; known: {sorted(ts)}")
for k, v in t.items():
    print(f"T_{k.upper()}={shlex.quote(str(v))}")
PY
)"
echo "build: $TARGET_ID ($T_RUST_TARGET) -> $T_ARCHIVE"
bash scripts/fetch-sources.sh .work/src
SRC=.work/src/aether
# Remove upstream Psiphon identity defaults; authorized config required at runtime.
python3 scripts/patch-aether.py "$SRC"
STAGE=".work/stage/$TARGET_ID"
rm -rf "$STAGE"; mkdir -p "$STAGE/pt" "$STAGE/LICENSES" "$OUT"

# --- Psiphon helper, via Aether's own pinned script (fetches the exact
# helper commit, writes its license files + Go third-party notices). ---
if [ "$T_OS" = android ]; then
  : "${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to the NDK $ANDROID_NDK_VERSION install}"
  NDK_BIN="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin"
  [ -x "$NDK_BIN/$T_NDK_CLANG" ] || { echo "build: $NDK_BIN/$T_NDK_CLANG missing (API $ANDROID_API clang)" >&2; exit 1; }
  CGO_LDFLAGS="-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384" \
  CC="$NDK_BIN/$T_NDK_CLANG" bash "$SRC/psiphon-build.sh" \
    "$T_GOOS" "$T_GOARCH" "$PWD/$STAGE/pt" "$T_GOARM" "$PWD/$STAGE/LICENSES"
else
  bash "$SRC/psiphon-build.sh" "$T_GOOS" "$T_GOARCH" "$PWD/$STAGE/pt" "$T_GOARM" "$PWD/$STAGE/LICENSES"
fi
[ -s "$STAGE/pt/psiphon-tunnel-core$T_EXE" ] || { echo "build: helper missing after psiphon-build" >&2; exit 1; }

# --- Aether, Tor explicitly off (default features are empty; never add
# --features tor, never build pt-build.sh/lyrebird). ---
export MACOSX_DEPLOYMENT_TARGET
(
  cd "$SRC/aether"
  if [ "$T_OS" = android ]; then
    under="$(echo "$T_RUST_TARGET" | tr '-' '_')"
    export "BORING_BSSL_RUST_CPPLIB_${under}=static:-bundle=c++"
    export RUSTFLAGS="${RUSTFLAGS:-} -C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-z,common-page-size=16384"
    ANDROID_NDK_ROOT="$ANDROID_NDK_HOME" cargo ndk -t "$T_ABI" --platform "$ANDROID_API" \
      build --release --locked --no-default-features --bin aether
  else
    cargo build --release --locked --no-default-features --bin aether --target "$T_RUST_TARGET"
  fi
  # Prove Tor crates are not in the resolved normal-dependency graph.
  if cargo tree --locked --no-default-features --target "$T_RUST_TARGET" \
       --edges normal,no-proc-macro --prefix none 2>/dev/null \
       | grep -E '^(arti-|tor-)' ; then
    echo "build: Tor crates present in dependency graph" >&2; exit 1
  fi
)
BIN="$SRC/aether/target/$T_RUST_TARGET/release/aether$T_EXE"
[ -s "$BIN" ] || { echo "build: aether binary missing: $BIN" >&2; exit 1; }
cp "$BIN" "$STAGE/aether$T_EXE"

# --- Platform floor checks: fail rather than silently raise the minimum. ---
if [ "$T_OS" = android ]; then
  python3 - "$STAGE/aether" "$STAGE/pt/psiphon-tunnel-core" "$ANDROID_API" <<'PY'
import re, subprocess, sys
api_max = int(sys.argv[3])
for path in sys.argv[1:3]:
    hdr = subprocess.check_output(["readelf", "-h", path], text=True)
    if "Type:" not in hdr or "DYN" not in hdr.split("Type:")[1].splitlines()[0]:
        sys.exit(f"build: {path} is not PIE (ET_DYN)")
    notes = subprocess.check_output(["readelf", "-n", path], text=True, errors="replace")
    m = re.search(r"android\.ident.*?api level:\s*(\d+)", notes, re.S | re.I) or \
        re.search(r"\.note\.android\.ident.*?(\d+)", notes, re.S)
    if not m:
        sys.exit(f"build: {path} has no parsable Android API note; refusing to guess")
    if int(m.group(1)) > api_max:
        sys.exit(f"build: {path} needs Android API {m.group(1)} > {api_max}")
    dyn = subprocess.check_output(["readelf", "-d", path], text=True, errors="replace")
    if "libc++_shared.so" in dyn:
        sys.exit(f"build: {path} needs libc++_shared.so (static libc++ failed)")
    if "arm64" in path or True:
        prog = subprocess.check_output(["readelf", "-lW", path], text=True, errors="replace")
        aligns = [int(x, 16) for x in __import__("re").findall(r"LOAD\s+.*?(0x[0-9a-fA-F]+)\s*$", prog, __import__("re").M)]
        # 32-bit ARM cannot use 16K pages; gate only 64-bit ELFs.
        if "ELF64" in hdr and aligns and max(aligns) < 0x4000:
            sys.exit(f"build: {path} LOAD alignment {max(aligns):#x} < 0x4000 (16K pages)")
    print(f"build: android floor OK: {path}")
PY
fi
if [ "$T_OS" = linux ]; then
  max_glibc="$(objdump -T "$STAGE/aether" 2>/dev/null | grep -oE 'GLIBC_[0-9]+\.[0-9]+' | sort -V | tail -1 || true)"
  echo "build: max GLIBC symbol: ${max_glibc:-none} (cap GLIBC_$LINUX_GLIBC_MAX)"
  if [ -n "$max_glibc" ] && [ "$(printf '%s\n%s\n' "GLIBC_$LINUX_GLIBC_MAX" "$max_glibc" | sort -V | tail -1)" != "GLIBC_$LINUX_GLIBC_MAX" ]; then
    echo "build: glibc floor raised above $LINUX_GLIBC_MAX" >&2; exit 1
  fi
fi

# --- Licenses: Aether AGPL-3.0, Rust crates, helper GPL + Go notices. ---
cp "$SRC/LICENSE" "$STAGE/LICENSES/aether-LICENSE.txt"
cp NOTICE.md "$STAGE/LICENSES/BLUEGATE-NOTICE.txt"
PY=python3; command -v python3 >/dev/null || PY=python
"$PY" "$SRC/third-party-notices.py" --target "$T_RUST_TARGET" \
  --manifest-path "$SRC/aether/Cargo.toml" \
  --output "$STAGE/LICENSES/THIRD-PARTY-NOTICES.txt"

python3 scripts/package.py --target "$TARGET_ID" --staging "$STAGE" --out "$OUT"
echo "build: done $OUT/$T_ARCHIVE"
