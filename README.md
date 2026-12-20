# BlueGate-WARP engine

Reproducible builds of the BlueGate VPN engine: **Aether** (WARP + Psiphon
modes, **no Tor**) plus the **psiphon-tunnel-core** helper it spawns.

## Pinned inputs (`pins.env` is the single source of truth)

| Component | Source | Pin |
|---|---|---|
| Aether | `github.com/CluvexStudio/Aether` | `88393a60b4976f334446ce59f125fa7426fa4ec7` (v2.5.0, AGPL-3.0-only) |
| Psiphon helper | `github.com/CluvexStudio/psiphon-tunnel-core` | `83aa73b9b982e7421e00117f5b0c5aceb5dda452` (GPL-3.0-or-later) |

The helper pin is not a guess: it is the repository/commit hard-coded in
pinned Aether's own `psiphon-build.sh`, and `scripts/fetch-sources.sh`
fails if the two ever disagree. Tor is excluded by building with
`--no-default-features` (Aether's default feature set is empty; `tor` is
opt-in), never building lyrebird, and asserting no `arti-*`/`tor-*` crates
in the resolved dependency graph.

## Archives (exactly 8)

| Archive | Runner | Notes |
|---|---|---|
| `aether-android-arm64-v8a.tar.gz` | ubuntu-22.04 + NDK r27c | API 24 |
| `aether-android-armeabi-v7a.tar.gz` | ubuntu-22.04 + NDK r27c | API 24, GOARM=7 |
| `aether-android-x86_64.tar.gz` | ubuntu-22.04 + NDK r27c | API 24 |
| `aether-linux-x86_64.tar.gz` | ubuntu-22.04 | glibc ≤ 2.35, checked |
| `aether-linux-arm64.tar.gz` | ubuntu-22.04-arm | glibc ≤ 2.35, checked |
| `aether-macos-arm64.tar.gz` | macos-15 | deployment target 11.0 |
| `aether-macos-x86_64.tar.gz` | macos-15 (cross) | deployment target 11.0 |
| `aether-windows-x86_64.zip` | windows-2025 | MSVC + NASM |

**Android API 24, not upstream's 29.** The client's `minSdk` is
`maxOf(24, flutter.minSdkVersion)`; upstream Aether release CI builds at
API 29, which would silently drop API 24–28 phones. Both binaries are built
with the API-24 NDK clang / `cargo ndk --platform 24`, and the build fails
if either ELF is non-PIE, declares a higher API level, or needs
`libc++_shared.so`. API 24 is the lowest level the client supports, so
nothing is dropped; whether Aether+BoringSSL+Go all compile cleanly at 24
is proven by the first CI run, not assumed.

Every archive contains exactly:

```
aether[.exe]
pt/psiphon-tunnel-core[.exe]
LICENSES/*            (AGPL text, helper GPL files, third-party notices, NOTICE)
capability.json       (schema v1: sources+commits, target, features,
                       config schema editable/locked fields, per-file SHA-256)
```

A release directory additionally has `SHA256SUMS` and `provenance.json`
(SPDX-flavoured SBOM/provenance manifest). `scripts/release.py manifest`
refuses anything but exactly the 8 archives; `verify` re-checks contents,
capability schema, in-archive hashes, checksums and provenance.

## Build

```bash
bash scripts/fetch-sources.sh            # pinned sources -> .work/src
bash scripts/build-target.sh linux-x86_64 dist
python3 scripts/release.py manifest dist # after all 8 targets
python3 scripts/release.py verify dist
python3 -m pytest tests/ -q              # packaging tests (dummy binaries)
```

CI (`.github/workflows/build.yml`) builds the 8-target matrix on the
runners above, then a final job assembles and verifies the complete set —
it fails if any leg is missing. Workflow dispatch / `engine-v*` tags only;
no public release is published by the workflow.

## Psiphon config

No identity or server list is embedded — see
[`docs/CONFIG.md`](docs/CONFIG.md). At runtime the client supplies either
the exact public bootstrap tuple from pinned Aether v2.5.0 (not a dedicated
BlueGate config) or a dedicated config via `AETHER_PSIPHON_CONFIG`.
Mixed/placeholder values and unknown config fields fail closed; there is
no baked fallback.

## Reproducibility

Pinned source commits, `--locked` Cargo builds, fixed
`SOURCE_DATE_EPOCH`, deterministic archives (sorted entries, uid/gid 0,
zeroed gzip/zip timestamps, fixed modes). Toolchain versions are pinned
where upstream pins them (Go 1.26, NDK r27c, cargo-ndk); Rust stable is
recorded in CI logs — pinning an exact Rust version is a deliberate future
bump in `pins.env` + workflow together, since Aether tracks latest stable.
