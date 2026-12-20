# Notices

This archive contains two separately-licensed programs, built from pinned
public source (exact repositories and commits are in `capability.json`):

- **aether** — Copyright CluvexStudio. Licensed under the **GNU Affero
  General Public License v3.0 only (AGPL-3.0-only)**; full text in
  `LICENSES/aether-LICENSE.txt`. Corresponding source is the pinned
  repository/commit in `capability.json`. If you modify aether and let users
  interact with it over a network, AGPL §13 requires offering them the
  modified source.
- **pt/psiphon-tunnel-core** — the Psiphon tunnel core console client,
  licensed under the **GNU General Public License v3.0 or later** (see the
  `LICENSES/psiphon-tunnel-core-*` files copied from its pinned source).
  Corresponding source is the pinned repository/commit in
  `capability.json`.

Third-party components linked into each binary, with their license texts,
are listed in `LICENSES/THIRD-PARTY-NOTICES.txt` (Rust crates + Rust
standard library) and `LICENSES/psiphon-tunnel-core-THIRD-PARTY-NOTICES.txt`
(Go standard library + Go modules).

Tor is **not** included: aether is built with no Cargo features (its `tor`
feature and the lyrebird pluggable transport are excluded).

No Psiphon identity, server list or server entries are embedded by this
build. See `docs/CONFIG.md` in the engine repository: the client supplies
the exact public bootstrap tuple or a dedicated config at runtime, and the
engine fails closed without one. The public bootstrap is not a dedicated
or authorized BlueGate config.
