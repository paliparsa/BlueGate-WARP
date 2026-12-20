#!/usr/bin/env python3
"""Package one staged target into its deterministic release archive.

Staging layout (produced by build-target.sh, or by tests with dummies):
  aether[.exe]  pt/psiphon-tunnel-core[.exe]  LICENSES/*
This script adds capability.json, refuses Tor/lyrebird/config material,
and writes a byte-deterministic .tar.gz (or .zip for Windows).
"""
import argparse, gzip, hashlib, io, json, os, sys, tarfile, zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

def pins():
    d = {}
    for line in (ROOT / "pins.env").read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1); d[k] = v
    return d

def targets():
    return {t["id"]: t for t in json.loads((ROOT / "scripts/targets.json").read_text())["targets"]}

def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""): h.update(chunk)
    return h.hexdigest()

FORBIDDEN_NAMES = {"lyrebird", "lyrebird.exe", "tor", "tor.exe"}
FORBIDDEN_SUBSTR = ("psiphon-config", "authorized-config", "server-entries", "server_entries")

def capability(t, p, files):
    # Exact contract the client verifies (extract-warp-engine.py /
    # core/internal/warp/aether_config.go). Provenance (source commits,
    # toolchains, archive hashes) lives in the release provenance.json.
    return {
        "schemaVersion": 1,
        "engineRelease": p.get("ENGINE_RELEASE", "bluegate-v2.5.0-3"),
        "helper": {"name": "psiphon-tunnel-core", "required": True,
                   "relativePath": "pt/psiphon-tunnel-core" + t["exe"]},
        "psiphon": {"bakedIdentity": False, "bakedServerList": False,
                    "runtimeConfigRequired": True, "publicBootstrap": True,
                    "dedicatedConfigSupported": True},
        "runtime": {"staticCpp": True, "requiresLibcxxShared": False},
        "configFields": ["schemaVersion", "protocol", "transport", "placement",
                         "region", "mode", "scan", "obfuscation", "ipVersion",
                         "exitLoc", "advanced"],
        "protocols": [
            {"name": "masque", "transports": ["auto", "h2", "h3"],
             "placements": ["none", "psiphon-only", "warp-first", "psiphon-first"],
             "scanModes": ["turbo", "balanced", "thorough", "verified", "ironclad"],
             "ipVersions": ["v4", "v6", "both"], "supportsExitLoc": True,
             "supportsObfuscation": True, "supportsNoize": True},
            {"name": "wg", "transports": ["auto", "udp"],
             "placements": ["none", "psiphon-only", "warp-first"],
             "scanModes": ["turbo", "balanced", "thorough", "verified", "ironclad"],
             "ipVersions": ["v4", "v6", "both"], "supportsExitLoc": True,
             "supportsObfuscation": True, "supportsNoize": True},
            {"name": "gool", "transports": ["auto", "h2", "h3"],
             "placements": ["none", "psiphon-only", "warp-first", "psiphon-first"],
             "scanModes": ["turbo", "balanced", "thorough", "verified", "ironclad"],
             "ipVersions": ["v4", "v6", "both"], "supportsExitLoc": True,
             "supportsObfuscation": True, "supportsNoize": True},
            {"name": "mim", "transports": ["auto", "h2", "h3"],
             "placements": ["none", "psiphon-only", "warp-first", "psiphon-first"],
             "scanModes": ["turbo", "balanced", "thorough", "verified", "ironclad"],
             "ipVersions": ["v4", "v6", "both"], "supportsExitLoc": True,
             "supportsObfuscation": True, "supportsNoize": True},
            {"name": "gool-classic", "transports": ["auto", "udp"],
             "placements": ["none", "psiphon-only", "warp-first"],
             "scanModes": ["turbo", "balanced", "thorough", "verified", "ironclad"],
             "ipVersions": ["v4", "v6", "both"], "supportsExitLoc": True,
             "supportsObfuscation": True, "supportsNoize": True},
        ],
    }

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--staging", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    p, t = pins(), targets().get(a.target)
    if t is None: sys.exit(f"package: unknown target {a.target}")
    st = Path(a.staging)
    exe = t["exe"]
    required = [f"aether{exe}", f"pt/psiphon-tunnel-core{exe}"]
    for rel in required:
        f = st / rel
        if not f.is_file() or f.stat().st_size == 0:
            sys.exit(f"package: missing/empty {rel} in staging")
    lic = sorted(x for x in (st / "LICENSES").glob("*") if x.is_file()) if (st / "LICENSES").is_dir() else []
    names = [x.name for x in lic]
    for need in ("aether-LICENSE.txt", "THIRD-PARTY-NOTICES.txt", "BLUEGATE-NOTICE.txt"):
        if need not in names: sys.exit(f"package: LICENSES/{need} missing")
    if not any(n.startswith("psiphon-tunnel-core-") for n in names):
        sys.exit("package: LICENSES/psiphon-tunnel-core-* missing")
    # Walk staging: reject Tor, config/credential material, symlinks, extras.
    entries = {}
    for f in sorted(st.rglob("*")):
        if f.is_symlink(): sys.exit(f"package: symlink in staging: {f}")
        if not f.is_file(): continue
        rel = f.relative_to(st).as_posix()
        low = rel.lower()
        if f.name.lower() in FORBIDDEN_NAMES or any(s in low for s in FORBIDDEN_SUBSTR):
            sys.exit(f"package: forbidden file in staging: {rel}")
        if not (rel in required or rel.startswith("LICENSES/")):
            sys.exit(f"package: unexpected file in staging: {rel}")
        entries[rel] = f
    files = {rel: {"sha256": sha256(f), "size": f.stat().st_size} for rel, f in entries.items()}
    cap = json.dumps(capability(t, p, files), indent=2, sort_keys=True).encode() + b"\n"
    epoch = int(p["SOURCE_DATE_EPOCH"])
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    dest = out / t["archive"]
    payload = dict(entries); payload["capability.json"] = None
    if dest.name.endswith(".zip"):
        with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
            for rel in sorted(payload):
                data = cap if rel == "capability.json" else payload[rel].read_bytes()
                zi = zipfile.ZipInfo(rel, date_time=(1980, 1, 1, 0, 0, 0))
                zi.external_attr = (0o755 if rel in required else 0o644) << 16
                zi.compress_type = zipfile.ZIP_DEFLATED
                z.writestr(zi, data)
    else:
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for rel in sorted(payload):
                data = cap if rel == "capability.json" else payload[rel].read_bytes()
                ti = tarfile.TarInfo(rel); ti.size = len(data); ti.mtime = epoch
                ti.uid = ti.gid = 0; ti.uname = ti.gname = ""
                ti.mode = 0o755 if rel in required else 0o644
                tar.addfile(ti, io.BytesIO(data))
        with dest.open("wb") as fh:
            with gzip.GzipFile(filename="", mode="wb", fileobj=fh, mtime=0, compresslevel=9) as gz:
                gz.write(raw.getvalue())
    print(f"package: {dest} sha256={sha256(dest)}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
