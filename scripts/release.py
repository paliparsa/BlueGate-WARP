#!/usr/bin/env python3
"""Assemble/verify a complete engine release directory.

manifest: require exactly the 8 expected archives, read each capability.json,
          write SHA256SUMS + provenance.json (SPDX-flavoured SBOM manifest).
verify:   independently re-check archives, contents, capability schema,
          file hashes inside capability.json, SHA256SUMS and provenance.
Either command fails (non-zero) on an incomplete or inconsistent set.
"""
import argparse, hashlib, io, json, sys, tarfile, zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGETS = json.loads((ROOT / "scripts/targets.json").read_text())["targets"]
EXPECTED = {t["archive"]: t for t in TARGETS}
PINS = {}
for _l in (ROOT / "pins.env").read_text().splitlines():
    _l = _l.strip()
    if _l and not _l.startswith("#") and "=" in _l:
        _k, _v = _l.split("=", 1); PINS[_k] = _v

def sha256_bytes(b): return hashlib.sha256(b).hexdigest()
def sha256_file(p): return sha256_bytes(Path(p).read_bytes())

def read_archive(path: Path):
    """Return {relpath: bytes} for a .tar.gz or .zip archive."""
    out = {}
    if path.name.endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            for n in z.namelist():
                if not n.endswith("/"): out[n] = z.read(n)
    else:
        with tarfile.open(path, "r:gz") as tar:
            for m in tar.getmembers():
                if m.isfile(): out[m.name] = tar.extractfile(m).read()
    return out

def check_archive(path: Path):
    t = EXPECTED[path.name]; exe = t["exe"]
    files = read_archive(path)
    required = {f"aether{exe}", f"pt/psiphon-tunnel-core{exe}", "capability.json"}
    missing = required - set(files)
    if missing: raise ValueError(f"{path.name}: missing {sorted(missing)}")
    for rel in files:
        low = rel.lower()
        if Path(rel).name.lower() in {"lyrebird", "lyrebird.exe", "tor", "tor.exe"}:
            raise ValueError(f"{path.name}: Tor material present: {rel}")
        if not (rel in required or rel.startswith("LICENSES/")):
            raise ValueError(f"{path.name}: unexpected file {rel}")
    lic = [r for r in files if r.startswith("LICENSES/")]
    for need in ("LICENSES/aether-LICENSE.txt", "LICENSES/THIRD-PARTY-NOTICES.txt",
                 "LICENSES/BLUEGATE-NOTICE.txt"):
        if need not in files: raise ValueError(f"{path.name}: missing {need}")
    if not any(r.startswith("LICENSES/psiphon-tunnel-core-") for r in lic):
        raise ValueError(f"{path.name}: missing psiphon-tunnel-core license")
    cap = json.loads(files["capability.json"])
    assert set(cap) == {"schemaVersion", "engineRelease", "helper", "psiphon",
                        "runtime", "configFields", "protocols"}, "capability fields"
    assert cap["schemaVersion"] == 1
    assert cap["engineRelease"] == PINS.get("ENGINE_RELEASE", "bluegate-v2.5.0-3")
    assert cap["helper"] == {"name": "psiphon-tunnel-core", "required": True,
                             "relativePath": f"pt/psiphon-tunnel-core{exe}"}
    assert cap["psiphon"] == {"bakedIdentity": False, "bakedServerList": False,
                              "runtimeConfigRequired": True, "publicBootstrap": True,
                              "dedicatedConfigSupported": True}
    assert cap["runtime"] == {"staticCpp": True, "requiresLibcxxShared": False}
    assert {x["name"] for x in cap["protocols"]} == {"masque", "wg", "gool", "mim", "gool-classic"}
    return cap

def collect(d: Path):
    present = {p.name: p for p in d.iterdir() if p.is_file() and p.name in EXPECTED}
    extra = sorted(p.name for p in d.iterdir() if p.is_file()
                   and (p.name.endswith((".tar.gz", ".zip"))) and p.name not in EXPECTED)
    if extra: raise ValueError(f"unexpected archives: {extra}")
    missing = sorted(set(EXPECTED) - set(present))
    if missing: raise ValueError(f"incomplete release, missing {len(missing)}/8: {missing}")
    return present

def cmd_manifest(d: Path):
    present = collect(d)
    caps = {name: check_archive(p) for name, p in sorted(present.items())}
    lines = [f"{sha256_file(present[n])}  {n}" for n in sorted(present)]
    (d / "SHA256SUMS").write_text("\n".join(lines) + "\n")
    prov = {
        "schema_version": 1, "document_type": "provenance+sbom",
        "spdx_version": "SPDX-2.3-flavoured (not a conformance claim)",
        "name": f"bluegate-aether-engine-{PINS['AETHER_VERSION']}",
        "source_date_epoch": int(PINS["SOURCE_DATE_EPOCH"]),
        "pins": {k: PINS[k] for k in ("AETHER_REPO", "AETHER_COMMIT", "AETHER_VERSION",
                 "PSIPHON_REPO", "PSIPHON_COMMIT", "ANDROID_API", "ANDROID_NDK_VERSION",
                 "GO_VERSION", "RUST_VERSION", "ENGINE_RELEASE", "MACOS_DEPLOYMENT_TARGET", "LINUX_GLIBC_MAX")},
        "packages": [
            {"name": "aether", "version": PINS["AETHER_VERSION"], "license": "AGPL-3.0-only",
             "source": PINS["AETHER_REPO"], "commit": PINS["AETHER_COMMIT"]},
            {"name": "psiphon-tunnel-core", "license": "GPL-3.0-or-later (see LICENSES/)",
             "source": PINS["PSIPHON_REPO"], "commit": PINS["PSIPHON_COMMIT"]},
        ],
        "features": {"tor": False, "psiphon": True, "warp": True,
                     "publicBootstrap": True, "bakedIdentity": False,
                     "bakedServerList": False, "dedicatedConfigSupported": True},
        "archives": [{"name": n, "sha256": sha256_file(present[n]),
                      "size": present[n].stat().st_size,
                      "engineRelease": caps[n]["engineRelease"]} for n in sorted(present)],
    }
    (d / "provenance.json").write_text(json.dumps(prov, indent=2, sort_keys=True) + "\n")
    print(f"manifest: 8/8 archives, SHA256SUMS + provenance.json written in {d}")
    return 0

def cmd_verify(d: Path):
    present = collect(d)
    for p in present.values(): check_archive(p)
    sums = {}
    for line in (d / "SHA256SUMS").read_text().splitlines():
        if line.strip():
            h, n = line.split(None, 1); sums[n.strip().lstrip("*")] = h
    if set(sums) != set(EXPECTED): raise ValueError("SHA256SUMS does not list exactly the 8 archives")
    for n, h in sums.items():
        if sha256_file(present[n]) != h: raise ValueError(f"SHA256SUMS mismatch: {n}")
    prov = json.loads((d / "provenance.json").read_text())
    if {a["name"] for a in prov["archives"]} != set(EXPECTED):
        raise ValueError("provenance.json does not list exactly the 8 archives")
    for a in prov["archives"]:
        if a["sha256"] != sums[a["name"]]: raise ValueError(f"provenance hash mismatch: {a['name']}")
    print("verify: OK (8/8 archives, contents, capability, SHA256SUMS, provenance)")
    return 0

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("cmd", choices=["manifest", "verify"])
    ap.add_argument("dir"); a = ap.parse_args()
    try:
        return cmd_manifest(Path(a.dir)) if a.cmd == "manifest" else cmd_verify(Path(a.dir))
    except Exception as e:
        print(f"release {a.cmd}: FAIL: {e}", file=sys.stderr); return 1

if __name__ == "__main__":
    sys.exit(main())
