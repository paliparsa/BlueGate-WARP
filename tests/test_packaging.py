#!/usr/bin/env python3
"""Packaging tests with dummy binaries: all 8 archives, determinism,
capability schema, manifest/verify, and fail-closed negative cases.
Runnable with pytest or directly: python3 tests/test_packaging.py"""
import json, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGETS = json.loads((ROOT / "scripts/targets.json").read_text())["targets"]
assert len(TARGETS) == 8, "exactly 8 targets"

def stage(base: Path, t, extra=None):
    st = base / t["id"]; (st / "pt").mkdir(parents=True); (st / "LICENSES").mkdir()
    (st / f"aether{t['exe']}").write_bytes(b"dummy-aether-" + t["id"].encode())
    (st / "pt" / f"psiphon-tunnel-core{t['exe']}").write_bytes(b"dummy-helper")
    for n in ("aether-LICENSE.txt", "THIRD-PARTY-NOTICES.txt", "BLUEGATE-NOTICE.txt",
              "psiphon-tunnel-core-LICENSE.txt",
              "psiphon-tunnel-core-THIRD-PARTY-NOTICES.txt"):
        (st / "LICENSES" / n).write_text(f"license {n}\n")
    if extra: extra(st)
    return st

def run(*args, ok=True):
    r = subprocess.run([sys.executable, *args], cwd=ROOT, capture_output=True, text=True)
    assert (r.returncode == 0) == ok, f"{args}: rc={r.returncode}\n{r.stdout}\n{r.stderr}"
    return r

def build_all(base: Path):
    dist = base / "dist"; dist.mkdir()
    for t in TARGETS:
        run("scripts/package.py", "--target", t["id"],
            "--staging", str(stage(base, t)), "--out", str(dist))
    return dist

def test_full_release_and_determinism():
    with tempfile.TemporaryDirectory() as td:
        base = Path(td); dist = build_all(base)
        assert sorted(p.name for p in dist.iterdir()) == sorted(t["archive"] for t in TARGETS)
        run("scripts/release.py", "manifest", str(dist))
        run("scripts/release.py", "verify", str(dist))
        sums = (dist / "SHA256SUMS").read_text().strip().splitlines()
        assert len(sums) == 8
        prov = json.loads((dist / "provenance.json").read_text())
        assert len(prov["archives"]) == 8 and prov["features"]["tor"] is False
        assert prov["features"]["publicBootstrap"] is True
        assert prov["features"]["bakedIdentity"] is False
        assert prov["features"]["bakedServerList"] is False
        # Determinism: repackage one target, byte-identical archive.
        t = TARGETS[0]; out2 = base / "again"; out2.mkdir()
        run("scripts/package.py", "--target", t["id"],
            "--staging", str(stage(base / "b", t)), "--out", str(out2))
        assert (out2 / t["archive"]).read_bytes() == (dist / t["archive"]).read_bytes()

def test_capability_contents():
    with tempfile.TemporaryDirectory() as td:
        base = Path(td); dist = build_all(base)
        sys.path.insert(0, str(ROOT / "scripts"))
        import release
        for t in TARGETS:
            cap = release.check_archive(dist / t["archive"])
            assert cap["engineRelease"] == "bluegate-v2.5.0-3"
            assert cap["psiphon"] == {"bakedIdentity": False, "bakedServerList": False,
                                      "runtimeConfigRequired": True, "publicBootstrap": True,
                                      "dedicatedConfigSupported": True}
            assert cap["helper"]["relativePath"] == "pt/psiphon-tunnel-core" + t["exe"]
            assert "region" in cap["configFields"]

def test_incomplete_fails():
    with tempfile.TemporaryDirectory() as td:
        base = Path(td); dist = build_all(base)
        (dist / TARGETS[-1]["archive"]).unlink()
        run("scripts/release.py", "manifest", str(dist), ok=False)

def test_tor_and_config_material_rejected():
    with tempfile.TemporaryDirectory() as td:
        base = Path(td); t = TARGETS[3]
        for extra in (lambda st: (st / "pt" / "lyrebird").write_bytes(b"x"),
                      lambda st: (st / "psiphon-config.json").write_text("{}"),
                      lambda st: (st / "pt" / "psiphon-tunnel-core").unlink()):
            st = stage(base / f"s{abs(hash(extra)) % 99999}", t, extra)
            run("scripts/package.py", "--target", t["id"], "--staging", str(st),
                "--out", str(base / "o"), ok=False)

def test_workflow_covers_all_archives():
    wf = (ROOT / ".github/workflows/build.yml").read_text()
    for t in TARGETS:
        assert t["archive"] in wf and t["id"] in wf and t["runner"] in wf
    # Compile gate (incl. Windows) must pass before the 8-arch matrix;
    # assemble/release still require the complete matrix, Windows included.
    assert "compile-gate:" in wf
    assert "needs: compile-gate" in wf
    assert "windows-2025" in wf
    assert "cargo test --locked --no-default-features --lib bluegate_" in wf
    assert "needs: build" in wf and "needs: assemble" in wf

if __name__ == "__main__":
    for name, fn in sorted(dict(globals()).items()):
        if name.startswith("test_"): fn(); print(f"ok {name}")
    print("all packaging tests passed")
