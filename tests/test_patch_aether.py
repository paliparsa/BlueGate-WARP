#!/usr/bin/env python3
"""Patch tests on a minimal pinned-source-shaped fixture.

The real pinned source is exercised by CI builds; this fixture proves the
patch accepts only the exact public tuple by hash, rejects mixed tuples in
its injected Rust tests, allowlists config fields, and removes defaults.
"""
import subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FIXTURE = r'''
const PROPAGATION_CHANNEL_ID: &str = "FFFFFFFFFFFFFFFF";
const SPONSOR_ID: &str = "FFFFFFFFFFFFFFFF";
const SERVER_LIST_URL: &str =
    "https://example.invalid/public-list";
const SERVER_LIST_SIGNATURE_KEY: &str = concat!(
    "public-key-part-1",
    "public-key-part-2",
);
fn build() {
    let mut map = serde_json::Map::new();
    map.insert(
        "RemoteServerListSignaturePublicKey".into(),
        serde_json::Value::from(SERVER_LIST_SIGNATURE_KEY),
    );
    if let Some(given) = read_base_config().unwrap() {
        for (key, value) in given.as_object().expect("checked to be an object") {
            map.insert(key.clone(), value.clone());
        }
    }
    map.insert(
        "DataRootDirectory".into(),
        serde_json::Value::from("state"),
    );
}
fn read_base_config() -> Result<Option<serde_json::Value>> {
    let parsed: serde_json::Value = serde_json::json!({});
    if !parsed.is_object() {
        return Err(PsiphonError::ConfigNotAnObject(path).into());
    }
    Ok(Some(parsed))
}
#[cfg(test)]
mod tests {
    fn clear() {
        for name in ["AETHER_PSIPHON"] {
            crate::settings::remove(name);
        }
    }
    #[test]
    fn fixture() {
        assert_eq!(parsed["PropagationChannelId"], PROPAGATION_CHANNEL_ID);
        assert_eq!(parsed["SponsorId"], SPONSOR_ID);
        assert!(parsed["RemoteServerListSignaturePublicKey"]
            .as_str()
            .is_some_and(|key| key.len() > 100));
        assert_eq!(String::from_utf8(decoded).expect("utf8"), SERVER_LIST_URL);
        let text = build_config(
            &dir,
            BEHIND_HELD,
            Some(BEHIND_HELD),
            Some("socks5://127.0.0.1:1819".to_string()),
            Placement::BehindHeld,
        )
        .expect("a config");
    }
}
'''

def test_patch_public_bootstrap_contract():
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        src = root / "aether" / "src"
        src.mkdir(parents=True)
        (src / "psiphon.rs").write_text(FIXTURE)
        r = subprocess.run(
            [sys.executable, str(ROOT / "scripts/patch-aether.py"), str(root)],
            capture_output=True, text=True)
        assert r.returncode == 0, r.stdout + r.stderr
        out = (src / "psiphon.rs").read_text()
        # Defaults removed; only hashes of public tuple/components remain
        # outside cfg(test) exact-tuple test data.
        assert 'const PROPAGATION_CHANNEL_ID: &str = "";' in out
        assert 'const SPONSOR_ID: &str = "";' in out
        assert 'const SERVER_LIST_URL: &str = "";' in out
        assert 'const SERVER_LIST_SIGNATURE_KEY: &str = "";' in out
        assert "BLUEGATE_PUBLIC_TUPLE_SHA256" in out
        assert "bluegate_validate_identity(&map)?;" in out
        assert "bluegate_validate_base_config" in out
        for field in ("LimitTunnelProtocols", "DisableTactics",
                      "ListenInterface", "UpstreamProxyURL"):
            assert field in out  # rejected-field Rust test
        # Regression (build-engine #3): pinned Aether has no
        # crate::error::Error; Result<T> is Result<T, AetherError> and
        # PsiphonError converts into it. Helper must return PsiphonError
        # and call sites convert with .into() (same on Windows).
        assert "crate::error::Error" not in out
        assert "fn bluegate_config_error(reason: &str) -> PsiphonError" in out
        assert "crate::error::AetherError::from(bluegate_config_error(" in out
        assert "bluegate_public_bootstrap_exact_tuple_is_accepted" in out
        assert "bluegate_mixed_or_placeholder_identity_is_rejected" in out
        assert "bluegate_dedicated_identity_and_allowlist" in out
        # Idempotent.
        r = subprocess.run(
            [sys.executable, str(ROOT / "scripts/patch-aether.py"), str(root)],
            capture_output=True, text=True)
        assert r.returncode == 0 and "already patched" in r.stdout

if __name__ == "__main__":
    test_patch_public_bootstrap_contract()
    print("ok test_patch_public_bootstrap_contract")
