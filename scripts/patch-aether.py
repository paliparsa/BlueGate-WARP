#!/usr/bin/env python3
"""Remove upstream Psiphon identity defaults from pinned Aether source.

BlueGate must never ship or fall back to CluvexStudio's PropagationChannelId,
SponsorId, remote server-list URL, or signature key. The patched binary has
empty defaults and refuses to build a Psiphon config until an authorized
config (AETHER_PSIPHON_CONFIG) or explicit environment values supply every
required identity field. This script is idempotent and fails closed if the
pinned source shape changes.
"""
import re
import sys
from pathlib import Path

root = Path(sys.argv[1] if len(sys.argv) > 1 else ".work/src/aether")
path = root / "aether" / "src" / "psiphon.rs"
text = path.read_text()

if "BLUEGATE_AUTHORIZED_PSIPHON_CONFIG_REQUIRED" in text:
    print("patch-aether: already patched")
    raise SystemExit(0)

def sub(pattern, repl, label, flags=0):
    global text
    text, n = re.subn(pattern, repl, text, count=1, flags=flags)
    if n != 1:
        sys.exit(f"patch-aether: {label} not found exactly once; re-audit pinned source")

sub(r'const PROPAGATION_CHANNEL_ID: &str = "[^"]*";',
    'const PROPAGATION_CHANNEL_ID: &str = ""; // BLUEGATE_AUTHORIZED_PSIPHON_CONFIG_REQUIRED',
    "PropagationChannelId default")
sub(r'const SPONSOR_ID: &str = "[^"]*";',
    'const SPONSOR_ID: &str = "";',
    "SponsorId default")
sub(r'const SERVER_LIST_URL: &str =\s*"[^"]*";',
    'const SERVER_LIST_URL: &str = "";',
    "server-list URL default")
sub(r'const SERVER_LIST_SIGNATURE_KEY: &str = concat!\((?:[^)]|\n)*?\);',
    'const SERVER_LIST_SIGNATURE_KEY: &str = "";',
    "server-list signature key default")

# Allow the authorized signature key to arrive with the other identity
# fields at runtime; it is never embedded in the archive.
sub(r'"RemoteServerListSignaturePublicKey"\.into\(\),\s*serde_json::Value::from\(SERVER_LIST_SIGNATURE_KEY\),',
    '"RemoteServerListSignaturePublicKey".into(),\n        serde_json::Value::from(env_or(\n            "AETHER_PSIPHON_SERVER_LIST_SIGNATURE_KEY",\n            SERVER_LIST_SIGNATURE_KEY,\n        )),',
    "signature-key runtime override")

validation = r'''
    // BlueGate: no upstream identity fallback. Every Psiphon identity field
    // must come from the authorized runtime config/environment.
    {
        let required_string = |key: &str| -> Result<()> {
            match map.get(key).and_then(|v| v.as_str()) {
                Some(v) if !v.trim().is_empty()
                    && !v.trim().chars().all(|c| c == 'F' || c == 'f') => Ok(()),
                _ => Err(PsiphonError::Config {
                    path: "authorized Psiphon config".into(),
                    reason: format!("missing or placeholder {key}; refusing upstream defaults"),
                }.into()),
            }
        };
        required_string("PropagationChannelId")?;
        required_string("SponsorId")?;
        required_string("RemoteServerListSignaturePublicKey")?;
        let urls_ok = map.get("RemoteServerListURLs")
            .and_then(|v| v.as_array())
            .is_some_and(|urls| !urls.is_empty() && urls.iter().all(|u|
                u.get("URL").and_then(|v| v.as_str()).is_some_and(|v| !v.trim().is_empty())));
        if !urls_ok {
            return Err(PsiphonError::Config {
                path: "authorized Psiphon config".into(),
                reason: "missing RemoteServerListURLs; refusing upstream defaults".into(),
            }.into());
        }
    }
'''
sub(r'(\n    map\.insert\(\n        "DataRootDirectory"\.into\(\),)',
    validation + r'\1',
    "authorized-config validation insertion point")

# Keep upstream unit tests meaningful under fail-closed defaults: test-only
# dummy authorized values, never used by the release binary path.
old_clear = """            crate::settings::remove(name);
        }
    }"""
new_clear = """            crate::settings::remove(name);
        }
        crate::settings::set("AETHER_PSIPHON_PROPAGATION_CHANNEL_ID", "TESTCHANNEL");
        crate::settings::set("AETHER_PSIPHON_SPONSOR_ID", "TESTSPONSOR");
        crate::settings::set("AETHER_PSIPHON_SERVER_LIST", "https://example.invalid/list");
        crate::settings::set("AETHER_PSIPHON_SERVER_LIST_SIGNATURE_KEY", "TESTKEY");
    }"""
if text.count(old_clear) != 1:
    sys.exit("patch-aether: test clear() not found exactly once")
text = text.replace(old_clear, new_clear)
text = text.replace(
    'assert_eq!(parsed["PropagationChannelId"], PROPAGATION_CHANNEL_ID);',
    'assert_eq!(parsed["PropagationChannelId"], "TESTCHANNEL");', 1)
text = text.replace(
    'assert_eq!(parsed["SponsorId"], SPONSOR_ID);',
    'assert_eq!(parsed["SponsorId"], "TESTSPONSOR");', 1)
old_key = """        assert!(parsed["RemoteServerListSignaturePublicKey"]
            .as_str()
            .is_some_and(|key| key.len() > 100));"""
if old_key in text:
    text = text.replace(old_key,
        '        assert_eq!(parsed["RemoteServerListSignaturePublicKey"], "TESTKEY");', 1)

path.write_text(text)
print("patch-aether: upstream Psiphon identity defaults removed; authorized config required")
