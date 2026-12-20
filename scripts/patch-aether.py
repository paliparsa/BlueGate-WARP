#!/usr/bin/env python3
"""Remove upstream Psiphon defaults; accept runtime public bootstrap exactly.

The archive embeds no Psiphon identity or server list. At runtime the
BlueGate core may supply either:
  * the exact public bootstrap tuple from pinned Aether v2.5.0, or
  * a dedicated config with non-placeholder identity fields.
Only SHA-256 hashes of the public tuple/components are injected, so the
public values themselves are not baked into the binary as defaults.
Config-file fields are allowlisted; dangerous/unknown fields fail closed.
Idempotent and fails if pinned source shape changes.
"""
import base64
import hashlib
import re
import sys
from pathlib import Path

root = Path(sys.argv[1] if len(sys.argv) > 1 else ".work/src/aether")
path = root / "aether" / "src" / "psiphon.rs"
text = path.read_text()

if "BLUEGATE_PUBLIC_BOOTSTRAP_RUNTIME_CONFIG" in text:
    print("patch-aether: already patched")
    raise SystemExit(0)

def grab(pattern, label):
    m = re.search(pattern, text)
    if not m:
        sys.exit(f"patch-aether: {label} not found; re-audit pinned source")
    return m.group(1)

channel = grab(r'const PROPAGATION_CHANNEL_ID: &str = "([^"]*)";', "channel")
sponsor = grab(r'const SPONSOR_ID: &str = "([^"]*)";', "sponsor")
list_url_raw = grab(r'const SERVER_LIST_URL: &str =\s*"([^"]*)";', "list URL")
key_block = grab(r'const SERVER_LIST_SIGNATURE_KEY: &str = concat!\(((?:[^)]|\n)*?)\);', "key")
sign_key = "".join(re.findall(r'"([^"]*)"', key_block))
if not (channel and sponsor and list_url_raw and sign_key):
    sys.exit("patch-aether: upstream public tuple incomplete")
list_url = base64.b64encode(list_url_raw.encode()).decode()
def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()
tuple_hash = sha("\0".join([channel, sponsor, list_url, sign_key]))
url_hash = sha(list_url)
key_hash = sha(sign_key)

def sub(pattern, repl, label, flags=0):
    global text
    text, n = re.subn(pattern, repl, text, count=1, flags=flags)
    if n != 1:
        sys.exit(f"patch-aether: {label} not found exactly once; re-audit pinned source")

sub(r'const PROPAGATION_CHANNEL_ID: &str = "[^"]*";',
    'const PROPAGATION_CHANNEL_ID: &str = ""; // BLUEGATE_PUBLIC_BOOTSTRAP_RUNTIME_CONFIG',
    "PropagationChannelId default")
sub(r'const SPONSOR_ID: &str = "[^"]*";',
    'const SPONSOR_ID: &str = "";', "SponsorId default")
sub(r'const SERVER_LIST_URL: &str =\s*"[^"]*";',
    'const SERVER_LIST_URL: &str = "";', "server-list URL default")
sub(r'const SERVER_LIST_SIGNATURE_KEY: &str = concat!\((?:[^)]|\n)*?\);',
    'const SERVER_LIST_SIGNATURE_KEY: &str = "";',
    "server-list signature key default")

sub(r'"RemoteServerListSignaturePublicKey"\.into\(\),\s*serde_json::Value::from\(SERVER_LIST_SIGNATURE_KEY\),',
    '"RemoteServerListSignaturePublicKey".into(),\n        serde_json::Value::from(env_or(\n            "AETHER_PSIPHON_SERVER_LIST_SIGNATURE_KEY",\n            SERVER_LIST_SIGNATURE_KEY,\n        )),',
    "signature-key runtime override")

validation = f'''
// BlueGate runtime identity validation. Hashes only: no public identity or
// server list is baked in as a default. Exact public tuple is accepted;
// mixed/placeholder tuples are rejected. Dedicated non-placeholder tuples
// remain supported.
const BLUEGATE_PUBLIC_TUPLE_SHA256: &str = "{tuple_hash}";
const BLUEGATE_PUBLIC_LIST_SHA256: &str = "{url_hash}";
const BLUEGATE_PUBLIC_KEY_SHA256: &str = "{key_hash}";
const BLUEGATE_ALLOWED_CONFIG_FIELDS: &[&str] = &[
    "PropagationChannelId",
    "SponsorId",
    "RemoteServerListURLs",
    "RemoteServerListSignaturePublicKey",
    "ObfuscatedServerListRootURLs",
    "RemoteServerListDownloadFilename",
    "ServerEntrySignaturePublicKey",
];

fn bluegate_config_error(reason: &str) -> PsiphonError {{
    PsiphonError::Config {{
        path: "runtime Psiphon config".into(),
        reason: reason.into(),
    }}
}}

fn bluegate_sha256_hex(value: &str) -> String {{
    ring::digest::digest(&ring::digest::SHA256, value.as_bytes())
        .as_ref()
        .iter()
        .map(|b| format!("{{b:02x}}"))
        .collect()
}}

fn bluegate_is_placeholder(value: &str) -> bool {{
    let value = value.trim();
    value.is_empty()
        || value.chars().all(|c| c == 'F' || c == 'f')
        || ["placeholder", "example", "changeme"]
            .iter()
            .any(|word| value.to_ascii_lowercase().contains(word))
}}

fn bluegate_validate_base_config(
    object: &serde_json::Map<String, serde_json::Value>,
) -> Result<()> {{
    for key in object.keys() {{
        if !BLUEGATE_ALLOWED_CONFIG_FIELDS.contains(&key.as_str()) {{
            return Err(bluegate_config_error("config contains a field that is not allowed").into());
        }}
    }}
    Ok(())
}}

fn bluegate_validate_identity(
    map: &serde_json::Map<String, serde_json::Value>,
) -> Result<()> {{
    let string_field = |key: &str| -> Result<String> {{
        map.get(key)
            .and_then(|v| v.as_str())
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| crate::error::AetherError::from(bluegate_config_error("missing Psiphon identity field")))
    }};
    let channel = string_field("PropagationChannelId")?;
    let sponsor = string_field("SponsorId")?;
    let sign_key = string_field("RemoteServerListSignaturePublicKey")?;
    let urls = map
        .get("RemoteServerListURLs")
        .and_then(|v| v.as_array())
        .ok_or_else(|| crate::error::AetherError::from(bluegate_config_error("missing RemoteServerListURLs")))?;
    if urls.is_empty() {{
        return Err(bluegate_config_error("missing RemoteServerListURLs").into());
    }}
    let mut url_values = Vec::new();
    for entry in urls {{
        let object = entry
            .as_object()
            .ok_or_else(|| crate::error::AetherError::from(bluegate_config_error("invalid RemoteServerListURLs")))?;
        if object.len() != 1 {{
            return Err(bluegate_config_error("invalid RemoteServerListURLs").into());
        }}
        let url = object
            .get("URL")
            .and_then(|v| v.as_str())
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| crate::error::AetherError::from(bluegate_config_error("invalid RemoteServerListURLs")))?;
        url_values.push(url);
    }}
    if url_values.len() == 1 {{
        let tuple = format!(
            "{{}}\\0{{}}\\0{{}}\\0{{}}",
            channel, sponsor, url_values[0], sign_key
        );
        if bluegate_sha256_hex(&tuple) == BLUEGATE_PUBLIC_TUPLE_SHA256 {{
            return Ok(());
        }}
        // Any public component outside the exact tuple is a mixed config.
        if bluegate_sha256_hex(&url_values[0]) == BLUEGATE_PUBLIC_LIST_SHA256
            || bluegate_sha256_hex(&sign_key) == BLUEGATE_PUBLIC_KEY_SHA256
        {{
            return Err(bluegate_config_error("mixed public Psiphon config; refusing").into());
        }}
    }} else if url_values
        .iter()
        .any(|url| bluegate_sha256_hex(url) == BLUEGATE_PUBLIC_LIST_SHA256)
        || bluegate_sha256_hex(&sign_key) == BLUEGATE_PUBLIC_KEY_SHA256
    {{
        return Err(bluegate_config_error("mixed public Psiphon config; refusing").into());
    }}
    if bluegate_is_placeholder(&channel)
        || bluegate_is_placeholder(&sponsor)
        || bluegate_is_placeholder(&sign_key)
    {{
        return Err(bluegate_config_error("missing or placeholder Psiphon identity; refusing upstream defaults").into());
    }}
    for key in [
        "RemoteServerListDownloadFilename",
        "ServerEntrySignaturePublicKey",
    ] {{
        if let Some(value) = map.get(key) {{
            if value.as_str().is_none_or(|v| bluegate_is_placeholder(v)) {{
                return Err(bluegate_config_error("invalid Psiphon config field").into());
            }}
        }}
    }}
    if let Some(value) = map.get("ObfuscatedServerListRootURLs") {{
        let roots = value
            .as_array()
            .ok_or_else(|| crate::error::AetherError::from(bluegate_config_error("invalid Psiphon config field")))?;
        if roots.iter().any(|entry| {{
            entry
                .as_object()
                .is_none_or(|object| {{
                    object.len() != 1
                        || object
                            .get("URL")
                            .and_then(|v| v.as_str())
                            .is_none_or(|v| v.trim().is_empty())
                }})
        }}) {{
            return Err(bluegate_config_error("invalid Psiphon config field").into());
        }}
    }}
    Ok(())
}}

'''
sub(r'(\nfn read_base_config\(\)[^\n]*\n)',
    validation.replace('\\', '\\\\') + r'\1', "validation insertion point")

# Allowlist config-file fields before overlay.
sub(r'(    if !parsed\.is_object\(\) \{\n        return Err\(PsiphonError::ConfigNotAnObject\(path\)\.into\(\)\);\n    \}\n)',
    r'''\1
    bluegate_validate_base_config(parsed.as_object().expect("checked to be an object"))?;
''', "base-config allowlist insertion point")

sub(r'(\n    map\.insert\(\n        "DataRootDirectory"\.into\(\),)',
    r'''
    bluegate_validate_identity(&map)?;
\1''', "identity validation insertion point")

# Upstream tests: dedicated dummy runtime values in clear().
old_clear = """            crate::settings::remove(name);
        }
    }"""
new_clear = """            crate::settings::remove(name);
        }
        for name in [
            "AETHER_PSIPHON_PROPAGATION_CHANNEL_ID",
            "AETHER_PSIPHON_SPONSOR_ID",
            "AETHER_PSIPHON_SERVER_LIST",
            "AETHER_PSIPHON_SERVER_LIST_SIGNATURE_KEY",
        ] {
            crate::settings::remove(name);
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
    'assert_eq!(parsed["PropagationChannelId"], "TESTCHANNEL");')
text = text.replace(
    'assert_eq!(parsed["SponsorId"], SPONSOR_ID);',
    'assert_eq!(parsed["SponsorId"], "TESTSPONSOR");')
old_key = """        assert!(parsed["RemoteServerListSignaturePublicKey"]
            .as_str()
            .is_some_and(|key| key.len() > 100));"""
if old_key in text:
    text = text.replace(old_key,
        '        assert_eq!(parsed["RemoteServerListSignaturePublicKey"], "TESTKEY");', 1)
text = text.replace(
    'assert_eq!(String::from_utf8(decoded).expect("utf8"), SERVER_LIST_URL);',
    'assert_eq!(String::from_utf8(decoded).expect("utf8"), "https://example.invalid/list");')

# Behind-held upstream test writes ListenInterface in config; now rejected.
old_behind = '''        let text = build_config(
            &dir,
            BEHIND_HELD,
            Some(BEHIND_HELD),
            Some("socks5://127.0.0.1:1819".to_string()),
            Placement::BehindHeld,
        )
        .expect("a config");'''
new_behind = '''        assert!(build_config(
            &dir,
            BEHIND_HELD,
            Some(BEHIND_HELD),
            Some("socks5://127.0.0.1:1819".to_string()),
            Placement::BehindHeld,
        )
        .is_err());
        crate::settings::remove("AETHER_PSIPHON_CONFIG");
        let text = build_config(
            &dir,
            BEHIND_HELD,
            Some(BEHIND_HELD),
            Some("socks5://127.0.0.1:1819".to_string()),
            Placement::BehindHeld,
        )
        .expect("a config");'''
if text.count(old_behind) != 1:
    sys.exit("patch-aether: behind-held test not found exactly once")
text = text.replace(old_behind, new_behind)

# Inject focused Rust tests. Exact public values are generated from pinned
# upstream at patch time and exist only in cfg(test) code.
def rust_str(s):
    return '"' + s.replace('\\', '\\\\').replace('"', '\\"') + '"'
tests = f'''
    #[test]
    fn bluegate_public_bootstrap_exact_tuple_is_accepted() {{
        let map = serde_json::json!({{
            "PropagationChannelId": {rust_str(channel)},
            "SponsorId": {rust_str(sponsor)},
            "RemoteServerListURLs": [{{"URL": {rust_str(list_url)}}}],
            "RemoteServerListSignaturePublicKey": {rust_str(sign_key)}
        }});
        assert!(bluegate_validate_identity(map.as_object().unwrap()).is_ok());
    }}

    #[test]
    fn bluegate_mixed_or_placeholder_identity_is_rejected() {{
        for map in [
            serde_json::json!({{
                "PropagationChannelId": {rust_str(channel)},
                "SponsorId": {rust_str(sponsor)},
                "RemoteServerListURLs": [{{"URL": "wrong"}}],
                "RemoteServerListSignaturePublicKey": {rust_str(sign_key)}
            }}),
            serde_json::json!({{
                "PropagationChannelId": "FFFFFFFF",
                "SponsorId": "DEDICATED",
                "RemoteServerListURLs": [{{"URL": "dedicated-list"}}],
                "RemoteServerListSignaturePublicKey": "dedicated-key"
            }}),
            serde_json::json!({{
                "PropagationChannelId": "DEDICATED",
                "SponsorId": "DEDICATED",
                "RemoteServerListURLs": [{{"URL": {rust_str(list_url)}}}],
                "RemoteServerListSignaturePublicKey": "dedicated-key"
            }}),
        ] {{
            assert!(bluegate_validate_identity(map.as_object().unwrap()).is_err());
        }}
    }}

    #[test]
    fn bluegate_dedicated_identity_and_allowlist() {{
        let map = serde_json::json!({{
            "PropagationChannelId": "DEDICATEDCHANNEL",
            "SponsorId": "DEDICATEDSPONSOR",
            "RemoteServerListURLs": [{{"URL": "dedicated-list"}}],
            "RemoteServerListSignaturePublicKey": "dedicated-key"
        }});
        assert!(bluegate_validate_identity(map.as_object().unwrap()).is_ok());
        assert!(bluegate_validate_base_config(map.as_object().unwrap()).is_ok());
        for field in ["LimitTunnelProtocols", "DisableTactics", "ListenInterface", "UpstreamProxyURL"] {{
            let mut bad = map.clone();
            bad[field] = serde_json::json!(true);
            assert!(bluegate_validate_base_config(bad.as_object().unwrap()).is_err());
        }}
    }}
'''
idx = text.rfind("\n}\n")
if idx < 0:
    sys.exit("patch-aether: test module end not found")
text = text[:idx] + tests + text[idx:]

path.write_text(text)
print("patch-aether: defaults removed; exact public bootstrap or dedicated runtime config required")
