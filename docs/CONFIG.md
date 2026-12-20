# Authorized Psiphon config: isolation contract

## Rule

The engine build embeds **no** Psiphon identity: no PropagationChannelId, no
SponsorId, no server list, no server entries, no signing key, and no
placeholder/fake values either. CI needs no Psiphon secret and must stay
that way — an archive built by anyone from this repo is identical in this
respect.

## The upstream-defaults trap (read this)

Pinned Aether v2.5.0 (`aether/src/psiphon.rs`) contains its **own** upstream
default PropagationChannelId / SponsorId / remote server-list URL / signature
key, used when nothing overrides them. Those values are not reproduced here
and are **not** BlueGate's authorized config. Shipping the binary without an
override would silently run on upstream's identity. Therefore:

- `scripts/patch-aether.py` removes those upstream defaults at build time
  (empty constants) and makes Aether refuse to build a Psiphon config until
  every identity field is supplied. The client must always start aether with
  `AETHER_PSIPHON_CONFIG` pointing to the authorized config file (JSON object).
- The authorized config must set **all four** identity fields:
  `PropagationChannelId`, `SponsorId`, `RemoteServerListURLs`,
  `RemoteServerListSignaturePublicKey` (plus any other fields Psiphon's
  issued config specifies, e.g. `ClientPlatform`/`ClientVersion` if issued).
- If the authorized config is missing, unsigned, signature-invalid, or
  missing any of the four fields, the client must **fail closed**: do not
  start Psiphon mode, do not fall back to upstream defaults, surface an
  honest error. (`capability.json` carries
  `authorized_config_required_at_runtime: true` and
  `upstream_embedded_defaults_present: false` so the client can assert this.)
- Env overrides exist for all four fields (the patch adds
  `AETHER_PSIPHON_SERVER_LIST_SIGNATURE_KEY`); they are not the delivery path.

## Secret / config names (exact)

Delivery is shop → client over the existing authenticated license channel,
never through this repo, CI, or the archives:

| Name | Where it lives | Secret? |
|---|---|---|
| `BLUEGATE_PSIPHON_CONFIG_JSON` | Shop server secret store; the issued authorized config JSON | **Yes** |
| `BLUEGATE_PSIPHON_CONFIG_SIGNING_KEY` | Shop server secret store; signs the config payload for clients | **Yes** |
| `BLUEGATE_PSIPHON_CONFIG_PUBLIC_KEY` | Pinned in the client app; verifies the signed config | No (public key) |
| `AETHER_PSIPHON_CONFIG` | Runtime env var set by the client to the verified config file path | Path only |

The config file itself is written by the client to app-private storage with
owner-only permissions, is never logged, never shown in UI, and its fields
are locked (not user-editable; see `config_schema.locked_fields` in
`capability.json`). User-editable surface stays: mode, protocol, Psiphon
region, WARP endpoint profile.

## Permission scope

Psiphon use requires Psiphon's permission covering the actual offering
(commercial/license-gated use, routes, region choice, issued IDs, authorized
server list/signing key, brand use). The issued config must match that
scope; if the issued config and the permission disagree, stop and resolve
before release. Nothing in this repo grants or evidences that permission.
