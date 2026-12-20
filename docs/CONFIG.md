# Psiphon config: runtime isolation contract

## Rule

The engine archive embeds **no** Psiphon identity or server list:
`capability.json` declares `bakedIdentity: false`,
`bakedServerList: false`, `runtimeConfigRequired: true`,
`publicBootstrap: true`, and `dedicatedConfigSupported: true`.
CI needs no Psiphon secret.

At runtime the BlueGate core supplies one of:

1. **Public bootstrap** — the exact public tuple from pinned Aether
   v2.5.0 (placeholder IDs plus its public server-list URL/signing key).
   This is not a dedicated or authorized BlueGate config.
2. **Dedicated config** — non-placeholder issued identity fields.

The patched engine contains only SHA-256 hashes of the public tuple and
its list/key components. It accepts the public values only as the exact
complete tuple; mixed public/dedicated values, other placeholders, and
missing fields fail closed. There is no baked fallback: without a runtime
config, Psiphon mode refuses to start.

## Config-file allowlist

`AETHER_PSIPHON_CONFIG` may contain only:

- `PropagationChannelId`
- `SponsorId`
- `RemoteServerListURLs`
- `RemoteServerListSignaturePublicKey`
- `ObfuscatedServerListRootURLs`
- `RemoteServerListDownloadFilename`
- `ServerEntrySignaturePublicKey`

Unknown or dangerous fields (for example `LimitTunnelProtocols`,
`DisableTactics`, `ListenInterface`, or `UpstreamProxyURL`) are rejected,
not overlaid. The client additionally sanitizes the config, writes it to
private storage, never logs/shows/exports it, and deletes it on stop.

## Dedicated delivery

A future dedicated config must be delivered over an authenticated channel,
never through this repo, CI, or archives. It overrides the public
bootstrap in the client; a broken dedicated delivery must fail closed
rather than silently downgrade.

## Permission scope

Public bootstrap does not evidence Psiphon permission for a commercial or
license-gated offering. Dedicated use still requires permission covering
the actual offering, routes, region choice, issued IDs, server list,
signing key, and brand use.
