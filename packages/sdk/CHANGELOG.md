# Changelog

## [0.20.0](https://github.com/agenthooksprotocol/typescript-sdk/compare/agenthooksprotocol-v0.19.0...agenthooksprotocol-v0.20.0) (2026-12-13)


### ⚠ BREAKING CHANGES

* **oauth:** expose token failures and support host-owned refresh ([#66](https://github.com/agenthooksprotocol/typescript-sdk/issues/66))

### Features

* **oauth:** expose token failures and support host-owned refresh ([#66](https://github.com/agenthooksprotocol/typescript-sdk/issues/66)) ([005b88d](https://github.com/agenthooksprotocol/typescript-sdk/commit/005b88d81ce958caaa3ff80b97d4059645115ca8))

## [0.19.0](https://github.com/agenthooksprotocol/typescript-sdk/compare/agenthooksprotocol-v0.18.0...agenthooksprotocol-v0.19.0) (2026-12-12)


### Features

* **oauth:** add private_key_jwt, workload identity grants, and SSRF guard ([#64](https://github.com/agenthooksprotocol/typescript-sdk/issues/64)) ([5daca5c](https://github.com/agenthooksprotocol/typescript-sdk/commit/5daca5c7c61a98d83f62a34de4ddc9189a72f69c))

## [0.18.0](https://github.com/agenthooksprotocol/typescript-sdk/compare/agenthooksprotocol-v0.17.0...agenthooksprotocol-v0.18.0) (2026-12-11)


### ⚠ BREAKING CHANGES

* **oauth:** align client and server OAuth with MCP SDK ([#62](https://github.com/agenthooksprotocol/typescript-sdk/issues/62))

### Features

* **oauth:** align client and server OAuth with MCP SDK ([#62](https://github.com/agenthooksprotocol/typescript-sdk/issues/62)) ([73d187b](https://github.com/agenthooksprotocol/typescript-sdk/commit/73d187b6c2675bc1134369a5831ee2a886839130))

## [0.17.0](https://github.com/agenthooksprotocol/typescript-sdk/compare/agenthooksprotocol-v0.16.0...agenthooksprotocol-v0.17.0) (2026-11-22)


### ⚠ BREAKING CHANGES

* **oauth:** SDK scope handling follows the spec decide/complete/classify procedure. Only host-required, explicit and 403-challenged scopes are required; a 401 scope is a hint only; scoped errors carry the full required set, sorted, and host errors carry none; outcomes that need no authorization-server request make none; client credentials always reissue; renewal and complete() error codes follow the spec mapping; complete() validates the callback and runs host policy before claiming the login; forced re-registration applies only to a client-credentials DCR client. ResolvedTarget.hostRequiredScopes is removed; the default auth() provider follows the same procedure.

### Bug Fixes

* **oauth:** route every entry point through one scope decision ([#60](https://github.com/agenthooksprotocol/typescript-sdk/issues/60)) ([0e13d1a](https://github.com/agenthooksprotocol/typescript-sdk/commit/0e13d1a1e1477c40c1543c5ba2faa22e5cc6556c))

## [0.16.0](https://github.com/agenthooksprotocol/typescript-sdk/compare/agenthooksprotocol-v0.15.0...agenthooksprotocol-v0.16.0) (2026-11-19)


### ⚠ BREAKING CHANGES

* **oauth:** name the refused scopes on access_denied ([#58](https://github.com/agenthooksprotocol/typescript-sdk/issues/58))

### Bug Fixes

* **oauth:** name the refused scopes on access_denied ([#58](https://github.com/agenthooksprotocol/typescript-sdk/issues/58)) ([e317e41](https://github.com/agenthooksprotocol/typescript-sdk/commit/e317e416429b57b9d3708100a62f0c8ce7bcd980))

## [0.15.0](https://github.com/agenthooksprotocol/typescript-sdk/compare/agenthooksprotocol-v0.14.0...agenthooksprotocol-v0.15.0) (2026-11-19)


### ⚠ BREAKING CHANGES

* **oauth:** grants are keyed by the configured client identity, so stored grants from earlier versions are not found and users sign in again. complete() finds the login by state, PendingLogin is { type, authorizationUrl, expiresAt, state }, and an unknown callback state returns interaction_required. PKCE logins register per login with their own redirect; pending logins are process-owned unless persisted, capped, and completed by state; loopback CIMD redirects match without the port and localhost is rejected. forceRegistration applies to client credentials only; renewalMarginMs, request digests and PKCE registration records are removed.

### Features

* **oauth:** align client registration and pending logins with MCP clients ([3ffc754](https://github.com/agenthooksprotocol/typescript-sdk/commit/3ffc75487975fe7b8291941b395bf3e7f08971fb))

## [0.14.0](https://github.com/agenthooksprotocol/typescript-sdk/compare/agenthooksprotocol-v0.13.0...agenthooksprotocol-v0.14.0) (2026-11-18)


### ⚠ BREAKING CHANGES

* **client:** treat blank token scopes as omitted and retry skipped configuration backends ([#54](https://github.com/agenthooksprotocol/typescript-sdk/issues/54))

### Bug Fixes

* **client:** treat blank token scopes as omitted and retry skipped configuration backends ([#54](https://github.com/agenthooksprotocol/typescript-sdk/issues/54)) ([57991cb](https://github.com/agenthooksprotocol/typescript-sdk/commit/57991cb51d4bcd4e49985b894fb576f6d18c44eb))

## [0.13.0](https://github.com/agenthooksprotocol/typescript-sdk/compare/agenthooksprotocol-v0.12.0...agenthooksprotocol-v0.13.0) (2026-11-17)


### ⚠ BREAKING CHANGES

* **oauth:** add client registration via CIMD and DCR and typed auth diagnostics ([#52](https://github.com/agenthooksprotocol/typescript-sdk/issues/52))

### Features

* **oauth:** add client registration via CIMD and DCR and typed auth diagnostics ([#52](https://github.com/agenthooksprotocol/typescript-sdk/issues/52)) ([cf8e423](https://github.com/agenthooksprotocol/typescript-sdk/commit/cf8e423b082d74213cb0504695d9642b423b4a7f))

## [0.12.0](https://github.com/agenthooksprotocol/typescript-sdk/compare/agenthooksprotocol-v0.11.0...agenthooksprotocol-v0.12.0) (2026-11-17)


### ⚠ BREAKING CHANGES

* **auth:** add composable providers and managed OAuth ([#49](https://github.com/agenthooksprotocol/typescript-sdk/issues/49))

### Features

* **auth:** add composable providers and managed OAuth ([#49](https://github.com/agenthooksprotocol/typescript-sdk/issues/49)) ([0b56d2d](https://github.com/agenthooksprotocol/typescript-sdk/commit/0b56d2d16ecc133a064ad52878297a2de68a449a))

## [0.11.0](https://github.com/agenthooksprotocol/typescript-sdk/compare/agenthooksprotocol-v0.10.1...agenthooksprotocol-v0.11.0) (2026-11-04)


### ⚠ BREAKING CHANGES

* admit discovered uploads without an approval callback ([#47](https://github.com/agenthooksprotocol/typescript-sdk/issues/47))

### Features

* admit discovered uploads without an approval callback ([#47](https://github.com/agenthooksprotocol/typescript-sdk/issues/47)) ([24477b0](https://github.com/agenthooksprotocol/typescript-sdk/commit/24477b0b38608bd38bbd53a7a98a6dc7e20b0f8f))
* run the client without Node or run-time code generation ([#46](https://github.com/agenthooksprotocol/typescript-sdk/issues/46)) ([55bd12b](https://github.com/agenthooksprotocol/typescript-sdk/commit/55bd12bb6e5085292abaf30ac31b3facbe3872e0))

## [0.10.1](https://github.com/agenthooksprotocol/typescript-sdk/compare/agenthooksprotocol-v0.10.0...agenthooksprotocol-v0.10.1) (2026-10-24)


### Bug Fixes

* support dynamic configuration handlers ([#44](https://github.com/agenthooksprotocol/typescript-sdk/issues/44)) ([4f1d777](https://github.com/agenthooksprotocol/typescript-sdk/commit/4f1d777916cfb937f34b383e2a7cd82c0ac45cfe))

## [0.10.0](https://github.com/agenthooksprotocol/typescript-sdk/compare/agenthooksprotocol-v0.9.0...agenthooksprotocol-v0.10.0) (2026-10-24)


### Features

* add server-driven subscription configuration ([#42](https://github.com/agenthooksprotocol/typescript-sdk/issues/42)) ([35cbb05](https://github.com/agenthooksprotocol/typescript-sdk/commit/35cbb05055f436e09c5d83b5165a467ae0e7963c))

## [0.9.0](https://github.com/agenthooksprotocol/typescript-sdk/compare/agenthooksprotocol-v0.8.0...agenthooksprotocol-v0.9.0) (2026-10-17)


### Features

* add intercepts static lookup ([#40](https://github.com/agenthooksprotocol/typescript-sdk/issues/40)) ([6e4c804](https://github.com/agenthooksprotocol/typescript-sdk/commit/6e4c804810ca39ce4a075cec73023f19b22c63e0))

## [0.8.0](https://github.com/agenthooksprotocol/typescript-sdk/compare/agenthooksprotocol-v0.7.0...agenthooksprotocol-v0.8.0) (2026-10-17)


### Features

* support configured HTTP headers for events and uploads ([#38](https://github.com/agenthooksprotocol/typescript-sdk/issues/38)) ([3f8e955](https://github.com/agenthooksprotocol/typescript-sdk/commit/3f8e955a7dd8b3e32590aef4de2d3ba21c76dda5))

## [0.7.0](https://github.com/agenthooksprotocol/typescript-sdk/compare/agenthooksprotocol-v0.6.0...agenthooksprotocol-v0.7.0) (2026-10-13)


### ⚠ BREAKING CHANGES

* report harness identity on every event ([#35](https://github.com/agenthooksprotocol/typescript-sdk/issues/35))

### Features

* report harness identity on every event ([#35](https://github.com/agenthooksprotocol/typescript-sdk/issues/35)) ([9ea9f24](https://github.com/agenthooksprotocol/typescript-sdk/commit/9ea9f248c43cd942cb24fb8151a235cc40923c9c))

## [0.6.0](https://github.com/agenthooksprotocol/typescript-sdk/compare/agenthooksprotocol-v0.5.0...agenthooksprotocol-v0.6.0) (2026-10-13)


### ⚠ BREAKING CHANGES

* server conformance, stdio reader, event-specific capabilities and stdio env ([#32](https://github.com/agenthooksprotocol/typescript-sdk/issues/32))

### Features

* server conformance, stdio reader, event-specific capabilities and stdio env ([#32](https://github.com/agenthooksprotocol/typescript-sdk/issues/32)) ([1e50120](https://github.com/agenthooksprotocol/typescript-sdk/commit/1e50120acf802880ca77302e7ba2e206b8a45073))

## [0.5.0](https://github.com/agenthooksprotocol/typescript-sdk/compare/agenthooksprotocol-v0.4.1...agenthooksprotocol-v0.5.0) (2026-10-12)


### ⚠ BREAKING CHANGES

* replace draft compatibility surfaces with typed event APIs

### Features

* replace draft compatibility surfaces with typed event APIs ([1121ed1](https://github.com/agenthooksprotocol/typescript-sdk/commit/1121ed16bc48b9070ea68860ae35307d9e8716e4))


### Bug Fixes

* sync merged canonical provenance and pre-major release policy ([a4ba9c5](https://github.com/agenthooksprotocol/typescript-sdk/commit/a4ba9c5b22f19d384607005da1ba50cafb6c27f0))

## [0.4.1](https://github.com/agenthooksprotocol/typescript-sdk/compare/agenthooksprotocol-v0.4.0...agenthooksprotocol-v0.4.1) (2026-10-11)


### Bug Fixes

* **sdk:** preserve origin-correlated consumer settlements ([08cbd6b](https://github.com/agenthooksprotocol/typescript-sdk/commit/08cbd6b2a2df951a009f355c6e1b97415ed27e7d))

## [0.4.0](https://github.com/agenthooksprotocol/typescript-sdk/compare/agenthooksprotocol-v0.3.0...agenthooksprotocol-v0.4.0) (2026-10-11)


### ⚠ BREAKING CHANGES

* Consumer input and result APIs use domain names, and internal SDK assembly helpers are no longer exported.

### Features

* enforce typed operation contracts and clean public APIs ([10275c0](https://github.com/agenthooksprotocol/typescript-sdk/commit/10275c0e8ae0707366ebec3ec7ec123906ccaf08))

## [0.3.0](https://github.com/agenthooksprotocol/typescript-sdk/compare/agenthooksprotocol-v0.2.0...agenthooksprotocol-v0.3.0) (2026-10-10)


### Features

* support inline messages and bounded attachment preuploads ([#15](https://github.com/agenthooksprotocol/typescript-sdk/issues/15)) ([0e016e8](https://github.com/agenthooksprotocol/typescript-sdk/commit/0e016e87f73a17ec982c25818c7ce56ee143653e))

## [0.2.0](https://github.com/agenthooksprotocol/typescript-sdk/compare/agenthooksprotocol-v0.1.1...agenthooksprotocol-v0.2.0) (2026-10-09)


### Features

* add owned attachments and effective result content ([#13](https://github.com/agenthooksprotocol/typescript-sdk/issues/13)) ([d00bb09](https://github.com/agenthooksprotocol/typescript-sdk/commit/d00bb0907828303b3a403e911773802a7423304e))

## [0.1.1](https://github.com/agenthooksprotocol/typescript-sdk/compare/agenthooksprotocol-v0.1.0...agenthooksprotocol-v0.1.1) (2026-10-09)


### Bug Fixes

* preserve generated union and intersection precedence ([#10](https://github.com/agenthooksprotocol/typescript-sdk/issues/10)) ([ecba839](https://github.com/agenthooksprotocol/typescript-sdk/commit/ecba83932831a8df51e684740284044f40ba3236))

## 0.1.0 (2026-10-07)


### Features

* add public client and server APIs with migrated fixtures ([#6](https://github.com/agenthooksprotocol/typescript-sdk/issues/6)) ([4711fab](https://github.com/agenthooksprotocol/typescript-sdk/commit/4711fabeaaaf76532158ae05f40636174ea64856))
* add stdio reference implementation ([9af2f77](https://github.com/agenthooksprotocol/typescript-sdk/commit/9af2f770f91cdc78924db1e4e9f1e21922dd9e30))
* align draft runtime and interoperability adapters ([#4](https://github.com/agenthooksprotocol/typescript-sdk/issues/4)) ([9e078e0](https://github.com/agenthooksprotocol/typescript-sdk/commit/9e078e07fdca51cb3dbc6da5106ee6be3663d673))
* expose generated schema API ([#1](https://github.com/agenthooksprotocol/typescript-sdk/issues/1)) ([134bdba](https://github.com/agenthooksprotocol/typescript-sdk/commit/134bdbadbdc644a7b3211665f7ec4b7af5126b8a))


### Bug Fixes

* align portable authentication with draft discovery contract ([#5](https://github.com/agenthooksprotocol/typescript-sdk/issues/5)) ([ec1e241](https://github.com/agenthooksprotocol/typescript-sdk/commit/ec1e2411390287a206d88031dee1dc355baf34d6))
