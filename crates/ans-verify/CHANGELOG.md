# Changelog

## [0.3.0](https://github.com/agentnameservice/ans-sdk-rust/compare/ans-verify-v0.2.0...ans-verify-v0.3.0) (2026-12-07)


### ⚠ BREAKING CHANGES

* align DANE and SCITT verification with merged ANS contracts ([#144](https://github.com/agentnameservice/ans-sdk-rust/issues/144))
* enforce the ANS naming profile in shared types and CSRs ([#141](https://github.com/agentnameservice/ans-sdk-rust/issues/141))
* match caller badge versions and migrate public timestamps to jiff ([#140](https://github.com/agentnameservice/ans-sdk-rust/issues/140))

### Features

* add Verified Identity management and transparency clients ([#143](https://github.com/agentnameservice/ans-sdk-rust/issues/143)) ([b53263c](https://github.com/agentnameservice/ans-sdk-rust/commit/b53263c858bc25b609bfead85e40392cfa955749))
* enforce the ANS naming profile in shared types and CSRs ([#141](https://github.com/agentnameservice/ans-sdk-rust/issues/141)) ([36796db](https://github.com/agentnameservice/ans-sdk-rust/commit/36796db8ff52826c40c53804c2f84da95bbde034))
* verify identity proofs with a public workflow example ([#145](https://github.com/agentnameservice/ans-sdk-rust/issues/145)) ([321b787](https://github.com/agentnameservice/ans-sdk-rust/commit/321b787d750ff48c21c558e2e7617e5843e7b21c))


### Bug Fixes

* align DANE and SCITT verification with merged ANS contracts ([#144](https://github.com/agentnameservice/ans-sdk-rust/issues/144)) ([63dbee3](https://github.com/agentnameservice/ans-sdk-rust/commit/63dbee367d6599db233c4efdeb34432193296023))
* **deps:** refresh packages and separate vulnerability reporting ([#155](https://github.com/agentnameservice/ans-sdk-rust/issues/155)) ([7b23150](https://github.com/agentnameservice/ans-sdk-rust/commit/7b2315024983f89593940214d9ed336ce3bf28a4))
* match caller badge versions and migrate public timestamps to jiff ([#140](https://github.com/agentnameservice/ans-sdk-rust/issues/140)) ([1c178cf](https://github.com/agentnameservice/ans-sdk-rust/commit/1c178cf0c3b4b8e4aca6953975485c57fc9b3577))


### Miscellaneous

* adopt ANS governance and contribution licensing ([#129](https://github.com/agentnameservice/ans-sdk-rust/issues/129)) ([f6c437a](https://github.com/agentnameservice/ans-sdk-rust/commit/f6c437a45736368f45127d47cdd33eca2e661002))

## [0.2.0](https://github.com/agentnameservice/ans-sdk-rust/compare/ans-verify-v0.1.5...ans-verify-v0.2.0) (2026-11-06)


### ⚠ BREAKING CHANGES

* Badge-capable builders require trusted TL hosts, and AnsVerifier::new takes them explicitly. AgentEvent.expires_at and the domain_validation, identity_cert, and server_cert attestations are optional in this release. CertType and EventType no longer implement Copy. The possession-only proof API requires test-support and the no-op content binding flag is removed. See MIGRATING.md and use the badge fingerprint iterators when consuming certificate evidence.

### Features

* add ANS-6 Method B authentication ([#105](https://github.com/agentnameservice/ans-sdk-rust/issues/105)) ([6188283](https://github.com/agentnameservice/ans-sdk-rust/commit/61882837ae2f465fdc805f0745f62b88841bddec))
* add SVCB endpoint discovery with profile autodiscovery ([#99](https://github.com/agentnameservice/ans-sdk-rust/issues/99)) ([8cfd887](https://github.com/agentnameservice/ans-sdk-rust/commit/8cfd8877280f4e042da40db0da1469ff71b940f0))
* **verify:** honor TLSA selector and matching type in DANE verification ([#107](https://github.com/agentnameservice/ans-sdk-rust/issues/107)) ([3fadfa0](https://github.com/agentnameservice/ans-sdk-rust/commit/3fadfa00116cf1eac1b46594e3656ce752f626da)), closes [#106](https://github.com/agentnameservice/ans-sdk-rust/issues/106)


### Bug Fixes

* **deps:** refresh dependencies and group weekly updates ([#139](https://github.com/agentnameservice/ans-sdk-rust/issues/139)) ([c5066d2](https://github.com/agentnameservice/ans-sdk-rust/commit/c5066d218261f535d257ed29e7907225c947e44f))


### Build System

* **deps:** Bump criterion from 0.7.0 to 0.8.2 ([#114](https://github.com/agentnameservice/ans-sdk-rust/issues/114)) ([0120763](https://github.com/agentnameservice/ans-sdk-rust/commit/01207639c34e96a42e90fac982e9cb4635c58c09))
* **deps:** Bump the rust-dependencies group across 1 directory with 5 updates ([#78](https://github.com/agentnameservice/ans-sdk-rust/issues/78)) ([9e7f63e](https://github.com/agentnameservice/ans-sdk-rust/commit/9e7f63e9ac68b94771cddaf1eb45980a55008f29))
* **deps:** update all dependencies (p256 0.14) and enable resolver v3 ([#87](https://github.com/agentnameservice/ans-sdk-rust/issues/87)) ([d34fc25](https://github.com/agentnameservice/ans-sdk-rust/commit/d34fc25c0a0fd81c72e8a3cd969c62684f596698))

## [0.1.5](https://github.com/agentnameservice/ans-sdk-rust/compare/ans-verify-v0.1.4...ans-verify-v0.1.5) (2026-06-23)


### Bug Fixes

* **deps:** upgrade hickory-resolver 0.25 → 0.26 to fix RUSTSEC-2026-0118/0119 ([#53](https://github.com/agentnameservice/ans-sdk-rust/issues/53)) ([c46e99e](https://github.com/agentnameservice/ans-sdk-rust/commit/c46e99e15fcde00613035aca53701dc71b8a280b))


### Build System

* **deps:** Bump the rust-dependencies group across 1 directory with 10 updates ([#62](https://github.com/agentnameservice/ans-sdk-rust/issues/62)) ([3d53b5d](https://github.com/agentnameservice/ans-sdk-rust/commit/3d53b5dd7f78b39d40c6ad3ad7c6969013374ffb))

## [0.1.4](https://github.com/godaddy/ans-sdk-rust/compare/ans-verify-v0.1.3...ans-verify-v0.1.4) (2026-04-15)


### Miscellaneous

* **ans-verify:** Synchronize ans-sdk versions

## [0.1.3](https://github.com/godaddy/ans-sdk-rust/compare/ans-verify-v0.1.2...ans-verify-v0.1.3) (2026-04-14)


### Features

* add SCITT verification for offline-capable trust verification ([#29](https://github.com/godaddy/ans-sdk-rust/issues/29)) ([f03f977](https://github.com/godaddy/ans-sdk-rust/commit/f03f977fe78d00fe38ad564ec0b7014935d0162b))


### Build System

* **deps:** Bump the rust-dependencies group with 3 updates ([#18](https://github.com/godaddy/ans-sdk-rust/issues/18)) ([2517be2](https://github.com/godaddy/ans-sdk-rust/commit/2517be25d6da834ff47d10c52d8310354528efdb))

## [0.1.2](https://github.com/godaddy/ans-sdk-rust/compare/ans-verify-v0.1.1...ans-verify-v0.1.2) (2026-03-05)


### Bug Fixes

* simplify release-please config for independent crate versioning ([#14](https://github.com/godaddy/ans-sdk-rust/issues/14)) ([a69d1f1](https://github.com/godaddy/ans-sdk-rust/commit/a69d1f144d5f332be59d612e608d8d4e1f3adec1))
* use explicit crate versions for release-please compatibility ([#7](https://github.com/godaddy/ans-sdk-rust/issues/7)) ([e32aa42](https://github.com/godaddy/ans-sdk-rust/commit/e32aa42e1e170d88460839bd6a124b3c7abf78a9))

## [0.1.1](https://github.com/godaddy/ans-sdk-rust/compare/v0.1.0...v0.1.1) (2026-03-03)


### Bug Fixes

* use explicit crate versions for release-please compatibility ([#7](https://github.com/godaddy/ans-sdk-rust/issues/7)) ([e32aa42](https://github.com/godaddy/ans-sdk-rust/commit/e32aa42e1e170d88460839bd6a124b3c7abf78a9))
