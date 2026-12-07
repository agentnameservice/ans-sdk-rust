# Changelog

## [0.3.0](https://github.com/agentnameservice/ans-sdk-rust/compare/ans-types-v0.2.0...ans-types-v0.3.0) (2026-12-07)


### ⚠ BREAKING CHANGES

* add V2 owner listing and certificate renewal ([#142](https://github.com/agentnameservice/ans-sdk-rust/issues/142))
* enforce the ANS naming profile in shared types and CSRs ([#141](https://github.com/agentnameservice/ans-sdk-rust/issues/141))
* match caller badge versions and migrate public timestamps to jiff ([#140](https://github.com/agentnameservice/ans-sdk-rust/issues/140))

### Features

* add V2 owner listing and certificate renewal ([#142](https://github.com/agentnameservice/ans-sdk-rust/issues/142)) ([1620b1b](https://github.com/agentnameservice/ans-sdk-rust/commit/1620b1b2f71412b02e3400d6fae5bb4bdff4f219))
* add Verified Identity management and transparency clients ([#143](https://github.com/agentnameservice/ans-sdk-rust/issues/143)) ([b53263c](https://github.com/agentnameservice/ans-sdk-rust/commit/b53263c858bc25b609bfead85e40392cfa955749))
* enforce the ANS naming profile in shared types and CSRs ([#141](https://github.com/agentnameservice/ans-sdk-rust/issues/141)) ([36796db](https://github.com/agentnameservice/ans-sdk-rust/commit/36796db8ff52826c40c53804c2f84da95bbde034))


### Bug Fixes

* match caller badge versions and migrate public timestamps to jiff ([#140](https://github.com/agentnameservice/ans-sdk-rust/issues/140)) ([1c178cf](https://github.com/agentnameservice/ans-sdk-rust/commit/1c178cf0c3b4b8e4aca6953975485c57fc9b3577))


### Miscellaneous

* adopt ANS governance and contribution licensing ([#129](https://github.com/agentnameservice/ans-sdk-rust/issues/129)) ([f6c437a](https://github.com/agentnameservice/ans-sdk-rust/commit/f6c437a45736368f45127d47cdd33eca2e661002))

## [0.2.0](https://github.com/agentnameservice/ans-sdk-rust/compare/ans-types-v0.1.5...ans-types-v0.2.0) (2026-11-06)


### ⚠ BREAKING CHANGES

* Badge-capable builders require trusted TL hosts, and AnsVerifier::new takes them explicitly. AgentEvent.expires_at and the domain_validation, identity_cert, and server_cert attestations are optional in this release. CertType and EventType no longer implement Copy. The possession-only proof API requires test-support and the no-op content binding flag is removed. See MIGRATING.md and use the badge fingerprint iterators when consuming certificate evidence.

### Features

* add ANS-6 Method B authentication ([#105](https://github.com/agentnameservice/ans-sdk-rust/issues/105)) ([6188283](https://github.com/agentnameservice/ans-sdk-rust/commit/61882837ae2f465fdc805f0745f62b88841bddec))
* add SVCB endpoint discovery with profile autodiscovery ([#99](https://github.com/agentnameservice/ans-sdk-rust/issues/99)) ([8cfd887](https://github.com/agentnameservice/ans-sdk-rust/commit/8cfd8877280f4e042da40db0da1469ff71b940f0))

## [0.1.5](https://github.com/agentnameservice/ans-sdk-rust/compare/ans-types-v0.1.4...ans-types-v0.1.5) (2026-06-23)


### Miscellaneous

* **ans-types:** Synchronize ans-sdk versions

## [0.1.4](https://github.com/godaddy/ans-sdk-rust/compare/ans-types-v0.1.3...ans-types-v0.1.4) (2026-04-15)


### Miscellaneous

* **ans-types:** Synchronize ans-sdk versions

## [0.1.3](https://github.com/godaddy/ans-sdk-rust/compare/ans-types-v0.1.2...ans-types-v0.1.3) (2026-04-14)


### Features

* add SCITT verification for offline-capable trust verification ([#29](https://github.com/godaddy/ans-sdk-rust/issues/29)) ([f03f977](https://github.com/godaddy/ans-sdk-rust/commit/f03f977fe78d00fe38ad564ec0b7014935d0162b))

## [0.1.2](https://github.com/godaddy/ans-sdk-rust/compare/ans-types-v0.1.1...ans-types-v0.1.2) (2026-03-05)


### Bug Fixes

* use explicit crate versions for release-please compatibility ([#7](https://github.com/godaddy/ans-sdk-rust/issues/7)) ([e32aa42](https://github.com/godaddy/ans-sdk-rust/commit/e32aa42e1e170d88460839bd6a124b3c7abf78a9))

## [0.1.1](https://github.com/godaddy/ans-sdk-rust/compare/v0.1.0...v0.1.1) (2026-03-03)


### Bug Fixes

* use explicit crate versions for release-please compatibility ([#7](https://github.com/godaddy/ans-sdk-rust/issues/7)) ([e32aa42](https://github.com/godaddy/ans-sdk-rust/commit/e32aa42e1e170d88460839bd6a124b3c7abf78a9))
