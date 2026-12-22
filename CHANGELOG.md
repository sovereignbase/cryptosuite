# Changelog

## [3.3.0](https://github.com/sovereignbase/cryptosuite/compare/v3.2.0...v3.3.0) (2026-12-22)


### Features

* export optimized Argon2id WASM separately ([6a9ec2a](https://github.com/sovereignbase/cryptosuite/commit/6a9ec2a09f3e000f1ffd959dbbbdc490194a0ade))

## [3.2.0](https://github.com/sovereignbase/cryptosuite/compare/v3.1.0...v3.2.0) (2026-09-02)


### Features

* bring back identifier methods with a better implementation ([fa77aa8](https://github.com/sovereignbase/cryptosuite/commit/fa77aa8d5e9cdb5a5540f648dbda673490214fc1))
* bring back identifier methods with a better implementation ([d2c9b9d](https://github.com/sovereignbase/cryptosuite/commit/d2c9b9db560cc559f4bea06777d2d9e2cd867c03))

## [3.1.0](https://github.com/sovereignbase/cryptosuite/compare/v3.0.0...v3.1.0) (2026-08-29)


### Features

* standardize byte values as Uint8Array ([1631468](https://github.com/sovereignbase/cryptosuite/commit/1631468ea8061460146c2ef8b17c12b3bf94518b))

## [3.0.0](https://github.com/sovereignbase/cryptosuite/compare/v2.2.2...v3.0.0) (2026-08-29)


### ⚠ BREAKING CHANGES

* remove Cryptographic.identifier and change symmetric deriveKey methods to accept an optional salt directly and return only the derived key.

### Features

* simplify the cryptographic API ([a36379c](https://github.com/sovereignbase/cryptosuite/commit/a36379c28345fc1f3ea9e03ec7d4f13244c0b5f3))

## [2.2.2](https://github.com/sovereignbase/cryptosuite/compare/v2.2.1...v2.2.2) (2026-05-03)


### Bug Fixes

* make identifier generation synchronous ([920eeaa](https://github.com/sovereignbase/cryptosuite/commit/920eeaa804381b9c67c8e1dd7b7eecad805ce0a4))
* make identifier generation synchronous ([4b76f76](https://github.com/sovereignbase/cryptosuite/commit/4b76f76175af76c284676424218e2bfd96892314))
* make identifier generation synchronous ([af29e7c](https://github.com/sovereignbase/cryptosuite/commit/af29e7c83018bdcb433fd25b8ee2d44d4797be05))

## [2.2.1](https://github.com/sovereignbase/cryptosuite/compare/v2.2.0...v2.2.1) (2026-04-28)


### Bug Fixes

* export return types for enc operations ([12c303d](https://github.com/sovereignbase/cryptosuite/commit/12c303dacfe5adb97c703328d09a4ae0ad351fa7))

## [2.2.0](https://github.com/sovereignbase/cryptosuite/compare/v2.1.2...v2.2.0) (2026-04-17)


### Features

* switch cipher messaging to AES-GCM ([bfe2955](https://github.com/sovereignbase/cryptosuite/commit/bfe295579b76d60a335cec08a4b0170992ab4205))

## [2.1.2](https://github.com/sovereignbase/cryptosuite/compare/v2.1.1...v2.1.2) (2026-04-17)


### Bug Fixes

* missing depency ([bef5cf2](https://github.com/sovereignbase/cryptosuite/commit/bef5cf24f38691ff62d5d9a33a7bdb8ad770eb07))

## [2.1.1](https://github.com/sovereignbase/cryptosuite/compare/v2.1.0...v2.1.1) (2026-04-17)


### Bug Fixes

* jsr issue ([7013c5b](https://github.com/sovereignbase/cryptosuite/commit/7013c5b3918c7b183e2553831f5884fc8d432b84))

## [2.1.0](https://github.com/sovereignbase/cryptosuite/compare/v2.0.5...v2.1.0) (2026-04-17)


### Features

* add hybrid Ed25519-ML-DSA-65 signatures and X25519-ML-KEM-768 key agreement ([feb61af](https://github.com/sovereignbase/cryptosuite/commit/feb61af099cc640dbbab966fa843ffa156008974))

## [2.0.5](https://github.com/sovereignbase/cryptosuite/compare/v2.0.4...v2.0.5) (2026-03-28)


### Bug Fixes

* Export error code type union to enable typesense in error handling and add CloudflareWorkers test runner. ([45f27bd](https://github.com/sovereignbase/cryptosuite/commit/45f27bd8219a2b49ba2168d4b344b970bd564513))

## [2.0.4](https://github.com/sovereignbase/cryptosuite/compare/v2.0.3...v2.0.4) (2026-03-26)


### Bug Fixes

* Export key types. ([4a10a83](https://github.com/sovereignbase/cryptosuite/commit/4a10a83ddae1b14cba7dec21e8f8886dcd58f9de))
* JSDoc etc ([a84a6c0](https://github.com/sovereignbase/cryptosuite/commit/a84a6c08cf24c1ede607b141e977161621fe8c94))

## [2.0.3](https://github.com/sovereignbase/cryptosuite/compare/v2.0.2...v2.0.3) (2026-03-24)


### Bug Fixes

* README description sentence clumsiness. ([5d068fe](https://github.com/sovereignbase/cryptosuite/commit/5d068fe1c8e9eddce026fe99cd9374a65366bd7d))
* README description sentence clumsiness. ([3850769](https://github.com/sovereignbase/cryptosuite/commit/385076979ac87e4ed10a27ee8eefc0cff5bc6516))

## [2.0.2](https://github.com/sovereignbase/cryptosuite/compare/v2.0.1...v2.0.2) (2026-03-24)


### Bug Fixes

* Applied license properly. ([568cd84](https://github.com/sovereignbase/cryptosuite/commit/568cd843db0bdb62af31883d5416262f6f825afc))

## [2.0.1](https://github.com/sovereignbase/cryptosuite/compare/v2.0.0...v2.0.1) (2026-03-24)


### Bug Fixes

* jsr.json include list. ([42e876a](https://github.com/sovereignbase/cryptosuite/commit/42e876a6128c37b27b3ed983a73f88c0023464ef))

## [2.0.0](https://github.com/sovereignbase/cryptosuite/compare/v1.0.1...v2.0.0) (2026-03-24)


### ⚠ BREAKING CHANGES

* public API surface changed.
* public API surface changed.
* public API surface changed.

### Code Refactoring

* change public API surface and add post-quantum protection ([74befd4](https://github.com/sovereignbase/cryptosuite/commit/74befd463b3a529d089b6be8073376a53cbdd4f0))
* change public API surface and add post-quantum protection ([084baaf](https://github.com/sovereignbase/cryptosuite/commit/084baaf005bcba42984a438d6c210085bab9f06a))
* change public API surface and add post-quantum protection ([62ea24a](https://github.com/sovereignbase/cryptosuite/commit/62ea24a67d83dea143460d71c24337ccad0211a0))

## [1.0.1](https://github.com/z-base/cryptosuite/compare/v1.0.0...v1.0.1) (2026-01-28)


### Bug Fixes

* Made ci enforce formatting instead of crashing because formatting was run ([883d223](https://github.com/z-base/cryptosuite/commit/883d223f3ad216c94d3f927d7f56e8de2c1ab78e))
* Made ci enforce formatting instead of crashing because formatting was run ([5d5de4c](https://github.com/z-base/cryptosuite/commit/5d5de4c8c32c33bfa919bb31a497daab8ac54429))

## 1.0.0 (2026-01-28)


### Features

* added ci, lint, and formatting tooling to codebase ([245083c](https://github.com/z-base/cryptosuite/commit/245083cd8c62157ed750b60706883eeaefcbdc1a))
* added ci, lint, and formatting tooling to codebase ([13556e7](https://github.com/z-base/cryptosuite/commit/13556e7a6309a5f622db36577400ab03d53d9373))
* added ci, lint, and formatting tooling to codebase ([671487f](https://github.com/z-base/cryptosuite/commit/671487f0a25bff0d5237cda1c36653cadb8556c6))
* added ci, lint, and formatting tooling to codebase ([04f595d](https://github.com/z-base/cryptosuite/commit/04f595d0f17e91a5a8072096812b41ceabdf21a8))

## 0.0.0 - (2026-01-28)

- Name change from `zeyra` to `@z-base/cryptosuite`
- Major refactor.
- Removed and added methods.
- Added the opaque identifiers concept.
- Added explicit error handling.
- Added excessive testing.
