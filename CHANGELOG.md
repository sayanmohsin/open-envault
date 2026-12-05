# Changelog

## Unreleased

* upgrade `age` and its transitive crypto dependencies to address RustSec
  advisories
* add provider-neutral `oenv setup` with safe key reuse, recipient derivation,
  file/stdin input, schema validation, and idempotent encrypted updates
* refuse to overwrite existing age key files and retain legacy key-directory
  compatibility
* harden atomic writes and document CI/GitHub responsibilities without a
  Doppler dependency

## [0.4.2](https://github.com/sayanmohsin/open-envault/compare/v0.4.1...v0.4.2) (2026-12-05)


### Bug Fixes

* **release:** use supported macOS runners ([caac5e7](https://github.com/sayanmohsin/open-envault/commit/caac5e7544c51f08b625daf29991013ee5ecce5c))

## [0.4.1](https://github.com/sayanmohsin/open-envault/compare/v0.4.0...v0.4.1) (2026-12-05)


### Bug Fixes

* **ci:** sync Cargo lockfile in release PRs ([6f67265](https://github.com/sayanmohsin/open-envault/commit/6f672655093640090c40d99e146273e300c8dc2d))
* **ci:** update Cargo.lock for releases ([734efad](https://github.com/sayanmohsin/open-envault/commit/734efad7c13448f54601e2a79fcbdcfbbcc25f1e))
* **ci:** use Rust release strategy for Cargo lockfile ([3feb6e1](https://github.com/sayanmohsin/open-envault/commit/3feb6e13354ca10c1065c039c21cc3e7d0123ceb))
* **deps:** remediate RustSec crypto advisories ([f2236db](https://github.com/sayanmohsin/open-envault/commit/f2236db96908e98fb136f973123a12fc1b2e8841))

## [0.4.0](https://github.com/sayanmohsin/open-envault/compare/v0.3.2...v0.4.0) (2026-09-13)


### Features

* add guided encrypted environment setup ([c290917](https://github.com/sayanmohsin/open-envault/commit/c29091701386cf43ea4f19e45688a1388dc90509))

## [0.3.2](https://github.com/sayanmohsin/open-envault/compare/v0.3.1...v0.3.2) (2026-09-07)


### Bug Fixes

* include platform binaries in npm package ([7e99c31](https://github.com/sayanmohsin/open-envault/commit/7e99c31432439cdac66cd5579ec66c9673a7e63d))

## [0.3.1](https://github.com/sayanmohsin/open-envault/compare/v0.3.0...v0.3.1) (2026-09-07)


### Bug Fixes

* upgrade open-envault dependencies ([3ce4c28](https://github.com/sayanmohsin/open-envault/commit/3ce4c286d54a6868b32d11c15bf7a2210648fb93))

## [0.3.0](https://github.com/sayanmohsin/open-envault/compare/v0.2.3...v0.3.0) (2026-09-07)


### Features

* harden encrypted environment workflows ([6f3e47f](https://github.com/sayanmohsin/open-envault/commit/6f3e47fff6836472a4c9cf549f183d18a866bc84))

## [0.2.3](https://github.com/sayanmohsin/open-envault/compare/v0.2.2...v0.2.3) (2026-09-06)


### Bug Fixes

* include README and LICENSE in crate package ([cf434e1](https://github.com/sayanmohsin/open-envault/commit/cf434e129e4854fb582b647d5cbe286ada247516))

## [0.2.2](https://github.com/sayanmohsin/open-envault/compare/v0.2.1...v0.2.2) (2026-09-06)


### Bug Fixes

* correct binary error message in oenv wrapper ([0f96a97](https://github.com/sayanmohsin/open-envault/commit/0f96a9744e602358581d1fd1eae720a3887e82d9))

## [0.2.1](https://github.com/sayanmohsin/open-envault/compare/v0.2.0...v0.2.1) (2026-09-06)


### Bug Fixes

* patch release for docs ([737a3e4](https://github.com/sayanmohsin/open-envault/commit/737a3e4b2298cf58ef3fc359c6b51f9af48cab86))

## [0.2.0](https://github.com/sayanmohsin/open-envault/compare/v0.1.0...v0.2.0) (2026-09-06)


### Features

* initial public release ([cf48021](https://github.com/sayanmohsin/open-envault/commit/cf480218a90096cad87287ef066b61bc183541d0))

## Changelog

All notable changes to this project will be documented in this file.
