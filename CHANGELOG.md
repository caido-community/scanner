# Changelog

All notable changes to Scanner are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-03

### Changed

- The interface uses the Caido design system, so colours, type and spacing match Caido and follow the active theme, including light mode.

## [1.0.5] - 2025-11-26

### Added

- Persistent storage for config and sessions.
- A bug bounty hunter checks preset.
- An option to set a default preset for new projects.
- A re-run button for active scan sessions.

## [1.0.4] - 2025-10-15

### Added

- New checks: `csp-allowlisted-scripts`, `csp-clickjacking`, `csp-form-hijacking`, `csp-malformed-syntax`, `csp-not-enforced`, `csp-untrusted-script`, `csp-untrusted-style`, `missing-content-type` and `suspect-transform`.

### Changed

- `cookie-httponly` and `cookie-secure` are temporarily disabled because they produce a lot of false positives.

## [1.0.3] - 2025-10-06

### Changed

- The license changed from AGPLv3 to MIT.
- Releases are immutable.

## [1.0.2] - 2025-09-30

### Added

- New checks: `cookie-httponly`, `cookie-secure`, `credit-card-disclosure`, `db-connection-disclosure`, `directory-listing`, `email-disclosure`, `private-ip-disclosure`, `private-key-disclosure`, `robots-txt`, `sql-statement-in-params` and `ssn-disclosure`.

### Fixed

- A few bug fixes.
