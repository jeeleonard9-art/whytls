# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-25

### Added

- Initial MVP of the `whytls` read-only diagnostics CLI.
- Multi-source proxy scan: environment variables (upper/lower case), OS proxy
  (Windows WinINET registry, macOS `scutil --proxy`, Linux GNOME `gsettings`),
  Git (`git config --list --show-origin`), npm (`.npmrc`, `npm_config_*`) and pip
  (`pip.ini`/`pip.conf`, `PIP_*`).
- Conflict and pitfall detection: case-variant env conflicts, cross-source proxy
  mismatches, proxy URL scheme mismatches, OS-only proxies, PAC files, loopback
  and WSL2 loopback proxy warnings.
- Per-client routing decisions for curl, Git, Python/requests (pip) and
  Node/npm with client-specific NO_PROXY semantics and divergence reporting.
- CA trust source discovery per runtime, with security warnings for
  `NODE_TLS_REJECT_UNAUTHORIZED=0`, npm `strict-ssl=false`, Git
  `http.sslVerify=false`, `GIT_SSL_NO_VERIFY` and pip `trusted-host`.
- Read-only TLS handshake (direct or HTTP CONNECT proxy) with certificate and
  chain details and a per-runtime trust matrix.
- Text and `--json` reports with default redaction of proxy credentials,
  tokens, API keys and auth headers; `--offline` mode without network access.
