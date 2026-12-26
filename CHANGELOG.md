# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.2] - 2026-12-27

### Added

- Read-only Windows CryptoAPI / Schannel certificate chain verification
  (`verify_cert_chain_windows` via `crypt32.dll` `CertGetCertificateChain` and
  `CertVerifyCertificateChainPolicy`) to avoid false `untrusted` verdicts caused
  by Windows on-demand root certificate downloads (`authroot`).
- Read-only TUN / VPN virtual network adapter detection across Windows
  (`iphlpapi.dll` `GetAdaptersAddresses`), Linux (`/sys/class/net`), and macOS
  (`socket.if_nameindex`), surfacing a clear notice in Summary, Client Routing,
  and `--json` (`tun_adapters`) when active TUN/VPN adapters (such as Clash /
  Meta / Mihomo / sing-box / Wintun / WireGuard / Tailscale) may intercept
  traffic even when no app-level proxy is configured.
- GitHub Actions PyPI Trusted Publishing (OIDC) workflow
  (`.github/workflows/publish.yml`, manual `workflow_dispatch`, no API token).

### Fixed

- Fixed false `untrusted` verdicts on Windows for `system/browser`,
  `git` (`schannel`), and `python/ssl` when `ssl.enum_certificates("ROOT")`
  returns only locally cached roots; falls back to `unknown` instead of false
  `untrusted` when full system chain verification is unavailable, and clearly
  notes leaf-only chains on Python `< 3.13`.
- Fixed credential redaction mangling tool-generated PowerShell `Suggested fix`
  templates (`$env:HTTPS_PROXY`, `Env:...`, `Cert:\CurrentUser\Root`) into
  `***` while keeping real user credentials 100% redacted.
- Deduplicated repeated `loopback-proxy` INFO findings pointing to the same
  loopback `host:port` across `http`, `https`, and `ftp` into a single merged
  finding.

## [0.1.1] - 2026-12-26

### Added

- Pure-stdlib RFC 1928 / RFC 1929 SOCKS5 and SOCKS5H read-only TLS probing
  (no-auth and username/password auth, local vs remote hostname resolution).
- `--strict` / `--check` CI gate flag returning exit code `3` when proxy
  conflicts, routing divergence, or untrusted/failed TLS checks are detected
  (default exit code remains `0`).
- Read-only, platform-aware copyable fix suggestions (`Suggested fix:` in text
  output and `suggested_fix` in `--json`) for Windows PowerShell and Unix bash.
- `MANIFEST.in` and expanded `[project.urls]` metadata for clean sdist/wheel
  packaging.

### Changed

- Improved 80-column narrow terminal rendering with shorter `Why` descriptions
  and identifier-preserving column wrapping.
- Split `windows_compat.py` into the `src/whytls/windows/` subpackage while
  keeping `whytls.windows_compat` as a backward-compatible facade.
- Streamlined `README.md` with dedicated `docs/COMPARISON.md` and
  `docs/examples/output.json`.

### Fixed

- Fixed IPv6 addresses and CIDRs in `NO_PROXY` (`::1`, `[::1]`, `fe80::1`,
  `fc00::/7`, `2001:db8::/32`) being over-redacted into `[:***`.
- Fixed single-slash mistyped proxy credentials (`http:/alice:s3cr3t`) across
  all text, JSON, and error paths.
- Fixed `git config --list --show-origin -z` parsing for Git 2.47+
  (`origin\0key\nvalue\0`).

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
