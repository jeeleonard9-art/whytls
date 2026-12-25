# How whytls compares

The comparison below is based on each project's public README (and, for Network Doctor, its technical reference) as read on 2026-12-25. Where a capability is not described in those sources, the cell says "Not documented" rather than "No".

| | `whytls` | [`proxydoc`](https://github.com/mmmmiss/proxydoc) | [`network-doctor`](https://github.com/heymaikol/network-doctor) | [`corporate-network-doctor`](https://github.com/NotSujanSharma/corporate-network-doctor) | [`ssl-configure-scripts`](https://github.com/duduke/ssl-configure-scripts) |
| --- | --- | --- | --- | --- | --- |
| Form | Python CLI | Go CLI (single static binary) | Go terminal UI (`netdoc`) | VS Code extension | Python scripts |
| Primary purpose | Explain per-client HTTPS differences (proxy, `NO_PROXY`, CA) | Diagnose local proxy and TUN "split-brain" offline | General connectivity diagnosis (interfaces, DNS, TCP, TLS, HTTP, proxy, path MTU) | Configure developer tools to trust a corporate TLS-inspection root | Detect and configure CLI tools and libraries for SSL-inspecting devices |
| Proxy sources | env, OS (WinINET, macOS `scutil`, GNOME), Git, npm, pip | OS proxy, TUN/routes, shell env and RC files, Git, npm/pnpm, Docker, pip | Environment proxy path (`HTTPS_PROXY` / `ALL_PROXY`) reported separately from native probes | OS proxy settings, VS Code, npm, Git, pip | Not documented as a diagnostic feature |
| Per-client `NO_PROXY` comparison | Yes | Not documented (warns when `NO_PROXY` lacks a loopback bypass) | Not documented | Shows where proxies are set and whether they agree; per-client `NO_PROXY` semantics not documented | Not documented |
| CA trust store comparison across runtimes | Yes | Out of scope (README states it does not check TLS handshakes) | Not documented | Finds the corporate root in the OS store and builds a combined bundle | Detects inspection setups in order to configure tools |
| Live TLS handshake to a chosen URL | Yes (read-only; direct or via HTTP `CONNECT`) | No (explicitly out of scope) | Yes (TLS row with certificate verification) | Yes (checks whether certificates were re-signed by an inspection product) | Test suite uses a local HTTPS server signed by a test CA |
| Changes configuration | Never | Never ("It never modifies any user config file") | Diagnostic; suggested commands are shown for the user to run | Yes, with preview, confirmation and undo | Yes (its purpose is configuration; `--dry-run` available) |
| Redaction | On by default | Opt-in (`--redact`) | Saved reports may contain private details; review before sharing | Not documented | Not documented |
| License | MIT | MIT | Apache-2.0 | MIT | Not stated in the README |

These tools address different needs. `proxydoc` goes deeper on TUN/routing and toolchain proxy origins; Network Doctor covers the wider network path; Corporate Network Doctor and `ssl-configure-scripts` apply fixes. `whytls` focuses on explaining why clients disagree, without changing anything, so it can be run before deciding whether and how to change a configuration.

Notes:
- Another repository, [TrustDec/proxydoc](https://github.com/TrustDec/proxydoc), is also named `proxydoc`. It is a Rust tool whose README describes proxy diagnostics, latency tests and proxy management, including auto-repair and turning proxies on or off across tools. The table above refers to `mmmmiss/proxydoc`.
- `ns-toconnor/ssl-configure-script` (singular) is a separate Netskope-oriented project and was not used for this table.
