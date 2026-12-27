<div align="center">

<img src="https://raw.githubusercontent.com/jeeleonard9-art/whytls/main/docs/assets/whytls-hero.svg" alt="whytls" width="100%" />

<p>
  <a href="https://github.com/jeeleonard9-art/whytls/actions/workflows/ci.yml"><img src="https://github.com/jeeleonard9-art/whytls/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://pypi.org/project/whytls/"><img src="https://img.shields.io/pypi/v/whytls" alt="PyPI version" /></a>
  <a href="https://github.com/jeeleonard9-art/whytls/blob/main/pyproject.toml"><img src="https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white" alt="Python 3.9+" /></a>
  <a href="https://github.com/jeeleonard9-art/whytls/blob/main/LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Platforms-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey" alt="Platforms: Windows, Linux, macOS" />
  <img src="https://img.shields.io/badge/Mode-Read--Only%20%C2%B7%20Zero%20Telemetry-2ea44f" alt="Mode: Read-Only, Zero Telemetry" />
</p>

<h3>Works in your browser. Fails in <code>curl</code>, <code>git</code>, <code>pip</code>, and Node?</h3>

<p><b>whytls</b> is a CLI that compares proxy decisions, <code>NO_PROXY</code> rules, and CA trust stores side by side for curl, git, pip, and Node.</p>

<p>
  <a href="#quick-start">Quick Start</a> ·
  <a href="#why-whytls">Why whytls</a> ·
  <a href="#real-output">Real Output</a> ·
  <a href="#support-matrix--cli-reference">Support Matrix</a> ·
  <a href="#privacy--limitations">Privacy &amp; Limitations</a>
</p>

</div>

<div align="center">

<img src="https://raw.githubusercontent.com/jeeleonard9-art/whytls/main/docs/assets/whytls-demo.svg" alt="whytls terminal demo" width="90%" />

  <em>Same <code>NO_PROXY='*'</code>, different decisions: <code>node/npm</code> routes via proxy while <code>curl</code>, <code>git</code>, and <code>python/requests</code> go direct — with credentials automatically redacted.</em>

</div>

## Quick Start

```bash
pip install whytls
```

Requires Python 3.9+; dependencies: `cryptography>=3.4`, `certifi`. Or run `uvx whytls --offline`, or install the latest main branch with `pip install git+https://github.com/jeeleonard9-art/whytls.git`.

```bash
whytls https://example.com         # diagnose a failing HTTPS URL
whytls --offline                   # audit local config without any network access
whytls https://example.com --json  # machine-readable JSON for scripts, CI, or tickets
```

The same commands work in Windows PowerShell, where whytls also reads the WinINET proxy registry and Git's `schannel` backend.

## Why whytls?

```text
# pip / Python
pip._vendor.urllib3.exceptions.SSLError: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate
# curl
curl: (60) SSL certificate problem: unable to get local issuer certificate
# git
fatal: unable to access 'https://github.com/...': SSL certificate problem: unable to get local issuer certificate
# Node.js / npm
npm error code UNABLE_TO_GET_ISSUER_CERT_LOCALLY
```

The browser opens the page, yet pip, curl, git, or npm fail with certificate errors. In other cases curl connects while npm does not, because each client reads proxy, `NO_PROXY`, and CA settings differently.

**Before** — check each source by hand, then compare the answers yourself:

```bash
env | grep -i proxy
git config --show-origin --get-regexp 'http\..*'
npm config list
pip config list
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
openssl s_client -connect pypi.org:443 -showcerts
```

**After** — one report, every client side by side:

```bash
whytls https://pypi.org
```

- **Side by side:** proxy sources, routing decisions, CA trust sources, and a per-runtime TLS trust verdict in one report, including TLS probes through SOCKS5/SOCKS5H proxies.
- **Per-client `NO_PROXY`:** applies the parsing rules of curl, git, python/requests, and node/npm, and flags clients that disagree.
- **Windows support:** reads the WinINET proxy and `<local>` overrides, verifies certificate chains with native CryptoAPI/Schannel, detects TUN/VPN virtual adapters, and flags WSL2 loopback proxy traps.
- **Safe by default:** never changes configuration, sends no telemetry, and masks proxy credentials in every output.
- **Suggested fixes:** on conflicts, warnings, or untrusted certificates, prints a one-line, copyable command for PowerShell or bash, without applying it.

| Tool | What it shows |
| --- | --- |
| `curl -v` | How curl itself connects, including its proxy use and certificate check. |
| `openssl s_client` | The TLS handshake and certificate chain of one connection. |
| `mitmproxy` | An intercepting proxy for inspecting traffic; not a check of existing client configuration. |
| **whytls** | Proxy, `NO_PROXY`, and CA trust decisions for curl, git, pip/Python, and Node/npm, side by side. |

`proxydoc` focuses on proxy and TUN split-brain, Network Doctor on general connectivity, and Corporate Network Doctor and `ssl-configure-scripts` on configuring tools. whytls explains why clients disagree, without changing anything.
[Detailed comparison with other tools](https://github.com/jeeleonard9-art/whytls/blob/main/docs/COMPARISON.md)

## Real Output

Real output of `whytls https://example.com --no-color` from the GitHub Actions `windows-latest` runner (Python 3.12). It shows the WinINET key `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`, the Windows certificate store (`ROOT`), and Git using `schannel`.

<details>
<summary>Windows output: <code>whytls https://example.com --no-color</code> (<code>windows-latest</code>, Python 3.12)</summary>

```text
whytls 0.1.2 - read-only HTTPS proxy / NO_PROXY / CA diagnostics
Target: https://example.com    Mode: online    Platform: Windows

== Summary ==
  * 2 proxy setting(s) discovered; 0 conflict/pitfall warning(s).
  * All clients agree: direct.
  * TLS handshake succeeded; no runtime rejected the certificate.

== Proxy Sources & Conflicts ==
+--------+-----------------+------+-----------------------------------------------------+----------+
| Source | Setting         | Kind | Origin                                              | Value    |
+--------+-----------------+------+-----------------------------------------------------+----------+
| os     | ProxyEnable     | flag | HKCU\Software\Microsoft\Windows\CurrentVersion\Inte | 0        |
|        |                 |      | rnet Settings                                       |          |
| git    | http.sslbackend | tls  | file:C:/Program Files/Git/etc/gitconfig             | schannel |
+--------+-----------------+------+-----------------------------------------------------+----------+
  No proxy conflicts detected.

== Client Routing & NO_PROXY Decisions ==
+-----------------+----------+------------+---------------+--------------+---------------------+
| Client          | Decision | Proxy from | NO_PROXY from | Matched rule | Why                 |
+-----------------+----------+------------+---------------+--------------+---------------------+
| curl            | direct   | -          | -             | -            | No proxy configured |
| git             | direct   | -          | -             | -            | No proxy configured |
| python/requests | direct   | -          | -             | -            | No proxy configured |
| node/npm        | direct   | -          | -             | -            | No proxy configured |
+-----------------+----------+------------+---------------+--------------+---------------------+
  All evaluated clients agree: direct

== Runtime CA Stores & Security Warnings ==
+------------+------------------------------------------+------------------------------------------+
| Runtime    | Trust source                             | Details                                  |
+------------+------------------------------------------+------------------------------------------+
| system     | Windows certificate store (ROOT); 11     | -                                        |
|            | roots                                    |                                          |
| python/pip | requests bundle: certifi                 | C:\hostedtoolcache\windows\Python\3.12.1 |
|            |                                          | 0\x64\Lib\site-packages\certifi\cacert.p |
|            |                                          | em (113 certs)                           |
| node/npm   | built-in + extras                        | Mozilla CA bundle compiled into Node.js  |
| git        | Git TLS settings                         | backend=schannel (http.sslBackend)       |
+------------+------------------------------------------+------------------------------------------+
  No CA/TLS security warnings.

== TLS Handshake & Trust Matrix ==
  Connected to example.com:443 via direct; TLSv1.3, cipher TLS_AES_256_GCM_SHA384
+--------------+-----------------------------------------------------------------------------------+
| Certificate  | Value                                                                             |
+--------------+-----------------------------------------------------------------------------------+
| Subject      | CN=example.com                                                                    |
| Issuer       | CN=Cloudflare TLS Issuing ECC CA 3,O=SSL Corporation,C=US                         |
| SAN          | example.com, *.example.com                                                        |
| Valid from   | 2026-11-24T23:48:34+00:00                                                         |
| Valid until  | 2027-02-22T23:53:08+00:00                                                         |
| SHA-256      | 56:98:69:96:43:6E:5E:FD:8E:93:55:47:9C:92:C9:7A:C3:A5:C1:D2:56:99:78:32:39:67:4C: |
|              | B4:4D:0C:52:20                                                                    |
| Self-signed  | no                                                                                |
| Chain length | 4                                                                                 |
+--------------+-----------------------------------------------------------------------------------+
  Chain: CN=example.com <- CN=Cloudflare TLS Issuing ECC CA 3,O=SSL Corporation,C=US <- CN=SSL.com
    TLS Transit ECC CA R2,O=SSL Corporation,C=US <- CN=SSL.com TLS ECC Root CA 2022,O=SSL
    Corporation,C=US
+-----------------+----------------------------------+---------+-----------------------------------+
| Runtime         | Trust store                      | Verdict | Reason                            |
+-----------------+----------------------------------+---------+-----------------------------------+
| system/browser  | Windows certificate store (ROOT) | trusted | verified by Windows CryptoAPI /   |
|                 |                                  |         | Schannel                          |
| python/requests | certifi                          | trusted | chain verified against certifi    |
| python/ssl      | ssl default verify paths         | trusted | chain verified against ssl        |
|                 |                                  |         | default verify paths              |
| node            | Node built-in Mozilla CA         | trusted | chain verified against Node       |
|                 | (approximated by certifi)        |         | built-in Mozilla CA (approximated |
|                 |                                  |         | by certifi)                       |
| git             | schannel (system store)          | trusted | verified by Windows CryptoAPI /   |
|                 |                                  |         | Schannel                          |
+-----------------+----------------------------------+---------+-----------------------------------+

whytls is read-only: it never modifies configuration and sends no telemetry.
```

</details>

[Full machine-readable JSON example](https://github.com/jeeleonard9-art/whytls/blob/main/docs/examples/output.json)

## Support Matrix & CLI Reference

| Client | Proxy sources | `NO_PROXY` rules | CA trust source | TLS verdict |
| --- | --- | --- | --- | --- |
| Browser / OS | WinINET, macOS, GNOME | Partial (bypass lists only) | System store | Yes |
| curl | Environment | libcurl semantics | OS / `CURL_CA_BUNDLE` | Via system/Git |
| Git | Environment, `http.proxy` | libcurl semantics | `http.sslBackend`, `http.sslCAInfo` | Yes |
| pip / Python | Environment, pip `proxy` | Python semantics | certifi, `REQUESTS_CA_BUNDLE`, `SSL_CERT_FILE` | Yes |
| Node.js / npm | Environment, npm proxy | npm semantics | Built-in bundle (approximated by certifi), `NODE_EXTRA_CA_CERTS` | Yes |

TLS probe transports: direct, HTTP `CONNECT`, and SOCKS5/SOCKS5H (RFC 1928/1929; no-auth or username/password; `socks5://` resolves DNS locally, `socks5h://` remotely).

<details>
<summary>All options and exit codes</summary>

```text
whytls [URL] [--offline] [--json] [--timeout SECONDS] [--strict|--check] [--no-color] [--version]
```

| Argument / option | Description |
| --- | --- |
| `URL` | HTTPS URL or `host[:port]`. Only `https://` targets are supported. |
| `--offline` | Scan configuration and evaluate `NO_PROXY` without opening any network socket. |
| `--json` | Emit a stable JSON document (schema version 1.0). |
| `--timeout SECONDS` | Network timeout per connection (default: 10, maximum: 600). |
| `--strict`, `--check` | Exit with code `3` if proxy conflicts/warnings, routing divergence, or a failed or untrusted TLS result are found. |
| `--no-color` | Disable ANSI colors. `NO_COLOR` and `TERM=dumb` are also respected. |
| `--version` | Print the version and exit. |

| Exit code | Meaning |
| --- | --- |
| `0` | Diagnostics completed (or no issues found under `--strict`/`--check`) |
| `1` | Unexpected internal error |
| `2` | Invalid arguments |
| `3` | Issues found under `--strict`/`--check` |
| `130` | Interrupted |

</details>

## Privacy & Limitations

- **Never modifies anything:** no configuration files, environment variables, registry keys, or certificate stores are written.
- **Zero telemetry:** nothing is uploaded. In online mode, whytls performs a TLS handshake with the target; if a proxy is configured, it first sends an HTTP `CONNECT` or SOCKS5 connection setup request to the proxy. It never sends HTTP application requests.
- **Redacted by default:** proxy credentials, tokens, API keys, and authorization headers are masked as `***` in text, JSON, and errors.
- **Before sharing:** hostnames and file paths are not masked, so review a report before posting it.

**Limitations in v0.1.2**

- `socks4://` proxies are not supported by the TLS probe yet; use `socks5://` or `socks5h://`.
- PAC URLs (`AutoConfigURL`) are detected and displayed, but PAC JavaScript is not executed.
- Intentionally non-mutating: whytls diagnoses and never fixes configuration.

**Roadmap**

- **v0.1.x:** fix reported edge cases on Windows, macOS, Linux, and WSL2, with a regression fixture for each.
- **v0.2.0:** PAC evaluation, WPAD reporting, custom corporate CA comparison, SARIF/Markdown output.
- **v1.0.0:** stable CLI and JSON schema with a compatibility policy.

## Development

```bash
git clone https://github.com/jeeleonard9-art/whytls.git
cd whytls
pip install -e ".[dev]"
pytest -v
```

812 tests passing on Python 3.9 and 3.13; GitHub Actions CI runs on Windows, Linux, and macOS (Python 3.9–3.12).

## Contributing

Bug reports and pull requests are welcome. Include your OS, the command you ran, the output of `whytls <url> --json --offline`, and the exact error from the failing tool.

## License

[MIT](https://github.com/jeeleonard9-art/whytls/blob/main/LICENSE) © 2026 jeeleonard9-art
