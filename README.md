# whytls

[![PyPI version](https://img.shields.io/pypi/v/whytls.svg)](https://pypi.org/project/whytls/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://github.com/jeeleonard9-art/whytls/blob/main/LICENSE)
[![Python versions](https://img.shields.io/pypi/pyversions/whytls.svg)](https://pypi.org/project/whytls/)
[![CI](https://github.com/jeeleonard9-art/whytls/actions/workflows/ci.yml/badge.svg)](https://github.com/jeeleonard9-art/whytls/actions/workflows/ci.yml)

Read-only CLI that explains why the same HTTPS URL works in your browser but fails in curl, git, pip, and Node — comparing proxy decisions, NO_PROXY rules, and CA trust stores side by side.

## The problem

A page loads in Chrome or Edge, but the same host fails from the command line:

```text
# pip / Python
pip._vendor.urllib3.exceptions.SSLError: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate

# curl
curl: (60) SSL certificate problem: unable to get local issuer certificate

# git
fatal: unable to access 'https://github.com/...': SSL certificate problem: unable to get local issuer certificate

# Node.js / npm
npm error code UNABLE_TO_GET_ISSUER_CERT_LOCALLY
npm error errno UNABLE_TO_GET_ISSUER_CERT_LOCALLY
```

Other common variants include `self-signed certificate in certificate chain`, `curl: (56) CONNECT tunnel failed`, and timeouts that only affect some tools. The cause is rarely the URL itself. It is usually spread across several configuration sources that each client reads differently:

- Browsers follow the **system proxy** (Windows WinINET, macOS system proxy, GNOME settings) or a PAC file. Most CLI tools only read `HTTPS_PROXY` / `https_proxy`, or their own config files.
- `NO_PROXY` is parsed differently by curl/Git (libcurl), Python (`urllib`/requests) and npm. The same rule can mean "bypass" for one client and "use the proxy" for another.
- TLS-inspecting proxies re-sign connections with a corporate root that IT installs in the **OS trust store**. Python/pip typically trust **certifi**, and Node.js trusts its **built-in Mozilla bundle**, neither of which contains that root by default.
- Workarounds such as `NODE_TLS_REJECT_UNAUTHORIZED=0`, npm `strict-ssl=false`, Git `http.sslVerify=false` or pip `trusted-host` disable verification silently.

`whytls` collects these inputs and shows them side by side in one report.

## Typical scenarios

### 1. Corporate TLS inspection proxy

Your laptop is behind Zscaler, Netskope or a similar inspecting proxy. The browser trusts the corporate root from the OS store, but `pip install` and `npm install` fail with `unable to get local issuer certificate`. `whytls` lists which trust source each runtime uses, performs a read-only TLS handshake with the target, and shows a per-runtime verdict for the certificate chain that was actually presented. It also flags settings that turn verification off.

### 2. Split-tunnel VPN and divergent `NO_PROXY` rules

`HTTPS_PROXY` points at a local or corporate proxy and `NO_PROXY` is set to `*`, a bare domain, a leading-dot suffix, a CIDR or a `host:port` rule. curl and Git may go direct while npm still uses the proxy, or the reverse. `whytls <url> --offline` evaluates the target against each client's `NO_PROXY` semantics and reports which clients disagree, without opening a network connection.

### 3. Windows system proxy or local proxy client vs. CLI environment variables

On Windows, the browser uses the WinINET proxy configured in Internet Options (often set by a local proxy client), while PowerShell, Git Bash or WSL sessions have no `HTTPS_PROXY`, or have a stale one pointing at a loopback port. `whytls` reads the WinINET settings read-only, compares them with environment variables and Git/npm/pip configuration, and flags mismatches, OS-only proxies, PAC configuration and loopback proxies that are unreachable from another network namespace (for example WSL2 NAT mode or containers).

## Read-Only & Privacy Guarantee

- **Strictly read-only.** `whytls` never modifies configuration files, environment variables, registry keys or certificate stores. It only reads them. Windows registry access is read-only, and helper commands it runs (such as `git config --list --show-origin` and `scutil --proxy`) are read-only queries.
- **Zero configuration mutation.** `whytls` diagnoses; it does not "fix". It never writes proxy settings, CA bundles or shell profiles.
- **Zero telemetry.** Nothing is uploaded. Unless `--offline` is used, the only network activity is a TLS handshake with the target URL you name, either directly or tunnelled through the configured HTTPS proxy with HTTP `CONNECT`. No HTTP request is sent to the target.
- **Redacted by default.** Credentials in proxy URLs (`user:pass@`), `Bearer`/`Basic` tokens, `Authorization` / `Proxy-Authorization` headers, API keys and common token formats are masked as `***` in text output, `--json` output and error messages, including internal errors.

Review any report before sharing it publicly; hostnames and file paths are part of the diagnosis and are not masked.

## Installation

Requires Python 3.9 or later. Runtime dependencies: `cryptography` and `certifi`.

```bash
pip install whytls
```

Or run it without installing:

```bash
uvx whytls https://example.com
```

> Note: at the time of writing, `whytls` is not yet published on PyPI. Until the first release, install from source:
>
> ```bash
> git clone https://github.com/jeeleonard9-art/whytls.git
> cd whytls
> pip install .
> ```

## Usage

```text
whytls [URL] [--offline] [--json] [--timeout SECONDS] [--no-color] [--version]
```

`whytls` has no subcommands. `python -m whytls` is equivalent to the `whytls` command.

| Argument / option | Description |
| --- | --- |
| `URL` | Target HTTPS URL or `host[:port]`. A bare host is treated as `https://`. Only `https://` targets are supported. |
| `--offline` | Local-only mode: scan configuration and evaluate `NO_PROXY` rules without opening any network socket. |
| `--json` | Emit a stable JSON document (schema version 1.0) instead of text. |
| `--timeout SECONDS` | Network timeout per connection (default: 10, maximum: 600). |
| `--no-color` | Disable ANSI colors. `NO_COLOR` and `TERM=dumb` are also respected. |
| `--version` | Print the version and exit. |

If no `URL` is given, `whytls` performs a local scan and does not touch the network.

Exit codes: `0` diagnostics completed, `2` invalid arguments, `1` unexpected internal error, `130` interrupted.

### Basic check

```bash
whytls https://example.com
```

```text
whytls 0.1.0 - read-only HTTPS proxy / NO_PROXY / CA diagnostics
Target: https://example.com    Mode: online    Platform: Linux

== Summary ==
  * 0 proxy setting(s) discovered; 0 conflict/pitfall warning(s).
  * All clients agree: direct.
  * TLS handshake succeeded; no runtime rejected the certificate.

== Proxy Sources & Conflicts ==
  No proxy settings found in environment, OS, Git, npm or pip.
  No proxy conflicts detected.
  note: Linux desktop proxy: gsettings not installed; using environment only

== Client Routing & NO_PROXY Decisions ==
+-----------------+----------+------------+---------------+--------------+---------------------------------------------+
| Client          | Decision | Proxy from | NO_PROXY from | Matched rule | Why                                         |
+-----------------+----------+------------+---------------+--------------+---------------------------------------------+
| curl            | direct   | -          | -             | -            | no proxy configured for https, so the       |
|                 |          |            |               |              | connection is direct                        |
| git             | direct   | -          | -             | -            | no proxy configured for https, so the       |
|                 |          |            |               |              | connection is direct                        |
| python/requests | direct   | -          | -             | -            | no proxy configured for https, so the       |
|                 |          |            |               |              | connection is direct                        |
| node/npm        | direct   | -          | -             | -            | no proxy configured for https, so the       |
|                 |          |            |               |              | connection is direct                        |
+-----------------+----------+------------+---------------+--------------+---------------------------------------------+
  All evaluated clients agree: direct

== Runtime CA Stores & Security Warnings ==
+------------+--------------------------+------------------------------------------------------------------------------+
| Runtime    | Trust source             | Details                                                                      |
+------------+--------------------------+------------------------------------------------------------------------------+
| system     | OpenSSL default paths    | /etc/ssl/certs/ca-certificates.crt (148 certs)                               |
| python/pip | requests bundle: certifi | /tmp/whytls-venv/lib/python3.13/site-packages/certifi/cacert.pem (113 certs) |
| node/npm   | built-in + extras        | Mozilla CA bundle compiled into Node.js                                      |
| git        | Git TLS settings         | backend=openssl (default for Linux)                                          |
+------------+--------------------------+------------------------------------------------------------------------------+
  No CA/TLS security warnings.

== TLS Handshake & Trust Matrix ==
  Connected to example.com:443 via direct; TLSv1.3, cipher TLS_AES_256_GCM_SHA384
+--------------+-------------------------------------------------------------------------------------------------+
| Certificate  | Value                                                                                           |
+--------------+-------------------------------------------------------------------------------------------------+
| Subject      | CN=example.com                                                                                  |
| Issuer       | CN=Cloudflare TLS Issuing ECC CA 3,O=SSL Corporation,C=US                                       |
| SAN          | example.com, *.example.com                                                                      |
| Valid from   | 2026-11-24T23:48:34+00:00                                                                       |
| Valid until  | 2027-02-22T23:53:08+00:00                                                                       |
| SHA-256      | 56:98:69:96:43:6E:5E:FD:8E:93:55:47:9C:92:C9:7A:C3:A5:C1:D2:56:99:78:32:39:67:4C:B4:4D:0C:52:20 |
| Self-signed  | no                                                                                              |
| Chain length | 4                                                                                               |
+--------------+-------------------------------------------------------------------------------------------------+
  Chain: CN=example.com <- CN=Cloudflare TLS Issuing ECC CA 3,O=SSL Corporation,C=US <- CN=SSL.com TLS Transit ECC CA R2,O=SSL Corporation,C=US <- CN=SSL.com TLS ECC Root CA 2022,O=SSL Corporation,C=US
+-----------------+--------------------------------------------+---------+---------------------------------------------+
| Runtime         | Trust store                                | Verdict | Reason                                      |
+-----------------+--------------------------------------------+---------+---------------------------------------------+
| system/browser  | OpenSSL default paths                      | trusted | chain verified against OpenSSL default      |
|                 |                                            |         | paths                                       |
| python/requests | certifi                                    | trusted | chain verified against certifi              |
| python/ssl      | ssl default verify paths                   | trusted | chain verified against ssl default verify   |
|                 |                                            |         | paths                                       |
| node            | Node built-in Mozilla CA (approximated by  | trusted | chain verified against Node built-in        |
|                 | certifi)                                   |         | Mozilla CA (approximated by certifi)        |
| git             | openssl default (openssl backend)          | trusted | chain verified against openssl default      |
|                 |                                            |         | (openssl backend)                           |
+-----------------+--------------------------------------------+---------+---------------------------------------------+

whytls is read-only: it never modifies configuration and sends no telemetry.
```

### Real Windows output (GitHub Actions `windows-latest`)

The following is the real output of `whytls https://example.com --no-color` captured on the GitHub Actions `windows-latest` runner (Python 3.12) and saved as the `whytls-windows-example-output` artifact. Line endings were normalized from CRLF to LF.

```text
whytls 0.1.0 - read-only HTTPS proxy / NO_PROXY / CA diagnostics
Target: https://example.com    Mode: online    Platform: Windows

== Summary ==
  * 1 proxy setting(s) discovered; 0 conflict/pitfall warning(s).
  * All clients agree: direct.
  * TLS handshake succeeded; no runtime rejected the certificate.

== Proxy Sources & Conflicts ==
+--------+-------------+------+-------+------------------------------------------------------------------+
| Source | Setting     | Kind | Value | Origin                                                           |
+--------+-------------+------+-------+------------------------------------------------------------------+
| os     | ProxyEnable | flag | 0     | HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings |
+--------+-------------+------+-------+------------------------------------------------------------------+
  No proxy conflicts detected.

== Client Routing & NO_PROXY Decisions ==
+-----------------+----------+------------+---------------+--------------+---------------------------------------------+
| Client          | Decision | Proxy from | NO_PROXY from | Matched rule | Why                                         |
+-----------------+----------+------------+---------------+--------------+---------------------------------------------+
| curl            | direct   | -          | -             | -            | no proxy configured for https, so the       |
|                 |          |            |               |              | connection is direct                        |
| git             | direct   | -          | -             | -            | no proxy configured for https, so the       |
|                 |          |            |               |              | connection is direct                        |
| python/requests | direct   | -          | -             | -            | no proxy configured for https, so the       |
|                 |          |            |               |              | connection is direct                        |
| node/npm        | direct   | -          | -             | -            | no proxy configured for https, so the       |
|                 |          |            |               |              | connection is direct                        |
+-----------------+----------+------------+---------------+--------------+---------------------------------------------+
  All evaluated clients agree: direct

== Runtime CA Stores & Security Warnings ==
+------------+--------------------------------------------+------------------------------------------------------------+
| Runtime    | Trust source                               | Details                                                    |
+------------+--------------------------------------------+------------------------------------------------------------+
| system     | Windows certificate store (ROOT); 11 roots | -                                                          |
| python/pip | requests bundle: certifi                   | C:\hostedtoolcache\windows\Python\3.12.10\x64\Lib\site-pac |
|            |                                            | kages\certifi\cacert.pem (113 certs)                       |
| node/npm   | built-in + extras                          | Mozilla CA bundle compiled into Node.js                    |
| git        | Git TLS settings                           | backend=schannel (default for Windows)                     |
+------------+--------------------------------------------+------------------------------------------------------------+
  No CA/TLS security warnings.

== TLS Handshake & Trust Matrix ==
  Connected to example.com:443 via direct; TLSv1.3, cipher TLS_AES_256_GCM_SHA384
+--------------+-------------------------------------------------------------------------------------------------+
| Certificate  | Value                                                                                           |
+--------------+-------------------------------------------------------------------------------------------------+
| Subject      | CN=example.com                                                                                  |
| Issuer       | CN=Cloudflare TLS Issuing ECC CA 3,O=SSL Corporation,C=US                                       |
| SAN          | example.com, *.example.com                                                                      |
| Valid from   | 2026-11-24T23:48:34+00:00                                                                       |
| Valid until  | 2027-02-22T23:53:08+00:00                                                                       |
| SHA-256      | 56:98:69:96:43:6E:5E:FD:8E:93:55:47:9C:92:C9:7A:C3:A5:C1:D2:56:99:78:32:39:67:4C:B4:4D:0C:52:20 |
| Self-signed  | no                                                                                              |
| Chain length | 1                                                                                               |
+--------------+-------------------------------------------------------------------------------------------------+
+-----------------+--------------------------------------------+---------+---------------------------------------------+
| Runtime         | Trust store                                | Verdict | Reason                                      |
+-----------------+--------------------------------------------+---------+---------------------------------------------+
| system/browser  | Windows certificate store (ROOT)           | trusted | chain verified against Windows certificate  |
|                 |                                            |         | store (ROOT)                                |
| python/requests | certifi                                    | trusted | chain verified against certifi              |
| python/ssl      | ssl default verify paths                   | trusted | chain verified against ssl default verify   |
|                 |                                            |         | paths                                       |
| node            | Node built-in Mozilla CA (approximated by  | trusted | chain verified against Node built-in        |
|                 | certifi)                                   |         | Mozilla CA (approximated by certifi)        |
| git             | schannel (system store)                    | trusted | chain verified against schannel (system     |
|                 |                                            |         | store)                                      |
+-----------------+--------------------------------------------+---------+---------------------------------------------+

whytls is read-only: it never modifies configuration and sends no telemetry.
```

### Machine-readable JSON

```bash
whytls https://example.com --json
```

```json
{
  "schema_version": "1.0",
  "tool": "whytls",
  "version": "0.1.0",
  "offline": false,
  "platform": "Linux",
  "wsl": false,
  "target": {
    "url": "https://example.com",
    "scheme": "https",
    "host": "example.com",
    "port": 443
  },
  "summary": [
    "0 proxy setting(s) discovered; 0 conflict/pitfall warning(s).",
    "All clients agree: direct.",
    "TLS handshake succeeded; no runtime rejected the certificate."
  ],
  "proxy_sources": {
    "entries": [],
    "conflicts": [],
    "notes": [
      "Linux desktop proxy: gsettings not installed; using environment only"
    ]
  },
  "client_routing": {
    "target": {
      "url": "https://example.com",
      "scheme": "https",
      "host": "example.com",
      "port": 443
    },
    "decisions": [
      {
        "client": "curl",
        "decision": "direct",
        "proxy": null,
        "proxy_source": null,
        "no_proxy": null,
        "no_proxy_source": null,
        "reason": "no proxy configured for https, so the connection is direct",
        "matched_rule": null
      },
      {
        "client": "git",
        "decision": "direct",
        "proxy": null,
        "proxy_source": null,
        "no_proxy": null,
        "no_proxy_source": null,
        "reason": "no proxy configured for https, so the connection is direct",
        "matched_rule": null
      },
      {
        "client": "python/requests",
        "decision": "direct",
        "proxy": null,
        "proxy_source": null,
        "no_proxy": null,
        "no_proxy_source": null,
        "reason": "no proxy configured for https, so the connection is direct",
        "matched_rule": null
      },
      {
        "client": "node/npm",
        "decision": "direct",
        "proxy": null,
        "proxy_source": null,
        "no_proxy": null,
        "no_proxy_source": null,
        "reason": "no proxy configured for https, so the connection is direct",
        "matched_rule": null
      }
    ],
    "divergence": false,
    "groups": {
      "proxy": [],
      "direct": [
        "curl",
        "git",
        "python/requests",
        "node/npm"
      ]
    }
  },
  "ca_stores": {
    "system": {
      "platform": "Linux",
      "openssl_cafile": "/usr/lib/ssl/cert.pem",
      "openssl_capath": "/usr/lib/ssl/certs",
      "env_ssl_cert_file": "/usr/lib/ssl/cert.pem",
      "env_ssl_cert_dir": "/usr/lib/ssl/certs",
      "bundles": [
        {
          "path": "/etc/ssl/certs/ca-certificates.crt",
          "exists": true,
          "certificates": 148
        }
      ],
      "store": "OpenSSL default paths"
    },
    "python": {
      "env": {
        "REQUESTS_CA_BUNDLE": null,
        "CURL_CA_BUNDLE": null,
        "SSL_CERT_FILE": null,
        "SSL_CERT_DIR": null
      },
      "certifi": {
        "path": "/tmp/whytls-venv/lib/python3.13/site-packages/certifi/cacert.pem",
        "exists": true,
        "certificates": 113
      },
      "pip_cert": null,
      "pip_trusted_host": null,
      "requests_bundle": {
        "path": "/tmp/whytls-venv/lib/python3.13/site-packages/certifi/cacert.pem",
        "exists": true,
        "certificates": 113
      },
      "requests_bundle_source": "certifi",
      "ssl_default": "system default verify paths (ssl.create_default_context)"
    },
    "node": {
      "builtin": "Mozilla CA bundle compiled into Node.js",
      "NODE_EXTRA_CA_CERTS": null,
      "NODE_USE_SYSTEM_CA": null,
      "NODE_OPTIONS": null,
      "NODE_TLS_REJECT_UNAUTHORIZED": null,
      "npm_cafile": null,
      "npm_strict_ssl": null
    },
    "git": {
      "http.sslBackend": "openssl",
      "backend_source": "default for Linux",
      "http.sslCAInfo": null,
      "http.sslCAPath": null,
      "http.sslVerify": null,
      "GIT_SSL_CAINFO": null,
      "GIT_SSL_NO_VERIFY": null,
      "trust_store": "OpenSSL CA bundle (http.sslCAInfo or bundled ca-bundle.crt)",
      "trust_store_ownership": "openssl: verifies against the CA bundle shipped with Git (mingw64/etc/ssl/certs/ca-bundle.crt) or http.sslCAPath; it does NOT read the Windows Certificate Store.",
      "uses_windows_store": false,
      "sslCAInfo_effective": false
    },
    "warnings": []
  },
  "tls": {
    "attempted": true,
    "host": "example.com",
    "port": 443,
    "via": "direct",
    "proxy": null,
    "success": true,
    "error": null,
    "tls_version": "TLSv1.3",
    "cipher": "TLS_AES_256_GCM_SHA384",
    "certificate": {
      "subject": "CN=example.com",
      "issuer": "CN=Cloudflare TLS Issuing ECC CA 3,O=SSL Corporation,C=US",
      "issuer_organization": "SSL Corporation",
      "san_dns": [
        "example.com",
        "*.example.com"
      ],
      "san_ip": [],
      "not_before": "2026-11-24T23:48:34+00:00",
      "not_after": "2027-02-22T23:53:08+00:00",
      "expired": false,
      "not_yet_valid": false,
      "serial": "77288510df7e2b1d5b1ebc349a11db61",
      "sha256": "56:98:69:96:43:6E:5E:FD:8E:93:55:47:9C:92:C9:7A:C3:A5:C1:D2:56:99:78:32:39:67:4C:B4:4D:0C:52:20",
      "self_signed": false,
      "signature_algorithm": "sha256"
    },
    "chain": [
      {
        "subject": "CN=example.com",
        "issuer": "CN=Cloudflare TLS Issuing ECC CA 3,O=SSL Corporation,C=US",
        "issuer_organization": "SSL Corporation",
        "san_dns": [
          "example.com",
          "*.example.com"
        ],
        "san_ip": [],
        "not_before": "2026-11-24T23:48:34+00:00",
        "not_after": "2027-02-22T23:53:08+00:00",
        "expired": false,
        "not_yet_valid": false,
        "serial": "77288510df7e2b1d5b1ebc349a11db61",
        "sha256": "56:98:69:96:43:6E:5E:FD:8E:93:55:47:9C:92:C9:7A:C3:A5:C1:D2:56:99:78:32:39:67:4C:B4:4D:0C:52:20",
        "self_signed": false,
        "signature_algorithm": "sha256"
      },
      {
        "subject": "CN=Cloudflare TLS Issuing ECC CA 3,O=SSL Corporation,C=US",
        "issuer": "CN=SSL.com TLS Transit ECC CA R2,O=SSL Corporation,C=US",
        "issuer_organization": "SSL Corporation",
        "san_dns": [],
        "san_ip": [],
        "not_before": "2025-05-29T19:49:45+00:00",
        "not_after": "2035-05-27T19:49:44+00:00",
        "expired": false,
        "not_yet_valid": false,
        "serial": "31eee88afb87cd9ef8336604743f9b27",
        "sha256": "F1:5F:29:AB:EF:73:AA:4D:D9:AB:75:4B:AE:AE:36:85:BD:D3:87:4B:46:B5:25:07:11:77:62:86:85:71:80:26",
        "self_signed": false,
        "signature_algorithm": "sha384"
      },
      {
        "subject": "CN=SSL.com TLS Transit ECC CA R2,O=SSL Corporation,C=US",
        "issuer": "CN=SSL.com TLS ECC Root CA 2022,O=SSL Corporation,C=US",
        "issuer_organization": "SSL Corporation",
        "san_dns": [],
        "san_ip": [],
        "not_before": "2022-10-21T17:02:23+00:00",
        "not_after": "2037-10-17T17:02:22+00:00",
        "expired": false,
        "not_yet_valid": false,
        "serial": "604d8af8d00ba8748b955853172c5f2e",
        "sha256": "5D:1B:C3:99:27:4E:64:9E:1C:72:69:7D:E9:1A:54:AD:72:50:88:C5:22:1C:B6:1E:17:EE:9C:29:0B:C4:2A:92",
        "self_signed": false,
        "signature_algorithm": "sha384"
      },
      {
        "subject": "CN=SSL.com TLS ECC Root CA 2022,O=SSL Corporation,C=US",
        "issuer": "CN=AAA Certificate Services,O=Comodo CA Limited,L=Salford,ST=Greater Manchester,C=GB",
        "issuer_organization": "Comodo CA Limited",
        "san_dns": [],
        "san_ip": [],
        "not_before": "2025-08-01T00:00:00+00:00",
        "not_after": "2028-12-31T23:59:59+00:00",
        "expired": false,
        "not_yet_valid": false,
        "serial": "173dca60ea9f8e1026dafcd72810e48e",
        "sha256": "BA:06:D3:D3:E3:48:FC:E7:47:8C:C8:4B:42:2D:0E:63:8E:9E:22:1E:F1:A0:B5:3A:DC:14:CC:70:E0:4B:8A:B8",
        "self_signed": false,
        "signature_algorithm": "sha256"
      }
    ],
    "trust": [
      {
        "runtime": "system/browser",
        "store": "OpenSSL default paths",
        "verdict": "trusted",
        "reason": "chain verified against OpenSSL default paths"
      },
      {
        "runtime": "python/requests",
        "store": "certifi",
        "verdict": "trusted",
        "reason": "chain verified against certifi"
      },
      {
        "runtime": "python/ssl",
        "store": "ssl default verify paths",
        "verdict": "trusted",
        "reason": "chain verified against ssl default verify paths"
      },
      {
        "runtime": "node",
        "store": "Node built-in Mozilla CA (approximated by certifi)",
        "verdict": "trusted",
        "reason": "chain verified against Node built-in Mozilla CA (approximated by certifi)",
        "approximate": true
      },
      {
        "runtime": "git",
        "store": "openssl default (openssl backend)",
        "verdict": "trusted",
        "reason": "chain verified against openssl default (openssl backend)"
      }
    ],
    "notes": []
  }
}
```

### Offline inspection

```bash
whytls --offline
whytls https://intranet.corp.example --offline
```

```text
whytls 0.1.0 - read-only HTTPS proxy / NO_PROXY / CA diagnostics
Target: (none)    Mode: offline (no network access)    Platform: Linux

== Summary ==
  * 0 proxy setting(s) discovered; 0 conflict/pitfall warning(s).
  * TLS handshake skipped: no target URL given.

== Proxy Sources & Conflicts ==
  No proxy settings found in environment, OS, Git, npm or pip.
  No proxy conflicts detected.
  note: Linux desktop proxy: gsettings not installed; using environment only

== Client Routing & NO_PROXY Decisions ==
  Provide a target URL to evaluate per-client proxy/direct decisions,
  e.g. whytls https://example.com --offline

== Runtime CA Stores & Security Warnings ==
+------------+--------------------------+------------------------------------------------------------------------------+
| Runtime    | Trust source             | Details                                                                      |
+------------+--------------------------+------------------------------------------------------------------------------+
| system     | OpenSSL default paths    | /etc/ssl/certs/ca-certificates.crt (148 certs)                               |
| python/pip | requests bundle: certifi | /tmp/whytls-venv/lib/python3.13/site-packages/certifi/cacert.pem (113 certs) |
| node/npm   | built-in + extras        | Mozilla CA bundle compiled into Node.js                                      |
| git        | Git TLS settings         | backend=openssl (default for Linux)                                          |
+------------+--------------------------+------------------------------------------------------------------------------+
  No CA/TLS security warnings.

== TLS Handshake & Trust Matrix ==
  Skipped: no target URL given

whytls is read-only: it never modifies configuration and sends no telemetry.
```

### Clients disagreeing on `NO_PROXY`

```bash
HTTPS_PROXY='http://alice:***@proxy.corp.example:8080' NO_PROXY='*' \
  whytls https://api.corp.example --offline --no-color
```

```text
whytls 0.1.0 - read-only HTTPS proxy / NO_PROXY / CA diagnostics
Target: https://api.corp.example    Mode: offline (no network access)    Platform: Linux

== Summary ==
  * 2 proxy setting(s) discovered; 0 conflict/pitfall warning(s).
  * Clients DISAGREE on routing: proxy=[node/npm] direct=[curl, git, python/requests].
  * TLS handshake skipped: --offline mode (no network sockets opened).

== Proxy Sources & Conflicts ==
+--------+-------------+----------+----------------------------------------+-------------+
| Source | Setting     | Kind     | Value                                  | Origin      |
+--------+-------------+----------+----------------------------------------+-------------+
| env    | HTTPS_PROXY | proxy    | http://***:***@proxy.corp.example:8080 | environment |
| env    | NO_PROXY    | no_proxy | *                                      | environment |
+--------+-------------+----------+----------------------------------------+-------------+
  No proxy conflicts detected.
  note: Linux desktop proxy: gsettings not installed; using environment only

== Client Routing & NO_PROXY Decisions ==
+-----------------+----------+-------------+---------------+--------------+--------------------------------------------+
| Client          | Decision | Proxy from  | NO_PROXY from | Matched rule | Why                                        |
+-----------------+----------+-------------+---------------+--------------+--------------------------------------------+
| curl            | direct   | HTTPS_PROXY | NO_PROXY      | *            | api.corp.example matches NO_PROXY rule '*' |
|                 |          |             |               |              | from NO_PROXY, so curl bypasses the proxy  |
| git             | direct   | HTTPS_PROXY | NO_PROXY      | *            | api.corp.example matches NO_PROXY rule '*' |
|                 |          |             |               |              | from NO_PROXY, so git bypasses the proxy   |
| python/requests | direct   | HTTPS_PROXY | NO_PROXY      | *            | api.corp.example matches NO_PROXY rule '*' |
|                 |          |             |               |              | from NO_PROXY, so python/requests bypasses |
|                 |          |             |               |              | the proxy                                  |
| node/npm        | proxy    | https_proxy | NO_PROXY      | -            | proxy                                      |
|                 |          |             |               |              | http://***:***@proxy.corp.example:8080     |
|                 |          |             |               |              | from https_proxy is used; NO_PROXY (*)     |
|                 |          |             |               |              | does not match host api.corp.example under |
|                 |          |             |               |              | node/npm rules                             |
+-----------------+----------+-------------+---------------+--------------+--------------------------------------------+
  DIVERGENCE: clients disagree for this URL.
    via proxy: node/npm
    direct:    curl, git, python/requests

== Runtime CA Stores & Security Warnings ==
+------------+--------------------------+------------------------------------------------------------------------------+
| Runtime    | Trust source             | Details                                                                      |
+------------+--------------------------+------------------------------------------------------------------------------+
| system     | OpenSSL default paths    | /etc/ssl/certs/ca-certificates.crt (148 certs)                               |
| python/pip | requests bundle: certifi | /tmp/whytls-venv/lib/python3.13/site-packages/certifi/cacert.pem (113 certs) |
| node/npm   | built-in + extras        | Mozilla CA bundle compiled into Node.js                                      |
| git        | Git TLS settings         | backend=openssl (default for Linux)                                          |
+------------+--------------------------+------------------------------------------------------------------------------+
  No CA/TLS security warnings.

== TLS Handshake & Trust Matrix ==
  Skipped: --offline mode (no network sockets opened)

whytls is read-only: it never modifies configuration and sends no telemetry.
```

## Multi-client support matrix

Legend: **Yes** = inspected or evaluated by `whytls`; **Partial** = read for comparison, but the client's own decision logic is not fully modelled; **No** = not covered; **N/A** = not applicable.

| Client | Proxy sources read | `NO_PROXY` decision evaluated | CA trust source listed | Per-runtime TLS trust verdict |
| --- | --- | --- | --- | --- |
| Browser / OS (Windows WinINET, macOS system proxy, GNOME) | Yes (read-only; PAC files are reported, not evaluated) | Partial (system proxy bypass lists are read for comparison; browser matching rules are not modelled) | Yes (system store, shown as `system/browser`) | Yes (system store verdict) |
| curl | Yes (environment variables) | Yes (libcurl semantics) | Yes (OS / `CURL_CA_BUNDLE`) | Via the system/Git OpenSSL verdicts; curl is not probed as a separate process |
| Git | Yes (environment + `http.proxy`, `http.<url>.proxy`) | Yes (libcurl semantics) | Yes (`http.sslBackend`, `http.sslCAInfo`) | Yes |
| pip / Python | Yes (environment + pip `proxy` / `PIP_PROXY`) | Yes (Python `urllib`/requests semantics) | Yes (certifi, `REQUESTS_CA_BUNDLE`, `SSL_CERT_FILE`, pip `cert`) | Yes (`python/requests` and `python/ssl`) |
| Node.js / npm | Yes (environment + npm `proxy` / `https-proxy`) | Yes (npm semantics) | Yes (built-in Mozilla bundle, `NODE_EXTRA_CA_CERTS`, `NODE_USE_SYSTEM_CA`, npm `cafile`) | Yes (Node built-in bundle, approximated by certifi) |

The per-client `NO_PROXY` differences that `whytls` models (for example `*`, CIDR rules, `host:port` rules and case sensitivity) are documented in the repository README's client support matrix.

## How it compares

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

## Roadmap

Planned; subject to change based on real user reports.

**v0.1.x — stabilization**
- Fix edge cases reported against proxy, `NO_PROXY` and CA parsing on Windows, macOS, Linux and WSL2.
- Add regression fixtures for every confirmed bug report.
- Keep the JSON schema (version 1.0) stable within 0.1.x.

**v0.2.0 — expansions**
- Read-only PAC file evaluation, to compare browser PAC decisions with CLI routing.
- Windows proxy auto-detect (WPAD) reporting.
- Optional comparison against a user-supplied corporate CA bundle.
- SOCKS proxy handshake support in the TLS probe.
- SARIF / Markdown report formats.

**v1.0.0 — stable**
- Documented, stable CLI and JSON schema.
- Cross-platform behaviour verified on Windows, macOS and Linux in CI.
- Compatibility policy for future schema changes.

## Contributing

Bug reports and pull requests are welcome. When reporting a proxy or TLS problem, please include:

- your OS (and whether you are inside WSL2, a container or a remote shell);
- the command you ran;
- the output of `whytls <url> --json --offline` (redacted by default, but please review it);
- the exact error message from the failing tool.

Development setup:

```bash
git clone https://github.com/jeeleonard9-art/whytls.git
cd whytls
pip install -e ".[dev]"
pytest -v
```

## License

[MIT](https://github.com/jeeleonard9-art/whytls/blob/main/LICENSE) © 2026 jeeleonard9-art
