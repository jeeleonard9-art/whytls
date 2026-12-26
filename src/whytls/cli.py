"""Command-line interface for whytls."""

from __future__ import annotations

import argparse
import os
import platform
import socket
import sys
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import urlsplit

from . import __version__
from .ca_stores import discover_ca, trust_candidates
from .models import Finding
from .noproxy import evaluate_clients
from .proxy_scan import env_get_lower_preferred, normalize_proxy, scan_all, windows_override_bypass
from .windows_compat import configure_utf8_streams, detect_wsl_proxy_conflicts
from .redact import redact_text
from .report import SCHEMA_VERSION, build_json, render_text
from .tls_probe import probe

DESCRIPTION = (
    "Read-only CLI that explains why the same HTTPS URL works in your browser but fails "
    "in curl, git, pip, and Node - comparing proxy decisions, NO_PROXY rules, and CA trust "
    "stores side by side."
)

EPILOG = """Examples:
  whytls https://example.com            Scan config and run a read-only TLS handshake
  whytls https://example.com --json     Same, as machine-readable JSON
  whytls --offline                      Inspect local proxy/CA configuration only
  whytls https://intranet.corp --offline
                                        Evaluate NO_PROXY rules without any network access
  whytls https://example.com --timeout 5 --no-color

Exit codes:
  0  diagnostics completed (or no issues found under --strict/--check)
  3  issues found under --strict/--check (proxy conflicts/warnings, routing divergence, or untrusted/failed TLS)
  2  invalid arguments (bad URL, unsupported scheme, invalid timeout)
  1  unexpected internal error

Safety: whytls never modifies configuration, environment variables or certificate
stores, and never sends telemetry. Network access is limited to a TLS handshake
with the target URL (directly or via the configured HTTPS proxy) unless --offline.
Secrets in proxy URLs and headers are redacted in every output.
"""


def _emit_json_error(kind: str, message: str, code: int) -> None:
    """Write a redacted, valid JSON error document to stdout."""
    import json

    from .redact import redact_obj

    doc = {
        "schema_version": SCHEMA_VERSION,
        "tool": "whytls",
        "version": __version__,
        "error": {"type": kind, "message": str(message), "exit_code": code},
    }
    sys.stdout.write(json.dumps(redact_obj(doc), indent=2, ensure_ascii=False) + chr(10))



def _wants_json(argv: Optional[Sequence[str]]) -> bool:
    args = list(sys.argv[1:] if argv is None else argv)
    return "--json" in args


class UsageError(Exception):
    pass


class Parser(argparse.ArgumentParser):
    def error(self, message: str):  # type: ignore[override]
        if "--json" in sys.argv[1:]:
            _emit_json_error("usage", message, 2)
            sys.stderr.write(redact_text("whytls: error: %s\n" % message))
            raise SystemExit(2)
        self.print_usage(sys.stderr)
        sys.stderr.write(redact_text("whytls: error: %s\n" % message))
        sys.stderr.write("Try 'whytls --help' or run: whytls https://example.com --offline\n")
        raise SystemExit(2)


def build_parser() -> argparse.ArgumentParser:
    p = Parser(
        prog="whytls",
        description=DESCRIPTION,
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("url", nargs="?", help="target HTTPS URL (or host[:port]) to diagnose")
    p.add_argument("--offline", action="store_true",
                   help="local-only mode: never open a network socket")
    p.add_argument("--json", action="store_true", help="emit a stable JSON document instead of text")
    p.add_argument("--timeout", type=float, default=10.0, metavar="SECONDS",
                   help="network timeout in seconds (default: 10)")
    p.add_argument("--strict", "--check", dest="strict", action="store_true",
                   help="exit with code 3 if conflicts/warnings, routing divergence, or untrusted/failed TLS are found")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    p.add_argument("--version", action="version", version="whytls %s" % __version__)
    return p


def _reject_invalid_bracketed_host(url: str, netloc: str) -> None:
    """Reject a closed but invalid IPv6 literal such as a bracketed host [gg::1].

    Python 3.9.13, the newest 3.9 build the Windows GitHub runner installs,
    lets urllib accept that host. Newer interpreters raise ValueError.
    Validate the bracketed literal ourselves so every supported version
    reports the same usage error.
    """
    hostport = netloc.rsplit("@", 1)[-1]
    if not hostport.startswith("["):
        return
    end = hostport.find("]")
    import ipaddress
    bad = end < 0
    if not bad:
        literal = hostport[1:end]
        addr = literal.split("%", 1)[0]
        try:
            ipaddress.IPv6Address(addr)
        except ValueError:
            bad = True
    if bad:
        raise UsageError(
            "Invalid URL %s: malformed host (unclosed or invalid IPv6 literal?).\n"
            "  Example: whytls https://example.com   or   whytls https://[::1]/" % url
        )


def normalize_target(url: Optional[str]) -> Optional[str]:
    if url is None:
        return None
    u = url.strip()
    if not u:
        raise UsageError("Empty URL.\n  Example: whytls https://example.com")
    if "://" not in u:
        if ":" in u.split("/", 1)[0] and not u.split("/", 1)[0].replace(".", "").replace(":", "").isdigit():
            # could be host:port or scheme:something
            head = u.split("/", 1)[0]
            maybe_scheme, _, rest = head.partition(":")
            if rest and not rest.isdigit():
                raise UsageError(
                    "Unsupported URL scheme '%s:'. Only https:// URLs are supported.\n"
                    "  Example: whytls https://example.com" % maybe_scheme)
        u = "https://" + u
    try:
        parts = urlsplit(u)
        scheme = parts.scheme.lower()
        hostname = parts.hostname
    except ValueError:
        raise UsageError(
            "Invalid URL %s: malformed host (unclosed or invalid IPv6 literal?).\n"
            "  Example: whytls https://example.com   or   whytls https://[::1]/" % url)
    if scheme != "https":
        raise UsageError(
            "Unsupported URL scheme '%s:'. whytls diagnoses HTTPS targets only.\n"
            "  Example: whytls https://%s" % (scheme, parts.netloc or parts.path or "example.com"))
    if not hostname:
        raise UsageError("URL has no host: %s\n  Example: whytls https://example.com" % url)
    _reject_invalid_bracketed_host(url, parts.netloc)
    try:
        parts.port
    except ValueError:
        raise UsageError("Invalid port in URL: %s\n  Example: whytls https://example.com:8443" % url)
    return u


def _probe_proxy(env: Dict[str, str], target: str, routing: Optional[Dict[str, Any]]) -> Optional[str]:
    """Choose the proxy the probe should use: follow curl's environment decision."""
    if routing:
        for d in routing["decisions"]:
            if d["client"] == "curl":
                return d["proxy"] if d["decision"] == "proxy" else None
    for base in ("https_proxy", "all_proxy"):
        val, _ = env_get_lower_preferred(env, base)
        if val:
            return val
    return None


def _summary(report: Dict[str, Any]) -> List[str]:
    lines: List[str] = []
    conflicts = report["proxy_sources"]["conflicts"]
    n_warn = sum(1 for c in conflicts if c["level"] in ("warning", "error"))
    lines.append("%d proxy setting(s) discovered; %d conflict/pitfall warning(s)." % (
        len(report["proxy_sources"]["entries"]), n_warn))
    routing = report.get("client_routing")
    if routing:
        if routing["divergence"]:
            g = routing["groups"]
            lines.append("Clients DISAGREE on routing: proxy=[%s] direct=[%s]." % (
                ", ".join(g["proxy"]) or "-", ", ".join(g["direct"]) or "-"))
        else:
            dec = routing["decisions"][0]["decision"] if routing["decisions"] else "-"
            lines.append("All clients agree: %s." % dec)
    tun_adapters = report.get("tun_adapters") or []
    if tun_adapters:
        names = ", ".join(str(a.get("name") or "") for a in tun_adapters if isinstance(a, dict) and a.get("name"))
        if names:
            lines.append(
                "Active TUN/VPN adapter detected (%s): traffic may be intercepted at the NIC/OS layer; "
                "'direct' applies to configuration-level routing only." % names
            )
    cw = report["ca_stores"].get("warnings", [])
    if cw:
        lines.append("%d CA/TLS security warning(s)." % len(cw))
    tls = report.get("tls") or {}
    if tls.get("attempted"):
        if tls.get("success"):
            bad = [t["runtime"] for t in tls.get("trust", []) if t["verdict"] == "untrusted"]
            if bad:
                lines.append("TLS handshake succeeded, but certificate is NOT trusted by: %s." % ", ".join(bad))
            else:
                lines.append("TLS handshake succeeded; no runtime rejected the certificate.")
        else:
            err = tls.get("error") or {}
            lines.append("TLS handshake failed (%s): %s" % (err.get("stage"), err.get("message")))
    elif tls.get("skip_reason"):
        lines.append("TLS handshake skipped: %s." % tls["skip_reason"])
    return lines



def _windows_compat_findings(scan: Dict[str, Any], env: Dict[str, str], url: Optional[str],
                             existing: List[Finding]) -> List[Finding]:
    """Extra findings from windows_compat: WSL loopback proxies and WinINET bypass."""
    extra: List[Finding] = []
    entries = scan["entries"]
    proxy_urls: Dict[str, str] = {}
    sources: Dict[str, str] = {}
    for e in entries:
        if e.kind == "proxy" and e.value:
            key = "%s:%s" % (e.source, e.name)
            proxy_urls[key] = e.value
            sources[key] = key
    try:
        res = detect_wsl_proxy_conflicts(env, proxy_urls=proxy_urls or None)
    except Exception:  # pragma: no cover - defensive
        res = {"conflicts": []}
    seen = {(f.code, src) for f in existing for src in (f.sources or [""])}
    for c in res.get("conflicts", []):
        if c["code"] == "loopback-proxy":
            continue  # already reported by proxy_scan.detect_conflicts
        src = sources.get(c["name"], c["name"])
        if (c["code"], src) in seen or ("wsl-loopback-proxy", src) in seen:
            # Replace nothing; enrich only when the existing finding lacks host details.
            for f in existing:
                if f.code == "wsl-loopback-proxy" and src in f.sources and res.get("windows_host_ip") \
                        and res["windows_host_ip"] not in f.message and c["code"] == "wsl-loopback-proxy":
                    f.message = c["message"]
            continue
        extra.append(Finding(c["level"], c["code"], c["message"], [src]))
        seen.add((c["code"], src))

    if url:
        try:
            host = urlsplit(url).hostname or ""
        except ValueError:
            host = ""
        bypassed, rule = windows_override_bypass(host, entries) if host else (False, None)
        if bypassed:
            extra.append(Finding(
                "info", "windows-proxy-override-bypass",
                "Host %s matches Windows ProxyOverride rule '%s'; browsers and WinINET clients connect "
                "directly, bypassing the system proxy." % (host, rule),
                ["os:ProxyOverride"],
            ))
    return extra




def _short_routing_reason(d: Dict[str, Any]) -> str:
    """Return a concise routing explanation that never repeats the full NO_PROXY list."""
    decision = d.get("decision")
    matched = d.get("matched_rule")
    proxy_src = d.get("proxy_source")
    no_proxy_src = d.get("no_proxy_source")
    if decision == "direct":
        if matched:
            return "NO_PROXY matched"
        if not d.get("proxy"):
            return "No proxy configured"
        return "Direct (bypassed)"
    if no_proxy_src:
        return "No NO_PROXY match; uses %s" % (proxy_src or "proxy")
    return "Uses %s" % (proxy_src or "proxy")


def _extract_port_hint(message: str, default_port: str = "7890") -> str:
    import re as _re

    m = _re.search(r":(\d{2,5})\b", message or "")
    return m.group(1) if m else default_port


def _suggest_fix_for_finding(f: Dict[str, Any], is_win: bool) -> Optional[str]:
    """Return a single-line, strictly read-only/session-scoped command for a finding."""
    code = str(f.get("code") or "")
    sources = [str(s) for s in (f.get("sources") or [])]
    msg = str(f.get("message") or "")

    if code == "env-case-conflict":
        lo = next((s.split(":", 1)[1] for s in sources if s.startswith("env:") and s.split(":", 1)[1].islower()), "https_proxy")
        up = lo.upper()
        if is_win:
            return '$env:%s = $null  # align %s and %s in this session' % (lo, lo, up)
        return 'unset %s  # or export %s="$%s"' % (lo, lo, up)

    if code == "proxy-mismatch":
        if is_win:
            return "Get-ChildItem Env:*PROXY*; git config --list --show-origin"
        return "env | grep -i proxy; git config --list --show-origin | grep -i proxy"

    if code in ("proxy-scheme-mismatch", "https-proxy-scheme"):
        if is_win:
            return '$env:HTTPS_PROXY = "http://host:8080"'
        return 'export HTTPS_PROXY="http://host:8080"'

    if code == "os-proxy-only":
        if is_win:
            return '$env:HTTPS_PROXY = "http://host:8080"'
        return 'export HTTPS_PROXY="http://host:8080"'

    if code in ("wsl-loopback-proxy", "wsl-loopback-proxy-mirrored"):
        port = _extract_port_hint(msg)
        return 'HOST=$(awk \'/nameserver/{print $2; exit}\' /etc/resolv.conf) && export HTTPS_PROXY="' + ("http://%s:%s" % ("$HOST", port)) + '"'

    if code == "loopback-proxy":
        port = _extract_port_hint(msg)
        if is_win:
            return "Test-NetConnection 127.0.0.1 -Port %s" % port
        return "ss -lntp | grep :%s" % port

    if code == "pac-configured":
        if is_win:
            return '$env:HTTPS_PROXY = "http://host:8080"'
        return 'export HTTPS_PROXY="http://host:8080"'

    if code == "node-tls-reject-unauthorized":
        if is_win:
            return "$env:NODE_TLS_REJECT_UNAUTHORIZED = $null"
        return "unset NODE_TLS_REJECT_UNAUTHORIZED"

    if code == "git-sslverify-false":
        return "git -c http.sslVerify=true ls-remote <repo-url>  # inspect: git config --list --show-origin"

    if code == "git-ssl-no-verify":
        if is_win:
            return "$env:GIT_SSL_NO_VERIFY = $null"
        return "unset GIT_SSL_NO_VERIFY"

    if code == "npm-strict-ssl-false":
        return "npm --strict-ssl=true ping  # inspect: npm config list"

    if code == "node-extra-ca-missing":
        if is_win:
            return '$env:NODE_EXTRA_CA_CERTS = "C:\\path\\to\\corp-root-ca.pem"'
        return "export NODE_EXTRA_CA_CERTS=/path/to/corp-root-ca.pem"

    if code == "ca-bundle-missing":
        if is_win:
            return '$env:REQUESTS_CA_BUNDLE = "C:\\path\\to\\corp-root-ca.pem"'
        return "export REQUESTS_CA_BUNDLE=/path/to/corp-root-ca.pem"

    if code == "pip-trusted-host":
        if is_win:
            return '$env:PIP_CERT = "C:\\path\\to\\corp-root-ca.pem"'
        return "export PIP_CERT=/path/to/corp-root-ca.pem"

    return None


def _suggest_fix_for_untrusted_runtime(runtime: str, host: str, port: int, is_win: bool) -> str:
    rt = (runtime or "").lower()
    if "python" in rt or "pip" in rt:
        if is_win:
            return '$env:REQUESTS_CA_BUNDLE = "C:\\path\\to\\corp-root-ca.pem"'
        return "export REQUESTS_CA_BUNDLE=/path/to/corp-root-ca.pem"
    if "node" in rt or "npm" in rt:
        if is_win:
            return '$env:NODE_EXTRA_CA_CERTS = "C:\\path\\to\\corp-root-ca.pem"'
        return "export NODE_EXTRA_CA_CERTS=/path/to/corp-root-ca.pem"
    if "git" in rt:
        if is_win:
            return "git -c http.sslBackend=schannel ls-remote <repo-url>"
        return "git -c http.sslCAInfo=/path/to/corp-root-ca.pem ls-remote <repo-url>"
    if is_win:
        return "Get-ChildItem Cert:\\CurrentUser\\Root  # inspect trusted root CAs"
    return "openssl s_client -showcerts -connect %s:%d </dev/null" % (host or "example.com", port or 443)


def _attach_suggested_fixes(report: Dict[str, Any]) -> None:
    """Attach strictly read-only, platform-aware suggested_fix hints to report items."""
    is_win = str(report.get("platform") or "").lower().startswith("win")

    for conflict in report.get("proxy_sources", {}).get("conflicts", []):
        if not conflict.get("suggested_fix"):
            fix = _suggest_fix_for_finding(conflict, is_win)
            if fix:
                conflict["suggested_fix"] = fix

    routing = report.get("client_routing")
    if routing and routing.get("divergence"):
        if is_win:
            routing["suggested_fix"] = '$env:NO_PROXY = "localhost,127.0.0.1,::1"  # avoid wildcards/brackets'
        else:
            routing["suggested_fix"] = 'export NO_PROXY="localhost,127.0.0.1,::1"  # avoid wildcards/brackets'

    for warn in report.get("ca_stores", {}).get("warnings", []):
        if not warn.get("suggested_fix"):
            fix = _suggest_fix_for_finding(warn, is_win)
            if fix:
                warn["suggested_fix"] = fix

    tls = report.get("tls") or {}
    if tls.get("attempted"):
        host = str(tls.get("host") or "")
        port = int(tls.get("port") or 443)
        for item in tls.get("trust", []):
            if item.get("verdict") == "untrusted" and not item.get("suggested_fix"):
                item["suggested_fix"] = _suggest_fix_for_untrusted_runtime(
                    str(item.get("runtime") or ""), host, port, is_win
                )
        if not tls.get("success") and tls.get("error") and not tls.get("suggested_fix"):
            if is_win:
                tls["suggested_fix"] = "Test-NetConnection %s -Port %d" % (host or "example.com", port)
            else:
                tls["suggested_fix"] = "openssl s_client -servername %s -connect %s:%d </dev/null" % (
                    host or "example.com", host or "example.com", port
                )


def _has_strict_failures(report: Dict[str, Any]) -> bool:
    """True if --strict / --check should return exit code 3."""
    for c in report.get("proxy_sources", {}).get("conflicts", []):
        if c.get("level") in ("warning", "error"):
            return True
    for w in report.get("ca_stores", {}).get("warnings", []):
        if w.get("level") in ("warning", "error"):
            return True
    routing = report.get("client_routing")
    if routing and routing.get("divergence"):
        return True
    tls = report.get("tls") or {}
    if tls.get("attempted"):
        if not tls.get("success") or tls.get("error"):
            return True
        for t in tls.get("trust", []):
            if t.get("verdict") in ("untrusted", "error"):
                return True
    return False


def diagnose(url: Optional[str], offline: bool, timeout: float,
             env: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    env = dict(os.environ if env is None else env)
    scan = scan_all(env=env)
    entries = scan["entries"]
    routing = None
    if url:
        r = evaluate_clients(url, env, entries, scan["npm_effective"], scan["pip_effective"])
        decision_dicts = []
        for d in r["decisions"]:
            dd = d.to_dict()
            dd["reason"] = _short_routing_reason(dd)
            decision_dicts.append(dd)
        routing = {
            "target": r["target"],
            "decisions": decision_dicts,
            "divergence": r["divergence"],
            "groups": r["groups"],
        }
        tun_adapters = scan.get("tun_adapters") or []
        if tun_adapters:
            names = ", ".join(str(a.get("name") or "") for a in tun_adapters if isinstance(a, dict) and a.get("name"))
            if names:
                routing["tun_notice"] = (
                    "Active TUN/VPN adapter detected (%s): traffic may be intercepted at the NIC/OS layer; "
                    "'direct' applies to configuration-level routing only." % names
                )
    conflicts = list(scan["conflicts"])
    conflicts.extend(_windows_compat_findings(scan, env, url, conflicts))

    ca = discover_ca(env, scan["git_settings"], scan["npm_effective"], scan["pip_effective"])
    ca_out = dict(ca)
    ca_out["warnings"] = [w.to_dict() for w in ca["warnings"]]

    tls: Dict[str, Any]
    if not url:
        tls = {"attempted": False, "skip_reason": "no target URL given"}
    elif offline:
        tls = {"attempted": False, "skip_reason": "--offline mode (no network sockets opened)"}
    else:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = parts.port or 443
        proxy = _probe_proxy(env, url, routing)
        tls = probe(host, port, proxy, timeout, trust_candidates(ca, env))

    report: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "tool": "whytls",
        "version": __version__,
        "offline": offline,
        "platform": scan["platform"],
        "wsl": scan["wsl"],
        "tun_adapters": scan.get("tun_adapters") or [],
        "target": routing["target"] if routing else None,
        "summary": [],
        "proxy_sources": {
            "entries": [e.to_dict() for e in entries],
            "conflicts": [c.to_dict() for c in conflicts],
            "notes": scan["notes"],
        },
        "client_routing": routing,
        "ca_stores": ca_out,
        "tls": tls,
    }
    _attach_suggested_fixes(report)
    report["summary"] = _summary(report)
    return report


def _use_color(no_color: bool) -> bool:
    if no_color or os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    return sys.stdout.isatty()


def main(argv: Optional[Sequence[str]] = None) -> int:
    configure_utf8_streams([sys.stdout, sys.stderr])
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")  # type: ignore[attr-defined]
        except Exception:
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.timeout <= 0 or args.timeout != args.timeout or args.timeout > 600:
            raise UsageError("--timeout must be a positive number of seconds (max 600).\n"
                             "  Example: whytls https://example.com --timeout 5")
        url = normalize_target(args.url)
        if url is None and not args.offline:
            # No URL: behave like a local scan, but never touch the network.
            args.offline = True
        report = diagnose(url, args.offline, args.timeout)
    except UsageError as exc:
        if args.json:
            _emit_json_error("usage", str(exc), 2)
        sys.stderr.write(redact_text("whytls: error: %s\n" % exc))
        return 2
    except KeyboardInterrupt:
        if args.json:
            _emit_json_error("interrupted", "interrupted", 130)
        else:
            sys.stderr.write("whytls: interrupted\n")
        return 130
    except Exception as exc:  # never leak secrets through tracebacks
        message = "%s: %s" % (exc.__class__.__name__, exc)
        if args.json:
            _emit_json_error("internal", message, 1)
        sys.stderr.write(redact_text("whytls: internal error: %s\n" % message))
        return 1
    if args.json:
        sys.stdout.write(build_json(report) + "\n")
    else:
        sys.stdout.write(render_text(report, color=_use_color(args.no_color)))
    if args.strict and _has_strict_failures(report):
        return 3
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
