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
  0  diagnostics completed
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


def diagnose(url: Optional[str], offline: bool, timeout: float,
             env: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    env = dict(os.environ if env is None else env)
    scan = scan_all(env=env)
    entries = scan["entries"]
    routing = None
    if url:
        r = evaluate_clients(url, env, entries, scan["npm_effective"], scan["pip_effective"])
        routing = {
            "target": r["target"],
            "decisions": [d.to_dict() for d in r["decisions"]],
            "divergence": r["divergence"],
            "groups": r["groups"],
        }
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
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
