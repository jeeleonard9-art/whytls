"""Human-readable and JSON report rendering (always redacted)."""

from __future__ import annotations

import json
import shutil
from typing import Any, Dict, List, Optional, Sequence

from . import __version__
from .redact import redact_obj, redact_text

SCHEMA_VERSION = "1.0"


class Style:
    def __init__(self, color: bool):
        self.color = color

    def paint(self, text: str, code: str) -> str:
        if not self.color:
            return text
        return "\033[%sm%s\033[0m" % (code, text)

    def bold(self, t: str) -> str:
        return self.paint(t, "1")

    def level(self, level: str) -> str:
        return {"error": "31", "warning": "33", "info": "36"}.get(level, "0")

    def verdict(self, v: str) -> str:
        code = {"trusted": "32", "untrusted": "31", "warning": "33", "skipped": "90",
                "proxy": "35", "direct": "34"}.get(v, "0")
        return self.paint(v, code)


def _cell(v: Any) -> str:
    if v is None:
        return "-"
    if isinstance(v, bool):
        return "yes" if v else "no"
    s = str(v)
    return s if s else "(empty)"


def _wrap(text: str, w: int) -> List[str]:
    import textwrap

    lines: List[str] = []
    for part in text.split("\n"):
        lines.extend(textwrap.wrap(part, w, break_long_words=True, break_on_hyphens=False) or [""])
    return lines or [""]


def table(headers: Sequence[str], rows: Sequence[Sequence[Any]], max_width: Optional[int] = None) -> str:
    """Render an ASCII table; long cells wrap onto extra lines to fit the terminal."""
    data = [[_cell(c) for c in r] for r in rows]
    widths = [len(h) for h in headers]
    for r in data:
        for i, c in enumerate(r):
            widths[i] = max(widths[i], len(c))
    if max_width:
        total = sum(widths) + 3 * len(widths) + 1
        while total > max_width and max(widths) > 10:
            i = widths.index(max(widths))
            widths[i] -= 1
            total -= 1

    sep = "+" + "+".join("-" * (w + 2) for w in widths) + "+"

    def render_row(cells: Sequence[str]) -> List[str]:
        wrapped = [_wrap(c, widths[i]) for i, c in enumerate(cells)]
        height = max(len(w) for w in wrapped)
        out = []
        for line in range(height):
            out.append("| " + " | ".join(
                (wrapped[i][line] if line < len(wrapped[i]) else "").ljust(widths[i])
                for i in range(len(widths))) + " |")
        return out

    lines = [sep] + render_row(list(headers)) + [sep]
    for r in data:
        lines.extend(render_row(r))
    lines.append(sep)
    return "\n".join(lines)


def build_json(report: Dict[str, Any]) -> str:
    safe = redact_obj(report)
    return json.dumps(safe, indent=2, sort_keys=False, ensure_ascii=False, default=str)


def render_text(report: Dict[str, Any], color: bool = False, width: Optional[int] = None) -> str:
    report = redact_obj(report)
    st = Style(color)
    width = width or shutil.get_terminal_size((120, 24)).columns
    width = max(80, min(width, 140))
    out: List[str] = []
    target = report.get("target")
    mode = "offline (no network access)" if report.get("offline") else "online"
    out.append(st.bold("whytls %s" % __version__) + " - read-only HTTPS proxy / NO_PROXY / CA diagnostics")
    out.append("Target: %s    Mode: %s    Platform: %s%s" % (
        target["url"] if target else "(none)", mode, report.get("platform"),
        " (WSL)" if report.get("wsl") else ""))
    out.append("")

    # Summary
    out.append(st.bold("== Summary =="))
    for line in report.get("summary", []):
        out.append("  * " + line)
    out.append("")

    # Proxy sources
    ps = report.get("proxy_sources", {})
    out.append(st.bold("== Proxy Sources & Conflicts =="))
    entries = ps.get("entries", [])
    if entries:
        rows = [[e["source"], e["name"], e["kind"], e["value"], e.get("origin")] for e in entries]
        out.append(table(["Source", "Setting", "Kind", "Value", "Origin"], rows, width))
    else:
        out.append("  No proxy settings found in environment, OS, Git, npm or pip.")
    conflicts = ps.get("conflicts", [])
    if conflicts:
        out.append("Conflicts & pitfalls:")
        for f in conflicts:
            tag = st.paint("[%s]" % f["level"].upper(), st.level(f["level"]))
            out.append("  %s %s: %s" % (tag, f["code"], f["message"]))
    else:
        out.append("  No proxy conflicts detected.")
    for n in ps.get("notes", []):
        out.append("  note: " + n)
    out.append("")

    # Routing
    out.append(st.bold("== Client Routing & NO_PROXY Decisions =="))
    routing = report.get("client_routing")
    if not routing:
        out.append("  Provide a target URL to evaluate per-client proxy/direct decisions,")
        out.append("  e.g. whytls https://example.com --offline")
    else:
        rows = []
        for d in routing["decisions"]:
            rows.append([d["client"], d["decision"], d.get("proxy_source"), d.get("no_proxy_source"),
                         d.get("matched_rule"), d["reason"]])
        # decision column colored after table? keep plain for alignment
        out.append(table(["Client", "Decision", "Proxy from", "NO_PROXY from", "Matched rule", "Why"], rows, width))
        if routing.get("divergence"):
            g = routing["groups"]
            out.append(st.paint("  DIVERGENCE: clients disagree for this URL.", "31"))
            if g.get("proxy"):
                out.append("    via proxy: " + ", ".join(g["proxy"]))
            if g.get("direct"):
                out.append("    direct:    " + ", ".join(g["direct"]))
        else:
            same = routing["decisions"][0]["decision"] if routing["decisions"] else "-"
            out.append("  All evaluated clients agree: %s" % same)
    out.append("")

    # CA
    ca = report.get("ca_stores", {})
    out.append(st.bold("== Runtime CA Stores & Security Warnings =="))
    rows = []
    sysinfo = ca.get("system", {})
    bundles = ", ".join("%s (%s certs)" % (b["path"], b["certificates"]) for b in sysinfo.get("bundles", [])) or "-"
    sys_detail = sysinfo.get("store", "-")
    if sysinfo.get("root_certificates") is not None:
        sys_detail += "; %s roots" % sysinfo["root_certificates"]
    rows.append(["system", sys_detail, bundles])
    py = ca.get("python", {})
    rb = py.get("requests_bundle", {}) or {}
    rows.append(["python/pip", "requests bundle: %s" % py.get("requests_bundle_source"),
                 "%s (%s certs)" % (rb.get("path"), rb.get("certificates"))])
    envset = ["%s=%s" % (k, v) for k, v in (py.get("env") or {}).items() if v]
    if py.get("pip_cert"):
        envset.append("pip cert=%s" % py["pip_cert"])
    if envset:
        rows.append(["python/pip", "overrides", "; ".join(envset)])
    node = ca.get("node", {})
    nd = [node.get("builtin", "")]
    if node.get("NODE_EXTRA_CA_CERTS"):
        nd.append("NODE_EXTRA_CA_CERTS=%s" % node["NODE_EXTRA_CA_CERTS"].get("path"))
    if node.get("NODE_USE_SYSTEM_CA"):
        nd.append("NODE_USE_SYSTEM_CA=%s" % node["NODE_USE_SYSTEM_CA"])
    if node.get("npm_cafile"):
        nd.append("npm cafile=%s" % node["npm_cafile"])
    rows.append(["node/npm", "built-in + extras", "; ".join(nd)])
    git = ca.get("git", {})
    gd = ["backend=%s (%s)" % (git.get("http.sslBackend"), git.get("backend_source"))]
    if git.get("http.sslCAInfo"):
        gd.append("sslCAInfo=%s" % git["http.sslCAInfo"])
    if git.get("http.sslCAPath"):
        gd.append("sslCAPath=%s" % git["http.sslCAPath"])
    if git.get("http.sslVerify") is not None:
        gd.append("sslVerify=%s" % git["http.sslVerify"])
    rows.append(["git", "Git TLS settings", "; ".join(gd)])
    out.append(table(["Runtime", "Trust source", "Details"], rows, width))
    warns = ca.get("warnings", [])
    if warns:
        for f in warns:
            tag = st.paint("[%s]" % f["level"].upper(), st.level(f["level"]))
            out.append("  %s %s: %s" % (tag, f["code"], f["message"]))
    else:
        out.append("  No CA/TLS security warnings.")
    out.append("")

    # TLS
    out.append(st.bold("== TLS Handshake & Trust Matrix =="))
    tls = report.get("tls")
    if not tls or not tls.get("attempted"):
        reason = (tls or {}).get("skip_reason", "no target URL given")
        out.append("  Skipped: %s" % reason)
    elif not tls.get("success"):
        err = tls.get("error") or {}
        out.append("  Handshake failed (%s): %s" % (err.get("stage"), err.get("message")))
        out.append("  via: %s" % (tls.get("via") or ("proxy" if tls.get("proxy") else "direct")))
    else:
        out.append("  Connected to %s:%s via %s; %s, cipher %s" % (
            tls["host"], tls["port"], tls.get("via"), tls.get("tls_version"), tls.get("cipher")))
        cert = tls.get("certificate") or {}
        rows = [
            ["Subject", cert.get("subject")],
            ["Issuer", cert.get("issuer")],
            ["SAN", ", ".join(cert.get("san_dns", []) + cert.get("san_ip", []))],
            ["Valid from", cert.get("not_before")],
            ["Valid until", cert.get("not_after")],
            ["SHA-256", cert.get("sha256")],
            ["Self-signed", cert.get("self_signed")],
            ["Chain length", len(tls.get("chain", []))],
        ]
        out.append(table(["Certificate", "Value"], rows, width))
        if len(tls.get("chain", [])) > 1:
            out.append("  Chain: " + " <- ".join(c.get("subject", "?") for c in tls["chain"]))
        trows = [[t["runtime"], t["store"], t["verdict"], t["reason"]] for t in tls.get("trust", [])]
        if trows:
            out.append(table(["Runtime", "Trust store", "Verdict", "Reason"], trows, width))
        for n in tls.get("notes", []):
            out.append("  note: " + n)
    out.append("")
    out.append("whytls is read-only: it never modifies configuration and sends no telemetry.")
    return redact_text("\n".join(out)) + "\n"
