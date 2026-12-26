"""Human-readable and JSON report rendering (always redacted)."""

from __future__ import annotations

import json
import re
import shutil
import textwrap
from typing import Any, Dict, List, Optional, Sequence

from . import __version__
from .redact import redact_obj, redact_text

SCHEMA_VERSION = "1.0"
_ANSI_RE = re.compile(r"\033\[[0-9;]*m")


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
        code = {"trusted": "32", "untrusted": "31", "unknown": "33", "warning": "33", "skipped": "90",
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
    w = max(1, w)
    lines: List[str] = []
    for part in text.split("\n"):
        if "," in part and " " not in part and len(part) > w:
            # Break comma-separated lists (such as NO_PROXY with IPv6 literals)
            # at comma boundaries so individual items like "[::1]" stay intact.
            cur = ""
            items = part.split(",")
            for idx, item in enumerate(items):
                seg = item + ("," if idx < len(items) - 1 else "")
                if cur and len(cur) + len(seg) > w:
                    lines.append(cur)
                    cur = ""
                if len(seg) > w:
                    if cur:
                        lines.append(cur)
                        cur = ""
                    lines.extend(textwrap.wrap(seg, w, break_long_words=True, break_on_hyphens=False) or [""])
                else:
                    cur += seg
            if cur:
                lines.append(cur)
        else:
            lines.extend(textwrap.wrap(part, w, break_long_words=True, break_on_hyphens=False) or [""])
    return lines or [""]


def _wrap_line(line: str, width: int, subsequent_indent: str = "    ") -> List[str]:
    """Wrap a non-table output line so every physical line stays <= width."""
    plain = _ANSI_RE.sub("", line)
    if len(plain) <= width:
        return [line]
    # Keep ANSI prefix/suffix intact only if there are no inline ANSI escapes;
    # otherwise wrap the plain text cleanly (colors are disabled when not a TTY).
    if plain != line:
        return [line]
    indent_len = len(line) - len(line.lstrip(" "))
    init_indent = line[:indent_len]
    sub = subsequent_indent if len(subsequent_indent) < width - 10 else init_indent
    body = line[indent_len:]
    return textwrap.wrap(
        body,
        width=width,
        initial_indent=init_indent,
        subsequent_indent=sub,
        break_long_words=True,
        break_on_hyphens=False,
    ) or [line]


_TOKEN_KEEP = 32  # tokens longer than this (paths, fingerprints) may wrap mid-token


def _column_min_width(header: str, cells: Sequence[str]) -> int:
    """Minimum column width that keeps short identifiers intact."""
    longest_short = 1
    for text in [header, *cells]:
        for piece in re.split(r"[\s,]+", text or ""):
            if piece and len(piece) <= _TOKEN_KEEP:
                longest_short = max(longest_short, len(piece))
    return max(4, longest_short)


def _stacked_table(headers: Sequence[str], data: Sequence[Sequence[str]], max_width: int) -> str:
    """Fallback layout when a grid cannot keep short identifiers intact."""
    lines: List[str] = []
    for row in data:
        for i, header in enumerate(headers):
            prefix = ("- " if i == 0 else "  ") + str(header) + ": "
            value = row[i] if i < len(row) else "-"
            if len(prefix) + len(value) <= max_width:
                lines.append(prefix + value)
                continue
            avail = max(8, max_width - len(prefix))
            wrapped = _wrap(value, avail)
            lines.append(prefix + wrapped[0])
            indent = " " * len(prefix)
            for extra in wrapped[1:]:
                lines.append(indent + extra)
        lines.append("")
    if lines and lines[-1] == "":
        lines.pop()
    return "\n".join(lines)


def table(headers: Sequence[str], rows: Sequence[Sequence[Any]], max_width: Optional[int] = None) -> str:
    """Render an ASCII table; long cells wrap onto extra lines to fit the terminal.

    Columns are never shrunk below the longest short identifier they contain, so
    names such as python/requests and https_proxy are not split mid-word.
    If those minimums cannot fit, a stacked record layout is used instead.
    """
    data = [[_cell(c) for c in r] for r in rows]
    widths = [len(h) for h in headers]
    for r in data:
        for i, c in enumerate(r):
            widths[i] = max(widths[i], len(c))
    mins = [
        _column_min_width(str(headers[i]), [r[i] for r in data if i < len(r)])
        for i in range(len(headers))
    ]
    if max_width:
        overhead = 3 * len(widths) + 1
        total = sum(widths) + overhead
        while total > max_width:
            shrinkable = [i for i, w in enumerate(widths) if w > mins[i]]
            if not shrinkable:
                break
            i = max(shrinkable, key=lambda idx: widths[idx])
            widths[i] -= 1
            total -= 1
        if total > max_width:
            return _stacked_table(headers, data, max_width)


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


def _short_why(d: Dict[str, Any]) -> str:
    """Concise Why cell text that never repeats the entire NO_PROXY list."""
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


def build_json(report: Dict[str, Any]) -> str:
    safe = redact_obj(report)
    return json.dumps(safe, indent=2, sort_keys=False, ensure_ascii=False, default=str)


def render_text(report: Dict[str, Any], color: bool = False, width: Optional[int] = None) -> str:
    # Redact every field in the structured report BEFORE table wrapping so
    # wrapped tokens such as "[::1]" are never split and re-scanned later.
    report = redact_obj(report)
    st = Style(color)
    detected = shutil.get_terminal_size((100, 24)).columns
    width = width or detected
    width = max(60, min(width, 140))
    out: List[str] = []

    def emit(line: str, subsequent_indent: str = "    ") -> None:
        safe_line = redact_text(line) if line else ""
        if not safe_line:
            out.append("")
        else:
            out.extend(_wrap_line(safe_line, width, subsequent_indent=subsequent_indent))

    target = report.get("target")
    mode = "offline (no network access)" if report.get("offline") else "online"
    emit(st.bold("whytls %s" % __version__) + " - read-only HTTPS proxy / NO_PROXY / CA diagnostics", "  ")
    meta = "Target: %s    Mode: %s    Platform: %s%s" % (
        target["url"] if target else "(none)", mode, report.get("platform"),
        " (WSL)" if report.get("wsl") else "")
    if len(meta) > width:
        emit("Target: %s" % (target["url"] if target else "(none)"), "  ")
        emit("Mode: %s    Platform: %s%s" % (
            mode, report.get("platform"), " (WSL)" if report.get("wsl") else ""), "  ")
    else:
        emit(meta, "  ")
    emit("")

    # Summary
    emit(st.bold("== Summary =="))
    for line in report.get("summary", []):
        emit("  * " + line, "    ")
    emit("")

    # Proxy sources
    ps = report.get("proxy_sources", {})
    emit(st.bold("== Proxy Sources & Conflicts =="))
    entries = ps.get("entries", [])
    if entries:
        rows = [[e["source"], e["name"], e["kind"], e.get("origin"), e["value"]] for e in entries]
        out.append(table(["Source", "Setting", "Kind", "Origin", "Value"], rows, width))
    else:
        emit("  No proxy settings found in environment, OS, Git, npm or pip.", "  ")
    conflicts = ps.get("conflicts", [])
    if conflicts:
        emit("Conflicts & pitfalls:", "  ")
        for f in conflicts:
            tag = st.paint("[%s]" % f["level"].upper(), st.level(f["level"]))
            emit("  %s %s: %s" % (tag, f["code"], f["message"]), "    ")
            if f.get("suggested_fix"):
                emit("    Suggested fix: %s" % f["suggested_fix"], "      ")
    else:
        emit("  No proxy conflicts detected.", "  ")
    for n in ps.get("notes", []):
        emit("  note: " + n, "    ")
    emit("")

    # Routing
    emit(st.bold("== Client Routing & NO_PROXY Decisions =="))
    routing = report.get("client_routing")
    if not routing:
        emit("  Provide a target URL to evaluate per-client proxy/direct decisions,", "  ")
        emit("  e.g. whytls https://example.com --offline", "  ")
    else:
        rows = []
        for d in routing["decisions"]:
            rows.append([d["client"], d["decision"], d.get("proxy_source"), d.get("no_proxy_source"),
                         d.get("matched_rule"), _short_why(d)])
        out.append(table(["Client", "Decision", "Proxy from", "NO_PROXY from", "Matched rule", "Why"], rows, width))
        if routing.get("divergence"):
            g = routing["groups"]
            emit(st.paint("  DIVERGENCE: clients disagree for this URL.", "31"), "  ")
            if g.get("proxy"):
                emit("    via proxy: " + ", ".join(g["proxy"]), "      ")
            if g.get("direct"):
                emit("    direct:    " + ", ".join(g["direct"]), "      ")
            if routing.get("suggested_fix"):
                emit("    Suggested fix: %s" % routing["suggested_fix"], "      ")
        else:
            same = routing["decisions"][0]["decision"] if routing["decisions"] else "-"
            emit("  All evaluated clients agree: %s" % same, "  ")
    tun_adapters = report.get("tun_adapters") or []
    if tun_adapters:
        names = ", ".join(str(a.get("name") or "") for a in tun_adapters if isinstance(a, dict) and a.get("name"))
        if names:
            emit(
                "  note: Active TUN/VPN adapter detected (%s): traffic may be intercepted at the "
                "NIC/OS layer; 'direct' applies to configuration-level routing only." % names,
                "    ",
            )
    emit("")

    # CA
    ca = report.get("ca_stores", {})
    emit(st.bold("== Runtime CA Stores & Security Warnings =="))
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
            emit("  %s %s: %s" % (tag, f["code"], f["message"]), "    ")
            if f.get("suggested_fix"):
                emit("    Suggested fix: %s" % f["suggested_fix"], "      ")
    else:
        emit("  No CA/TLS security warnings.", "  ")
    emit("")

    # TLS
    emit(st.bold("== TLS Handshake & Trust Matrix =="))
    tls = report.get("tls")
    if not tls or not tls.get("attempted"):
        reason = (tls or {}).get("skip_reason", "no target URL given")
        emit("  Skipped: %s" % reason, "  ")
    elif not tls.get("success"):
        err = tls.get("error") or {}
        emit("  Handshake failed (%s): %s" % (err.get("stage"), err.get("message")), "    ")
        emit("  via: %s" % (tls.get("via") or ("proxy" if tls.get("proxy") else "direct")), "    ")
        if tls.get("suggested_fix"):
            emit("  Suggested fix: %s" % tls["suggested_fix"], "    ")
    else:
        emit("  Connected to %s:%s via %s; %s, cipher %s" % (
            tls["host"], tls["port"], tls.get("via"), tls.get("tls_version"), tls.get("cipher")), "    ")
        cert = tls.get("certificate") or {}
        rows = [
            ["Subject", cert.get("subject")],
            ["Issuer", cert.get("issuer")],
            ["SAN", ", ".join(cert.get("san_dns", []) + cert.get("san_ip", []))],
            ["Valid from", cert.get("not_before")],
            ["Valid until", cert.get("not_after")],
            ["SHA-256", cert.get("sha256")],
            ["Self-signed", cert.get("self_signed")],
            [
                "Chain length",
                (
                    "1 (leaf-only; Python <3.13 stdlib does not expose peer chain)"
                    if len(tls.get("chain", [])) == 1 and tls.get("chain_complete") is False
                    else (
                        "1 (leaf-only; server presented only the leaf certificate)"
                        if len(tls.get("chain", [])) == 1 and tls.get("leaf_only")
                        else len(tls.get("chain", []))
                    )
                ),
            ],
        ]
        out.append(table(["Certificate", "Value"], rows, width))
        if len(tls.get("chain", [])) > 1:
            emit("  Chain: " + " <- ".join(c.get("subject", "?") for c in tls["chain"]), "    ")
        trows = [[t["runtime"], t["store"], t["verdict"], t["reason"]] for t in tls.get("trust", [])]
        if trows:
            out.append(table(["Runtime", "Trust store", "Verdict", "Reason"], trows, width))
        for t in tls.get("trust", []):
            if t.get("suggested_fix"):
                emit("  Suggested fix (%s): %s" % (t["runtime"], t["suggested_fix"]), "    ")
        for n in tls.get("notes", []):
            emit("  note: " + n, "    ")
    emit("")
    emit("whytls is read-only: it never modifies configuration and sends no telemetry.", "")
    return "\n".join(out) + "\n"
