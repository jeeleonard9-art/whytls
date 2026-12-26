"""Narrow-terminal layout and platform-aware read-only suggested fixes."""

from __future__ import annotations

import io
import json
import os
import platform
import shutil
from contextlib import redirect_stderr, redirect_stdout

import pytest

from tls_helpers import TLSServer, make_self_signed
from whytls import cli
from whytls.cli import diagnose
from whytls.report import render_text


LONG_NO_PROXY = (
    "localhost,127.0.0.1,::1,[::1],fe80::1,fc00::/7,2001:db8::/32,"
    ".corp.local,intranet.example,*.internal.example,10.0.0.0/8,192.168.0.0/16"
)
SECRET_FRAGMENTS = ("alice", "s3cr3t", "P@ss")

# Commands that would change configuration if executed. Suggested fixes must
# stay read-only: inspection commands only.
MUTATING_MARKERS = (
    "git config --global",
    "git config --system",
    "git config --unset",
    "npm config set",
    "npm config delete",
    "pip config set",
    "setx ",
    "reg add",
    "reg delete",
    "Set-ItemProperty",
    "New-ItemProperty",
    "Remove-Item",
)


@pytest.fixture
def isolated_home(tmp_path, monkeypatch):
    """Keep tool config lookups inside an empty temporary home."""
    home = tmp_path / "home"
    home.mkdir()
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("NPM_CONFIG_USERCONFIG", str(home / ".npmrc"))
    monkeypatch.setenv("NPM_CONFIG_GLOBALCONFIG", str(home / "global-npmrc"))
    monkeypatch.setenv("PIP_CONFIG_FILE", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(home / ".gitconfig"))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.chdir(cwd)
    return home


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = cli.main(list(argv))
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


def compact(text):
    """Drop table borders and whitespace so wrapped cells can be compared."""
    return "".join(ch for ch in text if ch not in "\n\r\t |+-")


def collect_suggested_fixes(obj, found=None):
    """Collect suggested_fix / suggested_fixes values from a JSON document."""
    if found is None:
        found = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key in ("suggested_fix", "suggested_fixes"):
                found.append(value)
            collect_suggested_fixes(value, found)
    elif isinstance(obj, list):
        for item in obj:
            collect_suggested_fixes(item, found)
    return found


def flatten_fix_text(values):
    parts = []

    def walk(value):
        if value is None:
            return
        if isinstance(value, str):
            parts.append(value)
        elif isinstance(value, dict):
            for item in value.values():
                walk(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                walk(item)
        else:
            parts.append(str(value))

    for value in values:
        walk(value)
    return "\n".join(parts)


def assert_readonly_fix(label, text):
    assert text.strip(), "%s has an empty suggested fix" % label
    lowered = text.lower()
    for marker in MUTATING_MARKERS:
        assert marker.lower() not in lowered, "%s suggests a mutating command %r: %r" % (
            label, marker, text)
    for frag in SECRET_FRAGMENTS:
        assert frag not in text, "%s leaked %r in suggested fix: %r" % (label, frag, text)


def assert_platform_aware(label, text):
    """On Linux/macOS, fixes must not be written as Windows-only registry edits."""
    system = platform.system()
    if system != "Windows":
        windows_only = ("HKCU", "HKEY_CURRENT_USER", "reg query", "Internet Settings")
        hits = [marker for marker in windows_only if marker.lower() in text.lower()]
        assert not hits, "%s on %s used Windows-only fix text %r: %r" % (
            label, system, hits, text)


# --------------------------------------------------------------------------
# 80-column rendering
# --------------------------------------------------------------------------

def test_narrow_terminal_does_not_repeat_full_no_proxy_in_why(isolated_home, monkeypatch):
    monkeypatch.setenv("COLUMNS", "80")
    monkeypatch.setenv("LINES", "24")
    monkeypatch.setattr(
        shutil,
        "get_terminal_size",
        lambda fallback=(80, 24): os.terminal_size((80, 24)),
    )
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:8080")
    monkeypatch.setenv("NO_PROXY", LONG_NO_PROXY)

    report = diagnose("https://example.com", True, 1.0)
    text = render_text(report, color=False, width=80)
    assert text
    assert "Traceback" not in text

    decisions = report["client_routing"]["decisions"]
    assert decisions
    for decision in decisions:
        reason = decision.get("reason") or ""
        assert LONG_NO_PROXY not in reason, (
            "Why/reason for %s repeats the entire NO_PROXY list: %r"
            % (decision.get("client"), reason)
        )

    # The raw list may appear once in the proxy-sources Value column.
    # It must not be repeated again inside each Why cell.
    compact_text = compact(text)
    compact_list = compact(LONG_NO_PROXY)
    source_hits = sum(
        1 for entry in report["proxy_sources"]["entries"]
        if compact_list in compact(str(entry.get("value") or ""))
    )
    rendered_hits = compact_text.count(compact_list)
    assert rendered_hits <= max(source_hits, 1), (
        "rendered report repeats the full NO_PROXY list %d times; "
        "proxy-source values contain it %d time(s)" % (rendered_hits, source_hits)
    )

    long_lines = [line for line in text.splitlines() if len(line) > 80]
    assert not long_lines, "lines wider than 80 columns: %r" % long_lines[:5]


def test_cli_narrow_terminal_renders_without_error(isolated_home, monkeypatch):
    monkeypatch.setenv("COLUMNS", "80")
    monkeypatch.setattr(
        shutil,
        "get_terminal_size",
        lambda fallback=(80, 24): os.terminal_size((80, 24)),
    )
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:8080")
    monkeypatch.setenv("NO_PROXY", LONG_NO_PROXY)
    code, out, err = run_cli(["https://example.com", "--offline", "--no-color"])
    assert code == 0
    assert "Traceback" not in err
    assert "== Client Routing & NO_PROXY Decisions ==" in out
    long_lines = [line for line in out.splitlines() if len(line) > 80]
    assert not long_lines, "CLI lines wider than 80 columns: %r" % long_lines[:5]


# --------------------------------------------------------------------------
# Platform-aware read-only suggested fixes
# --------------------------------------------------------------------------

def _assert_fixes_in_outputs(label, text, data):
    fixes = collect_suggested_fixes(data)
    assert fixes, "%s JSON has no suggested_fix/suggested_fixes field" % label
    fix_text = flatten_fix_text(fixes)
    assert_readonly_fix(label + " json", fix_text)
    assert_platform_aware(label + " json", fix_text)

    # Text output should surface the same guidance.
    assert "suggest" in text.lower(), "%s text report does not mention a suggested fix" % label
    assert_readonly_fix(label + " text", text)
    for frag in SECRET_FRAGMENTS:
        assert frag not in text


def test_suggested_fix_for_env_case_conflict_from_explicit_env(isolated_home):
    """env-case-conflict needs both casings in one mapping.

    A plain dict can hold HTTPS_PROXY and https_proxy together on Windows,
    unlike os.environ, which is case-insensitive there.
    """
    from whytls.report import build_json

    env = {
        "HTTPS_PROXY": "http://alice:s3cr3t@proxy-a.example:8080",
        "https_proxy": "http://alice:s3cr3t@proxy-b.example:8080",
    }
    report = diagnose(None, True, 1.0, env=env)
    conflicts = report["proxy_sources"]["conflicts"]
    codes = [c["code"] for c in conflicts]
    assert "env-case-conflict" in codes, codes
    case_fixes = [c.get("suggested_fix") or "" for c in conflicts if c["code"] == "env-case-conflict"]
    assert case_fixes and all(fix.strip() for fix in case_fixes), case_fixes
    fix_text = "\n".join(case_fixes)
    assert_readonly_fix("env-case-conflict", fix_text)
    # The generator emits one platform-specific recommendation.
    if platform.system() == "Windows":
        assert "$env:" in fix_text, fix_text
    else:
        assert "unset " in fix_text or "export " in fix_text, fix_text
    text = render_text(report, color=False)
    raw = build_json(report)
    data = json.loads(raw)
    _assert_fixes_in_outputs("env-case-conflict", text, data)
    for frag in SECRET_FRAGMENTS:
        assert frag not in text and frag not in raw and frag not in fix_text


def test_suggested_fix_for_proxy_conflict(isolated_home, monkeypatch):
    """CLI text and JSON suggested fixes for a warning that occurs on every OS."""
    monkeypatch.setenv("NODE_TLS_REJECT_UNAUTHORIZED", "0")
    code, text, err = run_cli(["--offline", "--no-color"])
    assert code == 0
    assert "Traceback" not in err
    code_j, raw, err_j = run_cli(["--offline", "--json"])
    assert code_j == 0
    data = json.loads(raw)
    codes = [w["code"] for w in data["ca_stores"].get("warnings", [])]
    assert "node-tls-reject-unauthorized" in codes, codes
    _assert_fixes_in_outputs("proxy conflict", text, data)
    for frag in SECRET_FRAGMENTS:
        assert frag not in text and frag not in raw


def test_suggested_fix_for_no_proxy_divergence(isolated_home, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:8080")
    monkeypatch.setenv("NO_PROXY", "[::1]")
    code, text, err = run_cli(["https://[::1]", "--offline", "--no-color"])
    assert code == 0
    assert "Traceback" not in err
    code_j, raw, err_j = run_cli(["https://[::1]", "--offline", "--json"])
    data = json.loads(raw)
    assert data["client_routing"]["divergence"] is True
    _assert_fixes_in_outputs("NO_PROXY divergence", text, data)


def test_suggested_fix_for_node_tls_reject_unauthorized(isolated_home, monkeypatch):
    monkeypatch.setenv("NODE_TLS_REJECT_UNAUTHORIZED", "0")
    code, text, err = run_cli(["--offline", "--no-color"])
    assert code == 0
    code_j, raw, err_j = run_cli(["--offline", "--json"])
    data = json.loads(raw)
    codes = [w["code"] for w in data["ca_stores"].get("warnings", [])]
    assert "node-tls-reject-unauthorized" in codes
    _assert_fixes_in_outputs("NODE_TLS_REJECT_UNAUTHORIZED=0", text, data)


def test_suggested_fix_for_git_sslverify_false(isolated_home, monkeypatch):
    gitconfig = isolated_home / ".gitconfig"
    gitconfig.write_text("[http]\n\tsslVerify = false\n", encoding="utf-8")
    code, text, err = run_cli(["--offline", "--no-color"])
    assert code == 0
    assert "Traceback" not in err
    code_j, raw, err_j = run_cli(["--offline", "--json"])
    data = json.loads(raw)
    codes = [w["code"] for w in data["ca_stores"].get("warnings", [])]
    assert "git-sslverify-false" in codes, codes
    _assert_fixes_in_outputs("http.sslVerify=false", text, data)


def test_suggested_fix_for_untrusted_certificate(isolated_home, tmp_path, monkeypatch):
    cert, key = make_self_signed("localhost")
    server = TLSServer(cert, key, tmp_path)
    try:
        url = "https://localhost:%d" % server.port
        code, text, err = run_cli([url, "--no-color", "--timeout", "3"])
        assert "Traceback" not in err
        code_j, raw, err_j = run_cli([url, "--json", "--timeout", "3"])
        data = json.loads(raw)
        tls = data.get("tls") or {}
        assert tls.get("attempted") is True
        untrusted = [
            t for t in tls.get("trust", []) if t.get("verdict") == "untrusted"
        ]
        assert untrusted or not tls.get("success"), "expected an untrusted local certificate"
        _assert_fixes_in_outputs("untrusted CA", text, data)
    finally:
        server.close()
