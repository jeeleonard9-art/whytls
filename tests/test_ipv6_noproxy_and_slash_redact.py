"""Regression tests for IPv6 NO_PROXY preservation and single-slash proxy typos.

IPv6 literals and CIDR rules inside NO_PROXY must survive redaction unchanged.
A mistyped proxy URL that uses a single slash (``http:/user:pass``) must still
have its credentials removed from every output path.
"""

from __future__ import annotations

import io
import json
import os
from contextlib import redirect_stderr, redirect_stdout

import pytest

from whytls import cli, proxy_scan, tls_probe
from whytls.redact import redact_text


IPV6_LITERALS = ("::1", "[::1]", "fe80::1", "fc00::/7", "2001:db8::/32")
MIXED_NO_PROXY = "localhost,127.0.0.1,::1,[::1],fe80::1,fc00::/7,2001:db8::/32,.corp.local"
MANGLED_MARKERS = ("[:***", "[***")

SLASH_PROXIES = (
    ("http:/alice:s3cr3t", ("alice", "s3cr3t")),
    ("https:/alice:s3cr3t@127.0.0.1:7890", ("alice", "s3cr3t")),
    ("http:/alice:s3cr3t/P@ss", ("alice", "s3cr3t", "P@ss")),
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


def assert_ipv6_preserved(label, text, literals):
    assert isinstance(text, str), "%s is not text: %r" % (label, text)
    for literal in literals:
        assert literal in text, "%s lost IPv6 literal %r: %r" % (label, literal, text[:800])
    for marker in MANGLED_MARKERS:
        assert marker not in text, "%s mangled an IPv6 literal into %r: %r" % (label, marker, text[:800])


def assert_no_fragments(label, fragments, *texts):
    blob = "\n".join(t for t in texts if t)
    leaked = [frag for frag in fragments if frag in blob]
    assert not leaked, "%s leaked %r in: %r" % (label, leaked, blob[:800])


def call_text(func, *args):
    """Return a string covering a call result or its exception text."""
    try:
        result = func(*args)
    except Exception as exc:
        return "EXCEPTION %s: %s" % (exc.__class__.__name__, exc)
    return json.dumps(result, default=str, ensure_ascii=False)


# --------------------------------------------------------------------------
# IPv6 literals in NO_PROXY must be preserved
# --------------------------------------------------------------------------

@pytest.mark.parametrize("value", IPV6_LITERALS)
def test_redact_text_preserves_ipv6_literal(value):
    assert_ipv6_preserved("redact_text(%r)" % value, redact_text(value), (value,))


def test_redact_text_preserves_mixed_ipv6_no_proxy_list():
    assert_ipv6_preserved("redact_text mixed list", redact_text(MIXED_NO_PROXY), IPV6_LITERALS)
    embedded = "NO_PROXY=%s does not match" % MIXED_NO_PROXY
    assert_ipv6_preserved("redact_text embedded list", redact_text(embedded), IPV6_LITERALS)


def test_proxy_scan_preserves_ipv6_no_proxy(isolated_home):
    env = {
        "HTTPS_PROXY": "http://127.0.0.1:7890",
        "NO_PROXY": MIXED_NO_PROXY,
    }
    entries = proxy_scan.scan_env(env)
    values = [e.value for e in entries if e.kind == "no_proxy"]
    assert values, "proxy_scan did not record NO_PROXY"
    assert_ipv6_preserved("proxy_scan.scan_env", "\n".join(values), IPV6_LITERALS)

    scan = proxy_scan.scan_all(env=env, home=str(isolated_home), cwd=os.getcwd())
    scanned = [e.value for e in scan["entries"] if e.kind == "no_proxy"]
    assert scanned, "scan_all did not record NO_PROXY"
    assert_ipv6_preserved("proxy_scan.scan_all", "\n".join(scanned), IPV6_LITERALS)


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_cli_offline_preserves_ipv6_no_proxy(fmt, isolated_home, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:7890")
    monkeypatch.setenv("NO_PROXY", MIXED_NO_PROXY)
    argv = ["https://example.com", "--offline", "--no-color"]
    if fmt == "json":
        argv.append("--json")
    code, out, err = run_cli(argv)
    assert code == 0
    assert "Traceback" not in err
    if fmt == "json":
        data = json.loads(out)
        blob = json.dumps(data, ensure_ascii=False)
        assert_ipv6_preserved("cli offline json", blob, IPV6_LITERALS)
        no_proxy_values = [
            e["value"] for e in data["proxy_sources"]["entries"] if e.get("kind") == "no_proxy"
        ]
        assert MIXED_NO_PROXY in no_proxy_values
    else:
        # Table wrapping splits long cells across lines and inserts borders.
        # Drop layout characters before checking that each IPv6 literal survived.
        compact = "".join(ch for ch in out if ch not in "\n\r\t |+-")
        assert_ipv6_preserved(
            "cli offline text",
            compact,
            tuple("".join(v.split()) for v in IPV6_LITERALS),
        )
        assert "".join(MIXED_NO_PROXY.split()) in compact


# --------------------------------------------------------------------------
# Single-slash proxy typos must not leak credentials
# --------------------------------------------------------------------------

@pytest.mark.parametrize("proxy,fragments", SLASH_PROXIES)
def test_redact_text_single_slash_typo(proxy, fragments):
    assert_no_fragments("redact_text %r" % proxy, fragments, redact_text(proxy))
    assert_no_fragments(
        "redact_text sentence %r" % proxy,
        fragments,
        redact_text("proxy %s from HTTPS_PROXY is used" % proxy),
    )


@pytest.mark.parametrize("proxy,fragments", SLASH_PROXIES)
def test_proxy_endpoint_single_slash_typo(proxy, fragments):
    assert_no_fragments(
        "proxy_endpoint %r" % proxy,
        fragments,
        call_text(tls_probe.proxy_endpoint, proxy),
    )


@pytest.mark.parametrize("proxy,fragments", SLASH_PROXIES)
def test_probe_single_slash_typo(proxy, fragments):
    assert_no_fragments(
        "probe %r" % proxy,
        fragments,
        call_text(tls_probe.probe, "127.0.0.1", 1, proxy, 0.5, []),
    )


@pytest.mark.parametrize("proxy,fragments", SLASH_PROXIES)
@pytest.mark.parametrize("mode", ["offline", "online"])
@pytest.mark.parametrize("fmt", ["text", "json"])
def test_cli_single_slash_typo(proxy, fragments, mode, fmt, isolated_home, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", proxy)
    argv = ["https://127.0.0.1:1", "--no-color"]
    if mode == "offline":
        argv.append("--offline")
    else:
        argv.extend(["--timeout", "0.5"])
    if fmt == "json":
        argv.append("--json")
    code, out, err = run_cli(argv)
    assert "Traceback" not in err
    assert_no_fragments("%s %s %r" % (mode, fmt, proxy), fragments, out, err)
    if fmt == "json":
        data = json.loads(out)
        assert_no_fragments(
            "%s json fields %r" % (mode, proxy),
            fragments,
            json.dumps(data, ensure_ascii=False),
        )
