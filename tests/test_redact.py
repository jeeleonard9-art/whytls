import json
import traceback

import pytest

from whytls import redact
from whytls.redact import redact_obj, redact_text
from whytls.report import build_json, render_text

SECRETS = [
    "SuperSecretPass123",
    "p%40ss%3Aw0rd",
    "p@ss:w0rd!",
    "tok_ABC123xyz",
    "QWxhZGRpbjpvcGVuIHNlc2FtZQ==",
    "AKIAIOSFODNN7EXAMPLE",
    "key-SECRET-999",
]


SAMPLES = [
    "http://alice:SuperSecretPass123@127.0.0.1:7890",
    "https://alice:p%40ss%3Aw0rd@proxy.corp:8443",
    "http://bob:p@ss:w0rd!@proxy.corp:3128",   # unencoded special chars incl. '@' and ':'
    "socks5://user:SuperSecretPass123@localhost:1080",
    "alice:SuperSecretPass123@proxy.corp:8080",
    "Authorization: Bearer tok_ABC123xyz",
    "Proxy-Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==",
    "authorization=Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==",
    "X-Api-Key: key-SECRET-999",
    "api_key=key-SECRET-999",
    "https://example.com/?access_token=tok_ABC123xyz&x=1",
    "password: SuperSecretPass123",
    "aws AKIAIOSFODNN7EXAMPLE end",
    "Bearer tok_ABC123xyz",
]


@pytest.mark.parametrize("sample", SAMPLES)
def test_redact_text_removes_secrets(sample):
    out = redact_text(sample)
    for s in SECRETS:
        assert s not in out, (sample, out)
    assert "***" in out


def test_redaction_keeps_host_and_port():
    out = redact_text("http://alice:SuperSecretPass123@127.0.0.1:7890")
    assert out == "http://***:***@127.0.0.1:7890"


def test_username_only_userinfo_masked():
    assert "alice" not in redact_text("http://alice@proxy:8080")


def test_non_secret_text_unchanged():
    for s in ["https://example.com/path?a=1", "no_proxy=.corp.com,10.0.0.0/8", "user@example.com",
              "CN=example.com", "http://127.0.0.1:7890"]:
        assert redact_text(s) == s


def test_ipv6_proxy_without_credentials_unchanged():
    assert redact_text("http://[::1]:8080") == "http://[::1]:8080"


def test_registered_secret_removed_verbatim():
    redact.register_secret("VeryOddSecret")
    assert "VeryOddSecret" not in redact_text("proxy said: VeryOddSecret rejected")


def test_redact_obj_sensitive_keys():
    data = {"password": "SuperSecretPass123", "nested": [{"token": "tok_ABC123xyz"}],
            "proxy": "http://alice:SuperSecretPass123@h:1", "count": 3, "ok": True}
    out = redact_obj(data)
    dumped = json.dumps(out)
    assert "SuperSecretPass123" not in dumped
    assert "tok_ABC123xyz" not in dumped
    assert out["count"] == 3 and out["ok"] is True


def test_exception_message_redacted():
    try:
        raise RuntimeError("failed via http://alice:SuperSecretPass123@127.0.0.1:7890")
    except RuntimeError as exc:
        text = redact_text("".join(traceback.format_exception_only(type(exc), exc)))
    assert "SuperSecretPass123" not in text


def _report_with_secret():
    return {
        "schema_version": "1.0", "tool": "whytls", "version": "0.1.0", "offline": True,
        "platform": "Linux", "wsl": False,
        "target": {"url": "https://example.com", "scheme": "https", "host": "example.com", "port": 443},
        "summary": ["proxy http://alice:SuperSecretPass123@127.0.0.1:7890"],
        "proxy_sources": {
            "entries": [{"source": "env", "name": "HTTPS_PROXY", "kind": "proxy",
                         "value": "http://alice:SuperSecretPass123@127.0.0.1:7890", "origin": "environment"}],
            "conflicts": [{"level": "warning", "code": "x",
                           "message": "Authorization: Bearer tok_ABC123xyz", "sources": []}],
            "notes": [],
        },
        "client_routing": {
            "target": {}, "divergence": False, "groups": {"proxy": ["curl"], "direct": []},
            "decisions": [{"client": "curl", "decision": "proxy", "proxy": "http://alice:SuperSecretPass123@h:1",
                           "proxy_source": "HTTPS_PROXY", "no_proxy": None, "no_proxy_source": None,
                           "reason": "uses http://bob:p@ss:w0rd!@proxy:1", "matched_rule": None}],
        },
        "ca_stores": {"system": {}, "python": {}, "node": {}, "git": {},
                      "warnings": [{"level": "warning", "code": "w", "message": "X-Api-Key: key-SECRET-999",
                                    "sources": []}]},
        "tls": {"attempted": True, "success": False,
                "error": {"stage": "proxy", "message": "proxy CONNECT failed via http://alice:SuperSecretPass123@p:1"}},
    }


def test_json_report_redacted():
    out = build_json(_report_with_secret())
    json.loads(out)
    for s in SECRETS:
        assert s not in out
    assert "alice" not in out


def test_text_report_redacted():
    out = render_text(_report_with_secret(), color=False, width=200)
    for s in SECRETS:
        assert s not in out
    assert "***:***@127.0.0.1:7890" in out


# ---------------- regression: audit fixes ----------------

@pytest.mark.parametrize("sample,secret", [
    ("http://user:s3cr3t/P@ss@127.0.0.1:7890", "s3cr3t/P@ss"),
    ("http://user:s3cr3t#P@ss@127.0.0.1:7890", "s3cr3t#P@ss"),
    ("http://user:s3cr3t?P@ss@127.0.0.1:7890", "s3cr3t?P@ss"),
    ("proxy=http://user:s3cr3t/P@ss@proxyhost:8080", "s3cr3t/P@ss"),
    ("failed via http://user:s3cr3t/P@ss@127.0.0.1:7890 rejected", "s3cr3t/P@ss"),
])
def test_password_with_url_delimiters_redacted(sample, secret):
    out = redact_text(sample)
    assert secret not in out
    assert "***:***@" in out


def test_registered_slash_password_removed_elsewhere():
    from whytls.proxy_scan import _register_url_secrets

    _register_url_secrets("http://user:s3cr3t/P@ss@127.0.0.1:7890")
    assert "s3cr3t/P@ss" not in redact_text("server said s3cr3t/P@ss is wrong")


def test_schemeless_password_with_at_leaves_no_tail():
    out = redact_text("user:s3cr3tP@ss@127.0.0.1:7890")
    assert out == "***:***@127.0.0.1:7890"


def test_short_sk_api_key_redacted():
    assert "sk-test-1234567890" not in redact_text("key sk-test-1234567890")
    assert redact_text("risk-assessment-2026") == "risk-assessment-2026"


def test_at_in_path_or_query_not_treated_as_credentials():
    for s in ("https://example.com/path@x", "https://example.com:8443/users/a@b",
              "https://example.com/?email=a@b"):
        assert redact_text(s) == s


def test_malformed_host_credentials_still_redacted():
    assert "s3cr3tP@ss" not in redact_text("https://user:s3cr3tP@ss@example.com:bad")
    assert "s3cr3tP@ss" not in redact_text("https://user:s3cr3tP@ss@[::1")


# ---------------- regression: malformed proxy values ----------------

@pytest.mark.parametrize("value", [
    "http://alice:s3cr3t/P@ss?q=1#frag",
    "http://[alice:s3cr3t",
    "http://alice:s3cr3t/P@ss?q=1#frag@",
])
def test_malformed_proxy_values_are_scrubbed(value):
    from whytls.redact import clear_registered_secrets

    clear_registered_secrets()
    out = redact_text(value)
    for frag in ("alice", "s3cr3t", "P@ss", "frag", "ss?q"):
        assert frag not in out, (value, out)


def test_registered_secret_fragments_are_masked():
    from whytls.redact import clear_registered_secrets, register_secret

    clear_registered_secrets()
    register_secret("s3cr3t/P@ss?q=1#frag")
    out = redact_text("Port could not be cast to integer value as 's3cr3t'")
    assert "s3cr3t" not in out
    assert redact_text("https://example.com") == "https://example.com"
    clear_registered_secrets()


# ---------------- regression: round-2 boundary cases ----------------

import os
import subprocess
import sys

_BARE_PROXY = "alice:s3cr3t/P@ss?q=1#frag"
_BARE_FRAGMENTS = ("alice", "s3cr3t", "P@ss", "frag", "@ss")


def _run_cli(args, env_extra):
    env = dict(os.environ)
    for key in list(env):
        if key.lower() in ("http_proxy", "https_proxy", "all_proxy", "no_proxy"):
            del env[key]
    env.update(env_extra)
    env["PYTHONPATH"] = os.pathsep.join(
        [os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")]
        + ([env["PYTHONPATH"]] if env.get("PYTHONPATH") else [])
    )
    return subprocess.run(
        [sys.executable, "-m", "whytls"] + args,
        env=env, capture_output=True, text=True, timeout=60,
    )


def test_schemeless_hostless_bare_proxy_value_scrubbed():
    from whytls.redact import clear_registered_secrets

    clear_registered_secrets()
    for text in (_BARE_PROXY, "HTTPS_PROXY=" + _BARE_PROXY, "proxy " + _BARE_PROXY + " used"):
        out = redact_text(text)
        for frag in _BARE_FRAGMENTS:
            assert frag not in out, (text, out)
    clear_registered_secrets()


@pytest.mark.parametrize("value", [
    "127.0.0.1:7890",
    "proxy.corp.local:8080",
    "[::1]:7890",
    "http=127.0.0.1:7890;https=127.0.0.1:7890",
    "proxy.corp:8080/path",
    "C:/certs/ca.pem",
    "file:C:/Users/me/.gitconfig",
])
def test_host_port_values_not_misredacted(value):
    from whytls.redact import clear_registered_secrets

    clear_registered_secrets()
    assert redact_text(value) == value


@pytest.mark.parametrize("args", [["--offline", "--json"], ["https://example.com"], ["https://example.com", "--json"]])
def test_cli_schemeless_bare_proxy_no_leak(args):
    proc = _run_cli(args, {"HTTPS_PROXY": _BARE_PROXY})
    combined = proc.stdout + proc.stderr
    for frag in _BARE_FRAGMENTS:
        assert frag not in combined, (args, frag, combined)
    if "--json" in args:
        json.loads(proc.stdout)


def test_closed_bracket_credentials_scrubbed():
    from whytls.redact import clear_registered_secrets

    clear_registered_secrets()
    for value in ("http://[alice:s3cr3t]", "http://[alice:s3cr3t", "[alice:s3cr3t]"):
        out = redact_text(value)
        assert "alice" not in out and "s3cr3t" not in out, (value, out)
    for value in ("http://[::1]:8080", "http://[fe80::1%25eth0]:8080", "https://[invalid-ipv6"):
        assert redact_text(value) == value
    clear_registered_secrets()


def test_parse_proxy_url_rejects_non_ipv6_bracket_host():
    from whytls.tls_probe import ProbeError, parse_proxy_url

    with pytest.raises(ProbeError) as info:
        parse_proxy_url("http://[alice:s3cr3t]")
    msg = str(info.value)
    assert "alice" not in msg and "s3cr3t" not in msg
    assert "invalid bracketed IPv6 host" in msg
    assert parse_proxy_url("http://[::1]:7890")[2:] == ("::1", 7890)


@pytest.mark.parametrize("args", [["https://example.com"], ["--offline", "--json"], ["https://example.com", "--json"]])
def test_cli_closed_bracket_proxy_no_leak(args):
    proc = _run_cli(args, {"HTTPS_PROXY": "http://[alice:s3cr3t]"})
    combined = proc.stdout + proc.stderr
    assert "alice" not in combined and "s3cr3t" not in combined, combined
    assert "connection to proxy alice:s3cr3t:80 failed" not in combined
    if "--json" in args:
        json.loads(proc.stdout)


def test_colonless_malformed_ipv6_target_not_redacted():
    from whytls.redact import clear_registered_secrets

    clear_registered_secrets()
    msg = "Invalid URL https://[invalid-ipv6: malformed host (unclosed or invalid IPv6 literal?)."
    assert redact_text(msg) == msg
    proc = _run_cli(["https://[invalid-ipv6"], {})
    assert proc.returncode == 2
    assert "https://[invalid-ipv6" in proc.stderr
    assert "https://***" not in proc.stderr


# ---------------- regression: bare schemeless proxy credentials ----------------

_BARE_CASES = {
    "alice:s3cr3t": ("alice", "s3cr3t"),
    "alice:s3cr3tP@ss": ("alice", "s3cr3t", "@ss"),
    "bob:noSchemeP@ss99": ("bob", "noSchemeP", "@ss99", "@ss"),
}


@pytest.mark.parametrize("value", sorted(_BARE_CASES))
def test_bare_schemeless_credentials_scrubbed(value):
    from whytls.redact import clear_registered_secrets

    clear_registered_secrets()
    for text in (value, "proxy " + value + " from HTTPS_PROXY is used", '"value": "' + value + '"'):
        out = redact_text(text)
        for frag in _BARE_CASES[value]:
            assert frag not in out, (text, out)
    clear_registered_secrets()


@pytest.mark.parametrize("value", sorted(_BARE_CASES))
def test_extract_userinfo_registers_bare_credentials(value):
    from whytls.redact import clear_registered_secrets, extract_userinfo

    clear_registered_secrets()
    extract_userinfo(value)
    # Simulate an error message that only quotes the user or the password.
    user, pwd = value.split(":", 1)
    for frag in (user, pwd):
        assert frag not in redact_text("proxy error: " + frag), frag
    clear_registered_secrets()


def test_bare_credentials_with_valid_host_keep_host():
    from whytls.redact import clear_registered_secrets

    clear_registered_secrets()
    assert redact_text("alice:pw@myproxy:8080") == "***:***@myproxy:8080"
    assert redact_text("alice:pw@proxy.corp.local:8080") == "***:***@proxy.corp.local:8080"
    assert redact_text("alice:pw@[::1]:7890") == "***:***@[::1]:7890"
    assert redact_text("alice:pw@proxy") == "***"
    clear_registered_secrets()


@pytest.mark.parametrize("value", [
    "proxy.corp.local:8080",
    "localhost:7890",
    "[::1]:7890",
    "127.0.0.1:7890",
    r"C:\certs\ca.pem",
    r"(C:\ca.pem)",
    "file:C:/Users/me/.gitconfig",
    "file:.gitconfig",
    "git:http.proxy",
    "http=127.0.0.1:7890;https=127.0.0.1:7890",
    "Error: connection refused",
    "Status: ok",
])
def test_bare_non_credentials_not_redacted(value):
    from whytls.redact import clear_registered_secrets

    clear_registered_secrets()
    assert redact_text(value) == value


@pytest.mark.parametrize("value", sorted(_BARE_CASES))
@pytest.mark.parametrize("args", [["--offline", "--json"], ["https://example.com"], ["https://example.com", "--json"]])
def test_cli_bare_schemeless_credentials_no_leak(value, args):
    proc = _run_cli(args, {"HTTPS_PROXY": value})
    combined = proc.stdout + proc.stderr
    for frag in ("alice", "bob", "s3cr3t", "@ss", "@ss99", "noSchemeP"):
        assert frag not in combined, (value, args, frag, combined)
    if "--json" in args:
        json.loads(proc.stdout)


# ---------------- regression: scheme:// credentials without valid host ----------------

_SCHEME_CASES = {
    "http://alice:s3cr3t": ("alice", "s3cr3t"),
    "socks5://alice:s3cr3t": ("alice", "s3cr3t"),
    "http://alice:s3cr3tP@ss": ("alice", "s3cr3t", "@ss"),
    "http://bob:noSchemeP@ss99": ("bob", "noSchemeP", "@ss99", "@ss"),
}


@pytest.mark.parametrize("value", sorted(_SCHEME_CASES))
def test_scheme_credentials_without_valid_host_scrubbed(value):
    from whytls.redact import clear_registered_secrets

    clear_registered_secrets()
    scheme = value.split("://", 1)[0]
    for text in (value, "proxy " + value + " from HTTPS_PROXY is used"):
        out = redact_text(text)
        for frag in _SCHEME_CASES[value]:
            assert frag not in out, (text, out)
        assert scheme + "://***" in out
    clear_registered_secrets()


def test_scheme_and_bare_share_authority_validation():
    from whytls.redact import clear_registered_secrets, redact_authority

    clear_registered_secrets()
    assert redact_authority("alice:s3cr3t") == "***"
    assert redact_authority("alice:s3cr3tP@ss") == "***"
    assert redact_authority("alice:pw@proxy.corp:8080") == "***:***@proxy.corp:8080"
    assert redact_authority("example.com:8443/users/a@b") == "example.com:8443/users/a@b"
    assert redact_authority("[invalid-ipv6") == "[invalid-ipv6"
    for value in ("https://example.com:8443/users/a@b", "https://example.com/?email=a@b",
                  "http://127.0.0.1:7890", "http://[::1]:7890", "https://example.com:bad",
                  "https://[invalid-ipv6"):
        assert redact_text(value) == value
    clear_registered_secrets()


@pytest.mark.parametrize("value", sorted(_SCHEME_CASES))
def test_extract_userinfo_registers_scheme_credentials(value):
    from whytls.redact import clear_registered_secrets, extract_userinfo

    clear_registered_secrets()
    extract_userinfo(value)
    userinfo = value.split("://", 1)[1]
    user, pwd = userinfo.split(":", 1)
    for frag in (user, pwd):
        assert frag not in redact_text("proxy error: " + frag), frag
    clear_registered_secrets()


@pytest.mark.parametrize("proxy", [
    "http://alice:s3cr3tP@ss",
    "http://bob:noSchemeP@ss99",
    "alice:s3cr3tP@ss",
    "bob:noSchemeP@ss99",
])
def test_parse_proxy_url_rejects_pseudo_hosts(proxy):
    from whytls.tls_probe import ProbeError, parse_proxy_url, proxy_endpoint

    for func in (parse_proxy_url, proxy_endpoint):
        with pytest.raises(ProbeError) as info:
            func(proxy)
        msg = str(info.value)
        assert "invalid host or port" in msg
        for frag in ("alice", "bob", "s3cr3t", "ss"):
            assert frag not in msg


@pytest.mark.parametrize("proxy,expected", [
    ("http://127.0.0.1:18090", ("127.0.0.1", 18090)),
    ("localhost:7890", ("localhost", 7890)),
    ("proxy.corp.local:8080", ("proxy.corp.local", 8080)),
    ("http://[::1]:7890", ("::1", 7890)),
    ("myproxy:8080", ("myproxy", 8080)),
])
def test_parse_proxy_url_accepts_valid_hosts(proxy, expected):
    from whytls.tls_probe import parse_proxy_url

    assert parse_proxy_url(proxy)[2:] == expected


@pytest.mark.parametrize("value", sorted(_SCHEME_CASES))
@pytest.mark.parametrize("args", [
    ["--offline"], ["--offline", "--json"], ["https://example.com"], ["https://example.com", "--json"],
])
def test_cli_scheme_credentials_no_leak(value, args):
    proc = _run_cli(args, {"HTTPS_PROXY": value})
    combined = proc.stdout + proc.stderr
    for frag in ("alice", "bob", "s3cr3t", "@ss", "@ss99", "noSchemeP"):
        assert frag not in combined, (value, args, frag, combined)
    if "--json" in args:
        json.loads(proc.stdout)
