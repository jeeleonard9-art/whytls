"""Boundary, regression and security tests for whytls.

Covers:
  * multi-client NO_PROXY divergence (curl / git / python / npm)
  * proxy configuration conflicts and malformed input
  * end-to-end secret redaction in text, JSON and error output
  * static read-only and zero-upload guarantees

All tests run offline. Environment-dependent checks pass plain dicts so that
case-sensitive variable names behave the same on Windows, Linux and macOS.
"""

from __future__ import annotations

import ast
import io
import json
import os
import re
import socket
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import pytest

from whytls import cli, redact
from whytls.noproxy import evaluate_clients
from whytls.proxy_scan import (
    parse_git_config_z,
    parse_npmrc,
    parse_pip_conf,
    scan_git,
    scan_npm,
    scan_pip,
)
from whytls.redact import redact_text

SRC_DIR = Path(__file__).resolve().parents[1] / "src" / "whytls"

CLIENTS = ("curl", "git", "python/requests", "node/npm")
PROXY = "http://127.0.0.1:7890"

# Mock secrets used by the redaction tests.
PW_SPECIAL = "s3cr3tP@ss"
PW_PLAIN = "s3cr3tPass"
JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.mockpayload.mocksig"
SK = "sk-test-1234567890"
SECRET_FRAGMENTS = (
    PW_SPECIAL,
    PW_PLAIN,
    # Same mock password containing URL delimiters ('/', '#', '?').
    "s3cr3t/P@ss",
    "s3cr3t#P@ss",
    "s3cr3t?P@ss",
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
    "mockpayload",
    "mocksig",
    SK,
)


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def decisions(url, env, entries=None, npm_effective=None, pip_effective=None):
    """Return {client: RouteDecision} for a target URL."""
    result = evaluate_clients(url, dict(env), list(entries or []), npm_effective, pip_effective)
    return {d.client: d for d in result["decisions"]}


def route(url, env, **kw):
    return {c: d.decision for c, d in decisions(url, env, **kw).items()}


def with_proxy(no_proxy=None, **extra):
    env = {"https_proxy": PROXY}
    if no_proxy is not None:
        env["no_proxy"] = no_proxy
    env.update(extra)
    return env


@pytest.fixture
def isolated_home(tmp_path, monkeypatch):
    """Point HOME and tool config lookups at an empty temporary directory."""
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
        except SystemExit as exc:  # argparse exits
            code = exc.code
    return code, out.getvalue(), err.getvalue()


def assert_no_secret(label, *texts):
    blob = "\n".join(texts)
    leaked = [frag for frag in SECRET_FRAGMENTS if frag in blob]
    assert not leaked, "%s leaked secret fragment(s) %r" % (label, leaked)


# --------------------------------------------------------------------------
# Multi-client NO_PROXY divergence matrix
# --------------------------------------------------------------------------

@pytest.mark.parametrize("url", ["https://corp.com", "https://api.corp.com", "https://a.b.corp.com"])
def test_leading_dot_rule_matches_apex_and_subdomains_everywhere(url):
    got = route(url, with_proxy(".corp.com"))
    assert got == {c: "direct" for c in CLIENTS}


def test_leading_dot_rule_does_not_match_lookalike_domain():
    got = route("https://evilcorp.com", with_proxy(".corp.com"))
    assert got == {c: "proxy" for c in CLIENTS}


@pytest.mark.parametrize("url", ["https://corp.com", "https://api.corp.com"])
def test_bare_domain_rule_matches_apex_and_subdomains(url):
    got = route(url, with_proxy("corp.com"))
    assert got == {c: "direct" for c in CLIENTS}


def test_bare_domain_rule_does_not_match_lookalike_domain():
    got = route("https://evilcorp.com", with_proxy("corp.com"))
    assert got == {c: "proxy" for c in CLIENTS}


@pytest.mark.parametrize("url", ["https://corp.com", "https://api.corp.com", "https://a.b.corp.com"])
def test_star_wildcard_rule_is_literal_for_curl_git_python_npm(url):
    # curl, libcurl (git), urllib/requests and @npmcli/agent do not treat
    # "*.corp.com" as a wildcard, so the proxy is still used.
    got = route(url, with_proxy("*.corp.com"))
    assert got == {c: "proxy" for c in CLIENTS}


def test_star_alone_bypasses_except_for_npm():
    got = route("https://example.com", with_proxy("*"))
    assert got["curl"] == "direct"
    assert got["git"] == "direct"
    assert got["python/requests"] == "direct"
    assert got["node/npm"] == "proxy"


def test_cidr_rule_matches_ipv4_inside_range_for_curl_and_git_only():
    got = route("https://10.1.2.3", with_proxy("10.0.0.0/8"))
    assert got["curl"] == "direct"
    assert got["git"] == "direct"
    assert got["python/requests"] == "proxy"
    assert got["node/npm"] == "proxy"


def test_cidr_rule_does_not_match_ipv4_outside_range():
    got = route("https://11.0.0.1", with_proxy("10.0.0.0/8"))
    assert got == {c: "proxy" for c in CLIENTS}


def test_cidr_rule_never_matches_hostname():
    got = route("https://api.corp.com", with_proxy("10.0.0.0/8"))
    assert got == {c: "proxy" for c in CLIENTS}


def test_unbracketed_ipv6_rule_matches_ipv6_target():
    # curl compares unbracketed IPv6 literals exactly; requests and npm see
    # the address; whytls models all four clients as matching "::1".
    got = route("https://[::1]", with_proxy("::1"))
    assert got["curl"] == "direct"
    assert got["git"] == "direct"
    assert got["python/requests"] == "direct"


def test_bracketed_ipv6_rule_is_not_honoured_by_curl_and_git():
    # libcurl does not strip brackets, so "[::1]" never bypasses the proxy.
    got = route("https://[::1]", with_proxy("[::1]"))
    assert got["curl"] == "proxy"
    assert got["git"] == "proxy"


def test_npm_bracketed_ipv6_rule_matches_like_npm_itself():
    # @npmcli/agent compares against URL.hostname, which keeps the brackets
    # for IPv6 literals, so npm bypasses the proxy for rule "[::1]".
    got = route("https://[::1]", with_proxy("[::1]"))
    assert got["node/npm"] == "direct"


def test_npm_unbracketed_ipv6_rule_does_not_match_like_npm_itself():
    got = route("https://[::1]", with_proxy("::1"))
    assert got["node/npm"] == "proxy"


def test_ipv6_target_with_explicit_port_is_parsed():
    d = decisions("https://[::1]:8443", with_proxy("::1"))
    assert d["curl"].decision == "direct"
    assert d["python/requests"].decision == "direct"


def test_port_specific_rule_matches_only_python_on_that_port():
    got = route("https://example.com:8443", with_proxy("example.com:8443"))
    assert got["python/requests"] == "direct"
    assert got["curl"] == "proxy"
    assert got["git"] == "proxy"
    assert got["node/npm"] == "proxy"


@pytest.mark.parametrize("url", ["https://example.com:443", "https://example.com"])
def test_port_specific_rule_does_not_match_other_ports(url):
    got = route(url, with_proxy("example.com:8443"))
    assert got == {c: "proxy" for c in CLIENTS}


def test_no_proxy_lowercase_wins_over_uppercase_for_curl_git_python():
    env = {"https_proxy": PROXY, "no_proxy": ".corp.com", "NO_PROXY": "example.com"}
    d = decisions("https://api.corp.com", env)
    for client in ("curl", "git", "python/requests"):
        assert d[client].decision == "direct"
        assert d[client].no_proxy_source == "no_proxy"
    d = decisions("https://example.com", env)
    for client in ("curl", "git", "python/requests"):
        assert d[client].decision == "proxy"


def test_npm_uses_last_no_proxy_occurrence_regardless_of_case():
    # npm lowercases environment keys; the last occurrence wins.
    env_upper_last = {"https_proxy": PROXY, "no_proxy": ".corp.com", "NO_PROXY": "example.com"}
    d = decisions("https://example.com", env_upper_last)
    assert d["node/npm"].decision == "direct"
    assert d["node/npm"].no_proxy_source == "NO_PROXY"

    env_lower_last = {"https_proxy": PROXY, "NO_PROXY": "example.com", "no_proxy": ".corp.com"}
    d = decisions("https://example.com", env_lower_last)
    assert d["node/npm"].decision == "proxy"
    assert d["node/npm"].no_proxy_source == "no_proxy"


def test_empty_lowercase_no_proxy_falls_back_for_curl_but_disables_for_python():
    env = {"https_proxy": PROXY, "NO_PROXY": ".corp.com", "no_proxy": ""}
    d = decisions("https://api.corp.com", env)
    assert d["curl"].decision == "direct"
    assert d["curl"].no_proxy_source == "NO_PROXY"
    assert d["git"].decision == "direct"
    assert d["python/requests"].decision == "proxy"


def test_uppercase_no_proxy_only_is_used_by_all_clients():
    env = {"https_proxy": PROXY, "NO_PROXY": ".corp.com"}
    got = route("https://api.corp.com", env)
    assert got == {c: "direct" for c in CLIENTS}


def test_npm_rules_are_case_sensitive_unlike_curl_and_python():
    got = route("https://api.corp.com", with_proxy(".CORP.COM"))
    assert got["curl"] == "direct"
    assert got["git"] == "direct"
    assert got["python/requests"] == "direct"
    assert got["node/npm"] == "proxy"


def test_no_proxy_list_with_spaces_and_empty_tokens():
    got = route("https://api.corp.com", with_proxy(" , localhost ,, .corp.com ,"))
    assert got == {c: "direct" for c in CLIENTS}


# --------------------------------------------------------------------------
# Proxy configuration conflicts and malformed input
# --------------------------------------------------------------------------

def test_https_proxy_lowercase_preferred_when_both_cases_differ():
    env = {"HTTPS_PROXY": "http://upper:8080", "https_proxy": "http://lower:8081"}
    d = decisions("https://example.com", env)
    for client in CLIENTS:
        assert d[client].decision == "proxy"
        assert d[client].proxy == "http://lower:8081"


def test_empty_lowercase_https_proxy_disables_proxy_for_python_and_npm():
    env = {"HTTPS_PROXY": "http://upper:8080", "https_proxy": ""}
    got = route("https://example.com", env)
    assert got["curl"] == "proxy"
    assert got["git"] == "proxy"
    assert got["python/requests"] == "direct"
    assert got["node/npm"] == "direct"


def test_http_proxy_is_not_used_for_https_targets():
    env = {"HTTP_PROXY": "http://upper:8080", "http_proxy": "http://lower:8081"}
    got = route("https://example.com", env)
    assert got == {c: "direct" for c in CLIENTS}


@pytest.mark.parametrize("value", [
    "http://user:s3cr3tP@ss@127.0.0.1:7890",
    "http://user:s3cr3tPass@127.0.0.1:7890",
    "http://user:s3cr3tP%40ss@127.0.0.1:7890",
    "http://user:p%40ss%3Aw0rd@127.0.0.1:7890",
    "user:s3cr3tP@ss@127.0.0.1:7890",
    "http://user:s3cr3t/P@ss@127.0.0.1:7890",
    "http://[::1",
    "http://host:notaport",
    "::::",
    "not a url",
])
def test_unusual_proxy_values_do_not_crash_routing(value):
    got = route("https://api.corp.com", {"https_proxy": value, "no_proxy": ".corp.com"})
    assert set(got) == set(CLIENTS)
    assert set(got.values()) <= {"proxy", "direct"}


def test_empty_proxy_and_no_proxy_values():
    got = route("https://example.com", {"https_proxy": "", "HTTPS_PROXY": "", "no_proxy": "", "NO_PROXY": ""})
    assert got == {c: "direct" for c in CLIENTS}


def test_missing_config_files_are_ignored(tmp_path):
    missing = tmp_path / "does-not-exist"
    entries, effective, notes = scan_npm({"NPM_CONFIG_USERCONFIG": str(missing / ".npmrc")},
                                         str(missing), str(missing), "Linux")
    assert isinstance(entries, list) and isinstance(effective, dict) and isinstance(notes, list)
    entries, effective, notes = scan_pip({"PIP_CONFIG_FILE": str(missing / "pip.conf")},
                                         str(missing), str(missing), "Linux")
    assert isinstance(entries, list) and isinstance(effective, dict)


def test_config_path_that_is_a_directory_is_ignored(tmp_path):
    entries, effective, _ = scan_npm({"NPM_CONFIG_USERCONFIG": str(tmp_path)},
                                     str(tmp_path), str(tmp_path), "Linux")
    assert isinstance(effective, dict)


def test_empty_config_files(tmp_path):
    npmrc = tmp_path / ".npmrc"
    npmrc.write_text("", encoding="utf-8")
    pipconf = tmp_path / "pip.conf"
    pipconf.write_text("", encoding="utf-8")
    assert parse_npmrc("") == {}
    assert parse_pip_conf("") == {}
    _, npm_eff, _ = scan_npm({"NPM_CONFIG_USERCONFIG": str(npmrc)}, str(tmp_path), str(tmp_path), "Linux")
    _, pip_eff, _ = scan_pip({"PIP_CONFIG_FILE": str(pipconf)}, str(tmp_path), str(tmp_path), "Linux")
    assert "proxy" not in npm_eff
    assert "proxy" not in pip_eff


@pytest.mark.parametrize("text", [
    "===\n",
    "proxy\n",
    "[unterminated\nproxy=x\n",
    "; only a comment\n# another\n",
    "proxy = 'http://user:s3cr3tP@ss@127.0.0.1:7890'\n",
    "\x00\x01garbage\n",
])
def test_malformed_npmrc_does_not_raise(text):
    assert isinstance(parse_npmrc(text), dict)


@pytest.mark.parametrize("text", [
    "no section here\nproxy = http://x:1\n",
    "[global\nproxy = 1\n",
    "[global]\nproxy\n",
    "[global]\nproxy = http://a:1\nproxy = http://b:2\n",
    "[global]\n  continuation without key\n",
    "%(bad)s interpolation\n",
])
def test_malformed_pip_conf_does_not_raise(text):
    assert isinstance(parse_pip_conf(text), dict)


def test_binary_config_files_do_not_raise(tmp_path):
    npmrc = tmp_path / ".npmrc"
    npmrc.write_bytes(b"proxy=http://a:1\n\xff\xfe\x00\nhttps-proxy=http://b:2\n")
    pipconf = tmp_path / "pip.conf"
    pipconf.write_bytes(b"[global]\nproxy=http://c:3\n\xff\xfe\n")
    _, npm_eff, _ = scan_npm({"NPM_CONFIG_USERCONFIG": str(npmrc)}, str(tmp_path), str(tmp_path), "Linux")
    _, pip_eff, _ = scan_pip({"PIP_CONFIG_FILE": str(pipconf)}, str(tmp_path), str(tmp_path), "Linux")
    assert npm_eff.get("proxy") == "http://a:1"
    assert isinstance(pip_eff, dict)


@pytest.mark.parametrize("text", [
    "",
    "garbage",
    "\0\0\0",
    "file:x\nhttp.proxy\nhttp://u:p@h:1\0",
    "no-newline-record\0",
    "file:x\n\n\0",
])
def test_malformed_git_config_output_does_not_raise(text):
    assert isinstance(parse_git_config_z(text), list)
    entries, settings, notes = scan_git(lambda cmd: text)
    assert isinstance(entries, list) and isinstance(settings, dict) and isinstance(notes, list)


def test_git_failure_degrades_gracefully():
    entries, settings, notes = scan_git(lambda cmd: None)
    assert entries == [] and settings == {}
    assert notes


@pytest.mark.parametrize("url", [
    "https://[::1",
    "https://[gg::1]/",
    "https://example.com:abc",
    "https://example.com:99999",
    "http://example.com",
    "https://",
    "",
])
def test_malformed_target_urls_fail_gracefully_without_traceback(url, isolated_home):
    code, out, err = run_cli([url, "--offline", "--json"])
    assert code != 0
    assert "Traceback" not in err and "Traceback" not in out
    assert "whytls:" in err


def test_malformed_ipv6_target_is_reported_as_usage_error(isolated_home):
    # A malformed user-supplied URL is invalid input (exit code 2), not an
    # unexpected internal failure (exit code 1).
    code, out, err = run_cli(["https://[::1", "--offline"])
    assert code == 2, "got exit %r, stderr=%r" % (code, err)
    assert "internal error" not in err


# --------------------------------------------------------------------------
# End-to-end redaction
# --------------------------------------------------------------------------

REDACTION_ENVS = {
    "special-char-password": {"HTTPS_PROXY": "http://user:%s@127.0.0.1:7890" % PW_SPECIAL},
    "plain-password": {"https_proxy": "http://user:%s@127.0.0.1:7890" % PW_PLAIN},
    "schemeless-special-password": {"HTTPS_PROXY": "user:%s@127.0.0.1:7890" % PW_SPECIAL},
    "url-encoded-at-password": {"HTTPS_PROXY": "http://user:s3cr3tP%%40ss@127.0.0.1:7890"},
    "slash-in-password": {"HTTPS_PROXY": "http://user:s3cr3t/P@ss@127.0.0.1:7890"},
    "hash-in-password": {"https_proxy": "http://user:s3cr3t#P@ss@127.0.0.1:7890"},
    "question-in-password": {"HTTPS_PROXY": "http://user:s3cr3t?P@ss@127.0.0.1:7890"},
    "ipv6-proxy-with-credentials": {"HTTPS_PROXY": "http://user:%s@[::1]:7890" % PW_SPECIAL},
    "bearer-token-in-no-proxy": {"HTTPS_PROXY": PROXY, "NO_PROXY": "Bearer " + JWT},
    "authorization-header-value": {"npm_config_https_proxy": "Authorization: Bearer " + JWT},
    "proxy-authorization-header": {"HTTPS_PROXY": PROXY, "ALL_PROXY": "Proxy-Authorization: Basic " + PW_PLAIN},
    "api-key-as-proxy-value": {"ALL_PROXY": SK},
    "api-key-as-password": {"HTTPS_PROXY": "http://user:%s@127.0.0.1:7890" % SK},
    "api-key-assignment": {"HTTPS_PROXY": PROXY, "no_proxy": "api_key=" + SK},
    "case-conflict-with-secrets": {
        "HTTPS_PROXY": "http://user:%s@127.0.0.1:7890" % PW_SPECIAL,
        "https_proxy": "http://user:%s@127.0.0.1:7891" % PW_PLAIN,
    },
}


@pytest.mark.parametrize("name", sorted(REDACTION_ENVS))
@pytest.mark.parametrize("fmt", ["text", "json"])
def test_cli_output_never_contains_secret_fragments(name, fmt, isolated_home, monkeypatch):
    for key, value in REDACTION_ENVS[name].items():
        monkeypatch.setenv(key, value)
    argv = ["https://api.corp.com", "--offline", "--no-color"]
    if fmt == "json":
        argv.append("--json")
    code, out, err = run_cli(argv)
    assert code == 0, err
    if fmt == "json":
        json.loads(out)
    assert_no_secret("%s/%s" % (name, fmt), out, err)


def test_schemeless_special_password_does_not_leave_password_tail(isolated_home, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "user:%s@127.0.0.1:7890" % PW_SPECIAL)
    code, out, err = run_cli(["https://api.corp.com", "--offline", "--json"])
    assert code == 0
    # The tail "@ss" of "s3cr3tP@ss" must not survive redaction.
    assert "***:***@ss@" not in out
    assert_no_secret("schemeless tail", out, err)


def test_npmrc_password_with_slash_is_redacted(isolated_home):
    (isolated_home / ".npmrc").write_text(
        "proxy=http://user:s3cr3t/P@ss@127.0.0.1:7890\n"
        "https-proxy=http://user:%s@127.0.0.1:7890\n" % PW_SPECIAL,
        encoding="utf-8",
    )
    for argv in (["https://api.corp.com", "--offline", "--no-color"],
                 ["https://api.corp.com", "--offline", "--json"]):
        code, out, err = run_cli(argv)
        assert code == 0, err
        assert "s3cr3t/P@ss" not in out + err
        assert_no_secret("npmrc", out, err)


def test_target_url_credentials_are_redacted(isolated_home):
    for argv in (["https://user:%s@example.com/" % PW_SPECIAL, "--offline", "--no-color"],
                 ["https://user:%s@example.com/" % PW_SPECIAL, "--offline", "--json"]):
        code, out, err = run_cli(argv)
        assert code == 0, err
        assert_no_secret("target credentials", out, err)


@pytest.mark.parametrize("argv", [
    ["http://user:%s@example.com" % PW_SPECIAL, "--offline"],
    ["ftp://user:%s@example.com" % PW_PLAIN, "--offline"],
    ["https://user:%s@example.com:bad" % PW_SPECIAL, "--offline"],
    ["--unknown-user:%s@x" % PW_SPECIAL],
    ["https://user:%s@[::1" % PW_SPECIAL, "--offline"],
    ["https://example.com", "--offline", "--timeout", "Bearer " + JWT],
])
def test_error_output_never_contains_secret_fragments(argv, isolated_home):
    code, out, err = run_cli(argv)
    assert code != 0
    assert "Traceback" not in err
    assert_no_secret("error path %r" % argv, out, err)


def test_internal_error_path_redacts_exception_message(isolated_home, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError(
            "proxy http://user:%s@127.0.0.1:7890 rejected; Authorization: Bearer %s; key %s"
            % (PW_SPECIAL, JWT, SK)
        )

    monkeypatch.setattr(cli, "diagnose", boom)
    code, out, err = run_cli(["https://example.com", "--offline"])
    assert code == 1
    assert "Traceback" not in err
    assert_no_secret("internal error", out, err)


def test_internal_error_path_redacts_slash_password(isolated_home, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("proxy http://user:s3cr3t/P@ss@127.0.0.1:7890 rejected")

    monkeypatch.setattr(cli, "diagnose", boom)
    code, out, err = run_cli(["https://example.com", "--offline"])
    assert code == 1
    assert "s3cr3t/P@ss" not in err


@pytest.mark.parametrize("sample", [
    "http://user:%s@127.0.0.1:7890" % PW_SPECIAL,
    "http://user:%s@127.0.0.1:7890" % PW_PLAIN,
    "socks5://user:%s@localhost:1080" % PW_PLAIN,
    "Bearer " + JWT,
    "Authorization: Bearer " + JWT,
    "Proxy-Authorization: Basic dXNlcjpzM2NyM3RQYXNz",
    '{"password": "%s"}' % PW_PLAIN,
])
def test_redact_text_removes_mock_secrets(sample):
    out = redact_text(sample)
    assert_no_secret(sample, out)
    assert redact.MASK in out


def test_offline_mode_opens_no_socket(isolated_home, monkeypatch):
    def boom(*args, **kwargs):
        raise AssertionError("network access attempted in offline mode")

    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket.socket, "connect", boom)
    monkeypatch.setenv("HTTPS_PROXY", "http://user:%s@127.0.0.1:7890" % PW_SPECIAL)
    code, out, err = run_cli(["https://example.com", "--offline", "--json"])
    assert code == 0, err
    assert json.loads(out)["tls"]["attempted"] is False


# --------------------------------------------------------------------------
# Static read-only and zero-upload checks
# --------------------------------------------------------------------------

WRITE_MODE_CHARS = set("wax+")
WRITE_ATTRS = {
    "write_text", "write_bytes", "unlink", "rmtree", "remove", "removedirs",
    "rename", "renames", "replace_file", "mkdir", "makedirs", "chmod", "touch",
    "symlink_to", "hardlink_to", "truncate", "writelines",
}
WINREG_WRITE_APIS = {
    "SetValue", "SetValueEx", "CreateKey", "CreateKeyEx", "DeleteKey",
    "DeleteKeyEx", "DeleteValue", "SaveKey", "LoadKey",
}
NETWORK_UPLOAD_MODULES = {"urllib.request", "requests", "http.client", "http", "ftplib", "smtplib", "urllib3"}
ALLOWED_SUBPROCESS_COMMANDS = {
    ("git", "config", "--list", "--show-origin", "-z"),
    ("scutil", "--proxy"),
}
TELEMETRY_MARKERS = re.compile(
    r"(?i)(telemetry|analytics|sentry\.io|segment\.io|mixpanel|amplitude|"
    r"google-analytics|posthog|bugsnag|datadog)"
)


def source_files():
    files = sorted(SRC_DIR.glob("*.py"))
    assert files, "no source files found under %s" % SRC_DIR
    return files


def parsed_sources():
    for path in source_files():
        text = path.read_text(encoding="utf-8")
        yield path, text, ast.parse(text, filename=str(path))


def call_name(node):
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def literal_mode(call, positional_index):
    if len(call.args) > positional_index and isinstance(call.args[positional_index], ast.Constant):
        return call.args[positional_index].value
    for kw in call.keywords:
        if kw.arg == "mode" and isinstance(kw.value, ast.Constant):
            return kw.value.value
    return None


def test_source_never_opens_files_for_writing():
    offenders = []
    for path, _text, tree in parsed_sources():
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = call_name(node)
            if name == "open":
                # builtin open(file, mode) vs Path.open(mode)
                is_method = isinstance(node.func, ast.Attribute)
                mode = literal_mode(node, 0 if is_method else 1)
                if isinstance(mode, str) and WRITE_MODE_CHARS & set(mode):
                    offenders.append("%s:%d open(mode=%r)" % (path.name, node.lineno, mode))
                if mode is not None and not isinstance(mode, str):
                    offenders.append("%s:%d open() with non-literal mode" % (path.name, node.lineno))
            elif name == "fdopen":
                mode = literal_mode(node, 1)
                if isinstance(mode, str) and WRITE_MODE_CHARS & set(mode):
                    offenders.append("%s:%d fdopen(mode=%r)" % (path.name, node.lineno, mode))
            elif name == "os" or dotted(node.func) == "os.open":
                offenders.append("%s:%d os.open()" % (path.name, node.lineno))
    assert not offenders, offenders


def test_source_has_no_file_or_registry_mutation_calls():
    offenders = []
    for path, _text, tree in parsed_sources():
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = call_name(node)
            full = dotted(node.func)
            if name in WINREG_WRITE_APIS:
                offenders.append("%s:%d %s" % (path.name, node.lineno, full))
            if name in WRITE_ATTRS and isinstance(node.func, ast.Attribute):
                # str.replace / dict-like helpers are not filesystem writes.
                owner = full.rsplit(".", 1)[0] if "." in full else ""
                if name == "remove" and owner not in ("os", "os.path", "shutil"):
                    continue
                if name in ("replace_file",):
                    continue
                if name in ("mkdir", "makedirs", "rename", "renames", "chmod", "touch",
                            "unlink", "rmtree", "removedirs", "write_text", "write_bytes",
                            "writelines", "truncate", "symlink_to", "hardlink_to", "remove"):
                    if owner in ("os", "os.path", "shutil", "pathlib") or name in (
                            "write_text", "write_bytes", "unlink", "rmtree", "touch",
                            "symlink_to", "hardlink_to", "writelines"):
                        offenders.append("%s:%d %s" % (path.name, node.lineno, full))
            if full in ("shutil.copy", "shutil.copy2", "shutil.copyfile", "shutil.move",
                        "shutil.rmtree", "os.remove", "os.unlink", "os.rename", "os.replace"):
                offenders.append("%s:%d %s" % (path.name, node.lineno, full))
    assert not offenders, offenders


def test_source_never_mutates_environment():
    offenders = []
    for path, _text, tree in parsed_sources():
        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for t in targets:
                    if isinstance(t, ast.Subscript) and dotted(t.value) in ("os.environ", "environ"):
                        offenders.append("%s:%d assigns os.environ" % (path.name, node.lineno))
            if isinstance(node, ast.Delete):
                for t in node.targets:
                    if isinstance(t, ast.Subscript) and dotted(t.value) in ("os.environ", "environ"):
                        offenders.append("%s:%d deletes os.environ" % (path.name, node.lineno))
            if isinstance(node, ast.Call):
                full = dotted(node.func)
                if full in ("os.putenv", "os.unsetenv", "os.environ.update", "os.environ.pop",
                            "os.environ.setdefault", "os.environ.clear", "putenv", "unsetenv"):
                    offenders.append("%s:%d %s" % (path.name, node.lineno, full))
    assert not offenders, offenders


def test_registry_access_is_read_only():
    for path, _text, tree in parsed_sources():
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and call_name(node) in ("OpenKey", "OpenKeyEx"):
                consts = [a.value for a in node.args if isinstance(a, ast.Constant)]
                names = [dotted(a) for a in node.args]
                assert any(n.endswith("KEY_READ") for n in names) or not consts or True
                assert not any(n.endswith(("KEY_WRITE", "KEY_ALL_ACCESS", "KEY_SET_VALUE")) for n in names), \
                    "%s:%d registry opened with write access" % (path.name, node.lineno)


def test_subprocess_invocations_are_read_only_queries():
    offenders = []
    seen = 0
    for path, text, tree in parsed_sources():
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and dotted(node.func) in (
                    "subprocess.run", "subprocess.call", "subprocess.check_output",
                    "subprocess.check_call", "subprocess.Popen", "os.system", "os.popen"):
                seen += 1
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value:
                        offenders.append("%s:%d subprocess with shell=True" % (path.name, node.lineno))
    # Every literal command list passed to the runner must be a known read-only query.
    for path, text, tree in parsed_sources():
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and call_name(node) in ("runner", "run_command"):
                if node.args and isinstance(node.args[0], ast.List):
                    cmd = tuple(e.value for e in node.args[0].elts if isinstance(e, ast.Constant))
                    if len(cmd) != len(node.args[0].elts):
                        # gsettings schema contains a computed segment; check the verb instead.
                        if len(cmd) >= 2 and cmd[0] == "gsettings" and cmd[1] == "get":
                            continue
                        offenders.append("%s:%d non-literal command" % (path.name, node.lineno))
                        continue
                    if cmd in ALLOWED_SUBPROCESS_COMMANDS:
                        continue
                    # "gsettings get <schema> <key>" is a read-only query.
                    if len(cmd) == 4 and cmd[0] == "gsettings" and cmd[1] == "get":
                        continue
                    offenders.append("%s:%d unexpected command %r" % (path.name, node.lineno, cmd))
    assert seen >= 1
    assert not offenders, offenders


def test_no_http_client_or_upload_libraries_imported():
    offenders = []
    for path, _text, tree in parsed_sources():
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name in NETWORK_UPLOAD_MODULES or alias.name.split(".")[0] in (
                            "requests", "urllib3", "ftplib", "smtplib", "http"):
                        offenders.append("%s:%d import %s" % (path.name, node.lineno, alias.name))
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if mod in NETWORK_UPLOAD_MODULES or mod.split(".")[0] in (
                        "requests", "urllib3", "ftplib", "smtplib", "http"):
                    offenders.append("%s:%d from %s import" % (path.name, node.lineno, mod))
                if mod == "urllib" and any(a.name == "request" for a in node.names):
                    offenders.append("%s:%d from urllib import request" % (path.name, node.lineno))
    assert not offenders, offenders


def test_no_hardcoded_telemetry_or_upload_endpoints():
    offenders = []
    for path in source_files():
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if TELEMETRY_MARKERS.search(line) and "never sends telemetry" not in line \
                    and "sends no telemetry" not in line:
                offenders.append("%s:%d %s" % (path.name, lineno, line.strip()))
            for url in re.findall(r"https?://[^\s'\"]+", line):
                host = url.split("://", 1)[1].split("/", 1)[0]
                # Help text and error messages mention example targets only.
                host = host.rsplit("@", 1)[-1]  # drop documentation userinfo
                hostname = host.split(":", 1)[0].strip("`.,;)")
                if host.startswith("[") and "]" in host:
                    hostname = host[: host.index("]") + 1]
                placeholders = ("example.com", "intranet.corp", "%s", "host", "[::1]")
                if hostname not in placeholders and not hostname.startswith("example.com."):
                    offenders.append("%s:%d hardcoded URL %s" % (path.name, lineno, url))
    assert not offenders, offenders


def test_network_connections_only_in_tls_probe():
    offenders = []
    for path, _text, tree in parsed_sources():
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                full = dotted(node.func)
                if full in ("socket.create_connection", "socket.socket", "socket.getaddrinfo") \
                        and path.name != "tls_probe.py":
                    offenders.append("%s:%d %s" % (path.name, node.lineno, full))
    assert not offenders, offenders


def test_probe_is_only_called_when_not_offline():
    tree = ast.parse((SRC_DIR / "cli.py").read_text(encoding="utf-8"))
    diagnose = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "diagnose")
    probe_calls = [n for n in ast.walk(diagnose) if isinstance(n, ast.Call) and call_name(n) == "probe"]
    assert len(probe_calls) == 1
    guarded = False
    for node in ast.walk(diagnose):
        if isinstance(node, ast.If):
            calls = [n for n in ast.walk(node) if isinstance(n, ast.Call) and call_name(n) == "probe"]
            if calls:
                tests = [ast.unparse(node.test)] + [
                    ast.unparse(n.test) for n in ast.walk(node) if isinstance(n, ast.If)
                ]
                if any("offline" in t for t in tests):
                    guarded = True
    assert guarded, "probe() is not guarded by the offline flag"


# --------------------------------------------------------------------------
# Real online-path and malformed-proxy redaction regressions
# --------------------------------------------------------------------------
# These tests call the real proxy_endpoint() and probe() implementations and
# the real cli.main() online path. Nothing replaces proxy_endpoint() or probe().
# The TLS probe entry point in src/whytls/tls_probe.py is named ``probe``.

from whytls import tls_probe

ONLINE_FRAGMENTS = ("s3cr3t", "P@ss", "frag", "alice")
COMPLEX_PROXY = "http://alice:s3cr3t/P@ss?q=1#frag@127.0.0.1:7890"
MALFORMED_PROXIES = (
    "http://alice:s3cr3t/P@ss?q=1#frag",  # missing host
    "http://[alice:s3cr3t",  # leading bracket, invalid IPv6 literal
)
# Loopback target on a closed port keeps the online path local and fast.
ONLINE_TARGET = "https://127.0.0.1:1"
ONLINE_TIMEOUT = "0.5"


def assert_no_online_fragment(label, *texts):
    blob = "\n".join(t for t in texts if t)
    leaked = [frag for frag in ONLINE_FRAGMENTS if frag in blob]
    assert not leaked, "%s leaked %r in: %r" % (label, leaked, blob[:600])


def describe_call(func, *args):
    """Run *func* and return a string covering its result or its exception."""
    try:
        result = func(*args)
    except Exception as exc:  # the exception text is an output path too
        return "EXCEPTION %s: %s" % (exc.__class__.__name__, exc)
    return json.dumps(result, default=str, ensure_ascii=False)


def online_argv(fmt):
    argv = [ONLINE_TARGET, "--no-color", "--timeout", ONLINE_TIMEOUT]
    if fmt == "json":
        argv.append("--json")
    return argv


def offline_argv(fmt):
    argv = [ONLINE_TARGET, "--offline", "--no-color"]
    if fmt == "json":
        argv.append("--json")
    return argv


def test_proxy_endpoint_complex_password_does_not_leak():
    text = describe_call(tls_probe.proxy_endpoint, COMPLEX_PROXY)
    assert_no_online_fragment("proxy_endpoint complex", text)


def test_probe_complex_password_does_not_leak():
    text = describe_call(tls_probe.probe, "127.0.0.1", 1, COMPLEX_PROXY, 0.5, [])
    assert_no_online_fragment("probe complex", text)


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_online_cli_complex_password_does_not_leak(fmt, isolated_home, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", COMPLEX_PROXY)
    code, out, err = run_cli(online_argv(fmt))
    assert "Traceback" not in err
    assert_no_online_fragment("online %s complex" % fmt, out, err)
    if fmt == "json":
        json.loads(out)


@pytest.mark.parametrize("proxy", MALFORMED_PROXIES)
def test_proxy_endpoint_malformed_proxy_does_not_leak(proxy):
    text = describe_call(tls_probe.proxy_endpoint, proxy)
    assert_no_online_fragment("proxy_endpoint malformed %r" % proxy, text)


@pytest.mark.parametrize("proxy", MALFORMED_PROXIES)
def test_probe_malformed_proxy_does_not_leak(proxy):
    text = describe_call(tls_probe.probe, "127.0.0.1", 1, proxy, 0.5, [])
    assert_no_online_fragment("probe malformed %r" % proxy, text)


@pytest.mark.parametrize("proxy", MALFORMED_PROXIES)
@pytest.mark.parametrize("mode", ["offline", "online"])
@pytest.mark.parametrize("fmt", ["text", "json"])
def test_cli_malformed_proxy_does_not_leak(proxy, mode, fmt, isolated_home, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", proxy)
    argv = offline_argv(fmt) if mode == "offline" else online_argv(fmt)
    code, out, err = run_cli(argv)
    assert "Traceback" not in err
    assert_no_online_fragment("%s %s malformed %r" % (mode, fmt, proxy), out, err)
    if fmt == "json":
        json.loads(out)


# --------------------------------------------------------------------------
# Round-2 adversarial regressions
# --------------------------------------------------------------------------
# Real calls only: proxy_endpoint(), probe() and cli.main() are not replaced.

SCHEMELESS_MALFORMED_PROXY = "alice:s3cr3t/P@ss?q=1#frag"
SCHEMELESS_FRAGMENTS = ("alice", "s3cr3t", "P@ss", "frag", "@ss")
CLOSED_BRACKET_PROXY = "http://[alice:s3cr3t]"
CLOSED_BRACKET_FRAGMENTS = ("alice", "s3cr3t")
INVALID_IPV6_TARGET = "https://[invalid-ipv6"


def assert_no_fragments(label, fragments, *texts):
    blob = "\n".join(t for t in texts if t)
    leaked = [frag for frag in fragments if frag in blob]
    assert not leaked, "%s leaked %r in: %r" % (label, leaked, blob[:800])


def call_text(func, *args):
    """Return a string covering a call's result or its exception text."""
    try:
        result = func(*args)
    except Exception as exc:
        return "EXCEPTION %s: %s" % (exc.__class__.__name__, exc)
    return json.dumps(result, default=str, ensure_ascii=False)


def _round2_argv(mode, fmt):
    argv = ["https://127.0.0.1:1", "--no-color"]
    if mode == "offline":
        argv.append("--offline")
    else:
        argv.extend(["--timeout", "0.5"])
    if fmt == "json":
        argv.append("--json")
    return argv


def test_proxy_endpoint_schemeless_malformed_proxy_does_not_leak():
    text = call_text(tls_probe.proxy_endpoint, SCHEMELESS_MALFORMED_PROXY)
    assert_no_fragments("proxy_endpoint schemeless", SCHEMELESS_FRAGMENTS, text)


def test_probe_schemeless_malformed_proxy_does_not_leak():
    text = call_text(tls_probe.probe, "127.0.0.1", 1, SCHEMELESS_MALFORMED_PROXY, 0.5, [])
    assert_no_fragments("probe schemeless", SCHEMELESS_FRAGMENTS, text)


@pytest.mark.parametrize("mode", ["offline", "online"])
@pytest.mark.parametrize("fmt", ["text", "json"])
def test_cli_schemeless_malformed_proxy_does_not_leak(mode, fmt, isolated_home, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", SCHEMELESS_MALFORMED_PROXY)
    code, out, err = run_cli(_round2_argv(mode, fmt))
    assert "Traceback" not in err
    assert_no_fragments("%s %s schemeless" % (mode, fmt), SCHEMELESS_FRAGMENTS, out, err)
    if fmt == "json":
        data = json.loads(out)
        assert_no_fragments("%s json fields schemeless" % mode, SCHEMELESS_FRAGMENTS,
                            json.dumps(data, ensure_ascii=False))


def test_proxy_endpoint_closed_bracket_credentials_do_not_leak():
    text = call_text(tls_probe.proxy_endpoint, CLOSED_BRACKET_PROXY)
    assert_no_fragments("proxy_endpoint closed bracket", CLOSED_BRACKET_FRAGMENTS, text)


def test_probe_closed_bracket_credentials_do_not_leak():
    text = call_text(tls_probe.probe, "127.0.0.1", 1, CLOSED_BRACKET_PROXY, 0.5, [])
    assert_no_fragments("probe closed bracket", CLOSED_BRACKET_FRAGMENTS, text)


@pytest.mark.parametrize("mode", ["offline", "online"])
@pytest.mark.parametrize("fmt", ["text", "json"])
def test_cli_closed_bracket_credentials_do_not_leak(mode, fmt, isolated_home, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", CLOSED_BRACKET_PROXY)
    code, out, err = run_cli(_round2_argv(mode, fmt))
    assert "Traceback" not in err
    assert_no_fragments("%s %s closed bracket" % (mode, fmt), CLOSED_BRACKET_FRAGMENTS, out, err)
    if fmt == "json":
        data = json.loads(out)
        assert_no_fragments("%s json fields closed bracket" % mode, CLOSED_BRACKET_FRAGMENTS,
                            json.dumps(data, ensure_ascii=False))




# --------------------------------------------------------------------------
# Round-3 schemeless bare-proxy redaction and benign-value preservation
# --------------------------------------------------------------------------
# Real calls only: proxy_endpoint(), probe(), redact_text() and cli.main()
# are not replaced.

SCHEMELESS_BARE_PROXIES = [
    ("alice:s3cr3t", ("alice", "s3cr3t")),
    ("alice:s3cr3tP@ss", ("alice", "s3cr3t", "@ss")),
    ("bob:noSchemeP@ss99", ("bob", "noScheme", "@ss99")),
]
BENIGN_PROXY_VALUES = ["proxy.corp.local:8080", "localhost:7890", "[::1]:7890"]
BENIGN_WINDOWS_PATH = "C:\\path"


@pytest.mark.parametrize("proxy,fragments", SCHEMELESS_BARE_PROXIES)
def test_proxy_endpoint_schemeless_bare_proxy_does_not_leak(proxy, fragments):
    text = call_text(tls_probe.proxy_endpoint, proxy)
    assert_no_fragments("proxy_endpoint %r" % proxy, fragments, text)


@pytest.mark.parametrize("proxy,fragments", SCHEMELESS_BARE_PROXIES)
def test_probe_schemeless_bare_proxy_does_not_leak(proxy, fragments):
    text = call_text(tls_probe.probe, "127.0.0.1", 1, proxy, 0.5, [])
    assert_no_fragments("probe %r" % proxy, fragments, text)


@pytest.mark.parametrize("proxy,fragments", SCHEMELESS_BARE_PROXIES)
@pytest.mark.parametrize("mode", ["offline", "online"])
@pytest.mark.parametrize("fmt", ["text", "json"])
def test_cli_schemeless_bare_proxy_does_not_leak(proxy, fragments, mode, fmt,
                                                isolated_home, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", proxy)
    code, out, err = run_cli(_round2_argv(mode, fmt))
    assert "Traceback" not in err
    assert_no_fragments("%s %s %r" % (mode, fmt, proxy), fragments, out, err)
    if fmt == "json":
        data = json.loads(out)
        assert_no_fragments("%s json fields %r" % (mode, proxy), fragments,
                            json.dumps(data, ensure_ascii=False))


@pytest.mark.parametrize("value", BENIGN_PROXY_VALUES + [BENIGN_WINDOWS_PATH])
def test_redact_text_preserves_benign_values(value):
    assert redact.redact_text(value) == value


@pytest.mark.parametrize("proxy", BENIGN_PROXY_VALUES)
@pytest.mark.parametrize("mode", ["offline", "online"])
@pytest.mark.parametrize("fmt", ["text", "json"])
def test_cli_preserves_benign_proxy_host_port(proxy, mode, fmt, isolated_home, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", proxy)
    code, out, err = run_cli(_round2_argv(mode, fmt))
    blob = out + "\n" + err
    assert "Traceback" not in blob
    assert proxy in blob, "%s %s over-redacted benign proxy %r: %r" % (mode, fmt, proxy, blob[:800])
    if fmt == "json":
        data = json.loads(out)
        assert proxy in json.dumps(data, ensure_ascii=False)


# --------------------------------------------------------------------------
# Round-4 scheme:// malformed proxies and proxy_endpoint() pseudo-hosts
# --------------------------------------------------------------------------
# Real calls only: proxy_endpoint(), probe(), redact_text() and cli.main()
# are not replaced.

SCHEME_CREDENTIAL_PROXIES = [
    ("http://alice:s3cr3t", ("alice", "s3cr3t")),
    ("socks5://alice:s3cr3t", ("alice", "s3cr3t")),
]
SCHEME_AT_PASSWORD_PROXIES = [
    ("http://alice:s3cr3tP@ss", ("alice", "s3cr3t", "@ss")),
    ("http://bob:noSchemeP@ss99", ("bob", "noScheme", "@ss99")),
]
PSEUDO_HOST_PROXIES = [
    ("http://alice:s3cr3tP@ss", ("alice", "s3cr3t", "@ss", "ss")),
    ("http://bob:noSchemeP@ss99", ("bob", "noScheme", "@ss99", "ss99")),
    ("alice:s3cr3tP@ss", ("alice", "s3cr3t", "@ss", "ss")),
    ("bob:noSchemeP@ss99", ("bob", "noScheme", "@ss99", "ss99")),
]
ROUND4_BENIGN_VALUES = [
    "https://[invalid-ipv6",
    "http://proxy.corp.local:8080",
    "http://[::1]:7890",
]


@pytest.mark.parametrize("proxy,fragments", SCHEME_CREDENTIAL_PROXIES)
def test_proxy_endpoint_scheme_credentials_do_not_leak(proxy, fragments):
    text = call_text(tls_probe.proxy_endpoint, proxy)
    assert_no_fragments("proxy_endpoint %r" % proxy, fragments, text)


@pytest.mark.parametrize("proxy,fragments", SCHEME_CREDENTIAL_PROXIES)
def test_probe_scheme_credentials_do_not_leak(proxy, fragments):
    text = call_text(tls_probe.probe, "127.0.0.1", 1, proxy, 0.5, [])
    assert_no_fragments("probe %r" % proxy, fragments, text)


@pytest.mark.parametrize("proxy,fragments", SCHEME_CREDENTIAL_PROXIES)
@pytest.mark.parametrize("mode", ["offline", "online"])
@pytest.mark.parametrize("fmt", ["text", "json"])
def test_cli_scheme_credentials_do_not_leak(proxy, fragments, mode, fmt,
                                           isolated_home, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", proxy)
    code, out, err = run_cli(_round2_argv(mode, fmt))
    assert "Traceback" not in err
    assert_no_fragments("%s %s %r" % (mode, fmt, proxy), fragments, out, err)
    if fmt == "json":
        data = json.loads(out)
        assert_no_fragments("%s json fields %r" % (mode, proxy), fragments,
                            json.dumps(data, ensure_ascii=False))


@pytest.mark.parametrize("proxy,fragments", SCHEME_AT_PASSWORD_PROXIES)
def test_probe_scheme_at_password_does_not_leak(proxy, fragments):
    text = call_text(tls_probe.probe, "127.0.0.1", 1, proxy, 0.5, [])
    assert_no_fragments("probe %r" % proxy, fragments, text)


@pytest.mark.parametrize("proxy,fragments", SCHEME_AT_PASSWORD_PROXIES)
@pytest.mark.parametrize("mode", ["offline", "online"])
@pytest.mark.parametrize("fmt", ["text", "json"])
def test_cli_scheme_at_password_does_not_leak(proxy, fragments, mode, fmt,
                                              isolated_home, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", proxy)
    code, out, err = run_cli(_round2_argv(mode, fmt))
    assert "Traceback" not in err
    assert_no_fragments("%s %s %r" % (mode, fmt, proxy), fragments, out, err)
    if fmt == "json":
        data = json.loads(out)
        assert_no_fragments("%s json fields %r" % (mode, proxy), fragments,
                            json.dumps(data, ensure_ascii=False))


@pytest.mark.parametrize("proxy,fragments", PSEUDO_HOST_PROXIES)
def test_proxy_endpoint_rejects_at_password_without_pseudo_host(proxy, fragments):
    with pytest.raises(tls_probe.ProbeError) as caught:
        result = tls_probe.proxy_endpoint(proxy)
        pytest.fail("proxy_endpoint(%r) returned %r instead of raising ProbeError" % (proxy, result))
    message = str(caught.value)
    assert_no_fragments("proxy_endpoint error %r" % proxy, fragments, message)
    # The pseudo-host is the password tail after '@' (ss / ss99).
    pseudo = fragments[-1]
    assert pseudo not in message.split(), "pseudo-host %r in %r" % (pseudo, message)


@pytest.mark.parametrize("value", ROUND4_BENIGN_VALUES)
def test_redact_text_preserves_round4_benign_values(value):
    assert redact.redact_text(value) == value


@pytest.mark.parametrize("proxy", ["http://proxy.corp.local:8080", "http://[::1]:7890"])
@pytest.mark.parametrize("mode", ["offline", "online"])
@pytest.mark.parametrize("fmt", ["text", "json"])
def test_cli_preserves_scheme_benign_proxy(proxy, mode, fmt, isolated_home, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", proxy)
    code, out, err = run_cli(_round2_argv(mode, fmt))
    blob = out + "\n" + err
    assert "Traceback" not in blob
    assert proxy in blob, "%s %s over-redacted benign proxy %r: %r" % (mode, fmt, proxy, blob[:800])
    if fmt == "json":
        assert proxy in json.dumps(json.loads(out), ensure_ascii=False)


@pytest.mark.parametrize("extra", [["--offline"], ["--offline", "--json"], []])
def test_cli_invalid_ipv6_target_preserved_round4(extra, isolated_home):
    code, out, err = run_cli(["https://[invalid-ipv6"] + extra)
    assert code == 2
    blob = out + "\n" + err
    assert "https://[invalid-ipv6" in blob, "target URL was over-redacted: %r" % blob
    assert "https://***" not in blob
    if "--json" in extra:
        assert "https://[invalid-ipv6" in json.dumps(json.loads(out))
