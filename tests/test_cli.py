import json
import socket

import pytest

from whytls import cli


def run(argv, capsys):
    code = cli.main(argv)
    out = capsys.readouterr()
    return code, out.out, out.err


def test_help(capsys):
    with pytest.raises(SystemExit) as ei:
        cli.main(["--help"])
    assert ei.value.code == 0
    out = capsys.readouterr().out
    assert "Examples:" in out
    assert "--offline" in out and "--json" in out and "--timeout" in out


def test_version(capsys):
    with pytest.raises(SystemExit) as ei:
        cli.main(["--version"])
    assert ei.value.code == 0
    from whytls import __version__
    assert f"whytls {__version__}" in capsys.readouterr().out


def test_offline_text(capsys):
    code, out, err = run(["--offline", "--no-color"], capsys)
    assert code == 0
    for section in ("== Summary ==", "== Proxy Sources & Conflicts ==",
                    "== Client Routing & NO_PROXY Decisions ==",
                    "== Runtime CA Stores & Security Warnings ==",
                    "== TLS Handshake & Trust Matrix =="):
        assert section in out
    assert "\033[" not in out


def test_offline_json_schema(capsys):
    code, out, err = run(["https://example.com", "--offline", "--json"], capsys)
    assert code == 0
    data = json.loads(out)
    assert data["schema_version"] == "1.0"
    assert data["offline"] is True
    assert data["target"]["host"] == "example.com"
    assert data["tls"]["attempted"] is False
    clients = [d["client"] for d in data["client_routing"]["decisions"]]
    assert clients == ["curl", "git", "python/requests", "node/npm"]


def test_offline_never_opens_socket(monkeypatch, capsys):
    def boom(*a, **k):
        raise AssertionError("network access in offline mode")

    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket.socket, "connect", boom)
    code, out, err = run(["https://example.com", "--offline"], capsys)
    assert code == 0


def test_no_url_implies_offline(monkeypatch, capsys):
    def boom(*a, **k):
        raise AssertionError("network access without URL")

    monkeypatch.setattr(socket, "create_connection", boom)
    code, out, err = run(["--json"], capsys)
    assert code == 0
    assert json.loads(out)["offline"] is True


def test_bare_host_gets_https(capsys):
    code, out, err = run(["example.com", "--offline", "--json"], capsys)
    assert code == 0
    assert json.loads(out)["target"]["url"] == "https://example.com"


HOSTPORT_CASES = ["example.com:8443", "https://example.com:8443"]


@pytest.mark.parametrize("url", HOSTPORT_CASES)
def test_host_port(url, capsys):
    code, out, err = run([url, "--offline", "--json"], capsys)
    assert code == 0
    assert json.loads(out)["target"]["port"] == 8443


@pytest.mark.parametrize("url", ["http://example.com", "ftp://example.com", "https://", "https://example.com:99999"])
def test_invalid_url_errors(url, capsys):
    code, out, err = run([url, "--offline"], capsys)
    assert code == 2
    assert "whytls: error:" in err
    assert "Example: whytls https://" in err


def test_invalid_timeout(capsys):
    code, out, err = run(["--offline", "--timeout", "-1"], capsys)
    assert code == 2
    assert "--timeout" in err


def test_unknown_flag(capsys):
    with pytest.raises(SystemExit) as ei:
        cli.main(["--bogus"])
    assert ei.value.code == 2
    assert "whytls https://example.com --offline" in capsys.readouterr().err


def test_cli_redacts_proxy_credentials(monkeypatch, capsys):
    monkeypatch.setenv("HTTPS_PROXY", "http://alice:SuperSecretPass123@127.0.0.1:7890")
    monkeypatch.setenv("NO_PROXY", "*.corp.com")
    for args in (["https://api.corp.com", "--offline", "--json"], ["https://api.corp.com", "--offline", "--no-color"]):
        code, out, err = run(args, capsys)
        assert code == 0
        assert "SuperSecretPass123" not in out + err
        assert "alice" not in out
        if "--json" in args:
            assert "***:***@127.0.0.1:7890" in out
        else:
            # On 80-column narrow terminals, the Value cell may wrap mid-token across table rows.
            compact = "".join(ch for ch in out if ch not in "| \n\r\t")
            assert "***:***@127.0.0.1:7890" in compact


def test_cli_redacts_special_char_password(monkeypatch, capsys):
    monkeypatch.setenv("https_proxy", "http://bob:p%40ss%3Aw0rd@proxy.corp:3128")
    code, out, err = run(["--offline", "--json"], capsys)
    assert "p%40ss%3Aw0rd" not in out
    assert "bob" not in out


def test_internal_error_redacted(monkeypatch, capsys):
    def boom(*a, **k):
        raise RuntimeError("boom http://alice:SuperSecretPass123@h:1")

    monkeypatch.setattr(cli, "diagnose", boom)
    code, out, err = run(["--offline"], capsys)
    assert code == 1
    assert "SuperSecretPass123" not in err


def test_divergence_reported(monkeypatch, capsys):
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:7890")
    monkeypatch.setenv("NO_PROXY", "*")
    code, out, err = run(["https://example.com", "--offline", "--no-color"], capsys)
    assert "DIVERGENCE" in out


@pytest.mark.parametrize("url", ["https://[::1", "https://[gg::1]/"])
def test_malformed_ipv6_is_usage_error(url, capsys):
    code, out, err = run([url, "--offline"], capsys)
    assert code == 2
    assert "internal error" not in err
    assert "Invalid URL" in err


# --------------------------------------------------------------------------
# Online-path and malformed-proxy redaction through cli.main()
# --------------------------------------------------------------------------
# The real probe path runs: proxy_endpoint() and probe() are not replaced.
# The target is a closed loopback port, so no external network is used.

ONLINE_FRAGMENTS = ("s3cr3t", "P@ss", "frag", "alice")
COMPLEX_PROXY = "http://alice:s3cr3t/P@ss?q=1#frag@127.0.0.1:7890"
MALFORMED_PROXIES = [
    "http://alice:s3cr3t/P@ss?q=1#frag",  # missing host
    "http://[alice:s3cr3t",  # leading bracket
]


def _isolate_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("NPM_CONFIG_USERCONFIG", str(home / ".npmrc"))
    monkeypatch.setenv("NPM_CONFIG_GLOBALCONFIG", str(home / "global-npmrc"))
    monkeypatch.setenv("PIP_CONFIG_FILE", __import__("os").devnull)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(home / ".gitconfig"))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.chdir(home)


def _assert_clean(label, out, err):
    blob = out + "\n" + err
    leaked = [frag for frag in ONLINE_FRAGMENTS if frag in blob]
    assert "Traceback" not in blob
    assert not leaked, "%s leaked %r: %r" % (label, leaked, blob[:600])


def _argv(mode, fmt):
    argv = ["https://127.0.0.1:1", "--no-color"]
    if mode == "offline":
        argv.append("--offline")
    else:
        argv.extend(["--timeout", "0.5"])
    if fmt == "json":
        argv.append("--json")
    return argv


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_online_complex_proxy_password_redacted(fmt, tmp_path, monkeypatch, capsys):
    _isolate_home(tmp_path, monkeypatch)
    monkeypatch.setenv("HTTPS_PROXY", COMPLEX_PROXY)
    code, out, err = run(_argv("online", fmt), capsys)
    _assert_clean("online %s complex proxy" % fmt, out, err)
    if fmt == "json":
        json.loads(out)


@pytest.mark.parametrize("proxy", MALFORMED_PROXIES)
@pytest.mark.parametrize("mode", ["offline", "online"])
@pytest.mark.parametrize("fmt", ["text", "json"])
def test_malformed_proxy_redacted_in_all_modes(proxy, mode, fmt, tmp_path, monkeypatch, capsys):
    _isolate_home(tmp_path, monkeypatch)
    monkeypatch.setenv("HTTPS_PROXY", proxy)
    code, out, err = run(_argv(mode, fmt), capsys)
    _assert_clean("%s %s malformed %r" % (mode, fmt, proxy), out, err)
    if fmt == "json":
        json.loads(out)


# --------------------------------------------------------------------------
# Round-2 adversarial regressions through cli.main()
# --------------------------------------------------------------------------

SCHEMELESS_MALFORMED_PROXY = "alice:s3cr3t/P@ss?q=1#frag"
CLOSED_BRACKET_PROXY = "http://[alice:s3cr3t]"


def _assert_fragments_absent(label, fragments, out, err):
    blob = out + "\n" + err
    leaked = [frag for frag in fragments if frag in blob]
    assert "Traceback" not in blob
    assert not leaked, "%s leaked %r: %r" % (label, leaked, blob[:800])


@pytest.mark.parametrize("mode", ["offline", "online"])
@pytest.mark.parametrize("fmt", ["text", "json"])
def test_schemeless_malformed_proxy_redacted(mode, fmt, tmp_path, monkeypatch, capsys):
    _isolate_home(tmp_path, monkeypatch)
    monkeypatch.setenv("HTTPS_PROXY", SCHEMELESS_MALFORMED_PROXY)
    code, out, err = run(_argv(mode, fmt), capsys)
    _assert_fragments_absent("%s %s schemeless" % (mode, fmt),
                             ("alice", "s3cr3t", "P@ss", "frag", "@ss"), out, err)
    if fmt == "json":
        json.loads(out)


@pytest.mark.parametrize("mode", ["offline", "online"])
@pytest.mark.parametrize("fmt", ["text", "json"])
def test_closed_bracket_credentials_redacted(mode, fmt, tmp_path, monkeypatch, capsys):
    _isolate_home(tmp_path, monkeypatch)
    monkeypatch.setenv("HTTPS_PROXY", CLOSED_BRACKET_PROXY)
    code, out, err = run(_argv(mode, fmt), capsys)
    _assert_fragments_absent("%s %s closed bracket" % (mode, fmt), ("alice", "s3cr3t"), out, err)
    if fmt == "json":
        json.loads(out)


@pytest.mark.parametrize("extra", [["--offline"], ["--offline", "--json"], []])
def test_invalid_ipv6_target_is_not_over_redacted(extra, tmp_path, monkeypatch, capsys):
    _isolate_home(tmp_path, monkeypatch)
    code, out, err = run(["https://[invalid-ipv6"] + extra, capsys)
    assert code == 2, "expected usage error exit 2, got %r; stderr=%r" % (code, err)
    blob = out + "\n" + err
    assert "https://[invalid-ipv6" in blob, "target URL was over-redacted: %r" % blob
    assert "https://***" not in blob
    if "--json" in extra:
        data = json.loads(out)
        assert "https://[invalid-ipv6" in json.dumps(data)


# --------------------------------------------------------------------------
# Round-3 schemeless bare-proxy redaction and benign-value preservation
# --------------------------------------------------------------------------

SCHEMELESS_BARE_PROXIES = [
    ("alice:s3cr3t", ("alice", "s3cr3t")),
    ("alice:s3cr3tP@ss", ("alice", "s3cr3t", "@ss")),
    ("bob:noSchemeP@ss99", ("bob", "noScheme", "@ss99")),
]
BENIGN_PROXY_VALUES = ["proxy.corp.local:8080", "localhost:7890", "[::1]:7890"]


@pytest.mark.parametrize("proxy,fragments", SCHEMELESS_BARE_PROXIES)
@pytest.mark.parametrize("mode", ["offline", "online"])
@pytest.mark.parametrize("fmt", ["text", "json"])
def test_schemeless_bare_proxy_redacted(proxy, fragments, mode, fmt,
                                        tmp_path, monkeypatch, capsys):
    _isolate_home(tmp_path, monkeypatch)
    monkeypatch.setenv("HTTPS_PROXY", proxy)
    code, out, err = run(_argv(mode, fmt), capsys)
    _assert_fragments_absent("%s %s %r" % (mode, fmt, proxy), fragments, out, err)
    if fmt == "json":
        data = json.loads(out)
        blob = json.dumps(data, ensure_ascii=False)
        leaked = [frag for frag in fragments if frag in blob]
        assert not leaked, "%s json fields %r leaked %r" % (mode, proxy, leaked)


@pytest.mark.parametrize("proxy", BENIGN_PROXY_VALUES)
@pytest.mark.parametrize("mode", ["offline", "online"])
@pytest.mark.parametrize("fmt", ["text", "json"])
def test_benign_proxy_host_port_preserved(proxy, mode, fmt, tmp_path, monkeypatch, capsys):
    _isolate_home(tmp_path, monkeypatch)
    monkeypatch.setenv("HTTPS_PROXY", proxy)
    code, out, err = run(_argv(mode, fmt), capsys)
    blob = out + "\n" + err
    assert "Traceback" not in blob
    assert proxy in blob, "%s %s over-redacted benign proxy %r: %r" % (mode, fmt, proxy, blob[:800])
    if fmt == "json":
        assert proxy in json.dumps(json.loads(out), ensure_ascii=False)


# --------------------------------------------------------------------------
# Round-4 scheme:// malformed proxies through cli.main()
# --------------------------------------------------------------------------

SCHEME_CREDENTIAL_PROXIES = [
    ("http://alice:s3cr3t", ("alice", "s3cr3t")),
    ("socks5://alice:s3cr3t", ("alice", "s3cr3t")),
]
SCHEME_AT_PASSWORD_PROXIES = [
    ("http://alice:s3cr3tP@ss", ("alice", "s3cr3t", "@ss")),
    ("http://bob:noSchemeP@ss99", ("bob", "noScheme", "@ss99")),
]


@pytest.mark.parametrize("proxy,fragments", SCHEME_CREDENTIAL_PROXIES + SCHEME_AT_PASSWORD_PROXIES)
@pytest.mark.parametrize("mode", ["offline", "online"])
@pytest.mark.parametrize("fmt", ["text", "json"])
def test_scheme_malformed_proxy_redacted(proxy, fragments, mode, fmt,
                                         tmp_path, monkeypatch, capsys):
    _isolate_home(tmp_path, monkeypatch)
    monkeypatch.setenv("HTTPS_PROXY", proxy)
    code, out, err = run(_argv(mode, fmt), capsys)
    _assert_fragments_absent("%s %s %r" % (mode, fmt, proxy), fragments, out, err)
    if fmt == "json":
        blob = json.dumps(json.loads(out), ensure_ascii=False)
        leaked = [frag for frag in fragments if frag in blob]
        assert not leaked, "%s json fields %r leaked %r" % (mode, proxy, leaked)


@pytest.mark.parametrize("proxy", ["http://proxy.corp.local:8080", "http://[::1]:7890"])
@pytest.mark.parametrize("mode", ["offline", "online"])
@pytest.mark.parametrize("fmt", ["text", "json"])
def test_scheme_benign_proxy_preserved(proxy, mode, fmt, tmp_path, monkeypatch, capsys):
    _isolate_home(tmp_path, monkeypatch)
    monkeypatch.setenv("HTTPS_PROXY", proxy)
    code, out, err = run(_argv(mode, fmt), capsys)
    blob = out + "\n" + err
    assert "Traceback" not in blob
    assert proxy in blob, "%s %s over-redacted benign proxy %r: %r" % (mode, fmt, proxy, blob[:800])
    if fmt == "json":
        assert proxy in json.dumps(json.loads(out), ensure_ascii=False)


def test_invalid_ipv6_target_preserved_round4(tmp_path, monkeypatch, capsys):
    _isolate_home(tmp_path, monkeypatch)
    code, out, err = run(["https://[invalid-ipv6", "--offline"], capsys)
    assert code == 2
    blob = out + "\n" + err
    assert "https://[invalid-ipv6" in blob
    assert "https://***" not in blob
