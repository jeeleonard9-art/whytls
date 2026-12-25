"""Tests for whytls.windows_compat (all platform access is mocked)."""

import io
import json
import sys

import pytest

from whytls import windows_compat as wc
from whytls.models import Finding, ProxyEntry
from whytls.redact import clear_registered_secrets

PASSWORD = "S3cr3tPassw0rd"
TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1"


@pytest.fixture(autouse=True)
def _clear_secrets():
    clear_registered_secrets()
    yield
    clear_registered_secrets()


def dump(obj):
    """Serialize anything returned by the module for leak checks."""
    if hasattr(obj, "to_dict"):
        obj = obj.to_dict()
    return json.dumps(obj, default=lambda o: getattr(o, "__dict__", str(o)), ensure_ascii=False)


# --------------------------------------------------------------------------
# 1. WinINET ProxyServer
# --------------------------------------------------------------------------

@pytest.mark.parametrize("value", ["127.0.0.1:7890", " 127.0.0.1:7890 ", "127.0.0.1:7890;"])
def test_single_address(value):
    cfg = wc.parse_proxy_server(value)
    assert cfg.mode == "single"
    assert set(cfg.endpoints) == {"http", "https", "ftp"}
    for ep in cfg.endpoints.values():
        assert ep.host == "127.0.0.1"
        assert ep.port == 7890
        assert ep.valid


def test_single_address_with_scheme_and_credentials():
    cfg = wc.parse_proxy_server("http://user:%s@127.0.0.1:7890" % PASSWORD)
    ep = cfg.endpoints["https"]
    assert ep.host == "127.0.0.1" and ep.port == 7890
    assert ep.has_credentials
    assert PASSWORD not in dump(cfg)
    assert "user" not in ep.url
    assert "***" in ep.url


def test_ipv6_bracketed():
    cfg = wc.parse_proxy_server("[::1]:7890")
    ep = cfg.endpoints["http"]
    assert ep.host == "::1" and ep.port == 7890 and ep.valid
    assert ep.url == "http://[::1]:7890"


def test_ipv6_bare_and_invalid_brackets():
    ep = wc.parse_proxy_endpoint("::1")
    assert ep.host == "::1" and ep.port is None and ep.valid
    bad = wc.parse_proxy_endpoint("[::1:7890")
    assert not bad.valid and bad.error


def test_per_protocol():
    cfg = wc.parse_proxy_server("http=127.0.0.1:7890;https=127.0.0.1:7891;socks=127.0.0.1:7892")
    assert cfg.mode == "per-protocol"
    assert cfg.endpoints["http"].port == 7890
    assert cfg.endpoints["https"].port == 7891
    assert cfg.endpoints["socks"].port == 7892
    assert cfg.endpoints["socks"].scheme == "socks"
    assert cfg.as_mapping()["https"] == "127.0.0.1:7891"


def test_per_protocol_case_whitespace_empty_segments():
    cfg = wc.parse_proxy_server(" HTTP = proxy.corp:8080 ;; HTTPS=secure.corp:8443 ; ftp= ; =x:1 ;")
    assert cfg.mode == "per-protocol"
    assert cfg.endpoints["http"].host == "proxy.corp"
    assert cfg.endpoints["https"].port == 8443
    assert "ftp" not in cfg.endpoints
    assert any("empty proxy" in w for w in cfg.warnings)


def test_per_protocol_optional_scheme_and_credentials():
    cfg = wc.parse_proxy_server(
        "http=http://alice:%s@p1:80;https=https://bob:%s@[::1]:443;socks=socks5://s:1080" % (PASSWORD, PASSWORD))
    assert cfg.endpoints["http"].scheme == "http"
    assert cfg.endpoints["https"].host == "::1"
    assert cfg.endpoints["socks"].scheme == "socks5"
    assert cfg.raw.startswith("http=")
    assert PASSWORD not in dump(cfg)
    assert "alice" not in dump(cfg) and "bob" not in dump(cfg)


def test_per_protocol_duplicate_and_invalid():
    cfg = wc.parse_proxy_server("http=a:1;http=b:2;https=c:notaport;socks=d:99999")
    assert cfg.endpoints["http"].host == "b"
    assert not cfg.endpoints["https"].valid
    assert not cfg.endpoints["socks"].valid
    assert any("duplicate" in w for w in cfg.warnings)
    assert sum("invalid" in w for w in cfg.warnings) == 2


def test_bare_segment_in_per_protocol_list():
    cfg = wc.parse_proxy_server("default.proxy:3128;https=secure:443")
    assert cfg.endpoints["http"].host == "default.proxy"
    assert cfg.endpoints["https"].host == "secure"
    assert any("without protocol key" in w for w in cfg.warnings)


def test_single_url_with_query_equals_is_not_per_protocol():
    cfg = wc.parse_proxy_server("http://proxy.local:8080/?a=b")
    assert cfg.mode == "single"
    assert cfg.endpoints["http"].host == "proxy.local"


@pytest.mark.parametrize("value", [None, "", "   "])
def test_empty_proxy_server(value):
    cfg = wc.parse_proxy_server(value)
    assert cfg.mode == "empty" and cfg.endpoints == {}


def test_invalid_single_address():
    cfg = wc.parse_proxy_server(":8080")
    assert not cfg.endpoints["http"].valid
    assert cfg.warnings
    ep = wc.parse_proxy_endpoint("host:")
    assert not ep.valid and ep.error == "empty port"


# --------------------------------------------------------------------------
# ProxyOverride
# --------------------------------------------------------------------------

def test_parse_override_rules():
    rules = wc.parse_proxy_override("<local>;*.corp.local;10.*; ;intranet")
    kinds = {r.pattern: r.kind for r in rules}
    assert kinds == {"<local>": "local", "*.corp.local": "wildcard", "10.*": "wildcard", "intranet": "exact"}
    assert [r.pattern for r in wc.parse_proxy_override("<LOCAL>;<local>")] == ["<local>"]
    assert wc.parse_proxy_override(None) == []
    assert wc.parse_proxy_override(["a;b", "c"])[2].pattern == "c"
    assert wc.parse_proxy_override("*")[0].kind == "all"
    assert wc.parse_proxy_override("192.168.0.0/16")[0].kind == "cidr"


@pytest.mark.parametrize("host,rules,expected", [
    ("intranet", "<local>", True),
    ("INTRANET", "<LOCAL>", True),
    ("www.example.com", "<local>", False),
    ("printer", "<local>;*.corp.local", True),
    ("a.corp.local", "*.corp.local", True),
    ("corp.local", "*.corp.local", True),
    ("notcorp.local", "*.corp.local", False),
    ("10.2.3.4", "10.*", True),
    ("11.2.3.4", "10.*", False),
    ("anything.org", "*", True),
    ("srv1.local", "srv?.local", True),
    ("srv12.local", "srv?.local", False),
    ("exact.host.com", "exact.host.com", True),
    ("sub.exact.host.com", "exact.host.com", False),
    ("sub.exact.host.com", ".exact.host.com", True),
    ("192.168.5.5", "192.168.0.0/16", True),
    ("10.5.5.5", "192.168.0.0/16", False),
    ("https://a.corp.local/path", "*.corp.local", True),
    ("a.corp.local:8443", "*.corp.local", True),
    ("[::1]:80", "<local>", False),
    ("localhost", "<local>", True),
    ("host", "", False),
    ("", "<local>", False),
])
def test_is_host_bypassed(host, rules, expected):
    bypassed, matched = wc.is_host_bypassed(host, rules)
    assert bypassed is expected
    assert (matched is not None) is expected


def test_is_host_bypassed_with_rule_objects_and_none():
    rules = wc.parse_proxy_override("<local>")
    assert wc.is_host_bypassed("box", rules)[0]
    assert wc.is_host_bypassed("box", None) == (False, None)
    assert wc.is_host_bypassed("box", ["<local>"])[0]


# --------------------------------------------------------------------------
# Registry reader
# --------------------------------------------------------------------------

class FakeKey:
    def __init__(self, values):
        self.values = values
        self.closed = False

    def Close(self):
        self.closed = True


class FakeWinreg:
    HKEY_CURRENT_USER = "HKCU"
    KEY_READ = 0x20019

    def __init__(self, values=None, open_error=None):
        self.values = values or {}
        self.open_error = open_error
        self.opened = []
        self.key = None

    def OpenKey(self, root, path, reserved, access):
        self.opened.append((root, path, reserved, access))
        if self.open_error:
            raise self.open_error
        self.key = FakeKey(self.values)
        return self.key

    def QueryValueEx(self, key, name):
        if name not in key.values:
            raise FileNotFoundError(name)
        return key.values[name], 1


def test_registry_non_windows_degrades():
    s = wc.read_wininet_settings(platform="linux")
    assert not s.available
    assert "not Windows" in s.notes[0]
    assert s.to_proxy_entries() == []


def test_registry_mocked_winreg():
    reg = FakeWinreg({
        "ProxyEnable": 1,
        "ProxyServer": "http=127.0.0.1:7890;https=user:%s@127.0.0.1:7891" % PASSWORD,
        "ProxyOverride": "<local>;*.corp.local",
        "AutoConfigURL": "http://pac.corp/proxy.pac",
        "AutoDetect": 0,
    })
    s = wc.read_wininet_settings(winreg_module=reg, platform="linux")
    assert s.available and s.proxy_enable is True
    assert reg.opened[0][1] == wc.INTERNET_SETTINGS_KEY
    assert reg.opened[0][3] == FakeWinreg.KEY_READ
    assert reg.key.closed
    assert s.proxy_server.mode == "per-protocol"
    assert [r.pattern for r in s.override_rules] == ["<local>", "*.corp.local"]
    assert s.auto_config_url == "http://pac.corp/proxy.pac"
    assert s.auto_detect is False
    assert PASSWORD not in dump(s)
    entries = s.to_proxy_entries()
    assert all(isinstance(e, ProxyEntry) for e in entries)
    names = {e.name for e in entries}
    assert {"ProxyServer[http]", "ProxyServer[https]", "ProxyOverride", "AutoConfigURL", "ProxyEnable"} <= names
    assert PASSWORD not in json.dumps([e.to_dict() for e in entries])


def test_registry_missing_values_and_disabled():
    reg = FakeWinreg({"ProxyServer": "127.0.0.1:8080"})
    s = wc.read_wininet_settings(winreg_module=reg, platform="win32")
    assert s.available
    assert s.proxy_enable is None
    assert any("ProxyEnable" in n for n in s.notes)
    assert any(e.kind == "proxy-disabled" for e in s.to_proxy_entries())


def test_registry_enabled_but_empty_server():
    s = wc.read_wininet_settings(reader=lambda: {"ProxyEnable": 1}, platform="win32")
    assert any("ProxyServer is empty" in n for n in s.notes)


def test_registry_open_error_is_graceful_and_redacted():
    reg = FakeWinreg(open_error=PermissionError("denied for http://u:%s@h" % PASSWORD))
    s = wc.read_wininet_settings(winreg_module=reg, platform="win32")
    assert not s.available
    assert "PermissionError" in s.notes[0]
    assert PASSWORD not in dump(s)


def test_registry_reader_injection_and_failure():
    s = wc.read_wininet_settings(reader=lambda: {"ProxyEnable": "1", "ProxyServer": "[::1]:7890"})
    assert s.proxy_enable is True and s.proxy_server.endpoints["http"].host == "::1"

    def boom():
        raise OSError("token=%s" % TOKEN)

    s = wc.read_wininet_settings(reader=boom)
    assert not s.available and TOKEN not in dump(s)
    s = wc.read_wininet_settings(reader=lambda: None)
    assert not s.available


def test_registry_context_manager_key():
    class CtxKey:
        def __init__(self):
            self.exited = False
            self.values = {"ProxyEnable": 1}

        def __enter__(self):
            return self

        def __exit__(self, *a):
            self.exited = True

    class CtxReg(FakeWinreg):
        def OpenKey(self, *a):
            self.key = CtxKey()
            return self.key

    reg = CtxReg()
    s = wc.read_wininet_settings(winreg_module=reg, platform="win32")
    assert s.available and reg.key.exited


# --------------------------------------------------------------------------
# 2. Certificate store export
# --------------------------------------------------------------------------

def make_der(cn):
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime(2026, 1, 1)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=365)).sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER)


@pytest.fixture(scope="module")
def ders():
    return {"a": make_der("Test Root A"), "b": make_der("Test Root B"), "c": make_der("Test CA C")}


def test_cert_export_non_windows_without_injection():
    res = wc.export_windows_certificates(platform="linux")
    assert not res.available and res.exported_count == 0
    assert "not Windows" in res.errors[0]


def test_cert_export_happy_path_and_dedup(ders):
    data = {
        "ROOT": [(ders["a"], "x509_asn", True), (ders["b"], "x509_asn", {"1.3.6.1.5.5.7.3.1"})],
        "CA": [(ders["a"], "x509_asn", True), (ders["c"], "x509_asn", True)],
    }
    res = wc.export_windows_certificates(enum_certificates=lambda s: data[s], platform="linux")
    assert res.available
    assert res.total_seen == 4
    assert res.exported_count == 3
    assert res.duplicate_count == 1
    assert res.skipped_count == 0
    assert res.pem_bundle.count("-----BEGIN CERTIFICATE-----") == 3
    assert res.per_store["ROOT"].exported_count == 2
    assert res.per_store["CA"].duplicate_count == 1
    assert res.per_store["CA"].exported_count == 1

    res2 = wc.export_windows_certificates(enum_certificates=lambda s: data[s], deduplicate=False)
    assert res2.exported_count == 4


def test_cert_export_skips_bad_entries(ders):
    bad_len = ders["a"][:-1]
    entries = [
        (ders["a"], "x509_asn", True),
        (ders["b"], "pkcs_7_asn", True),
        (b"", "x509_asn", True),
        (None, "x509_asn", True),
        (b"not a certificate at all", "x509_asn", True),
        (bad_len, "x509_asn", True),
        ("string-not-bytes", "x509_asn", True),
        (b"\x30\x00", "x509_asn", True),
        "garbage-entry",
        (ders["c"], b"x509_asn", True),
    ]

    def enum(store):
        if store == "CA":
            raise OSError("cannot open CA store password=%s" % PASSWORD)
        return entries

    res = wc.export_windows_certificates(enum_certificates=enum)
    assert res.available
    assert res.total_seen == len(entries)
    assert res.exported_count == 2  # ders a and c (bytes encoding name)
    assert res.skipped_count == len(entries) - 2
    assert res.per_store["CA"].errors and "enumeration failed" in res.per_store["CA"].errors[0]
    assert PASSWORD not in dump(res)
    assert PASSWORD not in dump(res.to_dict(include_pem=False))
    assert "pem_bundle" not in res.to_dict(include_pem=False)


def test_cert_export_entry_raising_and_custom_stores(ders):
    class Exploding(tuple):
        def __len__(self):
            raise RuntimeError("boom")

    def enum(store):
        assert store == "MY"
        return [Exploding((ders["a"], "x509_asn")), (ders["b"], "x509_asn", True)]

    res = wc.export_windows_certificates(stores=("MY",), enum_certificates=enum)
    assert res.exported_count == 1 and res.skipped_count == 1
    assert "RuntimeError" in res.errors[0]


def test_der_structure_checks():
    assert wc._der_structure_ok(b"") is not None
    assert wc._der_structure_ok(b"\x31\x03abc") is not None
    assert wc._der_structure_ok(b"\x30\x80\x00\x00") is not None
    assert wc._der_structure_ok(b"\x30\x85\x01") is not None
    assert wc._der_structure_ok(b"\x30\x82\x01") is not None
    long_form = b"\x30\x82\x00\x03abc"
    assert wc._der_structure_ok(long_form) is None


def test_der_to_pem_roundtrip(ders):
    import ssl

    pem = wc.der_to_pem(ders["a"])
    assert pem.startswith("-----BEGIN CERTIFICATE-----")
    assert ssl.PEM_cert_to_DER_cert(pem) == ders["a"]


# --------------------------------------------------------------------------
# 3. Git schannel vs openssl
# --------------------------------------------------------------------------

def test_parse_git_config_plain_and_origin():
    text = (
        "file:C:/Users/me/.gitconfig\thttp.sslbackend=schannel\n"
        "file:C:/Users/me/.gitconfig\thttp.sslcainfo=C:/certs/ca.pem\n"
        "http.sslverify=false\n"
        "core.autocrlf=true\n"
    )
    settings, origins = wc.parse_git_config_text(text)
    assert settings["http.sslbackend"] == "schannel"
    assert settings["http.sslcainfo"] == "C:/certs/ca.pem"
    assert settings["http.sslverify"] == "false"
    assert "core.autocrlf" not in settings
    assert origins["http.sslbackend"] == "file:C:/Users/me/.gitconfig"


def test_parse_git_config_z():
    text = "file:.gitconfig\nhttp.sslbackend\nopenssl\0file:.gitconfig\nhttp.schannelusesslcainfo\0"
    settings, origins = wc.parse_git_config_text(text)
    assert settings["http.sslbackend"] == "openssl"
    assert settings["http.schannelusesslcainfo"] == "true"
    assert origins["http.sslbackend"] == "file:.gitconfig"


def test_parse_git_config_file_sections_and_escapes():
    text = (
        "# comment\n[core]\n\tautocrlf = true\n"
        "[http]\n"
        "\tsslBackend = openssl\n"
        "\tsslCAInfo = C:\\\\Program Files\\\\Git\\\\ca-bundle.crt ; inline comment\n"
        "\tsslVerify\n"
        "[http \"https://example.com\"]\n"
        "\tsslCAInfo = /c/example.pem\n"
    )
    settings, _ = wc.parse_git_config_text(text)
    assert settings["http.sslbackend"] == "openssl"
    assert settings["http.sslcainfo"] == "C:\\Program Files\\Git\\ca-bundle.crt"
    assert settings["http.sslverify"] == "true"
    assert settings["http.https://example.com.sslcainfo"] == "/c/example.pem"
    assert wc.parse_git_config_text("") == ({}, {})


def test_git_file_unescaped_backslash_pitfall():
    settings, _ = wc.parse_git_config_text("[http]\n\tsslCAInfo = C:\\temp\\bundle.crt\n")
    info = wc.inspect_windows_path(settings["http.sslcainfo"])
    assert any("control characters" in i for i in info.issues)


@pytest.mark.parametrize("path,style,windows", [
    ("C:\\Program Files\\Git\\mingw64\\etc\\ssl\\certs\\ca-bundle.crt", "windows",
     "C:\\Program Files\\Git\\mingw64\\etc\\ssl\\certs\\ca-bundle.crt"),
    ("C:\\\\Program Files\\\\Git\\\\ca.crt", "windows", "C:\\Program Files\\Git\\ca.crt"),
    ("/c/Program Files/Git/ca.crt", "msys", "C:\\Program Files\\Git\\ca.crt"),
    ("/mnt/d/certs/ca.pem", "wsl", "D:\\certs\\ca.pem"),
    ("C:/certs/ca.pem", "windows", "C:\\certs\\ca.pem"),
    ("/etc/ssl/cert.pem", "posix", None),
    ("certs/ca.pem", "relative", None),
    ("\u0000", "unknown", None),
])
def test_inspect_windows_path(path, style, windows):
    if path == "\u0000":
        path = ""
    info = wc.inspect_windows_path(path)
    assert info.style == style
    assert info.windows_form == windows


def test_inspect_windows_path_issues():
    assert any("doubled" in i for i in wc.inspect_windows_path("C:\\\\x\\\\y").issues)
    assert any("mixes" in i for i in wc.inspect_windows_path("C:\\a/b").issues)
    assert any("quoted" in i for i in wc.inspect_windows_path('"C:\\a"').issues)
    assert wc.inspect_windows_path("\\\\server\\share\\ca.pem").style == "unc"
    assert wc.inspect_windows_path(None).style == "unknown"


def test_diagnose_schannel_ignores_cainfo():
    d = wc.diagnose_git_ssl_backend({"http.sslbackend": "schannel", "http.sslcainfo": "C:\\corp\\ca.pem"},
                                    system="Windows", env={})
    assert d.backend == "schannel" and d.uses_windows_store is True
    assert d.cainfo_effective is False
    assert "Windows Certificate Store" in d.ownership
    assert any(f.code == "git-schannel-cainfo-ignored" for f in d.findings)
    assert d.settings["http.sslBackend"] == "schannel"


def test_diagnose_schannel_uses_cainfo_when_enabled():
    d = wc.diagnose_git_ssl_backend(
        "http.sslBackend=SChannel\nhttp.sslCAInfo=/c/ca.pem\nhttp.schannelUseSSLCAInfo=true\nhttp.sslCAPath=x",
        system="Windows", env={})
    assert d.cainfo_effective is True
    assert not any(f.code == "git-schannel-cainfo-ignored" for f in d.findings)
    assert any("sslCAPath" in n for n in d.notes)
    assert any("MSYS" in n for n in d.notes)


def test_diagnose_openssl_windows():
    d = wc.diagnose_git_ssl_backend({"http.sslbackend": "openssl"}, system="Windows", env={})
    assert d.uses_windows_store is False
    assert "does NOT read the Windows Certificate Store" in d.ownership
    assert "ca-bundle.crt" in d.ownership
    assert any("schannel" in n for n in d.notes)
    d2 = wc.diagnose_git_ssl_backend(
        {"http.sslbackend": "openssl", "http.sslcainfo": "C:\\ca.pem", "http.schannelusesslcainfo": "true",
         "http.sslverify": "false"}, system="Windows", env={"GIT_SSL_NO_VERIFY": "1"})
    assert d2.cainfo_effective is True and "C:\\ca.pem" in d2.ownership
    codes = {f.code for f in d2.findings}
    assert {"git-sslverify-false", "git-ssl-no-verify"} <= codes
    assert any("only affects the schannel" in n for n in d2.notes)


def test_diagnose_unset_and_unknown_backends():
    d = wc.diagnose_git_ssl_backend({}, system="Windows", env={})
    assert d.backend == "schannel" and d.backend_configured is None
    assert d.backend_source == "default for Windows"
    assert any("not set" in n for n in d.notes)
    assert wc.diagnose_git_ssl_backend({}, system="Linux", env={}).backend == "openssl"
    mac = wc.diagnose_git_ssl_backend({}, system="Darwin", env={})
    assert mac.backend == "secure-transport" and "Keychain" in mac.ownership
    unk = wc.diagnose_git_ssl_backend({"http.sslbackend": "weird"}, system="Windows", env={})
    assert unk.trust_store == "unknown"
    assert any(f.code == "git-sslbackend-unknown" for f in unk.findings)
    g = wc.diagnose_git_ssl_backend({"http.sslbackend": "gnutls"}, system="Linux", env={})
    assert g.backend == "gnutls"


def test_diagnose_via_runner():
    calls = []

    def runner(cmd):
        calls.append(cmd)
        return "file:.gitconfig\nhttp.sslbackend\nopenssl\0"

    d = wc.diagnose_git_ssl_backend(runner=runner, system="Windows", env={})
    assert calls == [["git", "config", "--list", "--show-origin", "-z"]]
    assert d.backend == "openssl" and d.origins["http.sslbackend"] == "file:.gitconfig"


def test_diagnose_runner_failures():
    def missing(cmd):
        raise FileNotFoundError("git")

    d = wc.diagnose_git_ssl_backend(runner=missing, system="Linux", env={})
    assert not d.git_available and any("not found" in n for n in d.notes)

    def broken(cmd):
        raise RuntimeError("failed with Authorization: Bearer %s" % TOKEN)

    d = wc.diagnose_git_ssl_backend(runner=broken, system="Linux", env={})
    assert d.git_available and TOKEN not in dump(d)

    d = wc.diagnose_git_ssl_backend(runner=lambda cmd: None, system="Linux", env={})
    assert any("unavailable" in n for n in d.notes)


def test_read_git_config_default_runner(monkeypatch):
    monkeypatch.setattr(wc.shutil, "which", lambda name: None)
    settings, origins, notes, avail = wc.read_git_config()
    assert not avail and notes
    monkeypatch.setattr(wc.shutil, "which", lambda name: "/usr/bin/git")
    monkeypatch.setattr(wc, "_default_git_runner", lambda cmd, cwd=None: "http.sslbackend=openssl\n")
    settings, origins, notes, avail = wc.read_git_config()
    assert avail and settings["http.sslbackend"] == "openssl"


def test_default_git_runner(monkeypatch, tmp_path):
    out = wc._default_git_runner([sys.executable, "-c", "print('http.sslbackend=openssl')"])
    assert "openssl" in out
    assert wc._default_git_runner([sys.executable, "-c", "raise SystemExit(2)"]) is None
    assert wc._default_git_runner([str(tmp_path / "does-not-exist")]) is None


# --------------------------------------------------------------------------
# 4. WSL2 loopback proxy conflicts
# --------------------------------------------------------------------------

WSL2_VERSION = "Linux version 5.15.153.1-microsoft-standard-WSL2 (gcc ...) #1 SMP"
WSL1_VERSION = "Linux version 4.4.0-19041-Microsoft (Microsoft@Microsoft.com) #1 SMP"
NATIVE_VERSION = "Linux version 6.1.0-generic (buildd@lcy02)"


def test_detect_wsl_variants(monkeypatch):
    assert wc.detect_wsl({}, WSL2_VERSION, platform="linux").version == 2
    w1 = wc.detect_wsl({}, WSL1_VERSION, platform="linux")
    assert w1.is_wsl and w1.version == 1
    native = wc.detect_wsl({}, NATIVE_VERSION, platform="linux")
    assert not native.is_wsl and native.version is None
    env_only = wc.detect_wsl({"WSL_INTEROP": "/run/WSL/8_interop"}, "", platform="linux")
    assert env_only.is_wsl and env_only.version == 2
    assert wc.detect_wsl({"WSL_DISTRO_NAME": "Ubuntu"}, "", platform="linux").is_wsl
    assert not wc.detect_wsl({"WSL_DISTRO_NAME": "Ubuntu"}, WSL2_VERSION, platform="win32").is_wsl

    monkeypatch.setattr(wc, "_read_text_file", lambda path: WSL2_VERSION if path == "/proc/version" else None)
    assert wc.detect_wsl({}, platform="linux").version == 2
    monkeypatch.setattr(wc, "_read_text_file", lambda path: None)
    assert not wc.detect_wsl({}, proc_version_path="/proc/version", platform="linux").is_wsl


def test_parse_resolv_conf():
    text = "# generated\nnameserver 172.25.32.1\n; comment\nNAMESERVER 10.0.0.1 # inline\nsearch local\nnameserver\n"
    assert wc.parse_resolv_conf(text) == ["172.25.32.1", "10.0.0.1"]
    assert wc.parse_resolv_conf(None) == []


@pytest.mark.parametrize("proxy,host", [
    ("http://127.0.0.1:7890", "127.0.0.1"),
    ("127.0.0.1:7890", "127.0.0.1"),
    ("http://user:pw@localhost:7890", "localhost"),
    ("socks5://[::1]:1080", "::1"),
    ("http://proxy.corp:8080", "proxy.corp"),
    ("", None),
])
def test_proxy_host(proxy, host):
    assert wc.proxy_host(proxy) == host


@pytest.mark.parametrize("host,expected", [
    ("127.0.0.1", True), ("127.8.8.8", True), ("localhost", True), ("LOCALHOST.", True),
    ("::1", True), ("[::1]", True), ("::ffff:127.0.0.1", True), ("app.localhost", True),
    ("172.25.32.1", False), ("proxy.corp", False), ("", False), (None, False),
])
def test_is_loopback_host(host, expected):
    assert wc.is_loopback_host(host) is expected


def test_wsl2_loopback_conflict_from_env(monkeypatch):
    files = {"/etc/resolv.conf": "nameserver 172.25.32.1\n", "/proc/version": WSL2_VERSION}
    monkeypatch.setattr(wc, "_read_text_file", lambda path: files.get(path))
    env = {"HTTPS_PROXY": "http://user:%s@127.0.0.1:7890" % PASSWORD, "http_proxy": "http://localhost:7890",
           "ALL_PROXY": "socks5://proxy.corp:1080"}
    res = wc.detect_wsl_proxy_conflicts(env, proc_version_path="/proc/version", resolv_conf_path="/etc/resolv.conf",
                                        platform="linux")
    assert res["wsl"]["is_wsl"] and res["wsl"]["version"] == 2
    assert res["windows_host_ip"] == "172.25.32.1"
    codes = [c["code"] for c in res["conflicts"]]
    assert codes == ["wsl-loopback-proxy", "wsl-loopback-proxy"]
    msg = res["conflicts"][0]["message"]
    assert "NAT" in msg and "172.25.32.1" in msg and "mirrored" in msg
    assert PASSWORD not in json.dumps(res)


def test_wsl_conflicts_passed_proxies_and_mapping():
    res = wc.detect_wsl_proxy_conflicts({}, proxy_urls={"git:http.proxy": "http://127.0.0.1:1"},
                                        proc_version=WSL2_VERSION, resolv_conf="", platform="linux")
    assert res["conflicts"][0]["name"] == "git:http.proxy"
    assert res["windows_host_ip"] is None
    assert any("nameserver" in n for n in res["notes"])
    res = wc.detect_wsl_proxy_conflicts({"WSL_DISTRO_NAME": "Ubuntu"}, proxy_urls=["http://[::1]:9", ""],
                                        proc_version="", resolv_conf="nameserver 192.168.1.1", platform="linux")
    assert res["conflicts"][0]["host"] == "::1"


def test_wsl_mirrored_networking():
    res = wc.detect_wsl_proxy_conflicts({"HTTPS_PROXY": "http://127.0.0.1:7890"}, proc_version=WSL2_VERSION,
                                        resolv_conf="nameserver 172.25.32.1",
                                        wslconfig="[wsl2]\nnetworkingMode=mirrored\n", platform="linux")
    assert res["mirrored_networking"] is True
    assert res["conflicts"][0]["code"] == "wsl-loopback-proxy-mirrored"
    res = wc.detect_wsl_proxy_conflicts({"HTTPS_PROXY": "http://127.0.0.1:7890"}, proc_version=WSL2_VERSION,
                                        resolv_conf="nameserver 10.255.255.254",
                                        wslconfig="[wsl2]\nnetworkingMode=nat # default\n", platform="linux")
    assert res["mirrored_networking"] is False
    assert res["conflicts"][0]["code"] == "wsl-loopback-proxy"
    res = wc.detect_wsl_proxy_conflicts({"HTTPS_PROXY": "http://127.0.0.1:7890"}, proc_version=WSL2_VERSION,
                                        resolv_conf="nameserver 127.0.0.1", platform="linux")
    assert res["mirrored_networking"] is True


def test_non_wsl_loopback_is_info_and_no_conflict_for_remote_proxy():
    res = wc.detect_wsl_proxy_conflicts({"HTTPS_PROXY": "http://127.0.0.1:7890"}, proc_version=NATIVE_VERSION,
                                        resolv_conf="nameserver 1.1.1.1", platform="linux")
    assert res["conflicts"][0]["code"] == "loopback-proxy"
    assert res["conflicts"][0]["level"] == "info"
    res = wc.detect_wsl_proxy_conflicts({"HTTPS_PROXY": "http://proxy.corp:8080"}, proc_version=WSL2_VERSION,
                                        resolv_conf="", platform="linux")
    assert res["conflicts"] == []


def test_duplicate_proxy_values_deduplicated():
    env = {"HTTPS_PROXY": "http://127.0.0.1:1", "https_proxy": "http://127.0.0.1:1"}
    res = wc.detect_wsl_proxy_conflicts(env, proc_version=WSL2_VERSION, resolv_conf="", platform="linux")
    assert len(res["conflicts"]) == 1


# --------------------------------------------------------------------------
# Terminal encoding helpers
# --------------------------------------------------------------------------

def make_stream(encoding):
    return io.TextIOWrapper(io.BytesIO(), encoding=encoding, errors="strict")


@pytest.mark.parametrize("encoding,safe,legacy", [
    ("utf-8", True, False),
    ("cp65001", True, False),
    ("cp936", False, True),
    ("gbk", False, True),
    ("cp1252", False, True),
    ("ascii", False, True),
])
def test_detect_terminal_encoding(encoding, safe, legacy):
    info = wc.detect_terminal_encoding(make_stream(encoding), env={})
    assert info.unicode_safe is safe
    assert info.is_legacy_windows_codepage is legacy
    assert info.source == "stream.encoding"
    assert info.is_tty is False
    assert "normalized" in info.to_dict()


def test_detect_terminal_encoding_env_and_no_encoding():
    info = wc.detect_terminal_encoding(make_stream("utf-8"), env={"PYTHONIOENCODING": "cp936:replace"})
    assert info.normalized == "cp936" and info.source == "PYTHONIOENCODING"

    class NoEnc:
        def isatty(self):
            raise OSError("no tty")

    info = wc.detect_terminal_encoding(NoEnc(), env={})
    assert info.source == "locale" and info.is_tty is False
    assert wc.detect_terminal_encoding(env={}).encoding


def test_configure_utf8_streams():
    s = make_stream("cp936")
    res = wc.configure_utf8_streams([s])
    assert list(res.values()) == [True]
    s.write("\u2713")
    s.flush()

    class NoReconfigure:
        pass

    class BadReconfigure:
        def reconfigure(self, **kw):
            raise io.UnsupportedOperation("detached")

    class ValueErr:
        def reconfigure(self, **kw):
            raise ValueError("bad")

    res = wc.configure_utf8_streams([NoReconfigure(), BadReconfigure(), ValueErr()])
    assert list(res.values()) == [False, False, False]
    assert len(wc.configure_utf8_streams()) == 2


@pytest.mark.parametrize("encoding", ["cp936", "gbk", "cp1252", "ascii"])
def test_sanitize_for_encoding(encoding):
    text = "\u2713 ok \u2717 \u2192 \u4e2d\u6587 \U0001f600 \u2014"
    safe = wc.sanitize_for_encoding(text, encoding)
    safe.encode(encoding)  # must not raise
    assert "\u2713" not in safe and "OK" in safe
    assert wc.sanitize_for_encoding("plain ascii", encoding) == "plain ascii"
    escaped = wc.sanitize_for_encoding("\U0001f600", encoding, ascii_fallback=False)
    assert "\\U0001f600" in escaped
    escaped.encode(encoding)


def test_sanitize_unknown_encoding_and_non_string():
    assert wc.sanitize_for_encoding("\u2713", "no-such-encoding") == "OK"
    assert wc.sanitize_for_encoding(123, "ascii") == "123"
    assert wc.sanitize_for_encoding(None, "utf-8") == "None"


@pytest.mark.parametrize("encoding", ["cp936", "cp1252", "ascii"])
def test_safe_write_never_raises(encoding):
    s = make_stream(encoding)
    assert wc.safe_write("\u2713 done \U0001f600", s)
    s.flush()
    data = s.buffer.getvalue().decode(encoding)
    assert "done" in data and "OK" in data


def test_safe_write_utf8_and_failures():
    s = make_stream("utf-8")
    assert wc.safe_write("\u2713", s, end="")
    s.flush()
    assert s.buffer.getvalue().decode("utf-8") == "\u2713"

    class Broken:
        encoding = "ascii"

        def write(self, text):
            raise OSError("closed")

    assert wc.safe_write("x", Broken()) is False

    class WeirdEncode:
        encoding = "cp1252"

        def __init__(self):
            self.buffer = io.BytesIO()
            self.calls = 0

        def write(self, text):
            self.calls += 1
            raise UnicodeEncodeError("cp1252", text, 0, 1, "nope")

    w = WeirdEncode()
    assert wc.safe_write("\u2713", w)
    assert b"OK" in w.buffer.getvalue()

    class NoBuffer:
        encoding = "ascii"

        def write(self, text):
            raise UnicodeEncodeError("ascii", text, 0, 1, "nope")

    assert wc.safe_write("\u2713", NoBuffer()) is False


# --------------------------------------------------------------------------
# 5. Redaction guarantees
# --------------------------------------------------------------------------

def test_redaction_helpers():
    assert PASSWORD not in wc.redact_value("http://u:%s@h:1" % PASSWORD)
    assert TOKEN not in wc.redact_value("Authorization: Bearer %s" % TOKEN)
    red = wc.redact_structure({"proxy": "http://u:%s@h:1" % PASSWORD, "list": ["Bearer %s" % TOKEN]})
    assert PASSWORD not in json.dumps(red) and TOKEN not in json.dumps(red)
    err = wc.safe_error(ValueError("bad proxy http://u:%s@h:1 token=%s" % (PASSWORD, TOKEN)))
    assert err.startswith("ValueError") and PASSWORD not in err and TOKEN not in err

    class Unprintable(Exception):
        def __str__(self):
            raise RuntimeError("nope")

    assert "unprintable" in wc.safe_error(Unprintable())


def test_malformed_credential_urls_do_not_leak():
    for value in ("http://user:%s@[::1:7890" % PASSWORD, "user:%s@[bad" % PASSWORD,
                  "http=user:%s@host:1" % PASSWORD):
        cfg = wc.parse_proxy_server(value)
        assert PASSWORD not in dump(cfg), value
        res = wc.detect_wsl_proxy_conflicts({}, proxy_urls=[value], proc_version=WSL2_VERSION,
                                            resolv_conf="", platform="linux")
        assert PASSWORD not in json.dumps(res)


def test_registry_pac_credentials_redacted():
    s = wc.read_wininet_settings(reader=lambda: {
        "ProxyEnable": 1,
        "ProxyServer": "http://user:%s@proxy:8080" % PASSWORD,
        "AutoConfigURL": "http://user:%s@pac.corp/proxy.pac?token=%s" % (PASSWORD, TOKEN),
    })
    text = dump(s) + json.dumps([e.to_dict() for e in s.to_proxy_entries()])
    assert PASSWORD not in text and TOKEN not in text


def test_git_diagnosis_redacts_credentials_in_paths_and_values():
    d = wc.diagnose_git_ssl_backend(
        {"http.sslbackend": "openssl", "http.sslcainfo": "https://user:%s@example.com/ca.pem" % PASSWORD},
        system="Windows", env={})
    assert PASSWORD not in dump(d)
    settings, _ = wc.parse_git_config_text("http.sslcainfo=http://user:%s@h/ca.pem\n" % PASSWORD)
    assert PASSWORD not in json.dumps(settings)


def test_module_importable_without_winreg():
    import importlib

    mod = importlib.import_module("whytls.windows_compat")
    assert "winreg" not in vars(mod)
    from pathlib import Path

    src = Path(mod.__file__).read_text(encoding="utf-8")
    assert "\nimport winreg" not in src


def test_export_windows_ca_bundle_is_in_memory_and_cadata_compatible(ders, monkeypatch):
    import builtins
    import ssl

    data = {"ROOT": [(ders["a"], "x509_asn", True)], "CA": [(ders["c"], "x509_asn", True)]}
    real_open = builtins.open

    def guard_open(file, mode="r", *args, **kwargs):
        if any(c in str(mode) for c in "wax+"):
            raise AssertionError("disk write attempted: %r" % (mode,))
        return real_open(file, mode, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", guard_open)
    bundle = wc.export_windows_ca_bundle(enum_certificates=lambda s: data[s], platform="linux")
    assert isinstance(bundle, str)
    assert bundle.count("-----BEGIN CERTIFICATE-----") == 2
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cadata=bundle)
    # get_ca_certs() only lists CA:TRUE certs; cert_store_stats counts every loaded cert.
    assert ctx.cert_store_stats()["x509"] == 2
    assert wc.export_windows_ca_bundle(platform="linux") == ""


def test_module_source_has_no_write_mode_file_operations():
    import ast
    from pathlib import Path

    import whytls.windows_compat as mod

    tree = ast.parse(Path(mod.__file__).read_text(encoding="utf-8"))
    offenders = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        if name in ("write_text", "write_bytes", "writelines", "mkdir", "unlink", "rename", "touch"):
            offenders.append(name)
        if name in ("open", "fdopen"):
            mode = None
            idx = 0 if isinstance(func, ast.Attribute) else 1
            if len(node.args) > idx and isinstance(node.args[idx], ast.Constant):
                mode = node.args[idx].value
            for kw in node.keywords:
                if kw.arg == "mode" and isinstance(kw.value, ast.Constant):
                    mode = kw.value.value
            if mode is None or any(c in str(mode) for c in "wax+"):
                offenders.append("open(%r)" % (mode,))
        if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == "os" \
                and name in ("open", "write", "remove", "makedirs"):
            offenders.append("os." + name)
    assert not offenders, offenders
    assert not hasattr(mod, "write_pem_bundle")


# --------------------------------------------------------------------------
# Integration with proxy_scan, ca_stores and cli
# --------------------------------------------------------------------------

def test_proxy_scan_registry_uses_windows_compat(monkeypatch):
    from whytls import proxy_scan

    calls = []
    real = proxy_scan.read_wininet_settings

    def spy(**kwargs):
        calls.append(kwargs)
        return real(**kwargs)

    monkeypatch.setattr(proxy_scan, "read_wininet_settings", spy)
    data = {"ProxyEnable": 1, "ProxyServer": "http=proxy.corp:8080;https=[::1]:8443",
            "ProxyOverride": "<local>;*.corp.local", "AutoDetect": 1}
    entries, notes = proxy_scan.scan_windows_registry(lambda: data)
    assert calls and calls[0]["reader"] is not None
    by_name = {e.name: e for e in entries}
    assert by_name["ProxyServer[https]"].value == "[::1]:8443"
    assert by_name["ProxyOverride"].value == "<local>;*.corp.local"
    assert by_name["AutoDetect"].kind == "pac"
    assert by_name["ProxyEnable"].value == "1"


def test_proxy_scan_parser_delegates_to_windows_compat(monkeypatch):
    from whytls import proxy_scan

    calls = []
    real = proxy_scan.parse_proxy_server

    def spy(value):
        calls.append(value)
        return real(value)

    monkeypatch.setattr(proxy_scan, "parse_proxy_server", spy)
    assert proxy_scan.parse_windows_proxy_server("[::1]:7890") == {
        "http": "[::1]:7890", "https": "[::1]:7890", "ftp": "[::1]:7890"}
    assert proxy_scan.parse_windows_proxy_server("HTTP=a:1; https=b:2 ;; socks=c:3") == {
        "http": "a:1", "https": "b:2", "socks": "c:3"}
    assert len(calls) == 2
    # Raw credentials are preserved in entries (redaction happens on output).
    assert proxy_scan.parse_windows_proxy_server("http://u:%s@p:1" % PASSWORD)["http"] == \
        "http://u:%s@p:1" % PASSWORD


def test_proxy_scan_registry_real_reader_path(monkeypatch):
    from whytls import proxy_scan

    class Key:
        def __init__(self, values):
            self.values = values

        def Close(self):
            pass

    class Reg:
        HKEY_CURRENT_USER = "HKCU"
        KEY_READ = 0x20019

        def OpenKey(self, *a):
            return Key({"ProxyEnable": 1, "ProxyServer": "127.0.0.1:7890", "AutoDetect": 1})

        def QueryValueEx(self, key, name):
            if name not in key.values:
                raise FileNotFoundError(name)
            return key.values[name], 1

    import whytls.windows_compat as w
    real = w.read_wininet_settings
    monkeypatch.setattr(proxy_scan, "read_wininet_settings",
                        lambda reader=None, platform=None: real(winreg_module=Reg(), reader=reader, platform="win32"))
    monkeypatch.setattr(proxy_scan.sys, "platform", "win32")
    entries, notes = proxy_scan.scan_windows_registry()
    names = [e.name for e in entries]
    assert "ProxyServer[https]" in names and "AutoDetect" in names
    assert names[-1] == "ProxyEnable"


def test_windows_override_bypass_helper(monkeypatch):
    from whytls import proxy_scan

    calls = []
    real = proxy_scan.is_host_bypassed

    def spy(host, rules):
        calls.append((host, rules))
        return real(host, rules)

    monkeypatch.setattr(proxy_scan, "is_host_bypassed", spy)
    entries, _ = proxy_scan.scan_windows_registry(lambda: {
        "ProxyEnable": 1, "ProxyServer": "p:1", "ProxyOverride": "<local>;*.corp.local"})
    assert proxy_scan.windows_override_bypass("intranet", entries) == (True, "<local>")
    assert proxy_scan.windows_override_bypass("a.corp.local", entries)[0]
    assert not proxy_scan.windows_override_bypass("example.com", entries)[0]
    assert len(calls) == 3
    disabled, _ = proxy_scan.scan_windows_registry(lambda: {
        "ProxyEnable": 0, "ProxyServer": "p:1", "ProxyOverride": "<local>"})
    assert proxy_scan.windows_override_bypass("intranet", disabled) == (False, None)


def test_ca_stores_git_diagnosis_integrated(monkeypatch):
    from whytls import ca_stores

    calls = []
    real = ca_stores.diagnose_git_ssl_backend

    def spy(config=None, **kwargs):
        calls.append(config)
        return real(config, **kwargs)

    monkeypatch.setattr(ca_stores, "diagnose_git_ssl_backend", spy)
    ca = ca_stores.discover_ca({}, {"http.sslbackend": "schannel", "http.sslcainfo": "C:\\corp\\ca.pem"},
                               {}, {}, system="Windows")
    assert calls
    assert ca["git"]["uses_windows_store"] is True
    assert "Windows Certificate Store" in ca["git"]["trust_store"]
    assert "git-schannel-cainfo-ignored" in {w.code for w in ca["warnings"]}

    ca = ca_stores.discover_ca({}, {"http.sslbackend": "openssl", "http.sslverify": "false"}, {}, {},
                               system="Windows")
    assert ca["git"]["uses_windows_store"] is False
    assert "does NOT read the Windows Certificate Store" in ca["git"]["trust_store_ownership"]
    assert [w.code for w in ca["warnings"]].count("git-sslverify-false") == 1


def test_ca_stores_windows_export_in_memory(monkeypatch, ders):
    import ssl

    from whytls import ca_stores

    data = {"ROOT": [(ders["a"], "x509_asn", True)], "CA": [(ders["b"], "x509_asn", True)]}
    seen = {}
    real_load = ssl.SSLContext.load_verify_locations

    def spy(self, cafile=None, capath=None, cadata=None):
        seen["cadata"] = cadata
        return real_load(self, cafile=cafile, capath=capath, cadata=cadata)

    monkeypatch.setattr(ssl.SSLContext, "load_verify_locations", spy)
    info = ca_stores.windows_ca_export(enum_certificates=lambda s: data[s])
    assert info["available"] and info["exported_count"] == 2
    assert info["loaded_in_memory"] is True and info["loaded_certificates"] == 2
    assert isinstance(seen["cadata"], str) and seen["cadata"].count("BEGIN CERTIFICATE") == 2

    monkeypatch.setattr(ca_stores, "windows_ca_export", lambda enum_certificates=None: info)
    sysinfo = ca_stores.discover_system("Windows")
    assert sysinfo["windows_ca_export"]["loaded_in_memory"] is True
    assert "windows_ca_export" not in ca_stores.discover_system("Linux")


def test_ca_stores_windows_export_unavailable_off_windows():
    from whytls import ca_stores

    info = ca_stores.windows_ca_export()
    if sys.platform != "win32":
        assert info["available"] is False and info["loaded_in_memory"] is False


def _fake_scan(entries):
    return {"entries": entries, "conflicts": []}


def test_cli_wsl_conflicts_integrated(monkeypatch):
    from whytls import cli
    from whytls.models import ProxyEntry

    calls = []
    real = cli.detect_wsl_proxy_conflicts

    def spy(env=None, proxy_urls=None, **kwargs):
        calls.append(proxy_urls)
        kwargs.update(proc_version=WSL2_VERSION, resolv_conf="nameserver 172.20.10.1\n", platform="linux")
        return real(env, proxy_urls=proxy_urls, **kwargs)

    monkeypatch.setattr(cli, "detect_wsl_proxy_conflicts", spy)
    entries = [ProxyEntry("git", "http.proxy", "http://u:%s@127.0.0.1:7890" % PASSWORD, "file:.gitconfig", "proxy")]
    existing = []
    extra = cli._windows_compat_findings(_fake_scan(entries), {"WSL_DISTRO_NAME": "Ubuntu"}, None, existing)
    assert calls and "git:http.proxy" in calls[0]
    assert [f.code for f in extra] == ["wsl-loopback-proxy"]
    assert "172.20.10.1" in extra[0].message
    assert PASSWORD not in extra[0].message

    # Existing proxy_scan finding is enriched instead of duplicated.
    prior = Finding("warning", "wsl-loopback-proxy", "http.proxy points to loopback", ["git:http.proxy"])
    extra = cli._windows_compat_findings(_fake_scan(entries), {}, None, [prior])
    assert extra == []
    assert "172.20.10.1" in prior.message and PASSWORD not in prior.message


def test_cli_windows_override_bypass_finding():
    from whytls import cli
    from whytls import proxy_scan

    entries, _ = proxy_scan.scan_windows_registry(lambda: {
        "ProxyEnable": 1, "ProxyServer": "p:1", "ProxyOverride": "<local>;*.corp.local"})
    extra = cli._windows_compat_findings(_fake_scan(entries), {}, "https://intranet/", [])
    assert any(f.code == "windows-proxy-override-bypass" for f in extra)
    extra = cli._windows_compat_findings(_fake_scan(entries), {}, "https://example.com/", [])
    assert not any(f.code == "windows-proxy-override-bypass" for f in extra)


def test_cli_diagnose_includes_windows_compat(monkeypatch):
    from whytls import cli

    called = []
    real = cli._windows_compat_findings

    def spy(*a, **k):
        called.append(True)
        return real(*a, **k)

    monkeypatch.setattr(cli, "_windows_compat_findings", spy)
    report = cli.diagnose("https://example.com", True, 5.0, env={})
    assert called
    assert isinstance(report["proxy_sources"]["conflicts"], list)


def test_cli_main_configures_utf8_streams(monkeypatch, capsys):
    from whytls import cli

    called = []
    real = cli.configure_utf8_streams

    def spy(streams=None, errors="replace"):
        called.append(list(streams or []))
        return real(streams, errors)

    monkeypatch.setattr(cli, "configure_utf8_streams", spy)
    assert cli.main(["--offline", "--json"]) == 0
    assert called and len(called[0]) == 2
    out = capsys.readouterr().out
    assert json.loads(out)["offline"] is True
