import os

import pytest

from whytls.models import ProxyEntry
from whytls.proxy_scan import (
    detect_conflicts, is_loopback_host, is_wsl, normalize_proxy, npmrc_locations,
    parse_git_config_z, parse_npmrc, parse_pip_conf, parse_scutil_proxy,
    parse_windows_proxy_server, pip_config_locations, scan_all, scan_env, scan_git,
    scan_linux_proxy, scan_macos_proxy, scan_npm, scan_pip, scan_windows_registry,
)


def codes(findings):
    return {f.code for f in findings}


# ---------------- env ----------------

def test_scan_env_case_variants():
    env = {"HTTPS_PROXY": "http://a:1", "https_proxy": "http://b:2", "no_proxy": "localhost", "PATH": "/bin"}
    entries = scan_env(env)
    names = {e.name for e in entries}
    assert names == {"HTTPS_PROXY", "https_proxy", "no_proxy"}
    assert [e.kind for e in entries if e.name == "no_proxy"] == ["no_proxy"]


def test_env_case_conflict_detected():
    env = {"HTTPS_PROXY": "http://a:1", "https_proxy": "http://b:2"}
    f = detect_conflicts(scan_env(env), env, system="Linux", wsl=False)
    assert "env-case-conflict" in codes(f)


def test_env_same_case_values_no_conflict():
    env = {"HTTPS_PROXY": "http://a:1", "https_proxy": "http://a:1"}
    f = detect_conflicts(scan_env(env), env, system="Linux", wsl=False)
    assert "env-case-conflict" not in codes(f)


# ---------------- Windows registry ----------------

def test_windows_proxy_server_parsing():
    assert parse_windows_proxy_server("127.0.0.1:7890") == {
        "http": "127.0.0.1:7890", "https": "127.0.0.1:7890", "ftp": "127.0.0.1:7890"}
    parsed = parse_windows_proxy_server("http=a:1;https=b:2;socks=c:3")
    assert parsed == {"http": "a:1", "https": "b:2", "socks": "c:3"}
    assert parse_windows_proxy_server("") == {}


def test_windows_registry_mock():
    data = {"ProxyEnable": 1, "ProxyServer": "http=proxy.corp:8080;https=proxy.corp:8443",
            "ProxyOverride": "*.corp.com;<local>", "AutoConfigURL": "http://wpad/proxy.pac"}
    entries, notes = scan_windows_registry(lambda: data)
    by_name = {e.name: e for e in entries}
    assert by_name["ProxyServer[https]"].value == "proxy.corp:8443"
    assert by_name["ProxyServer[https]"].kind == "proxy"
    assert by_name["ProxyOverride"].kind == "no_proxy"
    assert by_name["AutoConfigURL"].kind == "pac"
    assert by_name["ProxyEnable"].value == "1"


def test_windows_registry_disabled_proxy_marked():
    entries, _ = scan_windows_registry(lambda: {"ProxyEnable": 0, "ProxyServer": "p:1"})
    assert all(e.kind == "proxy-disabled" for e in entries if e.name.startswith("ProxyServer"))


def test_windows_registry_skipped_on_non_windows():
    import sys
    if sys.platform == "win32":
        pytest.skip("Windows host")
    entries, notes = scan_windows_registry()
    assert entries == [] and notes


def test_windows_registry_reader_error_is_graceful():
    def boom():
        raise OSError("denied")
    entries, notes = scan_windows_registry(boom)
    assert entries == [] and "unreadable" in notes[0]


# ---------------- macOS ----------------

SCUTIL = """<dictionary> {
  ExceptionsList : <array> {
    0 : *.local
    1 : 169.254/16
  }
  HTTPEnable : 1
  HTTPPort : 7890
  HTTPProxy : 127.0.0.1
  HTTPSEnable : 1
  HTTPSPort : 7890
  HTTPSProxy : 127.0.0.1
  ProxyAutoConfigEnable : 0
  SOCKSEnable : 0
}
"""


def test_parse_scutil():
    d = parse_scutil_proxy(SCUTIL)
    assert d["HTTPSProxy"] == "127.0.0.1"
    assert d["HTTPSPort"] == "7890"
    assert d["ExceptionsList"] == "*.local,169.254/16"


def test_scan_macos_mock():
    entries, notes = scan_macos_proxy(lambda cmd: SCUTIL, system="Darwin")
    names = {e.name: e.value for e in entries}
    assert names["HTTPSProxy"] == "127.0.0.1:7890"
    assert names["ExceptionsList"] == "*.local,169.254/16"
    assert "HTTPProxy" in names


def test_scan_macos_skipped_elsewhere():
    entries, notes = scan_macos_proxy(lambda cmd: SCUTIL, system="Linux")
    assert entries == [] and notes


def test_scan_macos_unavailable():
    entries, notes = scan_macos_proxy(lambda cmd: None, system="Darwin")
    assert entries == []


# ---------------- Linux ----------------

def test_linux_gsettings_manual():
    answers = {
        ("gsettings", "get", "org.gnome.system.proxy", "mode"): "'manual'\n",
        ("gsettings", "get", "org.gnome.system.proxy.http", "host"): "'proxy.lan'\n",
        ("gsettings", "get", "org.gnome.system.proxy.http", "port"): "3128\n",
        ("gsettings", "get", "org.gnome.system.proxy.https", "host"): "'proxy.lan'\n",
        ("gsettings", "get", "org.gnome.system.proxy.https", "port"): "3128\n",
        ("gsettings", "get", "org.gnome.system.proxy", "ignore-hosts"): "['localhost', '127.0.0.0/8']\n",
    }
    entries, notes = scan_linux_proxy({}, lambda cmd: answers.get(tuple(cmd)), system="Linux")
    vals = {e.name: e.value for e in entries}
    assert vals["gnome https"] == "proxy.lan:3128"
    assert vals["gnome ignore-hosts"] == "localhost,127.0.0.0/8"


def test_linux_gsettings_missing_is_graceful():
    entries, notes = scan_linux_proxy({}, lambda cmd: None, system="Linux")
    assert entries == []
    assert notes and "environment" in notes[0]


# ---------------- Git ----------------

GIT_Z = (
    "file:/home/u/.gitconfig\nhttp.proxy\nhttp://alice:pw@gitproxy:8080\0"
    "file:.git/config\nhttp.https://github.com/.proxy\n\0"
    "file:/home/u/.gitconfig\nhttp.sslbackend\nopenssl\0"
    "file:/home/u/.gitconfig\nhttp.sslcainfo\n/etc/corp/ca.pem\0"
    "file:/home/u/.gitconfig\nhttp.sslverify\nfalse\0"
    "file:/home/u/.gitconfig\ncore.autocrlf\ntrue\0"
)


def test_parse_git_config_z():
    recs = parse_git_config_z(GIT_Z)
    assert ("file:/home/u/.gitconfig", "http.proxy", "http://alice:pw@gitproxy:8080") in recs
    assert ("file:.git/config", "http.https://github.com/.proxy", "") in recs


def test_scan_git_mock():
    entries, settings, notes = scan_git(lambda cmd: GIT_Z)
    names = [e.name for e in entries]
    assert "http.proxy" in names
    scoped = [e for e in entries if e.scope]
    assert scoped and scoped[0].scope == "https://github.com/"
    assert settings["http.sslverify"] == "false"
    assert settings["http.sslbackend"] == "openssl"
    assert settings["http.sslcainfo"] == "/etc/corp/ca.pem"


def test_scan_git_unavailable():
    entries, settings, notes = scan_git(lambda cmd: None)
    assert entries == [] and settings == {} and notes


def test_scan_git_real_invocation_does_not_crash(tmp_path):
    entries, settings, notes = scan_git(cwd=str(tmp_path))
    assert isinstance(entries, list)


# ---------------- npm ----------------

def test_parse_npmrc():
    text = """; comment
# another
proxy=http://u:p@np:8080
https-proxy = "http://hp:1"
noproxy=localhost, .corp.com
strict-ssl=false ; inline
cafile=/etc/ca.pem
"""
    cfg = parse_npmrc(text)
    assert cfg["proxy"] == "http://u:p@np:8080"
    assert cfg["https-proxy"] == "http://hp:1"
    assert cfg["noproxy"] == "localhost, .corp.com"
    assert cfg["strict-ssl"] == "false"
    assert cfg["cafile"] == "/etc/ca.pem"


def test_scan_npm_files_and_env(tmp_path):
    home = tmp_path / "home"
    proj = tmp_path / "proj"
    home.mkdir()
    proj.mkdir()
    (home / ".npmrc").write_text("proxy=http://userproxy:1\nstrict-ssl=true\n")
    (proj / ".npmrc").write_text("https-proxy=http://projproxy:2\nnoproxy=.corp.com\n")
    env = {"npm_config_cafile": "/x/ca.pem"}
    entries, eff, _ = scan_npm(env, str(home), str(proj), system="Linux")
    assert eff["proxy"] == "http://userproxy:1"
    assert eff["https-proxy"] == "http://projproxy:2"
    assert eff["noproxy"] == ".corp.com"
    assert eff["cafile"] == "/x/ca.pem"
    assert any(e.origin == "environment" for e in entries)


def test_npmrc_locations_include_user(tmp_path):
    locs = npmrc_locations({}, str(tmp_path), str(tmp_path), system="Linux")
    assert any(label == "user .npmrc" for label, _ in locs)


# ---------------- pip ----------------

def test_parse_pip_conf():
    cfg = parse_pip_conf("[global]\nproxy = http://u:p@pipproxy:8080\ncert = /etc/ca.pem\n[install]\ntrusted-host = pypi.local\n")
    assert cfg["proxy"] == "http://u:p@pipproxy:8080"
    assert cfg["cert"] == "/etc/ca.pem"
    assert cfg["trusted-host"] == "pypi.local"


def test_parse_pip_conf_invalid():
    assert parse_pip_conf("[broken\n===") == {}


def test_scan_pip_linux(tmp_path):
    home = tmp_path / "home"
    (home / ".config" / "pip").mkdir(parents=True)
    (home / ".config" / "pip" / "pip.conf").write_text("[global]\nproxy = http://pipconf:1\n")
    proj = tmp_path / "proj"
    proj.mkdir()
    entries, eff, _ = scan_pip({}, str(home), str(proj), system="Linux")
    assert eff["proxy"] == "http://pipconf:1"
    entries, eff, _ = scan_pip({"PIP_PROXY": "http://pipenv:2"}, str(home), str(proj), system="Linux")
    assert eff["proxy"] == "http://pipenv:2"


def test_pip_locations_windows(tmp_path):
    env = {"APPDATA": str(tmp_path / "AppData"), "PROGRAMDATA": str(tmp_path / "ProgramData")}
    locs = pip_config_locations(env, str(tmp_path), str(tmp_path), system="Windows")
    joined = "|".join(locs)
    assert "pip.ini" in joined
    assert str(tmp_path / "ProgramData") in joined


def test_pip_config_file_devnull_disables(tmp_path):
    assert pip_config_locations({"PIP_CONFIG_FILE": os.devnull}, str(tmp_path), str(tmp_path)) == []


def test_pip_config_file_custom(tmp_path):
    custom = tmp_path / "custom.conf"
    custom.write_text("[global]\nproxy=http://custom:9\n")
    _, eff, _ = scan_pip({"PIP_CONFIG_FILE": str(custom)}, str(tmp_path), str(tmp_path), system="Linux")
    assert eff["proxy"] == "http://custom:9"


# ---------------- conflicts ----------------

def test_normalize_proxy():
    assert normalize_proxy("127.0.0.1:7890") == ("http", "127.0.0.1", 7890)
    assert normalize_proxy("https://Proxy.Example") == ("https", "proxy.example", 443)
    assert normalize_proxy("http://u:p@h:1") == ("http", "h", 1)
    assert normalize_proxy("") is None


def test_cross_source_mismatch():
    env = {"https_proxy": "http://127.0.0.1:7890"}
    entries = scan_env(env) + [
        ProxyEntry("git", "http.proxy", "http://proxy.corp:8080", "file:.gitconfig", "proxy"),
        ProxyEntry("npm", "proxy", "http://127.0.0.1:7890", "~/.npmrc", "proxy"),
    ]
    f = detect_conflicts(entries, env, system="Linux", wsl=False)
    assert "proxy-mismatch" in codes(f)


def test_scheme_mismatch():
    env = {"https_proxy": "http://proxy.corp:8080"}
    entries = scan_env(env) + [ProxyEntry("git", "http.proxy", "https://proxy.corp:8080", "f", "proxy")]
    f = detect_conflicts(entries, env, system="Linux", wsl=False)
    assert "proxy-scheme-mismatch" in codes(f)
    assert "https-proxy-scheme" in codes(f)


def test_loopback_and_wsl_warning():
    env = {"HTTPS_PROXY": "http://127.0.0.1:7890", "WSL_DISTRO_NAME": "Ubuntu"}
    f = detect_conflicts(scan_env(env), env, system="Linux", wsl=True)
    assert "wsl-loopback-proxy" in codes(f)
    f = detect_conflicts(scan_env(env), env, system="Linux", wsl=False)
    assert "loopback-proxy" in codes(f)


def test_localhost_name_loopback():
    assert is_loopback_host("localhost")
    assert is_loopback_host("::1")
    assert is_loopback_host("[::1]")
    assert not is_loopback_host("proxy.corp")


def test_is_wsl_detection():
    assert is_wsl({}, "Linux version 5.15.0-microsoft-standard-WSL2")
    assert is_wsl({"WSL_INTEROP": "/run/WSL/1"}, "")
    assert not is_wsl({}, "Linux version 6.1.0-generic")


def test_os_proxy_only_warning():
    entries = [ProxyEntry("os", "ProxyServer[https]", "proxy.corp:8080", "HKCU", "proxy")]
    f = detect_conflicts(entries, {}, system="Windows", wsl=False)
    assert "os-proxy-only" in codes(f)


def test_pac_note():
    entries = [ProxyEntry("os", "AutoConfigURL", "http://wpad/proxy.pac", "HKCU", "pac")]
    f = detect_conflicts(entries, {}, system="Windows", wsl=False)
    assert "pac-configured" in codes(f)


def test_scan_all_with_temp_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    (home / ".npmrc").write_text("proxy=http://npm:1\n")
    res = scan_all(env={"https_proxy": "http://env:2"}, home=str(home), cwd=str(tmp_path),
                   system="Linux", runner=lambda cmd: None)
    sources = {e.source for e in res["entries"]}
    assert {"env", "npm"} <= sources
    assert "proxy-mismatch" in codes(res["conflicts"])
