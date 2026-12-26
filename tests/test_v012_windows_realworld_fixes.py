"""Regression tests for the v0.1.1 Windows real-world defects (v0.1.2).

Covers four defects reported from a real Windows machine:

1. Certificate trust false negatives when ``ssl.enum_certificates("ROOT")``
   only returns a handful of unrelated roots (CryptoAPI ``trusted`` path and
   the ``unknown`` fallback), plus chain length / leaf-only presentation.
2. False-positive redaction inside ``Suggested fix`` hints (PowerShell and
   bash, human text and JSON) while real credentials stay redacted.
3. Duplicate ``loopback-proxy`` findings for WinINET http/https/ftp entries
   that point at the same loopback address.
4. Missing TUN/VPN virtual adapter warning when no proxy is configured but
   traffic may be captured at the interface layer.

Everything is simulated, so the suite runs the same way on Windows, Linux
and macOS. No test is skipped.
"""

from __future__ import annotations

import datetime
import importlib
import inspect
import io
import ipaddress
import json
import os
import pkgutil
import platform
import re
import ssl
from contextlib import redirect_stderr, redirect_stdout

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

import whytls
from tls_helpers import TLSServer
from whytls import cli, proxy_scan
from whytls.cli import diagnose
from whytls.models import ProxyEntry
from whytls.report import build_json, render_text

USER = "alice"
PASSWORD = "s3cr3tP@ss"
SECRET_FRAGMENTS = (USER, "s3cr3t", "P@ss")
CRED_PROXY = "http://%s:%s@127.0.0.1:7890" % (USER, PASSWORD)

WIDE = 140  # render_text clamps width to 140; keeps suggested fixes on one line


# --------------------------------------------------------------------------
# Shared helpers
# --------------------------------------------------------------------------

@pytest.fixture
def isolated_home(tmp_path, monkeypatch):
    """Keep git/npm/pip config lookups inside an empty temporary home."""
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
    monkeypatch.delenv("WSL_DISTRO_NAME", raising=False)
    monkeypatch.delenv("WSL_INTEROP", raising=False)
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


def squash(text):
    """Remove whitespace so wrapped lines can be matched as one string."""
    return re.sub(r"\s+", "", text or "")


def section(text, start_marker, end_markers):
    """Return the slice of rendered text between two section headers."""
    start = text.find(start_marker)
    if start < 0:
        return ""
    end = len(text)
    for marker in end_markers:
        pos = text.find(marker, start + len(start_marker))
        if pos >= 0:
            end = min(end, pos)
    return text[start:end]


def summary_section(text):
    return section(text, "== Summary ==", ["== Proxy Sources"])


def routing_section(text):
    return section(text, "== Client Routing", ["== Runtime CA Stores"])


def assert_no_secrets(text):
    for frag in SECRET_FRAGMENTS:
        assert frag not in text, "credential fragment %r leaked" % frag


def iter_modules():
    mods = []
    for info in pkgutil.walk_packages(whytls.__path__, prefix="whytls."):
        try:
            mods.append(importlib.import_module(info.name))
        except Exception:
            continue
    mods.append(whytls)
    return mods


def patch_functions(monkeypatch, predicate, replacement):
    """Replace every package function whose name matches *predicate*."""
    patched = []
    for mod in iter_modules():
        for attr, value in list(vars(mod).items()):
            if inspect.isfunction(value) and predicate(attr):
                monkeypatch.setattr(mod, attr, replacement, raising=False)
                patched.append("%s.%s" % (mod.__name__, attr))
    return patched


# --------------------------------------------------------------------------
# 1. Certificate trust false-negative prevention
# --------------------------------------------------------------------------

def _name(cn):
    return x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "whytls test"),
    ])


def _ca(cn):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(_name(cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _leaf_pems(hostname, issuer_key, issuer_cert):
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(hostname))
        .issuer_name(issuer_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([
            x509.DNSName(hostname), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(issuer_key, hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.PEM),
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption()),
    )


class PartialRootStore:
    """Stand-in for ssl.enum_certificates returning only 10 unrelated ROOT certs."""

    def __init__(self):
        self.roots = [_ca("Unrelated Root %02d" % i)[1].public_bytes(serialization.Encoding.DER)
                      for i in range(10)]
        self.calls = []

    def __call__(self, store):
        self.calls.append(store)
        if str(store).upper() == "ROOT":
            return [(der, "x509_asn", True) for der in self.roots]
        return []


def simulate_windows(monkeypatch, enum):
    """Pretend to run on Windows and expose the partial ROOT store."""
    # Do not patch sys.platform: shutil and other stdlib modules misbehave when
    # it claims to be Windows on a POSIX host. platform.system() drives the
    # Windows-specific branches in whytls.
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    monkeypatch.setattr(ssl, "enum_certificates", enum, raising=False)
    for mod in iter_modules():
        if hasattr(mod, "enum_certificates"):
            monkeypatch.setattr(mod, "enum_certificates", enum, raising=False)


CRYPTOAPI_NAME = re.compile(
    r"(crypto_?api|cert_?verify_?chain|win_?verify|verify_.*(windows|schannel|crypto)|"
    r"(windows|schannel).*verif)", re.IGNORECASE)


def force_cryptoapi(monkeypatch, outcome):
    """Make CryptoAPI / system verification hooks report *outcome*.

    outcome is "trusted" (system verification succeeds) or "unavailable"
    (system verification cannot run, so distrust cannot be proven). Hooks are
    discovered by name so the test follows the implementation.
    """
    def hook(leaf_der=b"", intermediates_der=(), hostname="", *args, **kwargs):
        if outcome == "trusted":
            return {"verdict": "trusted", "reason": "verified by Windows CryptoAPI / Schannel",
                    "chain_ders": [], "error_status": 0}
        return {"verdict": "unknown",
                "reason": "Windows CryptoAPI verification is only available on Windows",
                "chain_ders": [], "error_status": 0}

    patched = patch_functions(
        monkeypatch,
        lambda n: n == "verify_cert_chain_windows" or bool(CRYPTOAPI_NAME.search(n)),
        hook,
    )
    return patched


def windows_git_schannel(monkeypatch):
    """Report git as using the schannel backend (Windows default)."""
    real = proxy_scan.scan_git

    def fake(runner=proxy_scan.run_command, cwd=None):
        entries, settings, notes = real(runner, cwd)
        settings = dict(settings)
        settings["http.sslbackend"] = "schannel"
        return entries, settings, notes

    monkeypatch.setattr(proxy_scan, "scan_git", fake)


@pytest.fixture
def windows_tls_server(tmp_path):
    """Server whose leaf is signed by a root NOT among the 10 enumerated roots.

    The server sends only the leaf certificate, so the presented chain is
    leaf-only (chain length 1).
    """
    root_key, root_cert = _ca("Real Windows Trusted Root")
    cert_pem, key_pem = _leaf_pems("localhost", root_key, root_cert)
    server = TLSServer(cert_pem, key_pem, tmp_path)
    try:
        yield server
    finally:
        server.close()


SYSTEM_RUNTIMES = ("system/browser", "git", "python/ssl")


def trust_map(report):
    return {t["runtime"]: t for t in (report.get("tls") or {}).get("trust", [])}


def _prepare_windows_trust(monkeypatch, outcome):
    simulate_windows(monkeypatch, PartialRootStore())
    windows_git_schannel(monkeypatch)
    return force_cryptoapi(monkeypatch, outcome)


@pytest.mark.parametrize("runtime", SYSTEM_RUNTIMES)
def test_partial_windows_root_store_cryptoapi_trusted_is_not_untrusted(
        isolated_home, monkeypatch, windows_tls_server, runtime):
    _prepare_windows_trust(monkeypatch, "trusted")
    report = diagnose("https://localhost:%d" % windows_tls_server.port, False, 5.0, env={})
    assert report["tls"].get("success") is True, report["tls"].get("error")
    trust = trust_map(report)
    assert runtime in trust, "runtime %s missing from trust results: %s" % (runtime, sorted(trust))
    verdict = trust[runtime]["verdict"]
    assert verdict != "untrusted", (
        "%s falsely marked untrusted from a partial enum_certificates ROOT export: %r"
        % (runtime, trust[runtime]))
    assert verdict == "trusted", "%s should follow the CryptoAPI trusted result, got %r" % (runtime, verdict)


@pytest.mark.parametrize("runtime", SYSTEM_RUNTIMES)
def test_partial_windows_root_store_without_system_verification_is_unknown(
        isolated_home, monkeypatch, windows_tls_server, runtime):
    _prepare_windows_trust(monkeypatch, "unavailable")
    report = diagnose("https://localhost:%d" % windows_tls_server.port, False, 5.0, env={})
    assert report["tls"].get("success") is True, report["tls"].get("error")
    trust = trust_map(report)
    assert runtime in trust, "runtime %s missing from trust results: %s" % (runtime, sorted(trust))
    verdict = trust[runtime]["verdict"]
    assert verdict != "untrusted", (
        "%s falsely marked untrusted although system verification is unavailable and a partial "
        "ROOT export cannot prove distrust: %r" % (runtime, trust[runtime]))
    assert verdict == "unknown", "%s should degrade to unknown, got %r" % (runtime, verdict)


def test_unknown_verdict_is_not_a_strict_failure(isolated_home, monkeypatch, windows_tls_server):
    _prepare_windows_trust(monkeypatch, "unavailable")
    report = diagnose("https://localhost:%d" % windows_tls_server.port, False, 5.0, env={})
    trust = trust_map(report)
    for runtime in SYSTEM_RUNTIMES:
        assert trust.get(runtime, {}).get("verdict") == "unknown", trust.get(runtime)
    # "unknown" is not proof of distrust, so --strict/--check must not fail on it.
    report["proxy_sources"]["conflicts"] = []
    report["ca_stores"]["warnings"] = []
    if report.get("client_routing"):
        report["client_routing"]["divergence"] = False
    report["tls"]["trust"] = [t for t in report["tls"]["trust"] if t["runtime"] in SYSTEM_RUNTIMES]
    assert cli._has_strict_failures(report) is False


def test_leaf_only_chain_reports_length_and_hint(isolated_home, monkeypatch, windows_tls_server):
    simulate_windows(monkeypatch, PartialRootStore())
    report = diagnose("https://localhost:%d" % windows_tls_server.port, False, 5.0, env={})
    tls = report["tls"]
    assert tls.get("success") is True, tls.get("error")
    chain = tls.get("chain") or []
    assert len(chain) == 1, "server presents only the leaf; got chain length %d" % len(chain)
    text = render_text(report, color=False, width=WIDE)
    assert "Chain length" in text
    blob = squash(json.dumps(tls, default=str) + text).lower()
    # "missing root/intermediate CA" is a trust failure reason, not a chain hint,
    # so only phrases that describe the presented chain count.
    hints = ("leaf-only", "leafonly", "onlytheleaf", "leafcertificateonly",
             "onlytheleafcertificate", "intermediatesnotsent", "intermediateswerenotsent",
             "didnotsendintermediate", "nointermediates", "incompletechain",
             "chaincontainsonly")
    assert any(h in blob for h in hints), (
        "leaf-only chain (length 1) should carry a hint that intermediates were not presented")


# --------------------------------------------------------------------------
# 2. Zero false-positive redaction in Suggested fix
# --------------------------------------------------------------------------

CONFLICT_CODES = [
    "env-case-conflict",
    "proxy-mismatch",
    "proxy-scheme-mismatch",
    "https-proxy-scheme",
    "os-proxy-only",
    "wsl-loopback-proxy",
    "wsl-loopback-proxy-mirrored",
    "loopback-proxy",
    "pac-configured",
]
WARNING_CODES = [
    "node-tls-reject-unauthorized",
    "git-sslverify-false",
    "git-ssl-no-verify",
    "npm-strict-ssl-false",
    "node-extra-ca-missing",
    "ca-bundle-missing",
    "pip-trusted-host",
]
UNTRUSTED_RUNTIMES = ["python/ssl", "python/requests", "pip", "node", "npm", "git", "system/browser"]

# (platform label stored in the report, True when PowerShell fixes are expected)
PLATFORMS = [("Windows", True), ("Linux", False), ("Darwin", False)]


def _finding(code, level="warning"):
    return {
        "level": level,
        "code": code,
        "message": "%s detected while using proxy %s on loopback 127.0.0.1:7897" % (code, CRED_PROXY),
        "sources": ["env:https_proxy", "env:HTTPS_PROXY"],
    }


def base_report(platform_name, isolated_home):
    report = diagnose("https://example.com", True, 1.0, env={"HTTPS_PROXY": CRED_PROXY})
    report["platform"] = platform_name
    report["proxy_sources"]["entries"] = [{
        "source": "env", "name": "HTTPS_PROXY", "value": CRED_PROXY,
        "origin": "environment", "kind": "proxy", "scope": "",
    }]
    report["proxy_sources"]["conflicts"] = [_finding(c) for c in CONFLICT_CODES]
    report["ca_stores"]["warnings"] = [_finding(c) for c in WARNING_CODES]
    report["client_routing"] = {
        "target": {"url": "https://example.com", "host": "example.com", "port": 443},
        "decisions": [
            {"client": "curl", "decision": "proxy", "proxy": CRED_PROXY, "proxy_source": "env:HTTPS_PROXY",
             "no_proxy": None, "no_proxy_source": None, "reason": "Uses env:HTTPS_PROXY", "matched_rule": None},
            {"client": "browser", "decision": "direct", "proxy": None, "proxy_source": None,
             "no_proxy": None, "no_proxy_source": None, "reason": "No proxy configured", "matched_rule": None},
        ],
        "divergence": True,
        "groups": {"proxy": ["curl"], "direct": ["browser"]},
    }
    report["tls"] = {
        "attempted": True, "host": "example.com", "port": 443, "via": "proxy", "proxy": CRED_PROXY,
        "success": True, "error": None, "tls_version": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256",
        "certificate": {"subject": "CN=example.com"}, "chain": [{"subject": "CN=example.com"}],
        "trust": [{"runtime": rt, "store": "store", "verdict": "untrusted", "reason": "issuer not found"}
                  for rt in UNTRUSTED_RUNTIMES],
        "notes": [],
    }
    cli._attach_suggested_fixes(report)
    return report


def collect_fixes(report):
    fixes = []
    for c in report["proxy_sources"]["conflicts"]:
        if c.get("suggested_fix"):
            fixes.append(("conflict:" + c["code"], c["suggested_fix"]))
    for w in report["ca_stores"]["warnings"]:
        if w.get("suggested_fix"):
            fixes.append(("warning:" + w["code"], w["suggested_fix"]))
    routing = report.get("client_routing") or {}
    if routing.get("suggested_fix"):
        fixes.append(("routing", routing["suggested_fix"]))
    tls = report.get("tls") or {}
    if tls.get("suggested_fix"):
        fixes.append(("tls", tls["suggested_fix"]))
    for t in tls.get("trust", []):
        if t.get("suggested_fix"):
            fixes.append(("trust:" + t["runtime"], t["suggested_fix"]))
    return fixes


@pytest.mark.parametrize("platform_name,is_win", PLATFORMS)
def test_every_finding_type_gets_a_suggested_fix(isolated_home, platform_name, is_win):
    fixes = dict(collect_fixes(base_report(platform_name, isolated_home)))
    for code in CONFLICT_CODES:
        assert "conflict:" + code in fixes, "no suggested fix for conflict %s" % code
    for code in WARNING_CODES:
        assert "warning:" + code in fixes, "no suggested fix for warning %s" % code
    assert "routing" in fixes, "no suggested fix for routing divergence"
    for rt in UNTRUSTED_RUNTIMES:
        assert "trust:" + rt in fixes, "no suggested fix for untrusted runtime %s" % rt


@pytest.mark.parametrize("platform_name,is_win", PLATFORMS)
def test_suggested_fix_json_is_not_falsely_redacted(isolated_home, platform_name, is_win):
    report = base_report(platform_name, isolated_home)
    before = collect_fixes(report)
    blob = build_json(report)
    after = dict(collect_fixes(json.loads(blob)))
    assert before
    for label, fix in before:
        rendered = after.get(label)
        assert rendered is not None, "%s lost its suggested_fix in JSON" % label
        assert rendered == fix, "%s suggested_fix was altered by redaction: %r -> %r" % (label, fix, rendered)
        assert "***" not in rendered, "%s suggested_fix contains a redaction mask: %r" % (label, rendered)
    assert "*** =" not in blob
    assert "Get-ChildItem ***" not in blob
    assert_no_secrets(blob)
    assert "***:***@" in blob, "real proxy credentials must still be redacted in JSON"


@pytest.mark.parametrize("platform_name,is_win", PLATFORMS)
def test_suggested_fix_text_is_not_falsely_redacted(isolated_home, platform_name, is_win):
    report = base_report(platform_name, isolated_home)
    fixes = collect_fixes(report)
    text = render_text(report, color=False, width=WIDE)
    flat = squash(text)
    assert fixes
    for label, fix in fixes:
        assert "***" not in fix, "%s: %r" % (label, fix)
        assert squash(fix) in flat, "%s suggested_fix missing or mangled in text output: %r" % (label, fix)
    assert "*** =" not in text
    assert "Get-ChildItem ***" not in text
    assert_no_secrets(text)
    assert "***:***@" in flat, "real proxy credentials must still be redacted in text"


@pytest.mark.parametrize("platform_name,is_win", PLATFORMS)
def test_suggested_fix_keeps_variables_commands_and_placeholder_paths(isolated_home, platform_name, is_win):
    fixes = dict(collect_fixes(base_report(platform_name, isolated_home)))
    joined = "\n".join(fixes.values())
    if is_win:
        assert "$env:" in joined, joined
        assert "Get-ChildItem Env:" in joined, joined
        assert "Get-ChildItem Cert:" in joined, joined
        assert "C:\\path\\to\\corp-root-ca.pem" in joined, joined
        assert "$env:https_proxy = $null" in joined or "$env:HTTPS_PROXY" in joined, joined
    else:
        assert "export " in joined, joined
        assert "/path/to/corp-root-ca.pem" in joined, joined
        assert "unset " in joined, joined
    assert "<repo-url>" in joined, joined
    for label, fix in fixes.items():
        assert "***" not in fix, "%s: %r" % (label, fix)


def test_cli_json_and_text_suggested_fix_end_to_end(isolated_home, monkeypatch):
    """Drive the real CLI with a cross-platform warning carrying credentials."""
    monkeypatch.setenv("HTTPS_PROXY", CRED_PROXY)
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", os.path.join(str(isolated_home), "missing-ca.pem"))
    code, out, err = run_cli(["https://example.com", "--offline", "--json"])
    assert code == 0, err
    doc = json.loads(out)
    fixes = collect_fixes(doc)
    assert fixes, "expected suggested fixes for the missing CA bundle"
    for label, fix in fixes:
        assert "***" not in fix, "%s: %r" % (label, fix)
    assert_no_secrets(out)
    assert "***:***@" in out

    code, text, err = run_cli(["https://example.com", "--offline", "--no-color"])
    assert code == 0, err
    assert "Suggested fix:" in text
    assert "*** =" not in text
    assert "Get-ChildItem ***" not in text
    assert_no_secrets(text)
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        if "Suggested fix" in line:
            block = line + (lines[idx + 1] if idx + 1 < len(lines) else "")
            assert "***" not in block, block


def test_real_credentials_still_redacted_by_redact_text():
    from whytls.redact import redact_text

    for raw in (CRED_PROXY, "alice:s3cr3tP@ss@proxy.example:8080",
                "socks5://alice:s3cr3tP@ss@127.0.0.1:1080"):
        red = redact_text(raw)
        assert_no_secrets(red)
        assert "***" in red


# --------------------------------------------------------------------------
# 3. loopback-proxy deduplication
# --------------------------------------------------------------------------

ORIGIN = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"


def wininet_entries(mapping):
    return [ProxyEntry("os", "ProxyServer[%s]" % proto, value, ORIGIN, "proxy")
            for proto, value in mapping.items()]


def diagnose_with_entries(monkeypatch, extra_entries, system="Windows"):
    real = cli.scan_all

    def fake(env=None, **kwargs):
        result = real(env=env, **kwargs)
        entries = [e for e in result["entries"] if e.source != "os"] + list(extra_entries)
        env_map = dict(os.environ if env is None else env)
        result["entries"] = entries
        result["conflicts"] = proxy_scan.detect_conflicts(entries, env_map, system, False)
        result["platform"] = system
        result["wsl"] = False
        return result

    monkeypatch.setattr(cli, "scan_all", fake)


def loopback_findings(report):
    return [c for c in report["proxy_sources"]["conflicts"] if c["code"] == "loopback-proxy"]


SAME = {"http": "127.0.0.1:7897", "https": "127.0.0.1:7897", "ftp": "127.0.0.1:7897"}


def test_wininet_same_loopback_for_http_https_ftp_emits_one_finding(isolated_home, monkeypatch):
    diagnose_with_entries(monkeypatch, wininet_entries(SAME))
    report = diagnose(None, True, 1.0, env={})
    found = loopback_findings(report)
    assert len(found) == 1, "expected exactly one loopback-proxy finding, got %d: %r" % (
        len(found), [f["message"] for f in found])
    text = render_text(report, color=False, width=WIDE)
    assert len(re.findall(r"\bloopback-proxy:", text)) == 1, text


def test_detect_conflicts_dedups_same_wininet_loopback(isolated_home):
    findings = proxy_scan.detect_conflicts(wininet_entries(SAME), {}, "Windows", False)
    found = [f for f in findings if f.code == "loopback-proxy"]
    assert len(found) == 1, [f.message for f in found]


@pytest.mark.parametrize("mapping,expected", [
    ({"http": "127.0.0.1:7897", "https": "127.0.0.1:10808", "ftp": "127.0.0.1:7897"}, 2),
    ({"http": "127.0.0.1:7897", "https": "[::1]:7890", "ftp": "127.0.0.1:7897"}, 2),
    ({"http": "127.0.0.1:7897", "https": "127.0.0.1:10808", "ftp": "[::1]:7890"}, 3),
])
def test_distinct_loopback_addresses_each_keep_one_finding(isolated_home, monkeypatch, mapping, expected):
    diagnose_with_entries(monkeypatch, wininet_entries(mapping))
    report = diagnose(None, True, 1.0, env={})
    found = loopback_findings(report)
    assert len(found) == expected, "expected %d loopback-proxy findings, got %d: %r" % (
        expected, len(found), [f["message"] for f in found])


def test_loopback_dedup_message_still_names_the_address(isolated_home, monkeypatch):
    diagnose_with_entries(monkeypatch, wininet_entries(SAME))
    report = diagnose(None, True, 1.0, env={})
    found = loopback_findings(report)
    assert len(found) == 1
    assert "127.0.0.1" in found[0]["message"]
    assert found[0]["level"] == "info"


# --------------------------------------------------------------------------
# 4. TUN/VPN virtual adapter detection
# --------------------------------------------------------------------------

ACTIVE_ADAPTERS = [
    {"name": "Clash", "description": "Clash Tunnel", "is_up": True, "up": True},
    {"name": "Meta", "description": "Meta Tunnel", "is_up": True, "up": True},
    {"name": "wintun", "description": "Wintun Userspace Tunnel", "is_up": True, "up": True},
]

TUN_NAME = re.compile(r"(tun|vpn|virtual_?adapter|adapters|interfaces|wintun)", re.IGNORECASE)


def simulate_adapters(monkeypatch, adapters):
    """Expose *adapters* through any TUN/VPN detection hook the package defines."""
    def hook(*args, **kwargs):
        return [{"name": a["name"], "description": a["description"],
                 "interface_type": "proprietary_virtual"} for a in adapters]

    return patch_functions(
        monkeypatch,
        lambda n: bool(TUN_NAME.search(n)) and (n.startswith("detect") or n.startswith("list")
                                               or n.startswith("find") or n.startswith("active")
                                               or n.startswith("get") or "tun" in n.lower()
                                               or "vpn" in n.lower()),
        hook,
    )


def tun_warning_present(text):
    low = squash(text).lower()
    has_tun = "tun" in low or "vpn" in low
    mentions_layer = "interface" in low or "nic" in low or "adapter" in low
    mentions_direct = "direct" in low
    mentions_config = "config" in low
    return has_tun and mentions_layer and mentions_direct and mentions_config


def test_active_tun_adapter_warns_in_summary_and_client_routing(isolated_home, monkeypatch):
    simulate_adapters(monkeypatch, ACTIVE_ADAPTERS)
    report = diagnose("https://example.com", True, 1.0, env={})
    text = render_text(report, color=False, width=WIDE)
    summary = summary_section(text)
    routing = routing_section(text)
    assert _all_direct(report), "precondition: no proxy configured, clients route direct"
    assert tun_warning_present(summary), "Summary lacks the TUN/VPN warning:\n" + summary
    assert tun_warning_present(routing), "Client Routing lacks the TUN/VPN warning:\n" + routing


def _all_direct(report):
    routing = report.get("client_routing") or {}
    decisions = routing.get("decisions") or []
    return bool(decisions) and all(d["decision"] == "direct" for d in decisions)


def test_active_tun_adapter_is_reported_in_json(isolated_home, monkeypatch):
    simulate_adapters(monkeypatch, ACTIVE_ADAPTERS)
    report = diagnose("https://example.com", True, 1.0, env={})
    summary_blob = squash(" ".join(report.get("summary") or [])).lower()
    assert "tun" in summary_blob or "vpn" in summary_blob, report.get("summary")
    routing = report.get("client_routing") or {}
    routing_blob = squash(json.dumps(routing, default=str)).lower()
    assert "tun" in routing_blob or "vpn" in routing_blob, "client_routing JSON lacks the TUN/VPN note"


def test_no_active_tun_adapter_has_no_tun_warning(isolated_home, monkeypatch):
    simulate_adapters(monkeypatch, [])
    report = diagnose("https://example.com", True, 1.0, env={})
    text = render_text(report, color=False, width=WIDE)
    for part in (summary_section(text), routing_section(text)):
        assert not tun_warning_present(part), "unexpected TUN/VPN warning:\n" + part
        low = part.lower()
        assert "tun/vpn" not in low
        assert "wintun" not in low
    blob = build_json(report).lower()
    assert "tun/vpn" not in blob
    assert "wintun" not in blob


# --------------------------------------------------------------------------
# 5. Re-review regressions: env-style proxy secrets and TUN classification
# --------------------------------------------------------------------------

def _run_cli_with_proxy(monkeypatch, value):
    monkeypatch.setenv("HTTPS_PROXY", value)
    monkeypatch.delenv("https_proxy", raising=False)
    text_code, text, text_err = run_cli(["https://example.com", "--offline", "--no-color"])
    json_code, out, json_err = run_cli(["https://example.com", "--offline", "--json"])
    assert text_code == 0, text_err
    assert json_code == 0, json_err
    json.loads(out)  # JSON output must stay valid
    return text + text_err, out + json_err


def test_https_proxy_powershell_env_reference_does_not_leak(isolated_home, monkeypatch):
    text, out = _run_cli_with_proxy(monkeypatch, "$env:s3cr3t")
    assert "s3cr3t" not in text, "plaintext secret leaked in text output"
    assert "s3cr3t" not in out, "plaintext secret leaked in --json output"


def test_https_proxy_bare_env_reference_does_not_leak(isolated_home, monkeypatch):
    text, out = _run_cli_with_proxy(monkeypatch, "env:s3cr3t")
    assert "s3cr3t" not in text, "plaintext secret leaked in text output"
    assert "s3cr3t" not in out, "plaintext secret leaked in --json output"


@pytest.mark.parametrize("raw,secret", [
    (r"cert:\s3cr3t", "s3cr3t"),
    (r"variable:\secretpw", "secretpw"),
])
def test_redact_text_masks_drive_like_secret_paths(raw, secret):
    from whytls.redact import redact_text

    redacted = redact_text(raw)
    assert secret not in redacted, "%r leaked from %r" % (secret, raw)
    assert "***" in redacted


def test_redact_text_masks_both_drive_like_secret_paths_together():
    from whytls.redact import redact_text

    blob = r"cert:\s3cr3t and variable:\secretpw"
    redacted = redact_text(blob)
    assert "s3cr3t" not in redacted
    assert "secretpw" not in redacted


def test_classify_tun_adapters_ignores_regular_ethernet_with_meta_in_description():
    from whytls.windows.tun import classify_tun_adapters

    adapters = [{
        "name": "Ethernet",
        "description": "Something Meta data",
        "if_type": 6,  # IF_TYPE_ETHERNET_CSMACD
        "oper_status": 1,
    }]
    assert classify_tun_adapters(adapters) == []


def test_classify_tun_adapters_detects_clash_meta_tun_named_meta():
    from whytls.windows.tun import classify_tun_adapters

    adapters = [{
        "name": "Meta",
        "description": "Meta Tunnel",
        "if_type": 53,  # proprietary virtual
        "oper_status": 1,
    }]
    found = classify_tun_adapters(adapters)
    assert len(found) == 1, found
    assert found[0]["name"] == "Meta"
