"""Windows subpackage split: imports, compatibility facade, read-only scan."""

from __future__ import annotations

import ast
import importlib
import sys
from pathlib import Path

import pytest

from whytls import ca_stores, cli, proxy_scan, windows_compat


SRC = Path(__file__).resolve().parents[1] / "src" / "whytls"
WINDOWS_DIR = SRC / "windows"

# Public symbols imported by cli.py, proxy_scan.py, ca_stores.py and the
# existing Windows compatibility tests.
FACADE_SYMBOLS = (
    "configure_utf8_streams",
    "detect_wsl_proxy_conflicts",
    "diagnose_git_ssl_backend",
    "export_windows_certificates",
    "is_host_bypassed",
    "parse_proxy_server",
    "read_wininet_settings",
    "INTERNET_SETTINGS_KEY",
    "parse_proxy_endpoint",
    "parse_proxy_override",
    "parse_git_config_text",
    "read_git_config",
    "inspect_windows_path",
    "export_windows_ca_bundle",
    "detect_wsl",
    "detect_terminal_encoding",
    "sanitize_for_encoding",
    "safe_write",
    "redact_value",
    "redact_structure",
    "safe_error",
    "der_to_pem",
    "proxy_host",
    "is_loopback_host",
    "parse_resolv_conf",
    "ProxyEndpoint",
    "ProxyServerConfig",
    "WinInetSettings",
    "shutil",
    "_read_text_file",
    "_default_git_runner",
)

WRITE_MODE_CHARS = set("wax+")
_URL_TRIM = '`\'".,;:)>'
WINREG_WRITE_APIS = {
    "SetValue",
    "SetValueEx",
    "CreateKey",
    "CreateKeyEx",
    "DeleteKey",
    "DeleteKeyEx",
    "DeleteValue",
}
DESTRUCTIVE_CALLS = {
    "os.remove",
    "os.unlink",
    "os.rename",
    "os.replace",
    "os.rmdir",
    "os.removedirs",
    "os.mkdir",
    "os.makedirs",
    "os.chmod",
    "shutil.rmtree",
    "shutil.move",
    "shutil.copy",
    "shutil.copy2",
    "shutil.copyfile",
}
WRITE_METHODS = {"write_text", "write_bytes", "writelines", "touch", "unlink", "mkdir"}
TELEMETRY_MARKERS = ("telemetry", "analytics", "sentry.io", "upload")


def windows_python_files():
    files = []
    if WINDOWS_DIR.is_dir():
        files.extend(sorted(WINDOWS_DIR.rglob("*.py")))
    facade = SRC / "windows_compat.py"
    if facade.is_file():
        files.append(facade)
    return files


def dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return (base + "." + node.attr) if base else node.attr
    return ""


def call_name(node):
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    return ""


def open_mode(node):
    if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
        return str(node.args[1].value)
    for kw in node.keywords:
        if kw.arg == "mode" and isinstance(kw.value, ast.Constant):
            return str(kw.value.value)
    return "r"


def test_windows_subpackage_exists_and_imports_without_winreg():
    assert WINDOWS_DIR.is_dir(), "src/whytls/windows/ subpackage is missing"
    modules = sorted(
        path.stem for path in WINDOWS_DIR.glob("*.py") if path.name != "__init__.py"
    )
    assert modules, "src/whytls/windows/ contains no modules"

    before = set(sys.modules)
    package = importlib.import_module("whytls.windows")
    assert package is not None
    for name in modules:
        importlib.import_module("whytls.windows." + name)
    imported = set(sys.modules) - before
    assert "winreg" not in imported, "importing whytls.windows pulled in winreg"
    assert "winreg" not in sys.modules or sys.platform == "win32"


def test_windows_compat_facade_reexports_public_symbols():
    missing = [name for name in FACADE_SYMBOLS if not hasattr(windows_compat, name)]
    assert not missing, "windows_compat facade is missing: %r" % missing

    # Callers keep importing the facade.
    assert cli.configure_utf8_streams is windows_compat.configure_utf8_streams
    assert cli.detect_wsl_proxy_conflicts is windows_compat.detect_wsl_proxy_conflicts
    assert proxy_scan.parse_proxy_server is not None
    assert ca_stores.export_windows_certificates is windows_compat.export_windows_certificates


def test_windows_modules_have_no_write_or_telemetry_calls():
    files = windows_python_files()
    assert any(path.parent == WINDOWS_DIR for path in files), (
        "no Python files found under src/whytls/windows/"
    )
    offenders = []
    for path in files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        rel = path.relative_to(SRC)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = call_name(node)
            full = dotted(node.func)
            if name == "open":
                mode = open_mode(node)
                if any(ch in mode for ch in WRITE_MODE_CHARS):
                    offenders.append("%s:%d open(mode=%r)" % (rel, node.lineno, mode))
            if name in WRITE_METHODS:
                offenders.append("%s:%d %s" % (rel, node.lineno, full or name))
            if name in WINREG_WRITE_APIS:
                offenders.append("%s:%d registry write %s" % (rel, node.lineno, name))
            if full in DESTRUCTIVE_CALLS:
                offenders.append("%s:%d destructive call %s" % (rel, node.lineno, full))
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            lowered = line.lower()
            if any(marker in lowered for marker in TELEMETRY_MARKERS):
                if "never sends telemetry" in lowered or "sends no telemetry" in lowered:
                    continue
                if "zero telemetry" in lowered:
                    continue
                offenders.append("%s:%d telemetry marker: %s" % (rel, lineno, line.strip()))
            for scheme in ("http://", "https://"):
                start = 0
                while True:
                    idx = lowered.find(scheme, start)
                    if idx == -1:
                        break
                    rest = line[idx + len(scheme):]
                    token = rest.split()[0] if rest.split() else ""
                    token = token.strip(_URL_TRIM)
                    host = token.rsplit("@", 1)[-1]
                    hostname = host.split(":", 1)[0].strip(_URL_TRIM)
                    # Bare scheme prefixes and documentation placeholders are not endpoints.
                    placeholders = ("", "host", "u:p", "user:pass", "[::1]")
                    if (
                        hostname
                        and hostname not in placeholders
                        and "example" not in hostname.lower()
                        and "." in hostname
                        and "pass" not in token.lower()
                    ):
                        offenders.append("%s:%d hardcoded URL host %r" % (rel, lineno, hostname))
                    start = idx + len(scheme)
    assert not offenders, offenders


def test_windows_registry_open_is_read_only():
    files = windows_python_files()
    assert files
    offenders = []
    for path in files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and call_name(node) in ("OpenKey", "OpenKeyEx"):
                names = [dotted(arg) for arg in node.args]
                if any(name.endswith(("KEY_WRITE", "KEY_ALL_ACCESS", "KEY_SET_VALUE")) for name in names):
                    offenders.append("%s:%d registry opened for write" % (path.name, node.lineno))
    assert not offenders, offenders
