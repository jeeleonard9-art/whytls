"""Read-only discovery of proxy settings across env, OS, Git, npm and pip.

Nothing in this module writes to disk, the registry or the environment.
"""

from __future__ import annotations

import configparser
import ipaddress
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
from typing import Callable, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

from .models import Finding, ProxyEntry
from .redact import register_secret
from .windows_compat import is_host_bypassed, parse_proxy_server, read_wininet_settings

ENV_PROXY_VARS = [
    "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy",
    "ALL_PROXY", "all_proxy", "FTP_PROXY", "ftp_proxy",
]
ENV_NO_PROXY_VARS = ["NO_PROXY", "no_proxy"]

Runner = Callable[[List[str]], Optional[str]]


def run_command(cmd: List[str], timeout: float = 5.0, cwd: Optional[str] = None) -> Optional[str]:
    """Run a read-only helper command; return stdout or None on any failure."""
    try:
        proc = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=timeout, cwd=cwd, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8", errors="replace")


def _register_url_secrets(value: str) -> None:
    """Register userinfo credentials from a proxy URL for verbatim redaction.

    Uses the same tolerant parser as :mod:`whytls.redact`, so passwords that
    contain unencoded '/', '?', '#' or '@' are registered as well.
    """
    if not value or (":" not in value and "@" not in value):
        return
    from urllib.parse import unquote

    from .redact import extract_userinfo

    userinfo = extract_userinfo(value)
    if userinfo is None:
        # Fall back to urlsplit for unusual but RFC-compliant forms.
        try:
            parts = urlsplit(value if "://" in value else "http://" + value)
            if parts.username is not None and "@" in value:
                userinfo = parts.username + ((":" + parts.password) if parts.password is not None else "")
        except ValueError:
            return
    if not userinfo:
        return
    if ":" in userinfo:
        user, pwd = userinfo.split(":", 1)
    else:
        user, pwd = userinfo, ""
    for item in (user, pwd):
        if item:
            register_secret(item)
            try:
                register_secret(unquote(item))
            except Exception:  # pragma: no cover - defensive
                pass


# --------------------------------------------------------------------------
# Environment
# --------------------------------------------------------------------------

def scan_env(env: Dict[str, str]) -> List[ProxyEntry]:
    entries: List[ProxyEntry] = []
    for name in ENV_PROXY_VARS:
        if name in env:
            _register_url_secrets(env[name])
            entries.append(ProxyEntry("env", name, env[name], "environment", "proxy"))
    for name in ENV_NO_PROXY_VARS:
        if name in env:
            entries.append(ProxyEntry("env", name, env[name], "environment", "no_proxy"))
    return entries


def env_get_lower_preferred(env: Dict[str, str], base: str) -> Tuple[Optional[str], Optional[str]]:
    """curl/Python rule: lowercase variable wins over uppercase when non-empty.

    Returns (value, variable_name). An empty lowercase value disables the
    uppercase one for Python; curl falls back to uppercase when lowercase is
    empty. We follow the curl rule here for generic lookups.
    """
    lower, upper = base.lower(), base.upper()
    if env.get(lower):
        return env[lower], lower
    if env.get(upper):
        return env[upper], upper
    if lower in env:
        return env[lower], lower
    if upper in env:
        return env[upper], upper
    return None, None


# --------------------------------------------------------------------------
# Operating system proxy
# --------------------------------------------------------------------------

def parse_windows_proxy_server(value: str) -> Dict[str, str]:
    """Parse WinINET ProxyServer: ``host:port`` or ``http=h:p;https=h:p;socks=h:p``.

    Delegates to the hardened parser in :mod:`whytls.windows_compat` (handles
    IPv6 literals, optional schemes, whitespace and empty segments). Values are
    returned as written; redaction happens on output.
    """
    raw = (value or "").strip()
    parsed = parse_proxy_server(raw)
    if parsed.mode == "empty":
        return {}
    if parsed.mode == "single":
        single = raw.strip(";").strip()
        return {scheme: single for scheme in ("http", "https", "ftp")}
    result: Dict[str, str] = {}
    for segment in raw.split(";"):
        segment = segment.strip()
        if "=" not in segment:
            continue
        key, val = segment.split("=", 1)
        key = key.strip().lower()
        if key and val.strip() and key in parsed.endpoints:
            result[key] = val.strip()
    # Bare segments inside a per-protocol list are treated as the default proxy.
    for scheme in ("http", "https", "ftp"):
        if scheme in parsed.endpoints and scheme not in result:
            result[scheme] = parsed.endpoints[scheme].raw
    return result


def scan_windows_registry(reader: Optional[Callable[[], Dict[str, object]]] = None) -> Tuple[List[ProxyEntry], List[str]]:
    """Read WinINET proxy settings from HKCU (read-only).

    Uses :func:`whytls.windows_compat.read_wininet_settings` for the hardened,
    injectable registry access and parsing.
    """
    notes: List[str] = []
    if reader is None and sys.platform != "win32":
        return [], ["Windows registry proxy: skipped (not Windows)"]

    captured: Dict[str, object] = {}
    wrapped: Optional[Callable[[], Dict[str, object]]] = None
    if reader is not None:
        original_reader = reader

        def wrapped() -> Dict[str, object]:
            data = original_reader()
            captured["data"] = data
            return data

    settings = read_wininet_settings(reader=wrapped, platform=sys.platform)
    if not settings.available:
        note = settings.notes[0] if settings.notes else "Windows registry proxy: unreadable"
        if "unreadable" not in note:
            note = "Windows registry proxy: unreadable"
        return [], [note]

    data = captured.get("data")
    origin = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    entries: List[ProxyEntry] = []
    if isinstance(data, dict):
        # Keep raw (unredacted) values in entries; every output path redacts them.
        enabled = bool(data.get("ProxyEnable", 0))
        server = str(data.get("ProxyServer", "") or "")
        if server:
            for scheme, val in parse_windows_proxy_server(server).items():
                _register_url_secrets(val)
                entries.append(ProxyEntry(
                    "os", "ProxyServer[%s]" % scheme, val, origin,
                    "proxy" if enabled else "proxy-disabled",
                ))
        override = str(data.get("ProxyOverride", "") or "")
        if override:
            entries.append(ProxyEntry("os", "ProxyOverride", override, origin, "no_proxy"))
        pac = str(data.get("AutoConfigURL", "") or "")
        if pac:
            _register_url_secrets(pac)
            entries.append(ProxyEntry("os", "AutoConfigURL", pac, origin, "pac"))
        if data.get("AutoDetect"):
            entries.append(ProxyEntry("os", "AutoDetect", "1", origin, "pac"))
        entries.append(ProxyEntry("os", "ProxyEnable", "1" if enabled else "0", origin, "flag"))
        return entries, notes

    # Real registry read (Windows): values come from the hardened reader.
    entries = settings.to_proxy_entries()
    if settings.auto_detect:
        entries.insert(max(len(entries) - 1, 0), ProxyEntry("os", "AutoDetect", "1", settings.origin, "pac"))
    for e in entries:
        if e.kind in ("proxy", "proxy-disabled", "pac"):
            _register_url_secrets(e.value)
    return entries, notes


def windows_override_bypass(host: str, entries: Iterable[ProxyEntry]) -> Tuple[bool, Optional[str]]:
    """Return ``(bypassed, rule)`` if *host* bypasses the WinINET system proxy.

    Evaluates the ``ProxyOverride`` entry (``<local>``, wildcards, CIDR) with
    :func:`whytls.windows_compat.is_host_bypassed`. Returns ``(False, None)``
    when no enabled system proxy / override is present.
    """
    entries = list(entries)
    enabled = any(e.source == "os" and e.name == "ProxyEnable" and e.value == "1" for e in entries)
    has_proxy = any(e.source == "os" and e.kind == "proxy" for e in entries)
    if not (enabled and has_proxy):
        return False, None
    for e in entries:
        if e.source == "os" and e.name == "ProxyOverride" and e.value:
            return is_host_bypassed(host, e.value)
    return False, None


def parse_scutil_proxy(text: str) -> Dict[str, str]:
    """Parse ``scutil --proxy`` output into a flat dict (arrays joined by comma)."""
    result: Dict[str, str] = {}
    array_key: Optional[str] = None
    array_vals: List[str] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if array_key is not None:
            if line.startswith("}"):
                result[array_key] = ",".join(array_vals)
                array_key = None
                array_vals = []
                continue
            if ":" in line:
                array_vals.append(line.split(":", 1)[1].strip())
            continue
        if ":" not in line:
            continue
        key, val = [p.strip() for p in line.split(":", 1)]
        if val.startswith("<array>"):
            array_key = key
            array_vals = []
        elif val.startswith("<"):
            continue
        else:
            result[key] = val
    return result


def scan_macos_proxy(runner: Runner = run_command, system: Optional[str] = None) -> Tuple[List[ProxyEntry], List[str]]:
    system = system or platform.system()
    if system != "Darwin":
        return [], ["macOS scutil proxy: skipped (not macOS)"]
    if runner is run_command and not shutil.which("scutil"):
        return [], ["macOS scutil proxy: scutil not found"]
    out = runner(["scutil", "--proxy"])
    if out is None:
        return [], ["macOS scutil proxy: unavailable"]
    data = parse_scutil_proxy(out)
    entries: List[ProxyEntry] = []
    for prefix, scheme in (("HTTP", "http"), ("HTTPS", "https"), ("SOCKS", "socks")):
        host = data.get(prefix + "Proxy")
        if host and data.get(prefix + "Enable", "0") == "1":
            port = data.get(prefix + "Port")
            val = "%s:%s" % (host, port) if port else host
            entries.append(ProxyEntry("os", "%sProxy" % prefix, val, "scutil --proxy", "proxy"))
    if data.get("ExceptionsList"):
        entries.append(ProxyEntry("os", "ExceptionsList", data["ExceptionsList"], "scutil --proxy", "no_proxy"))
    if data.get("ProxyAutoConfigEnable") == "1" and data.get("ProxyAutoConfigURLString"):
        entries.append(ProxyEntry("os", "ProxyAutoConfigURLString", data["ProxyAutoConfigURLString"], "scutil --proxy", "pac"))
    if data.get("ProxyAutoDiscoveryEnable") == "1":
        entries.append(ProxyEntry("os", "ProxyAutoDiscoveryEnable", "1", "scutil --proxy", "pac"))
    return entries, []


def scan_linux_proxy(env: Dict[str, str], runner: Runner = run_command, system: Optional[str] = None) -> Tuple[List[ProxyEntry], List[str]]:
    system = system or platform.system()
    if system != "Linux":
        return [], ["Linux desktop proxy: skipped (not Linux)"]
    entries: List[ProxyEntry] = []
    notes: List[str] = []
    if runner is not run_command or shutil.which("gsettings"):
        mode = runner(["gsettings", "get", "org.gnome.system.proxy", "mode"])
        if mode is not None:
            mode_val = mode.strip().strip("'\"")
            entries.append(ProxyEntry("os", "gnome mode", mode_val, "gsettings", "flag"))
            if mode_val == "manual":
                for scheme in ("http", "https"):
                    host = runner(["gsettings", "get", "org.gnome.system.proxy.%s" % scheme, "host"])
                    port = runner(["gsettings", "get", "org.gnome.system.proxy.%s" % scheme, "port"])
                    host_val = (host or "").strip().strip("'\"")
                    port_val = (port or "").strip()
                    if host_val:
                        val = "%s:%s" % (host_val, port_val) if port_val and port_val != "0" else host_val
                        entries.append(ProxyEntry("os", "gnome %s" % scheme, val, "gsettings", "proxy"))
                ignore = runner(["gsettings", "get", "org.gnome.system.proxy", "ignore-hosts"])
                if ignore:
                    cleaned = ",".join(re.findall(r"'([^']*)'", ignore))
                    if cleaned:
                        entries.append(ProxyEntry("os", "gnome ignore-hosts", cleaned, "gsettings", "no_proxy"))
            elif mode_val == "auto":
                pac = runner(["gsettings", "get", "org.gnome.system.proxy", "autoconfig-url"])
                entries.append(ProxyEntry("os", "gnome autoconfig-url", (pac or "").strip().strip("'\""), "gsettings", "pac"))
        else:
            notes.append("Linux desktop proxy: gsettings unavailable; using environment only")
    else:
        notes.append("Linux desktop proxy: gsettings not installed; using environment only")
    return entries, notes


def scan_os_proxy(env: Dict[str, str], system: Optional[str] = None,
                  registry_reader: Optional[Callable[[], Dict[str, object]]] = None,
                  runner: Runner = run_command) -> Tuple[List[ProxyEntry], List[str]]:
    system = system or platform.system()
    if system == "Windows":
        return scan_windows_registry(registry_reader)
    if system == "Darwin":
        return scan_macos_proxy(runner, system)
    return scan_linux_proxy(env, runner, system)


# --------------------------------------------------------------------------
# Git
# --------------------------------------------------------------------------

def parse_git_config_z(text: str) -> List[Tuple[str, str, str]]:
    """Parse ``git config --list --show-origin -z`` output.

    Returns list of (origin, key, value). Supports modern Git
    (``origin NUL key [LF value] NUL``), legacy LF-separated
    (``origin LF key [LF value] NUL``), and TAB-separated records.
    """
    records: List[Tuple[str, str, str]] = []
    parts = (text or "").split("\0")
    if parts and parts[-1] == "":
        parts.pop()
    origin_prefixes = ("file:", "command line:", "standard input", "blob:", "submodule:")
    i = 0
    while i < len(parts):
        rec = parts[i]
        if not rec:
            i += 1
            continue
        if (
            "\n" not in rec
            and "\t" not in rec
            and rec.startswith(origin_prefixes)
            and i + 1 < len(parts)
        ):
            origin = rec
            rest = parts[i + 1]
            i += 2
            if "\n" in rest:
                key, value = rest.split("\n", 1)
            else:
                key, value = rest, "true"
            records.append((origin, key, value))
            continue
        if "\t" in rec and ("\n" not in rec or rec.index("\t") < rec.index("\n")):
            origin, rest = rec.split("\t", 1)
        elif "\n" in rec:
            origin, rest = rec.split("\n", 1)
        else:
            origin, rest = "", rec
        if "\n" in rest:
            key, value = rest.split("\n", 1)
        else:
            key, value = rest, "true"  # boolean key without '='
        records.append((origin, key, value))
        i += 1
    return records


def scan_git(runner: Runner = run_command, cwd: Optional[str] = None) -> Tuple[List[ProxyEntry], Dict[str, str], List[str]]:
    """Return (proxy entries, git http/ssl settings, notes)."""
    notes: List[str] = []
    if runner is run_command and not shutil.which("git"):
        return [], {}, ["Git: git executable not found"]
    if runner is run_command:
        out = run_command(["git", "config", "--list", "--show-origin", "-z"], cwd=cwd)
    else:
        out = runner(["git", "config", "--list", "--show-origin", "-z"])
    if out is None:
        return [], {}, ["Git: configuration unavailable (not a repository or git failed)"]
    entries: List[ProxyEntry] = []
    settings: Dict[str, str] = {}
    for origin, key, value in parse_git_config_z(out):
        k = key.lower()
        m = re.match(r"^http\.(?:(.+)\.)?proxy$", k)
        if m and k.startswith("http.") and k.endswith("proxy"):
            scope = ""
            if k != "http.proxy":
                # preserve subsection case from original key
                scope = key[len("http."):-len(".proxy")]
            _register_url_secrets(value)
            entries.append(ProxyEntry("git", key, value, origin, "proxy", scope))
            continue
        if k in ("http.sslbackend", "http.sslcainfo", "http.sslcapath", "http.sslverify",
                 "http.sslcert", "http.schannelusesslcainfo", "https.proxy"):
            if k == "https.proxy":
                _register_url_secrets(value)
                entries.append(ProxyEntry("git", key, value, origin, "proxy"))
            else:
                settings[k] = value
                entries.append(ProxyEntry("git", key, value, origin, "tls"))
    return entries, settings, notes


# --------------------------------------------------------------------------
# npm
# --------------------------------------------------------------------------

def parse_npmrc(text: str) -> Dict[str, str]:
    """Parse an npmrc file (``key=value``, ``;``/``#`` comments)."""
    result: Dict[str, str] = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line[0] in ";#":
            continue
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1]
        else:
            # strip inline comments preceded by whitespace
            val = re.split(r"\s+[;#]", val, maxsplit=1)[0].strip()
        result[key] = val
    return result


def npmrc_locations(env: Dict[str, str], home: str, cwd: str, system: Optional[str] = None) -> List[Tuple[str, str]]:
    """Return (label, path) pairs from lowest to highest precedence."""
    system = system or platform.system()
    locs: List[Tuple[str, str]] = []
    if env.get("NPM_CONFIG_GLOBALCONFIG"):
        locs.append(("global npmrc", env["NPM_CONFIG_GLOBALCONFIG"]))
    else:
        if system == "Windows":
            appdata = env.get("APPDATA")
            if appdata:
                locs.append(("global npmrc", os.path.join(appdata, "npm", "etc", "npmrc")))
        locs.append(("global npmrc", "/etc/npmrc"))
        locs.append(("global npmrc", "/usr/local/etc/npmrc"))
    user = env.get("NPM_CONFIG_USERCONFIG") or os.path.join(home, ".npmrc")
    locs.append(("user .npmrc", user))
    # project .npmrc files: walk from cwd up to root (closest wins)
    project: List[str] = []
    cur = os.path.abspath(cwd)
    while True:
        project.append(os.path.join(cur, ".npmrc"))
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    for p in reversed(project):
        locs.append(("project .npmrc", p))
    seen = set()
    uniq = []
    for label, p in locs:
        ap = os.path.normcase(os.path.abspath(os.path.expanduser(p)))
        if ap not in seen:
            seen.add(ap)
            uniq.append((label, p))
    return uniq


def _read_text(path: str) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
            return fh.read()
    except (OSError, ValueError):
        return None


NPM_KEYS = {
    "proxy": "proxy", "https-proxy": "proxy", "noproxy": "no_proxy",
    "cafile": "tls", "strict-ssl": "tls",
}


def scan_npm(env: Dict[str, str], home: str, cwd: str, system: Optional[str] = None) -> Tuple[List[ProxyEntry], Dict[str, str], List[str]]:
    entries: List[ProxyEntry] = []
    effective: Dict[str, str] = {}
    notes: List[str] = []
    for label, path in npmrc_locations(env, home, cwd, system):
        text = _read_text(path)
        if text is None:
            continue
        cfg = parse_npmrc(text)
        for key, kind in NPM_KEYS.items():
            if key in cfg:
                _register_url_secrets(cfg[key])
                entries.append(ProxyEntry("npm", key, cfg[key], "%s (%s)" % (path, label), kind))
                effective[key] = cfg[key]
    for env_key, value in env.items():
        if not env_key.lower().startswith("npm_config_"):
            continue
        key = env_key[len("npm_config_"):].lower().replace("_", "-")
        if key in NPM_KEYS:
            _register_url_secrets(value)
            entries.append(ProxyEntry("npm", env_key, value, "environment", NPM_KEYS[key]))
            if value != "":
                effective[key] = value
    return entries, effective, notes


# --------------------------------------------------------------------------
# pip
# --------------------------------------------------------------------------

def pip_config_locations(env: Dict[str, str], home: str, cwd: str, system: Optional[str] = None) -> List[str]:
    system = system or platform.system()
    if env.get("PIP_CONFIG_FILE") == os.devnull:
        return []
    locs: List[str] = []
    if system == "Windows":
        programdata = env.get("PROGRAMDATA", r"C:\ProgramData")
        appdata = env.get("APPDATA", os.path.join(home, "AppData", "Roaming"))
        locs += [os.path.join(programdata, "pip", "pip.ini"),
                 os.path.join(home, "pip", "pip.ini"),
                 os.path.join(appdata, "pip", "pip.ini")]
    else:
        locs += ["/etc/pip.conf", os.path.join(home, ".pip", "pip.conf")]
        xdg = env.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")
        locs.append(os.path.join(xdg, "pip", "pip.conf"))
        if system == "Darwin":
            locs.append(os.path.join(home, "Library", "Application Support", "pip", "pip.conf"))
    locs.append(os.path.join(cwd, "pip.conf"))
    if env.get("PIP_CONFIG_FILE"):
        locs.append(env["PIP_CONFIG_FILE"])
    seen, uniq = set(), []
    for p in locs:
        ap = os.path.normcase(os.path.abspath(p))
        if ap not in seen:
            seen.add(ap)
            uniq.append(p)
    return uniq


def parse_pip_conf(text: str) -> Dict[str, str]:
    parser = configparser.RawConfigParser()
    try:
        parser.read_string(text or "")
    except configparser.Error:
        return {}
    result: Dict[str, str] = {}
    for section in parser.sections():
        if section.lower() in ("global", "install", "download", "wheel"):
            for key, val in parser.items(section):
                result[key.lower()] = (val or "").strip()
    return result


def scan_pip(env: Dict[str, str], home: str, cwd: str, system: Optional[str] = None) -> Tuple[List[ProxyEntry], Dict[str, str], List[str]]:
    entries: List[ProxyEntry] = []
    effective: Dict[str, str] = {}
    for path in pip_config_locations(env, home, cwd, system):
        text = _read_text(path)
        if text is None:
            continue
        cfg = parse_pip_conf(text)
        for key in ("proxy", "cert", "trusted-host", "client-cert"):
            if key in cfg:
                _register_url_secrets(cfg[key])
                kind = "proxy" if key == "proxy" else "tls"
                entries.append(ProxyEntry("pip", key, cfg[key], path, kind))
                effective[key] = cfg[key]
    for env_key, key in (("PIP_PROXY", "proxy"), ("PIP_CERT", "cert"), ("PIP_TRUSTED_HOST", "trusted-host")):
        if env_key in env:
            _register_url_secrets(env[env_key])
            entries.append(ProxyEntry("pip", env_key, env[env_key], "environment", "proxy" if key == "proxy" else "tls"))
            effective[key] = env[env_key]
    return entries, effective, []


# --------------------------------------------------------------------------
# Conflict detection
# --------------------------------------------------------------------------

def normalize_proxy(value: str) -> Optional[Tuple[str, str, Optional[int]]]:
    """Return (scheme, host, port) for comparison, or None if empty."""
    value = (value or "").strip()
    if not value:
        return None
    if "://" not in value:
        value = "http://" + value
    try:
        parts = urlsplit(value)
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return ("invalid", value.lower(), None)
    scheme = (parts.scheme or "http").lower()
    if port is None:
        port = {"http": 80, "https": 443, "socks": 1080, "socks5": 1080, "socks5h": 1080, "socks4": 1080}.get(scheme)
    return scheme, host, port


def is_loopback_host(host: str) -> bool:
    host = (host or "").strip("[]").lower()
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def is_wsl(env: Dict[str, str], proc_version: Optional[str] = None) -> bool:
    if env.get("WSL_DISTRO_NAME") or env.get("WSL_INTEROP"):
        return True
    if proc_version is None:
        proc_version = _read_text("/proc/version") or ""
    return "microsoft" in proc_version.lower() or "wsl" in proc_version.lower()


def detect_conflicts(entries: List[ProxyEntry], env: Dict[str, str],
                     system: Optional[str] = None, wsl: Optional[bool] = None) -> List[Finding]:
    findings: List[Finding] = []
    system = system or platform.system()

    # 1. upper/lower case environment conflicts
    for base in ("http_proxy", "https_proxy", "all_proxy", "ftp_proxy", "no_proxy"):
        lo, up = env.get(base), env.get(base.upper())
        if lo is not None and up is not None and lo != up:
            findings.append(Finding(
                "warning", "env-case-conflict",
                "%s and %s are both set but differ; curl, Python and Git prefer the lowercase "
                "variable, while other tools may pick the uppercase one." % (base, base.upper()),
                ["env:%s" % base, "env:%s" % base.upper()],
            ))

    # 2. effective proxy per source (https traffic)
    per_source: Dict[str, Tuple[str, str]] = {}
    env_https = None
    for base in ("https_proxy", "all_proxy"):
        val, name = env_get_lower_preferred(env, base)
        if val:
            env_https = (val, name)
            break
    if env_https:
        per_source["env"] = env_https
    for e in entries:
        if e.kind != "proxy" or not e.value:
            continue
        if e.source == "os":
            if "https" in e.name.lower() or e.name in ("ProxyServer[https]",):
                per_source.setdefault("os", (e.value, e.name))
            elif "http" in e.name.lower():
                per_source.setdefault("os", (e.value, e.name))
        elif e.source == "git" and e.name.lower() == "http.proxy":
            per_source["git"] = (e.value, e.name)  # last one wins (git precedence)
        elif e.source == "npm" and e.name.lower().replace("_", "-") in ("proxy", "https-proxy", "npm-config-proxy", "npm-config-https-proxy"):
            per_source["npm"] = (e.value, e.name)
        elif e.source == "pip" and e.name.lower() in ("proxy", "pip_proxy"):
            per_source["pip"] = (e.value, e.name)
    # npm/pip fall back to env; only count explicit settings

    norm = {src: normalize_proxy(v) for src, (v, _) in per_source.items()}
    endpoints = {src: (n[1], n[2]) for src, n in norm.items() if n}
    if len(set(endpoints.values())) > 1:
        desc = "; ".join("%s=%s (%s)" % (src, per_source[src][0], per_source[src][1]) for src in sorted(per_source))
        findings.append(Finding(
            "warning", "proxy-mismatch",
            "Different HTTPS proxies are configured across sources: %s" % desc,
            sorted(per_source),
        ))
    schemes = {src: n[0] for src, n in norm.items() if n}
    if len(set(schemes.values())) > 1:
        findings.append(Finding(
            "warning", "proxy-scheme-mismatch",
            "Proxy URL schemes differ across sources (%s); an https:// proxy requires TLS to the proxy "
            "itself and is not supported by every client." % ", ".join("%s:%s" % kv for kv in sorted(schemes.items())),
            sorted(schemes),
        ))
    for src, n in norm.items():
        if n and n[0] == "https":
            findings.append(Finding(
                "info", "https-proxy-scheme",
                "%s proxy %s uses an https:// scheme (TLS-to-proxy); clients without HTTPS-proxy support "
                "(older Node agents, some pip builds) may fail." % (src, per_source[src][1]),
                [src],
            ))

    # sources configured vs not: browser/OS proxy set but CLI env not
    if "os" in per_source and "env" not in per_source and not any(
            e.source in ("git", "npm", "pip") and e.kind == "proxy" for e in entries):
        findings.append(Finding(
            "warning", "os-proxy-only",
            "A system proxy is configured (%s) but no *_PROXY environment variable is set; browsers use the "
            "system proxy while curl, Git, pip and Node usually ignore it and connect directly." % per_source["os"][1],
            ["os"],
        ))

    # 3. loopback / WSL pitfalls
    if wsl is None:
        wsl = is_wsl(env) if system == "Linux" else False
    wsl_loop_seen = set()
    # Non-WSL loopback proxies are deduplicated by normalized (host, port)
    # so WinINET http/https/ftp pointing at the same 127.0.0.1:7897 emit 1 finding.
    loop_groups: Dict[Tuple[str, Optional[int]], List[ProxyEntry]] = {}
    for e in entries:
        if e.kind not in ("proxy",) or not e.value:
            continue
        n = normalize_proxy(e.value)
        if not n or not is_loopback_host(n[1]):
            continue
        if wsl:
            key = (e.source, e.name, n[1], n[2])
            if key in wsl_loop_seen:
                continue
            wsl_loop_seen.add(key)
            findings.append(Finding(
                "warning", "wsl-loopback-proxy",
                "%s (%s) points to loopback %s inside WSL2: 127.0.0.1/localhost is the Linux VM, not the Windows "
                "host. If the proxy runs on Windows, use the host IP (e.g. the nameserver in /etc/resolv.conf) or "
                "enable mirrored networking." % (e.name, e.source, n[1]),
                ["%s:%s" % (e.source, e.name)],
            ))
        else:
            ep_key = (n[1].lower(), n[2])
            loop_groups.setdefault(ep_key, []).append(e)

    for (lhost, lport), group in loop_groups.items():
        host_disp = "[%s]" % lhost if ":" in lhost else lhost
        endpoint_disp = "%s:%d" % (host_disp, lport) if lport is not None else host_disp
        sources: List[str] = []
        seen_src = set()
        wininet_protos: List[str] = []
        other_labels: List[str] = []
        for e in group:
            src_id = "%s:%s" % (e.source, e.name)
            if src_id not in seen_src:
                seen_src.add(src_id)
                sources.append(src_id)
                m_win = re.match(r"^ProxyServer\[([^\]]+)\]$", e.name) if e.source == "os" else None
                if m_win:
                    proto = m_win.group(1)
                    if proto not in wininet_protos:
                        wininet_protos.append(proto)
                else:
                    other_labels.append("%s (%s)" % (e.name, e.source))
        if len(sources) == 1 and not wininet_protos:
            e0 = group[0]
            msg = (
                "%s (%s) uses loopback proxy %s; this only works if the proxy listens in the same network "
                "namespace (breaks inside containers, WSL2 NAT mode, or remote shells)."
                % (e0.name, e0.source, endpoint_disp)
            )
        else:
            parts: List[str] = []
            if wininet_protos:
                parts.append("%s via WinINET" % ", ".join(wininet_protos))
            parts.extend(other_labels)
            msg = (
                "Proxy points to loopback %s (%s); this only works if the proxy listens in the same network "
                "namespace (breaks inside containers, WSL2 NAT mode, or remote shells)."
                % (endpoint_disp, "; ".join(parts))
            )
        findings.append(Finding("info", "loopback-proxy", msg, sources))

    # 4. disabled verification is reported by ca_stores; PAC note here
    for e in entries:
        if e.kind == "pac" and e.value not in ("", "0"):
            findings.append(Finding(
                "info", "pac-configured",
                "%s (%s) configures a PAC/auto-proxy (%s). Browsers evaluate PAC files, but curl, Git, pip and "
                "Node do not, so they may route differently." % (e.name, e.source, e.value),
                ["%s:%s" % (e.source, e.name)],
            ))
    return findings


# --------------------------------------------------------------------------
# Read-only TUN / VPN virtual adapter detection
# --------------------------------------------------------------------------

_LINUX_TUN_PREFIXES = (
    "tun", "utun", "wg", "meta", "clash", "sing-box", "singbox", "mihomo", "tailscale", "zt",
)
_DARWIN_TUN_RE = re.compile(r"^(?:utun\d+|wg\d+|clash\w*|mihomo\w*|sing-?box\w*)$", re.IGNORECASE)


def _detect_linux_tun_adapters(sys_net_dir: str = "/sys/class/net") -> List[Dict[str, str]]:
    """Read-only inspection of /sys/class/net for active TUN/VPN interfaces."""
    try:
        names = sorted(os.listdir(sys_net_dir))
    except OSError:
        return []
    found: List[Dict[str, str]] = []
    for iface in names:
        low = iface.lower()
        if low == "lo" or not any(low.startswith(p) for p in _LINUX_TUN_PREFIXES):
            continue
        state_path = os.path.join(sys_net_dir, iface, "operstate")
        state = (_read_text(state_path) or "").strip().lower()
        if state not in ("up", "unknown"):
            continue
        flags_text = (_read_text(os.path.join(sys_net_dir, iface, "flags")) or "").strip()
        if flags_text:
            try:
                if (int(flags_text, 0) & 0x1) == 0:  # IFF_UP not set
                    continue
            except ValueError:
                pass
        found.append({"name": iface, "description": "Linux TUN/VPN interface"})
    return found


def _detect_darwin_tun_adapters() -> List[Dict[str, str]]:
    """Read-only inspection of macOS interfaces via socket.if_nameindex() (no sockets/subprocesses)."""
    if not hasattr(socket, "if_nameindex"):
        return []
    try:
        ifaces = socket.if_nameindex()
    except OSError:
        return []
    found: List[Dict[str, str]] = []
    # macOS always creates idle utun0..utun2 for Apple system services; only
    # flag explicit VPN/TUN interface names without opening any socket.
    explicit_prefixes = ("wg", "clash", "mihomo", "sing-box", "singbox", "tailscale", "zt")
    for _idx, name in sorted(ifaces, key=lambda item: item[1]):
        low = name.lower()
        if any(low.startswith(p) for p in explicit_prefixes):
            found.append({"name": name, "description": "macOS TUN/VPN interface"})
    return found

def detect_tun_adapters(system: Optional[str] = None, runner: Runner = run_command) -> List[Dict[str, str]]:
    """Detect active TUN/VPN virtual adapters strictly read-only."""
    sys_name = system or platform.system()
    if sys_name == "Windows" or (system is None and sys.platform == "win32"):
        try:
            from . import windows as _win_mod
        except ImportError:
            return []
        fn = getattr(_win_mod, "detect_windows_tun_adapters", None)
        if fn is None:
            return []
        try:
            raw = fn() or []
        except Exception:
            return []
        adapters: List[Dict[str, str]] = []
        for item in raw:
            if isinstance(item, dict) and item.get("name"):
                adapters.append({
                    "name": str(item["name"]),
                    "description": str(item.get("description") or "Windows TUN/VPN adapter"),
                })
        return adapters
    if sys_name == "Linux":
        return _detect_linux_tun_adapters()
    if sys_name == "Darwin":
        return _detect_darwin_tun_adapters()
    return []


def scan_all(env: Optional[Dict[str, str]] = None, home: Optional[str] = None, cwd: Optional[str] = None,
             system: Optional[str] = None, registry_reader=None, runner: Runner = run_command) -> Dict[str, object]:
    env = dict(os.environ if env is None else env)
    home = home or os.path.expanduser("~")
    cwd = cwd or os.getcwd()
    system = system or platform.system()
    entries: List[ProxyEntry] = []
    notes: List[str] = []
    entries += scan_env(env)
    os_entries, os_notes = scan_os_proxy(env, system, registry_reader, runner)
    entries += os_entries
    notes += os_notes
    git_entries, git_settings, git_notes = scan_git(runner, cwd)
    entries += git_entries
    notes += git_notes
    npm_entries, npm_eff, npm_notes = scan_npm(env, home, cwd, system)
    entries += npm_entries
    notes += npm_notes
    pip_entries, pip_eff, pip_notes = scan_pip(env, home, cwd, system)
    entries += pip_entries
    notes += pip_notes
    conflicts = detect_conflicts(entries, env, system)
    return {
        "entries": entries,
        "notes": notes,
        "conflicts": conflicts,
        "git_settings": git_settings,
        "npm_effective": npm_eff,
        "pip_effective": pip_eff,
        "platform": system,
        "wsl": is_wsl(env) if system == "Linux" else False,
        "tun_adapters": detect_tun_adapters(system=system, runner=runner),
    }
