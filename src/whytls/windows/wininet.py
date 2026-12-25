"""WinINET registry reading and ProxyServer / ProxyOverride parsing (read-only)."""

from __future__ import annotations

import fnmatch
import ipaddress
import re
import sys
from dataclasses import asdict, dataclass, field, replace
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union
from urllib.parse import urlsplit

from ..redact import MASK, redact_text
from ._redact import _coerce_bool, _redact, _register_userinfo, redact_structure, safe_error

INTERNET_SETTINGS_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
INTERNET_SETTINGS_ORIGIN = "HKCU\\" + INTERNET_SETTINGS_KEY

# A single-address ProxyServer applies to these protocols (WinINET behaviour).
_SINGLE_FORM_SCHEMES = ("http", "https", "ftp")
_KNOWN_PROXY_SCHEMES = ("http", "https", "ftp", "socks", "socks4", "socks5", "socks5h")
_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*)://")


# --------------------------------------------------------------------------
# 1. WinINET registry parsing
# --------------------------------------------------------------------------

@dataclass
class ProxyEndpoint:
    """One proxy address from ``ProxyServer`` (credentials always redacted)."""

    protocol: str
    raw: str
    scheme: str
    host: str
    port: Optional[int]
    url: str
    has_credentials: bool = False
    valid: bool = True
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return dict(redact_structure(asdict(self)))


@dataclass
class ProxyServerConfig:
    """Parsed ``ProxyServer`` value."""

    mode: str  # empty | single | per-protocol
    raw: str
    endpoints: Dict[str, ProxyEndpoint] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return dict(redact_structure(asdict(self)))

    def as_mapping(self) -> Dict[str, str]:
        """Protocol -> redacted address (compatible with proxy_scan)."""
        return {k: str(redact_text(v.raw)) for k, v in self.endpoints.items()}


def _split_host_port(hostport: str) -> Tuple[str, Optional[int], Optional[str]]:
    """Split ``host:port`` / ``[ipv6]:port``; return (host, port, error)."""
    hostport = hostport.strip()
    if not hostport:
        return "", None, "empty host"
    port_text: Optional[str] = None
    if hostport.startswith("["):
        end = hostport.find("]")
        if end == -1:
            return hostport, None, "unterminated IPv6 bracket"
        host = hostport[1:end]
        rest = hostport[end + 1:]
        if rest:
            if not rest.startswith(":"):
                return host, None, "unexpected characters after IPv6 address"
            port_text = rest[1:]
        try:
            ipaddress.IPv6Address(host.split("%", 1)[0])
        except ValueError:
            return host, None, "invalid IPv6 address"
    elif hostport.count(":") > 1:
        # Bare IPv6 literal without brackets (a port cannot be expressed).
        try:
            ipaddress.IPv6Address(hostport.split("%", 1)[0])
        except ValueError:
            return hostport, None, "ambiguous address with multiple colons"
        return hostport, None, None
    elif ":" in hostport:
        host, port_text = hostport.rsplit(":", 1)
    else:
        host = hostport
    host = host.strip()
    if not host:
        return "", None, "empty host"
    if port_text is None:
        return host, None, None
    port_text = port_text.strip()
    if port_text == "":
        return host, None, "empty port"
    if not port_text.isdigit():
        return host, None, "non-numeric port"
    port = int(port_text)
    if not 1 <= port <= 65535:
        return host, None, "port out of range"
    return host, port, None


def parse_proxy_endpoint(value: str, protocol: str = "http") -> ProxyEndpoint:
    """Parse one proxy address such as ``127.0.0.1:7890`` or ``http://u:p@[::1]:80``.

    The returned endpoint never contains plaintext credentials.
    """
    protocol = (protocol or "http").strip().lower()
    original = (value or "").strip().strip("\"'").strip()
    has_creds = _register_userinfo(original)
    scheme = protocol if protocol in _KNOWN_PROXY_SCHEMES else "http"

    work = original
    m = _SCHEME_RE.match(work)
    if m:
        scheme = m.group(1).lower()
        work = work[m.end():]
    work = re.split(r"[/?#]", work, maxsplit=1)[0]
    at = work.rfind("@")
    if at != -1:
        work = work[at + 1:]
    host, port, error = _split_host_port(work)
    display_host = "[%s]" % host if ":" in host else host
    url = "%s://%s%s" % (scheme, display_host, ":%d" % port if port is not None else "")
    if has_creds:
        url = "%s://%s:%s@%s" % (scheme, MASK, MASK, url.split("://", 1)[1])
    return ProxyEndpoint(
        protocol=protocol,
        raw=str(redact_text(original)),
        scheme=scheme,
        host=str(redact_text(host)),
        port=port,
        url=str(redact_text(url)),
        has_credentials=has_creds,
        valid=error is None,
        error=error,
    )


def _looks_per_protocol(raw: str) -> bool:
    """True if ``=`` is used as a protocol separator rather than inside a URL."""
    for segment in raw.split(";"):
        segment = segment.strip()
        if "=" not in segment:
            continue
        head = segment.split("=", 1)[0]
        if "://" in head or "@" in head or ":" in head or "/" in head:
            continue
        return True
    return False


def parse_proxy_server(value: Optional[str]) -> ProxyServerConfig:
    """Parse WinINET ``ProxyServer``.

    Accepts the single-address form (``127.0.0.1:7890``, ``[::1]:7890``,
    ``http://user:pass@host:port``) and the per-protocol form
    (``http=h:p;https=h:p;socks=h:p``), case-insensitively, ignoring
    whitespace and empty segments.
    """
    raw = "" if value is None else str(value).strip()
    if not raw:
        return ProxyServerConfig("empty", "", {}, [])
    if _looks_per_protocol(raw):
        # Redact each value separately so protocol keys are never swallowed by
        # the scheme-less "user:pass@host" credential pattern.
        redacted_raw = ";".join(
            (seg.split("=", 1)[0] + "=" + (_redact(seg.split("=", 1)[1]) or "")) if "=" in seg else (_redact(seg) or "")
            for seg in raw.split(";")
        )
    else:
        redacted_raw = _redact(raw) or ""
    warnings: List[str] = []
    endpoints: Dict[str, ProxyEndpoint] = {}
    if _looks_per_protocol(raw):
        mode = "per-protocol"
        for segment in raw.split(";"):
            segment = segment.strip()
            if not segment:
                continue
            if "=" not in segment or not _looks_per_protocol(segment):
                ep = parse_proxy_endpoint(segment, "http")
                for proto in _SINGLE_FORM_SCHEMES:
                    endpoints.setdefault(proto, replace(ep, protocol=proto))
                warnings.append("segment without protocol key treated as default proxy: %s" % ep.raw)
                continue
            key, val = segment.split("=", 1)
            key = key.strip().lower()
            val = val.strip()
            if not key:
                warnings.append("ignored segment with empty protocol key")
                continue
            if not val:
                warnings.append("ignored empty proxy for protocol '%s'" % key)
                continue
            if key in endpoints:
                warnings.append("duplicate protocol '%s'; last value wins" % key)
            ep = parse_proxy_endpoint(val, key)
            if not ep.valid:
                warnings.append("invalid proxy for protocol '%s': %s" % (key, ep.error))
            endpoints[key] = ep
    else:
        mode = "single"
        single = raw.strip().strip(";").strip()
        ep = parse_proxy_endpoint(single, "http")
        if not ep.valid:
            warnings.append("invalid proxy address: %s" % ep.error)
        for proto in _SINGLE_FORM_SCHEMES:
            endpoints[proto] = replace(ep, protocol=proto)
    return ProxyServerConfig(mode, redacted_raw, endpoints, [str(redact_text(w)) for w in warnings])


@dataclass
class OverrideRule:
    """One ``ProxyOverride`` entry."""

    pattern: str
    kind: str  # local | all | wildcard | exact | cidr

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _is_cidr(text: str) -> bool:
    if "/" not in text:
        return False
    try:
        ipaddress.ip_network(text, strict=False)
        return True
    except ValueError:
        return False


def parse_proxy_override(value: Optional[Union[str, Iterable[Any]]]) -> List[OverrideRule]:
    """Parse ``ProxyOverride`` (semicolon-separated; commas/whitespace tolerated).

    ``<local>`` marks hosts without a dot; ``*`` and ``?`` are wildcards.
    """
    if value is None:
        return []
    parts: List[str] = []
    items: Iterable[Any] = [value] if isinstance(value, str) else value
    for item in items:
        if isinstance(item, OverrideRule):
            parts.append(item.pattern)
        else:
            parts.extend(re.split(r"[;,\s]+", str(item)))
    rules: List[OverrideRule] = []
    seen = set()
    for part in parts:
        p = part.strip().strip("\"'")
        if not p:
            continue
        low = p.lower()
        if low in seen:
            continue
        seen.add(low)
        if low == "<local>":
            kind = "local"
        elif low in ("*", "<all>"):
            kind = "all"
        elif _is_cidr(low):
            kind = "cidr"
        elif "*" in low or "?" in low:
            kind = "wildcard"
        else:
            kind = "exact"
        rules.append(OverrideRule(low, kind))
    return rules


def _normalize_host(host: str) -> str:
    h = (host or "").strip().lower()
    if "://" in h:
        try:
            h = urlsplit(h).hostname or ""
        except ValueError:
            h = h.split("://", 1)[1]
    h = h.split("/", 1)[0]
    if h.startswith("["):
        end = h.find("]")
        if end != -1:
            h = h[1:end]
    elif h.count(":") == 1:
        h = h.rsplit(":", 1)[0]
    return h.rstrip(".")


def _strip_rule_decoration(rule: str) -> str:
    r = rule
    if "://" in r:
        r = r.split("://", 1)[1]
    if not _is_cidr(r):
        r = r.split("/", 1)[0]
    if r.startswith("[") and "]" in r:
        r = r[1:r.find("]")]
    elif r.count(":") == 1:
        left, right = r.rsplit(":", 1)
        if right.isdigit() or right in ("*", ""):
            r = left
    return r.rstrip(".")


def _rule_matches(host: str, rule: OverrideRule) -> bool:
    if rule.kind == "local":
        # <local> = host names without a period (plain names, not FQDNs or IP literals).
        return "." not in host and ":" not in host
    if rule.kind == "all":
        return True
    pattern = _strip_rule_decoration(rule.pattern)
    if rule.kind == "cidr":
        try:
            return ipaddress.ip_address(host) in ipaddress.ip_network(pattern, strict=False)
        except ValueError:
            return False
    if rule.kind == "exact":
        if host == pattern:
            return True
        # Leading-dot suffix form: ".corp.local" matches subdomains.
        if pattern.startswith("."):
            return host.endswith(pattern) or host == pattern[1:]
        return False
    if fnmatch.fnmatchcase(host, pattern):
        return True
    if pattern.startswith("*."):
        # "*.corp.local" also covers "corp.local" itself.
        return host == pattern[2:]
    return False


def is_host_bypassed(
    host: str,
    override_rules: Union[None, str, Iterable[Any]],
) -> Tuple[bool, Optional[str]]:
    """Return ``(bypassed, matched_rule)`` for *host* against ProxyOverride rules."""
    rules = parse_proxy_override(override_rules)
    h = _normalize_host(host)
    if not h:
        return False, None
    for rule in rules:
        if _rule_matches(h, rule):
            return True, rule.pattern
    return False, None


@dataclass
class WinInetSettings:
    """Read-only snapshot of the WinINET proxy registry settings."""

    available: bool
    platform: str
    origin: str = INTERNET_SETTINGS_ORIGIN
    proxy_enable: Optional[bool] = None
    proxy_server_raw: Optional[str] = None
    proxy_server: Optional[ProxyServerConfig] = None
    proxy_override_raw: Optional[str] = None
    override_rules: List[OverrideRule] = field(default_factory=list)
    auto_config_url: Optional[str] = None
    auto_detect: Optional[bool] = None
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return dict(redact_structure(asdict(self)))

    def to_proxy_entries(self) -> List[Any]:
        """Convert to :class:`whytls.models.ProxyEntry` objects for proxy_scan."""
        from ..models import ProxyEntry

        entries: List[Any] = []
        if not self.available:
            return entries
        enabled = bool(self.proxy_enable)
        if self.proxy_server is not None:
            for proto, ep in self.proxy_server.endpoints.items():
                entries.append(ProxyEntry("os", "ProxyServer[%s]" % proto, ep.raw, self.origin,
                                          "proxy" if enabled else "proxy-disabled"))
        if self.proxy_override_raw:
            entries.append(ProxyEntry("os", "ProxyOverride", self.proxy_override_raw, self.origin, "no_proxy"))
        if self.auto_config_url:
            entries.append(ProxyEntry("os", "AutoConfigURL", self.auto_config_url, self.origin, "pac"))
        if self.proxy_enable is not None:
            entries.append(ProxyEntry("os", "ProxyEnable", "1" if enabled else "0", self.origin, "flag"))
        return entries


def _read_registry_values(winreg_module: Any, names: Sequence[str]) -> Tuple[Dict[str, Any], List[str]]:
    values: Dict[str, Any] = {}
    notes: List[str] = []
    access = getattr(winreg_module, "KEY_READ", 0x20019)
    root = getattr(winreg_module, "HKEY_CURRENT_USER", None)
    key = winreg_module.OpenKey(root, INTERNET_SETTINGS_KEY, 0, access)
    try:
        for name in names:
            try:
                values[name] = winreg_module.QueryValueEx(key, name)[0]
            except OSError:
                notes.append("registry value %s not present" % name)
    finally:
        close = getattr(key, "Close", None)
        if callable(close):
            try:
                close()
            except OSError:  # pragma: no cover - defensive
                pass
        elif hasattr(key, "__exit__"):
            try:
                key.__exit__(None, None, None)
            except OSError:  # pragma: no cover - defensive
                pass
    return values, notes


def read_wininet_settings(
    winreg_module: Any = None,
    reader: Optional[Callable[[], Mapping[str, Any]]] = None,
    platform: Optional[str] = None,
) -> WinInetSettings:
    """Read WinINET proxy settings from HKCU (read-only), degrading gracefully.

    *reader* (returning a mapping of value names to values) takes precedence and
    is meant for tests. Otherwise *winreg_module* is used if given, else the
    real ``winreg`` is imported lazily on Windows only.
    """
    plat = platform or sys.platform
    is_windows = plat in ("win32", "cygwin", "Windows")
    notes: List[str] = []
    data: Optional[Mapping[str, Any]] = None

    if reader is not None:
        try:
            data = reader()
        except Exception as exc:
            return WinInetSettings(False, plat, notes=["Windows registry proxy: unreadable (%s)" % safe_error(exc)])
    else:
        module = winreg_module
        if module is None:
            if not is_windows:
                return WinInetSettings(False, plat, notes=["Windows registry proxy: skipped (not Windows)"])
            try:  # pragma: no cover - Windows only
                import winreg as module  # type: ignore[no-redef]
            except ImportError as exc:  # pragma: no cover - Windows only
                return WinInetSettings(False, plat, notes=["Windows registry proxy: winreg unavailable (%s)"
                                                           % safe_error(exc)])
        try:
            data, notes = _read_registry_values(
                module, ("ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL", "AutoDetect"))
        except Exception as exc:
            return WinInetSettings(False, plat, notes=["Windows registry proxy: unreadable (%s)" % safe_error(exc)])

    if data is None or not isinstance(data, Mapping):
        return WinInetSettings(False, plat, notes=notes + ["Windows registry proxy: no data returned"])

    enable = _coerce_bool(data.get("ProxyEnable"))
    server_text = "" if data.get("ProxyServer") is None else str(data.get("ProxyServer"))
    override_text = "" if data.get("ProxyOverride") is None else str(data.get("ProxyOverride"))
    pac_text = "" if data.get("AutoConfigURL") is None else str(data.get("AutoConfigURL")).strip()
    parsed = parse_proxy_server(server_text)
    if enable and parsed.mode == "empty":
        notes.append("ProxyEnable is set but ProxyServer is empty")
    if enable is None and parsed.mode != "empty":
        notes.append("ProxyServer is set but ProxyEnable is missing; treating proxy as disabled")
    return WinInetSettings(
        available=True,
        platform=plat,
        proxy_enable=enable,
        proxy_server_raw=_redact(server_text) if server_text else None,
        proxy_server=parsed,
        proxy_override_raw=str(redact_text(override_text)) if override_text else None,
        override_rules=parse_proxy_override(override_text),
        auto_config_url=_redact(pac_text) if pac_text else None,
        auto_detect=_coerce_bool(data.get("AutoDetect")),
        notes=[str(redact_text(n)) for n in notes],
    )
