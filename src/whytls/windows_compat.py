"""Windows cross-platform helpers and edge-case hardening for whytls.

This module is importable on Linux, macOS and Windows: ``winreg`` is only
imported lazily inside :func:`read_wininet_settings`, and every platform
interaction (registry, certificate stores, ``git``, ``/proc`` files, streams)
can be injected so the behaviour is testable on any operating system.

Everything here is read-only with respect to the registry, Git configuration
and the environment. All values returned to callers pass through the shared
redaction helpers so proxy credentials and tokens never appear in plaintext.
"""

from __future__ import annotations

import base64
import fnmatch
import ipaddress
import os
import re
import shutil
import ssl
import subprocess
import sys
from dataclasses import asdict, dataclass, field, replace
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union
from urllib.parse import unquote, urlsplit

from .models import Finding
from .redact import MASK, redact_obj, redact_text, register_secret

INTERNET_SETTINGS_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
INTERNET_SETTINGS_ORIGIN = "HKCU\\" + INTERNET_SETTINGS_KEY

# A single-address ProxyServer applies to these protocols (WinINET behaviour).
_SINGLE_FORM_SCHEMES = ("http", "https", "ftp")
_KNOWN_PROXY_SCHEMES = ("http", "https", "ftp", "socks", "socks4", "socks5", "socks5h")
_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*)://")


# --------------------------------------------------------------------------
# 5. Redaction helpers
# --------------------------------------------------------------------------

def redact_value(value: Any) -> Any:
    """Redact credentials/tokens from a string (non-strings returned unchanged)."""
    return redact_text(value)


def redact_structure(obj: Any) -> Any:
    """Recursively redact strings inside dicts, lists and tuples."""
    return redact_obj(obj)


def safe_error(exc: BaseException) -> str:
    """Return ``ExcType: message`` with any secrets masked."""
    try:
        message = str(exc)
    except Exception:  # pragma: no cover - pathological __str__
        message = "<unprintable error>"
    return str(redact_text("%s: %s" % (type(exc).__name__, message)))


def _register_userinfo(value: str) -> bool:
    """Register credentials embedded in *value*; return True if present."""
    if not value or "@" not in value:
        return False
    text = value if "://" in value else "http://" + value
    user: Optional[str]
    pwd: Optional[str]
    try:
        parts = urlsplit(text)
        user, pwd = parts.username, parts.password
    except ValueError:
        # Malformed URL (e.g. bad IPv6 brackets): split manually.
        authority = re.split(r"[/?#]", text.split("://", maxsplit=1)[1], maxsplit=1)[0]
        at = authority.rfind("@")
        if at == -1:
            return False
        info = authority[:at]
        if ":" in info:
            user, pwd = info.split(":", 1)
        else:
            user, pwd = info, None
    found = False
    for item in (user, pwd):
        if item:
            found = True
            register_secret(item)
            try:
                register_secret(unquote(item))
            except Exception:  # pragma: no cover - defensive
                pass
    return found


def _redact(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    _register_userinfo(value)
    return str(redact_text(value))


def _coerce_bool(value: Any) -> Optional[bool]:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value != 0
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on"):
        return True
    if text in ("0", "false", "no", "off", ""):
        return False
    return None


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
        from .models import ProxyEntry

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


# --------------------------------------------------------------------------
# 2. Windows system certificate store export
# --------------------------------------------------------------------------

@dataclass
class StoreExportStats:
    store: str
    total_seen: int = 0
    exported_count: int = 0
    skipped_count: int = 0
    duplicate_count: int = 0
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return dict(redact_structure(asdict(self)))


@dataclass
class CertExportResult:
    available: bool
    pem_bundle: str = ""
    certificates: List[str] = field(default_factory=list)
    total_seen: int = 0
    exported_count: int = 0
    skipped_count: int = 0
    duplicate_count: int = 0
    per_store: Dict[str, StoreExportStats] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)

    def to_dict(self, include_pem: bool = True) -> Dict[str, Any]:
        data = asdict(self)
        if not include_pem:
            data.pop("pem_bundle", None)
            data.pop("certificates", None)
        return dict(redact_structure(data))


def _der_structure_ok(der: bytes) -> Optional[str]:
    """Cheap DER sanity check: outer SEQUENCE with a consistent length."""
    if len(der) < 4:
        return "DER too short"
    if der[0] != 0x30:
        return "DER does not start with a SEQUENCE tag"
    first = der[1]
    if first < 0x80:
        header = 2
        length = first
    else:
        nbytes = first & 0x7F
        if nbytes == 0 or nbytes > 4:
            return "invalid DER length encoding"
        if len(der) < 2 + nbytes:
            return "truncated DER length"
        header = 2 + nbytes
        length = int.from_bytes(der[2:header], "big")
    if length == 0:
        return "empty DER SEQUENCE"
    if header + length != len(der):
        return "DER length mismatch (declared %d, actual %d)" % (length, len(der) - header)
    return None


def der_to_pem(der: bytes) -> str:
    """Convert DER certificate bytes to PEM text."""
    converter = getattr(ssl, "DER_cert_to_PEM_cert", None)
    if callable(converter):
        pem = converter(bytes(der))
    else:  # pragma: no cover - ssl always provides it on supported versions
        b64 = base64.encodebytes(bytes(der)).decode("ascii")
        pem = "-----BEGIN CERTIFICATE-----\n%s-----END CERTIFICATE-----\n" % b64
    if not pem.endswith("\n"):
        pem += "\n"
    return pem


def export_windows_certificates(
    stores: Sequence[str] = ("ROOT", "CA"),
    enum_certificates: Optional[Callable[[str], Iterable[Any]]] = None,
    deduplicate: bool = True,
    platform: Optional[str] = None,
) -> CertExportResult:
    """Export Windows certificate stores as a combined PEM bundle, tolerantly.

    Each entry from ``ssl.enum_certificates(store)`` is ``(cert_bytes,
    encoding_type, trust)``. Non ``x509_asn`` encodings, empty or corrupted DER
    and per-entry/per-store exceptions are skipped and counted instead of
    raising. On non-Windows platforms without an injected enumerator the
    result has ``available=False``.
    """
    plat = platform or sys.platform
    enum = enum_certificates
    if enum is None:
        if plat != "win32":
            return CertExportResult(False, errors=["Windows certificate stores: skipped (not Windows)"])
        enum = getattr(ssl, "enum_certificates", None)  # pragma: no cover - Windows only
        if enum is None:  # pragma: no cover - Windows only
            return CertExportResult(False, errors=["ssl.enum_certificates unavailable"])

    result = CertExportResult(True)
    seen = set()
    pems: List[str] = []
    for store in stores:
        stats = StoreExportStats(str(store))
        result.per_store[str(store)] = stats
        try:
            entries = list(enum(store))
        except Exception as exc:
            msg = str(redact_text("store %s: enumeration failed (%s)" % (store, safe_error(exc))))
            stats.errors.append(msg)
            result.errors.append(msg)
            continue
        for index, entry in enumerate(entries):
            stats.total_seen += 1
            result.total_seen += 1
            reason: Optional[str] = None
            der: Optional[bytes] = None
            pem = ""
            try:
                if not isinstance(entry, (tuple, list)) or len(entry) < 2:
                    reason = "unexpected entry format"
                else:
                    cert, encoding = entry[0], entry[1]
                    if isinstance(encoding, bytes):
                        encoding = encoding.decode("ascii", errors="replace")
                    if encoding != "x509_asn":
                        reason = "unsupported encoding %s" % (encoding,)
                    elif cert is None:
                        reason = "empty certificate"
                    elif not isinstance(cert, (bytes, bytearray, memoryview)):
                        reason = "certificate is not bytes"
                    else:
                        der = bytes(cert)
                        reason = "empty certificate" if not der else _der_structure_ok(der)
            except Exception as exc:
                reason = "entry error (%s)" % safe_error(exc)
            if reason is None and der is not None:
                try:
                    pem = der_to_pem(der)
                    if "-----BEGIN CERTIFICATE-----" not in pem:
                        reason = "PEM conversion produced no certificate"
                except Exception as exc:
                    reason = "PEM conversion failed (%s)" % safe_error(exc)
            if reason is not None or der is None:
                stats.skipped_count += 1
                result.skipped_count += 1
                msg = str(redact_text("store %s entry %d skipped: %s" % (store, index, reason or "no data")))
                stats.errors.append(msg)
                result.errors.append(msg)
                continue
            if deduplicate and der in seen:
                stats.duplicate_count += 1
                result.duplicate_count += 1
                continue
            seen.add(der)
            pems.append(pem)
            stats.exported_count += 1
            result.exported_count += 1
    result.certificates = pems
    result.pem_bundle = "".join(pems)
    return result


def export_windows_ca_bundle(
    stores: Sequence[str] = ("ROOT", "CA"),
    enum_certificates: Optional[Callable[[str], Iterable[Any]]] = None,
    deduplicate: bool = True,
    platform: Optional[str] = None,
) -> str:
    """Return the Windows ROOT/CA certificates as one in-memory PEM string.

    Pure and read-only: nothing is written to disk. The returned text can be
    passed directly to ``ssl.SSLContext.load_verify_locations(cadata=...)``.
    Returns an empty string when the stores are unavailable.
    """
    return export_windows_certificates(stores, enum_certificates, deduplicate, platform).pem_bundle


# --------------------------------------------------------------------------
# 3. Git for Windows schannel vs openssl diagnostics
# --------------------------------------------------------------------------

_GIT_SSL_KEYS = (
    "http.sslbackend",
    "http.sslcainfo",
    "http.sslcapath",
    "http.sslverify",
    "http.schannelusesslcainfo",
    "http.schannelcheckrevoke",
)
_GIT_DISPLAY = {
    "http.sslbackend": "http.sslBackend",
    "http.sslcainfo": "http.sslCAInfo",
    "http.sslcapath": "http.sslCAPath",
    "http.sslverify": "http.sslVerify",
    "http.schannelusesslcainfo": "http.schannelUseSSLCAInfo",
    "http.schannelcheckrevoke": "http.schannelCheckRevoke",
}


@dataclass
class PathInspection:
    original: str
    normalized: str
    style: str  # windows | msys | wsl | posix | relative | unc | unknown
    windows_form: Optional[str]
    issues: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return dict(redact_structure(asdict(self)))


@dataclass
class GitSslDiagnosis:
    backend: str  # effective backend (lower-case)
    backend_configured: Optional[str]
    backend_source: str
    trust_store: str
    ownership: str
    settings: Dict[str, str] = field(default_factory=dict)
    origins: Dict[str, str] = field(default_factory=dict)
    paths: Dict[str, PathInspection] = field(default_factory=dict)
    uses_windows_store: Optional[bool] = None
    cainfo_effective: Optional[bool] = None
    notes: List[str] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    git_available: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return dict(redact_structure(asdict(self)))


def _git_unescape(value: str) -> str:
    """Undo Git config quoting/escapes for a value read from a config *file*."""
    out: List[str] = []
    i = 0
    in_quote = False
    mapping = {"n": "\n", "t": "\t", "b": "\b", "\\": "\\", '"': '"'}
    while i < len(value):
        ch = value[i]
        if ch == '"':
            in_quote = not in_quote
            i += 1
            continue
        if ch == "\\" and i + 1 < len(value):
            nxt = value[i + 1]
            out.append(mapping.get(nxt, "\\" + nxt))
            i += 2
            continue
        if ch in ";#" and not in_quote:
            break  # comment
        out.append(ch)
        i += 1
    return "".join(out).strip()


def _is_git_ssl_key(k: str) -> bool:
    if k in _GIT_SSL_KEYS:
        return True
    # URL-scoped variants such as http.https://example.com.sslbackend
    return k.startswith("http.") and k.endswith((".sslbackend", ".sslcainfo", ".sslcapath", ".sslverify"))


def parse_git_config_text(text: Optional[str], from_file: bool = False) -> Tuple[Dict[str, str], Dict[str, str]]:
    """Parse Git configuration text into (settings, origins) for TLS-related keys.

    Supported inputs:

    * ``git config --list --show-origin -z`` (NUL separated records),
    * ``git config --list --show-origin`` (``origin<TAB>key=value`` lines),
    * plain ``git config --list`` (``key=value`` lines),
    * raw config file text with ``[section]`` headers (escapes are decoded).

    Keys are lower-cased; later entries override earlier ones, as Git does.
    """
    settings: Dict[str, str] = {}
    origins: Dict[str, str] = {}
    if not text:
        return settings, origins

    records: List[Tuple[str, str, str]] = []  # (origin, key, value)
    if "\0" in text:
        for rec in text.split("\0"):
            if not rec:
                continue
            if "\n" in rec:
                origin, rest = rec.split("\n", 1)
            else:
                origin, rest = "", rec
            if "\n" in rest:
                key, value = rest.split("\n", 1)
            else:
                key, value = rest, "true"
            records.append((origin, key, value))
    else:
        section = ""
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith(";"):
                continue
            origin = ""
            if "\t" in line:
                head, tail = line.split("\t", 1)
                if head.lower().startswith(("file:", "blob:", "standard input:", "command line:")):
                    origin, line = head, tail.strip()
            if line.startswith("[") and line.endswith("]"):
                inner = line[1:-1].strip()
                m = re.match(r'^([A-Za-z0-9.\-]+)(?:\s+"(.*)")?$', inner)
                if m:
                    section = m.group(1).lower()
                    if m.group(2) is not None:
                        section += "." + m.group(2)
                else:
                    section = inner.lower()
                from_file = True
                continue
            if "=" in line:
                key, value = line.split("=", 1)
                key, value = key.strip(), value.strip()
                if from_file:
                    value = _git_unescape(value)
            else:
                pieces = line.split(None, 1)
                if from_file and len(pieces) == 2 and "." not in pieces[0]:
                    key, value = pieces[0], _git_unescape(pieces[1])
                else:
                    key, value = line, "true"
            if section and "." not in key:
                key = section + "." + key
            records.append((origin, key, value))

    for origin, key, value in records:
        k = key.strip().lower()
        if _is_git_ssl_key(k):
            settings[k] = value.strip()
            if origin:
                origins[k] = str(redact_text(origin))
    return {k: str(redact_text(v)) for k, v in settings.items()}, origins


def _default_git_runner(cmd: List[str], cwd: Optional[str] = None) -> Optional[str]:
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=5.0, cwd=cwd, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8", errors="replace")


def read_git_config(
    runner: Optional[Callable[[List[str]], Optional[str]]] = None,
    cwd: Optional[str] = None,
) -> Tuple[Dict[str, str], Dict[str, str], List[str], bool]:
    """Run ``git config --list --show-origin -z`` read-only.

    Returns (settings, origins, notes, git_available). Never raises.
    """
    if runner is None:
        if not shutil.which("git"):
            return {}, {}, ["Git: git executable not found"], False
        out = _default_git_runner(["git", "config", "--list", "--show-origin", "-z"], cwd)
    else:
        try:
            out = runner(["git", "config", "--list", "--show-origin", "-z"])
        except FileNotFoundError:
            return {}, {}, ["Git: git executable not found"], False
        except Exception as exc:
            return {}, {}, ["Git: configuration unavailable (%s)" % safe_error(exc)], True
    if out is None:
        return {}, {}, ["Git: configuration unavailable (git failed or not a repository)"], True
    settings, origins = parse_git_config_text(out)
    return settings, origins, [], True


_DRIVE_RE = re.compile(r"^([A-Za-z]):(.*)$", re.S)
_MSYS_RE = re.compile(r"^/([A-Za-z])(?:/(.*))?$", re.S)
_WSL_RE = re.compile(r"^/mnt/([A-Za-z])(?:/(.*))?$", re.S)


def inspect_windows_path(path: Optional[str]) -> PathInspection:
    """Classify and normalize a path that may be Windows, MSYS or WSL style.

    Detects unescaped-backslash pitfalls (control characters produced by Git
    escape sequences such as ``\\t`` or ``\\b``) and mixed separators.
    """
    original = "" if path is None else str(path)
    issues: List[str] = []
    p = original.strip()
    if len(p) >= 2 and p[0] == p[-1] and p[0] in "\"'":
        p = p[1:-1]
        issues.append("path was quoted")
    if any(ord(c) < 32 for c in p):
        issues.append("path contains control characters; an unescaped backslash in Git config "
                      "(e.g. \\t, \\b, \\n) was probably interpreted as an escape sequence")
    style = "unknown"
    windows_form: Optional[str] = None
    normalized = p
    if p.startswith("\\\\") or (p.startswith("//") and not p.startswith("///")):
        style = "unc"
        windows_form = "\\\\" + p[2:].replace("/", "\\")
    else:
        wsl = _WSL_RE.match(p)
        msys = _MSYS_RE.match(p)
        drive = _DRIVE_RE.match(p)
        if wsl:
            style = "wsl"
            windows_form = "%s:\\%s" % (wsl.group(1).upper(), (wsl.group(2) or "").replace("/", "\\"))
        elif drive:
            style = "windows"
            rest = drive.group(2)
            if "\\\\" in p:
                issues.append("path contains doubled backslashes (escaped form); normalized to single backslashes")
            if "/" in p and "\\" in p:
                issues.append("path mixes forward and back slashes")
            if rest and rest[0] not in "\\/":
                issues.append("drive-relative path (no separator after drive letter)")
            rest = re.sub(r"\\{2,}", lambda _m: "\\", rest).replace("/", "\\").lstrip("\\")
            windows_form = "%s:\\%s" % (drive.group(1).upper(), rest)
        elif msys:
            style = "msys"
            windows_form = "%s:\\%s" % (msys.group(1).upper(), (msys.group(2) or "").replace("/", "\\"))
        elif p.startswith("/"):
            style = "posix"
        elif p:
            style = "relative"
            if "\\" in p:
                windows_form = re.sub(r"\\{2,}", lambda _m: "\\", p)
    if windows_form is not None:
        if len(windows_form) > 3:
            windows_form = windows_form.rstrip("\\")
        normalized = windows_form
    elif style == "posix":
        normalized = re.sub(r"/{2,}", "/", p)
    return PathInspection(str(redact_text(original)), str(redact_text(normalized)), style,
                          str(redact_text(windows_form)) if windows_form is not None else None,
                          [str(redact_text(i)) for i in issues])


def diagnose_git_ssl_backend(
    config: Union[None, str, Mapping[str, str]] = None,
    runner: Optional[Callable[[List[str]], Optional[str]]] = None,
    system: Optional[str] = None,
    cwd: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
) -> GitSslDiagnosis:
    """Explain which trust store Git uses (schannel vs openssl) and why.

    *config* may be Git config text, a mapping of settings (e.g. the
    ``git_settings`` dict from ``proxy_scan.scan_git``) or None to run
    ``git config`` via *runner* (injectable).
    """
    import platform as _platform

    system = system or _platform.system()
    environ: Mapping[str, str] = os.environ if env is None else env
    notes: List[str] = []
    findings: List[Finding] = []
    origins: Dict[str, str] = {}
    git_available = True

    if isinstance(config, Mapping):
        settings = {str(k).lower(): str(redact_text(str(v))) for k, v in config.items() if v is not None}
    elif isinstance(config, str):
        settings, origins = parse_git_config_text(config)
    else:
        settings, origins, notes, git_available = read_git_config(runner, cwd)

    configured = settings.get("http.sslbackend")
    configured_norm = configured.strip().lower() if configured is not None else None
    if configured_norm:
        backend = configured_norm
        source = "http.sslBackend"
    else:
        configured_norm = None
        backend = "schannel" if system == "Windows" else ("secure-transport" if system == "Darwin" else "openssl")
        source = "default for %s" % system
        notes.append("http.sslBackend is not set; assuming the %s default '%s'. Check with: "
                     "git config --show-origin --get http.sslBackend" % (system, backend))

    cainfo = settings.get("http.sslcainfo") or None
    capath = settings.get("http.sslcapath") or None
    env_cainfo = environ.get("GIT_SSL_CAINFO") or None
    use_cainfo = _coerce_bool(settings.get("http.schannelusesslcainfo"))
    verify = settings.get("http.sslverify")
    paths: Dict[str, PathInspection] = {}
    for label, value in (("http.sslCAInfo", cainfo), ("http.sslCAPath", capath), ("GIT_SSL_CAINFO", env_cainfo)):
        if value:
            info = inspect_windows_path(value)
            paths[label] = info
            for issue in info.issues:
                if "quoted" not in issue:
                    findings.append(Finding("warning", "git-ca-path-suspicious",
                                            "%s=%s: %s" % (label, info.normalized, issue), ["git:%s" % label]))
            if system == "Windows" and info.style in ("msys", "wsl"):
                notes.append("%s uses %s-style path %s; Git for Windows accepts it, but native Windows tools "
                             "may not. Windows form: %s" % (label, info.style.upper(), info.original, info.windows_form))

    cainfo_label = "http.sslCAInfo" if cainfo else "GIT_SSL_CAINFO"
    uses_store: Optional[bool]
    cainfo_effective: Optional[bool]
    if backend == "schannel":
        trust_store = "Windows Certificate Store (ROOT/CA)"
        uses_store = True
        if cainfo or env_cainfo:
            if use_cainfo:
                cainfo_effective = True
                ownership = ("schannel: trusts the Windows Certificate Store (ROOT/CA); because "
                             "http.schannelUseSSLCAInfo=true, certificates from %s are also used." % cainfo_label)
            else:
                cainfo_effective = False
                ownership = ("schannel: trusts the Windows Certificate Store (ROOT/CA) and ignores %s "
                             "unless http.schannelUseSSLCAInfo=true." % cainfo_label)
                findings.append(Finding(
                    "warning", "git-schannel-cainfo-ignored",
                    "Git uses the schannel backend, so %s is ignored (http.schannelUseSSLCAInfo is not true). "
                    "A corporate/proxy CA placed only in that file is not trusted by Git; import it into the "
                    "Windows ROOT store or set http.schannelUseSSLCAInfo=true." % cainfo_label,
                    ["git:http.sslBackend", "git:%s" % cainfo_label]))
        else:
            cainfo_effective = False
            ownership = ("schannel: trusts the Windows Certificate Store (ROOT/CA); http.sslCAInfo is not set "
                         "and would be ignored unless http.schannelUseSSLCAInfo=true.")
        if capath:
            notes.append("http.sslCAPath is an OpenSSL option and has no effect with schannel.")
    elif backend == "openssl":
        trust_store = "OpenSSL CA bundle (http.sslCAInfo or bundled ca-bundle.crt)"
        uses_store = False
        effective = cainfo or env_cainfo
        cainfo_effective = bool(effective)
        if effective:
            ownership = ("openssl: verifies against %s (%s); it does NOT read the Windows Certificate Store."
                         % (cainfo_label, inspect_windows_path(effective).normalized))
        else:
            ownership = ("openssl: verifies against the CA bundle shipped with Git "
                         "(mingw64/etc/ssl/certs/ca-bundle.crt) or http.sslCAPath; it does NOT read the "
                         "Windows Certificate Store.")
        if system == "Windows":
            notes.append("If a corporate or TLS-inspecting proxy CA is installed only in the Windows certificate "
                         "store, browsers succeed while Git (openssl) fails with 'unable to get local issuer "
                         "certificate'. Point http.sslCAInfo at a bundle containing that CA, or switch to "
                         "schannel: git config --global http.sslBackend schannel")
        if use_cainfo is not None:
            notes.append("http.schannelUseSSLCAInfo only affects the schannel backend.")
    elif backend == "secure-transport":
        trust_store = "macOS Keychain"
        uses_store = False
        cainfo_effective = False
        ownership = "secure-transport: trusts the macOS Keychain; http.sslCAInfo is ignored."
    elif backend == "gnutls":
        trust_store = "GnuTLS default CA bundle / http.sslCAInfo"
        uses_store = False
        cainfo_effective = bool(cainfo or env_cainfo)
        ownership = "gnutls: verifies against its CA bundle or http.sslCAInfo; it does not read the Windows store."
    else:
        trust_store = "unknown"
        uses_store = None
        cainfo_effective = None
        ownership = ("Unknown http.sslBackend '%s'. Supported values are openssl, schannel, secure-transport "
                     "(and gnutls in some builds). Check with: git config --show-origin --get http.sslBackend"
                     % backend)
        findings.append(Finding("warning", "git-sslbackend-unknown",
                                "Unrecognized git http.sslBackend value '%s'." % backend, ["git:http.sslBackend"]))

    if not configured_norm and system == "Windows":
        notes.append("To pin the backend explicitly: git config --global http.sslBackend schannel|openssl")
    if verify is not None and str(verify).strip().lower() in ("false", "0", "no", "off"):
        findings.append(Finding("warning", "git-sslverify-false",
                                "git http.sslVerify=%s disables certificate verification." % verify,
                                ["git:http.sslVerify"]))
    if str(environ.get("GIT_SSL_NO_VERIFY", "")).lower() in ("1", "true", "yes"):
        findings.append(Finding("warning", "git-ssl-no-verify", "GIT_SSL_NO_VERIFY is set; Git skips verification.",
                                ["env:GIT_SSL_NO_VERIFY"]))

    display_settings = {_GIT_DISPLAY.get(k, k): v for k, v in settings.items()}
    return GitSslDiagnosis(
        backend=backend,
        backend_configured=configured_norm,
        backend_source=source,
        trust_store=trust_store,
        ownership=str(redact_text(ownership)),
        settings=display_settings,
        origins=origins,
        paths=paths,
        uses_windows_store=uses_store,
        cainfo_effective=cainfo_effective,
        notes=[str(redact_text(n)) for n in notes],
        findings=findings,
        git_available=git_available,
    )


# --------------------------------------------------------------------------
# 4. WSL2 loopback proxy conflicts and terminal encoding helpers
# --------------------------------------------------------------------------

@dataclass
class WslInfo:
    is_wsl: bool
    version: Optional[int]  # 1, 2 or None when unknown
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class WslProxyConflict:
    name: str
    proxy: str  # redacted
    host: str
    level: str
    code: str
    message: str

    def to_dict(self) -> Dict[str, Any]:
        return dict(redact_structure(asdict(self)))


def _read_text_file(path: Optional[str]) -> Optional[str]:
    if not path:
        return None
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


def detect_wsl(
    env: Optional[Mapping[str, str]] = None,
    proc_version: Optional[str] = None,
    proc_version_path: str = "/proc/version",
    platform: Optional[str] = None,
) -> WslInfo:
    """Detect WSL and, when possible, distinguish WSL1 from WSL2."""
    environ: Mapping[str, str] = os.environ if env is None else env
    plat = platform or sys.platform
    evidence: List[str] = []
    if proc_version is None:
        proc_version = _read_text_file(proc_version_path) or ""
    low = proc_version.lower()
    if environ.get("WSL_INTEROP"):
        evidence.append("WSL_INTEROP is set")
    if environ.get("WSL_DISTRO_NAME"):
        evidence.append("WSL_DISTRO_NAME is set")
    if "microsoft" in low or "wsl" in low:
        evidence.append("/proc/version mentions Microsoft/WSL")
    is_wsl = bool(evidence) and plat.startswith("linux")
    version: Optional[int] = None
    if is_wsl:
        if "wsl2" in low:
            version = 2
        elif "microsoft" in low:
            m = re.search(r"linux version (\d+)\.(\d+)", low)
            if m:
                major, minor = int(m.group(1)), int(m.group(2))
                # WSL1 reports a 4.4.x kernel; WSL2 uses real 5.x+ kernels.
                version = 1 if (major, minor) < (4, 19) else 2
        if version is None and environ.get("WSL_INTEROP"):
            version = 2  # WSL_INTEROP (binfmt interop) exists only on WSL2
        if version is not None:
            evidence.append("WSL version inferred: %d" % version)
    return WslInfo(is_wsl, version, evidence)


def parse_resolv_conf(text: Optional[str]) -> List[str]:
    """Return ``nameserver`` addresses from resolv.conf text, in order."""
    servers: List[str] = []
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[0].lower() == "nameserver":
            servers.append(parts[1])
    return servers


def proxy_host(proxy: Optional[str]) -> Optional[str]:
    """Extract the host from a proxy URL or ``host:port`` string."""
    if not proxy:
        return None
    text = str(proxy).strip()
    if not text:
        return None
    work = text.split("://", 1)[1] if "://" in text else text
    work = re.split(r"[/?#]", work, maxsplit=1)[0]
    at = work.rfind("@")
    if at != -1:
        work = work[at + 1:]
    host, _port, _err = _split_host_port(work)
    return host or None


def is_loopback_host(host: Optional[str]) -> bool:
    if not host:
        return False
    h = host.strip().strip("[]").lower().rstrip(".")
    if h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(h.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped.is_loopback
    return ip.is_loopback


_WSL_PROXY_ENV = ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")


def _wslconfig_mirrored(text: Optional[str]) -> Optional[bool]:
    if text is None:
        return None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()
        if "=" in line:
            k, v = [x.strip().lower() for x in line.split("=", 1)]
            if k == "networkingmode":
                return v.strip(chr(34) + chr(39)) == "mirrored"
    return False


def detect_wsl_proxy_conflicts(
    env: Optional[Mapping[str, str]] = None,
    proxy_urls: Optional[Union[Mapping[str, str], Iterable[str]]] = None,
    proc_version: Optional[str] = None,
    resolv_conf: Optional[str] = None,
    proc_version_path: str = "/proc/version",
    resolv_conf_path: str = "/etc/resolv.conf",
    wslconfig: Optional[str] = None,
    platform: Optional[str] = None,
) -> Dict[str, Any]:
    """Detect proxies pointing at loopback from inside WSL (NAT isolation).

    Returns a dict with ``wsl`` (WslInfo dict), ``nameservers``,
    ``windows_host_ip``, ``mirrored_networking``, ``conflicts`` (list of
    WslProxyConflict dicts) and ``notes``. All proxy strings are redacted.
    """
    environ: Mapping[str, str] = os.environ if env is None else env
    wsl = detect_wsl(environ, proc_version, proc_version_path, platform)
    if resolv_conf is None:
        resolv_conf = _read_text_file(resolv_conf_path) or ""
    nameservers = parse_resolv_conf(resolv_conf)
    mirrored = _wslconfig_mirrored(wslconfig)

    host_ip: Optional[str] = None
    for ns in nameservers:
        if not is_loopback_host(ns):
            host_ip = ns
            break
    if mirrored is None and nameservers and all(is_loopback_host(ns) for ns in nameservers):
        # Mirrored networking / DNS tunneling exposes a loopback resolver.
        mirrored = True

    candidates: List[Tuple[str, str]] = []
    if proxy_urls is None:
        for name in _WSL_PROXY_ENV:
            if environ.get(name):
                candidates.append((name, str(environ[name])))
    elif isinstance(proxy_urls, Mapping):
        candidates.extend((str(k), str(v)) for k, v in proxy_urls.items() if v)
    else:
        candidates.extend(("proxy[%d]" % i, str(v)) for i, v in enumerate(proxy_urls) if v)

    conflicts: List[WslProxyConflict] = []
    notes: List[str] = []
    seen = set()
    for name, value in candidates:
        _register_userinfo(value)
        host = proxy_host(value)
        red = str(redact_text(value))
        if not is_loopback_host(host):
            continue
        key = (name.lower(), red)
        if key in seen:
            continue
        seen.add(key)
        if wsl.is_wsl:
            if mirrored:
                level, code = "info", "wsl-loopback-proxy-mirrored"
                msg = ("%s=%s points to loopback %s inside WSL; mirrored networking appears to be enabled, "
                       "so localhost is shared with Windows and this usually works." % (name, red, host))
            else:
                level, code = "warning", "wsl-loopback-proxy"
                hint = ("the Windows host IP %s (nameserver in /etc/resolv.conf)" % host_ip) if host_ip \
                    else "the Windows host IP (nameserver in /etc/resolv.conf)"
                msg = ("%s=%s points to loopback %s inside WSL%s. In WSL2 NAT mode 127.0.0.1/localhost is the "
                       "Linux VM, not Windows, so a proxy listening on the Windows loopback is unreachable. "
                       "Use %s, allow LAN connections in the proxy, or enable mirrored networking "
                       "(networkingMode=mirrored in .wslconfig)."
                       % (name, red, host, " 2" if wsl.version == 2 else "", hint))
        else:
            level, code = "info", "loopback-proxy"
            msg = ("%s=%s uses loopback proxy %s; this works only if the proxy listens in the same network "
                   "namespace." % (name, red, host))
        conflicts.append(WslProxyConflict(name, red, str(host), level, code, str(redact_text(msg))))

    if wsl.is_wsl and not nameservers:
        notes.append("No nameserver entries found in resolv.conf; Windows host IP unknown.")
    return {
        "wsl": wsl.to_dict(),
        "nameservers": nameservers,
        "windows_host_ip": host_ip,
        "mirrored_networking": mirrored,
        "conflicts": [c.to_dict() for c in conflicts],
        "notes": notes,
    }


# --------------------------------------------------------------------------
# Terminal encoding helpers
# --------------------------------------------------------------------------

@dataclass
class TerminalEncodingInfo:
    encoding: str
    normalized: str
    unicode_safe: bool
    is_legacy_windows_codepage: bool
    is_tty: bool
    source: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


_LEGACY_CODEPAGES = {
    "cp936", "gbk", "cp950", "big5", "cp1252", "cp1250", "cp1251", "cp1253", "cp1254",
    "cp1255", "cp1256", "cp1257", "cp1258", "cp437", "cp850", "cp932", "shift-jis", "shift_jis",
    "cp949", "euc-kr", "ascii", "us-ascii", "latin-1", "iso8859-1", "iso-8859-1",
}


def _normalize_encoding(name: Optional[str]) -> str:
    if not name:
        return "utf-8"
    n = name.strip().lower().replace("_", "-")
    aliases = {"utf8": "utf-8", "utf-8-sig": "utf-8", "cp65001": "utf-8", "65001": "utf-8",
               "gb2312": "gbk", "936": "cp936", "ms936": "cp936"}
    return aliases.get(n, n)


def detect_terminal_encoding(stream: Any = None, env: Optional[Mapping[str, str]] = None) -> TerminalEncodingInfo:
    """Detect the encoding used by *stream* (default ``sys.stdout``)."""
    environ: Mapping[str, str] = os.environ if env is None else env
    if stream is None:
        stream = sys.stdout
    encoding: Optional[str] = None
    source = "default"
    if environ.get("PYTHONIOENCODING"):
        encoding = environ["PYTHONIOENCODING"].split(":", 1)[0]
        source = "PYTHONIOENCODING"
    elif getattr(stream, "encoding", None):
        encoding = stream.encoding
        source = "stream.encoding"
    else:
        try:
            import locale

            encoding = locale.getpreferredencoding(False)
            source = "locale"
        except Exception:  # pragma: no cover - defensive
            encoding = "utf-8"
    norm = _normalize_encoding(encoding)
    try:
        "\u2713\u4e2d\u6587\u2014".encode(norm)
        unicode_safe = True
    except (LookupError, UnicodeEncodeError):
        unicode_safe = False
    if norm in ("utf-8", "utf-16", "utf-32"):
        unicode_safe = True
    try:
        is_tty = bool(stream.isatty())
    except Exception:
        is_tty = False
    legacy = norm in _LEGACY_CODEPAGES or (norm.startswith("cp") and norm != "cp65001")
    return TerminalEncodingInfo(str(encoding or ""), norm, unicode_safe, legacy, is_tty, source)


def configure_utf8_streams(streams: Optional[Iterable[Any]] = None, errors: str = "replace") -> Dict[str, bool]:
    """Try to switch text streams to UTF-8; never raises.

    Returns a mapping of stream label to whether reconfiguration succeeded.
    """
    if streams is None:
        streams = [sys.stdout, sys.stderr]
    result: Dict[str, bool] = {}
    for idx, stream in enumerate(streams):
        label = getattr(stream, "name", None) or "stream"
        ok = False
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors=errors)
                ok = True
            except Exception:
                ok = False
        result["%s#%d" % (label, idx)] = ok
    return result


_ASCII_FALLBACKS = {
    "\u2713": "OK", "\u2714": "OK", "\u2717": "X", "\u2718": "X", "\u2192": "->", "\u2190": "<-",
    "\u2022": "*", "\u2013": "-", "\u2014": "-", "\u2018": "'", "\u2019": "'", "\u201c": '"',
    "\u201d": '"', "\u2026": "...", "\u26a0": "!", "\u00a0": " ",
}


def sanitize_for_encoding(text: Any, encoding: Optional[str] = None, ascii_fallback: bool = True) -> str:
    """Return *text* that can be encoded with *encoding* without errors.

    Characters not representable in the target encoding are replaced by readable
    ASCII fallbacks when available, otherwise by ``?`` (or a ``\\uXXXX`` escape
    when *ascii_fallback* is False).
    """
    s = text if isinstance(text, str) else str(text)
    enc = _normalize_encoding(encoding) if encoding else "ascii"
    try:
        s.encode(enc)
        return s
    except LookupError:
        enc = "ascii"
    except UnicodeEncodeError:
        pass
    out: List[str] = []
    for ch in s:
        try:
            ch.encode(enc)
            out.append(ch)
            continue
        except UnicodeEncodeError:
            pass
        replacement = _ASCII_FALLBACKS.get(ch) if ascii_fallback else None
        if replacement is None:
            replacement = "?" if ascii_fallback else ch.encode("ascii", "backslashreplace").decode("ascii")
        try:
            replacement.encode(enc)
        except UnicodeEncodeError:  # pragma: no cover - exotic encodings
            replacement = "?"
        out.append(replacement)
    return "".join(out)


def safe_write(text: Any, stream: Any = None, end: str = "\n") -> bool:
    """Write *text* to *stream* without ever raising ``UnicodeEncodeError``."""
    if stream is None:
        stream = sys.stdout
    s = (text if isinstance(text, str) else str(text)) + end
    try:
        stream.write(s)
        return True
    except UnicodeEncodeError:
        pass
    except Exception:
        return False
    encoding = getattr(stream, "encoding", None) or "ascii"
    safe = sanitize_for_encoding(s, encoding)
    try:
        stream.write(safe)
        return True
    except Exception:
        buffer = getattr(stream, "buffer", None)
        if buffer is not None:
            try:
                buffer.write(safe.encode("ascii", "replace"))
                return True
            except Exception:
                return False
        return False
