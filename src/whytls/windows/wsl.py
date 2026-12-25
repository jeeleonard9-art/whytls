"""WSL2 detection and loopback proxy trap detection."""

from __future__ import annotations

import ipaddress
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple, Union

from ..redact import redact_text
from ._redact import _register_userinfo, facade_attr, redact_structure
from .wininet import _split_host_port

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
        proc_version = facade_attr("_read_text_file", _read_text_file)(proc_version_path) or ""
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
        resolv_conf = facade_attr("_read_text_file", _read_text_file)(resolv_conf_path) or ""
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
