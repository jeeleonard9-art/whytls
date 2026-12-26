"""Read-only detection of Windows TUN / VPN virtual adapters."""

from __future__ import annotations

import re
import sys
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from ._redact import redact_value

_IF_TYPE_NAMES = {
    6: "ethernet",
    23: "ppp",
    24: "loopback",
    53: "proprietary_virtual",
    71: "wifi",
    131: "tunnel",
}

_EXCLUDED_PATTERNS = (
    re.compile(r"hyper-v\s+default\s+switch", re.I),
    re.compile(r"vethernet\s*\(wsl", re.I),
    re.compile(r"vethernet\s*\(default\s+switch\)", re.I),
    re.compile(r"hyper-v\s+virtual\s+ethernet", re.I),
    re.compile(r"\bbluetooth\b", re.I),
    re.compile(r"wan\s+miniport", re.I),
    re.compile(r"microsoft\s+kernel\s+debug", re.I),
    re.compile(r"vmware\s+virtual\s+ethernet", re.I),
    re.compile(r"virtualbox\s+host-only", re.I),
)

# Word-boundary safe TUN/VPN markers. "tun" must not match "Tuned" or "Fortune".
_VPN_PATTERNS = (
    re.compile(r"clash\s*verge", re.I),
    re.compile(r"clash\s*nyanpasu", re.I),
    re.compile(r"flclash", re.I),
    re.compile(r"clashmeta", re.I),
    re.compile(r"\bclash\b", re.I),
    re.compile(r"\bmihomo\b", re.I),
    re.compile(r"sing-box", re.I),
    re.compile(r"\bsingbox\b", re.I),
    re.compile(r"\bwintun\b", re.I),
    re.compile(r"\bwireguard\b", re.I),
    re.compile(r"\btailscale\b", re.I),
    re.compile(r"\bopenvpn\b", re.I),
    re.compile(r"tap-windows", re.I),
    re.compile(r"tap-win32", re.I),
    re.compile(r"\bv2rayn\b", re.I),
    re.compile(r"\bneko(?:ray|box)\b", re.I),
    re.compile(r"\bhiddify\b", re.I),
    re.compile(r"\butun\d*\b", re.I),
    re.compile(r"\btun\d*\b", re.I),
    re.compile(r"\bzerotier\b", re.I),
    re.compile(r"cloudflare\s*warp", re.I),
    re.compile(r"\bprotonvpn\b", re.I),
    re.compile(r"\bmullvad\b", re.I),
    re.compile(r"\bnordlynx\b", re.I),
    re.compile(r"\banyconnect\b", re.I),
    re.compile(r"\bglobalprotect\b", re.I),
    re.compile(r"\bfortinet\b", re.I),
    re.compile(r"pulse\s*secure", re.I),
)

# Restrict "Meta" matching to adapter names (e.g. "Meta", "Meta TUN", "Meta 2")
# so ordinary NIC descriptions like "Something Meta data" are never matched.
_META_NAME_PATTERN = re.compile(r"^\s*meta(?:[\s_-]*(?:tun\d*|\d+))?\s*$", re.I)


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _clean(value: Any) -> str:
    text = _as_text(value).strip()
    cleaned = redact_value(text)
    return cleaned if isinstance(cleaned, str) else text


def _is_active(oper_status: Any) -> bool:
    if isinstance(oper_status, bool):
        return False
    if isinstance(oper_status, int):
        return oper_status == 1
    if isinstance(oper_status, str):
        return oper_status.strip().lower() == "up"
    return False


def _normalize_if_type(value: Any) -> str:
    if value is None or value == "":
        return "unknown"
    if isinstance(value, bool):
        return "unknown"
    number: Optional[int] = None
    if isinstance(value, int):
        number = value
    elif isinstance(value, str):
        text = value.strip()
        lowered = text.lower()
        if lowered in set(_IF_TYPE_NAMES.values()):
            return lowered
        try:
            number = int(text, 0)
        except ValueError:
            return text
    if number is None:
        return _as_text(value)
    return _IF_TYPE_NAMES.get(number, str(number))


def _if_type_number(value: Any) -> Optional[int]:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        try:
            return int(text, 0)
        except ValueError:
            lowered = text.lower()
            for number, name in _IF_TYPE_NAMES.items():
                if lowered == name:
                    return number
    return None


def _matches_any(text: str, patterns: Sequence[Any]) -> bool:
    return any(pattern.search(text) for pattern in patterns)


def classify_tun_adapters(
    adapters: Sequence[Mapping[str, Any]],
) -> List[Dict[str, str]]:
    """Return active TUN/VPN adapters from adapter mappings.

    Each result is ``{"name", "description", "interface_type"}``.
    Inactive adapters, loopback, ordinary Ethernet/Wi-Fi and non-VPN virtual
    switches are omitted unless the name or description identifies a TUN/VPN.
    """
    found: List[Dict[str, str]] = []
    if not adapters:
        return found
    for adapter in adapters:
        if not isinstance(adapter, Mapping):
            continue
        if not _is_active(adapter.get("oper_status")):
            continue
        name = adapter.get("name")
        if name is None or name == "":
            name = adapter.get("friendly_name")
        description = adapter.get("description")
        if_type = adapter.get("if_type", adapter.get("interface_type"))
        name_text = _as_text(name)
        desc_text = _as_text(description)
        blob = (name_text + " " + desc_text).strip()
        if_number = _if_type_number(if_type)
        vpn = _matches_any(blob, _VPN_PATTERNS) or (
            if_number != 24 and bool(_META_NAME_PATTERN.match(name_text))
        )
        if not vpn:
            if if_number in (6, 24, 71):
                continue
            if _matches_any(blob, _EXCLUDED_PATTERNS):
                continue
            if "loopback" in blob.lower():
                continue
            continue
        found.append(
            {
                "name": _clean(name_text),
                "description": _clean(desc_text),
                "interface_type": _normalize_if_type(if_type),
            }
        )
    return found


def _adapter_offsets() -> Tuple[int, int, int, int, int]:
    """Offsets of Next, Description, FriendlyName, IfType and OperStatus.

    The IP_ADAPTER_ADDRESSES prefix starts with an 8-byte Length/IfIndex
    union, then pointer fields. DWORD fields are 4 bytes on both 32-bit and
    64-bit Windows, so offsets depend only on the pointer width.
    """
    import ctypes

    ptr = ctypes.sizeof(ctypes.c_void_p)
    next_off = 8
    description_off = 8 + 7 * ptr
    friendly_off = 8 + 8 * ptr
    physical_off = 8 + 9 * ptr
    if_type_off = physical_off + 8 + 12
    oper_off = if_type_off + 4
    return next_off, description_off, friendly_off, if_type_off, oper_off


def _read_u32(buf: Any, offset: int) -> int:
    return int.from_bytes(bytes(buf[offset:offset + 4]), "little")


def _read_ptr(buf: Any, offset: int, ptr_size: int) -> int:
    return int.from_bytes(bytes(buf[offset:offset + ptr_size]), "little")


def _read_wide(address: int) -> str:
    import ctypes

    if not address:
        return ""
    try:
        return ctypes.wstring_at(address)
    except Exception:
        return ""


def _walk_adapters(buffer: Any, base_address: int) -> List[Dict[str, Any]]:
    import ctypes

    ptr_size = ctypes.sizeof(ctypes.c_void_p)
    next_off, desc_off, friendly_off, if_type_off, oper_off = _adapter_offsets()
    raw = memoryview(buffer)
    adapters: List[Dict[str, Any]] = []
    current = base_address
    seen = set()
    start = base_address
    end = base_address + len(raw)
    while current and current not in seen:
        seen.add(current)
        if current < start or current >= end:
            break
        offset = current - start
        if offset + oper_off + 4 > len(raw):
            break
        desc_ptr = _read_ptr(raw, offset + desc_off, ptr_size)
        friendly_ptr = _read_ptr(raw, offset + friendly_off, ptr_size)
        adapters.append(
            {
                "name": _read_wide(friendly_ptr),
                "description": _read_wide(desc_ptr),
                "if_type": _read_u32(raw, offset + if_type_off),
                "oper_status": _read_u32(raw, offset + oper_off),
            }
        )
        current = _read_ptr(raw, offset + next_off, ptr_size)
    return adapters


def detect_windows_tun_adapters() -> List[Dict[str, str]]:
    """Detect active Windows TUN/VPN adapters. Returns [] off Windows or on error."""
    if sys.platform != "win32":
        return []
    try:
        import ctypes

        iphlpapi = ctypes.WinDLL("iphlpapi.dll", use_last_error=True)
        get_adapters = iphlpapi.GetAdaptersAddresses
        get_adapters.argtypes = [
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        get_adapters.restype = ctypes.c_uint32

        size = ctypes.c_uint32(0)
        error_buffer_overflow = 111
        status = get_adapters(0, 0x000F, None, None, ctypes.byref(size))
        if status not in (0, error_buffer_overflow) or size.value == 0:
            return []
        buf = ctypes.create_string_buffer(size.value)
        status = get_adapters(
            0, 0x000F, None, ctypes.cast(buf, ctypes.c_void_p), ctypes.byref(size)
        )
        if status != 0:
            return []
        adapters = _walk_adapters(buf, ctypes.addressof(buf))
        return classify_tun_adapters(adapters)
    except Exception:
        return []
