"""Shared data structures for whytls."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional


@dataclass
class ProxyEntry:
    """One proxy-related setting discovered from one source."""

    source: str  # env | os | git | npm | pip
    name: str  # e.g. HTTPS_PROXY, http.proxy, ProxyServer
    value: str
    origin: str = ""  # file path / registry key / "environment"
    kind: str = "proxy"  # proxy | no_proxy | pac | flag | tls
    scope: str = ""  # URL scope for git http.<url>.* keys

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Finding:
    """A conflict, pitfall or security warning."""

    level: str  # error | warning | info
    code: str
    message: str
    sources: List[str] = field(default_factory=list)
    suggested_fix: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        if d.get("suggested_fix") is None:
            d.pop("suggested_fix", None)
        return d


@dataclass
class RouteDecision:
    client: str
    decision: str  # proxy | direct
    proxy: Optional[str]
    proxy_source: Optional[str]
    no_proxy: Optional[str]
    no_proxy_source: Optional[str]
    reason: str
    matched_rule: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TunAdapter:
    """An active TUN/VPN virtual network adapter discovered read-only."""

    name: str
    description: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
