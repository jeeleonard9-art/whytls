"""Windows-specific helpers for whytls, split by responsibility.

Submodules:

* ``wininet`` -- WinINET registry reading, ``ProxyServer`` / ``ProxyOverride`` parsing.
* ``certstore`` -- Windows ``ROOT`` / ``CA`` certificate store export (in-memory PEM).
* ``git_backend`` -- Git ``schannel`` vs ``openssl`` diagnostics and path inspection.
* ``wsl`` -- WSL2 detection and loopback proxy trap detection.
* ``console`` -- terminal encoding, UTF-8 stream setup and safe output.
* ``_redact`` -- internal redaction helpers shared by the submodules.

Everything is read-only and importable on Linux, macOS and Windows.
``whytls.windows_compat`` remains available as a compatibility facade.
"""

from __future__ import annotations

from ._redact import redact_structure, redact_value, safe_error
from .certstore import (
    CertExportResult,
    StoreExportStats,
    der_to_pem,
    export_windows_ca_bundle,
    export_windows_certificates,
    verify_cert_chain_windows,
)
from .console import (
    TerminalEncodingInfo,
    configure_utf8_streams,
    detect_terminal_encoding,
    safe_write,
    sanitize_for_encoding,
)
from .git_backend import (
    GitSslDiagnosis,
    PathInspection,
    diagnose_git_ssl_backend,
    inspect_windows_path,
    parse_git_config_text,
    read_git_config,
)
from .wininet import (
    INTERNET_SETTINGS_KEY,
    INTERNET_SETTINGS_ORIGIN,
    OverrideRule,
    ProxyEndpoint,
    ProxyServerConfig,
    WinInetSettings,
    is_host_bypassed,
    parse_proxy_endpoint,
    parse_proxy_override,
    parse_proxy_server,
    read_wininet_settings,
)
from .tun import classify_tun_adapters, detect_windows_tun_adapters
from .wsl import (
    WslInfo,
    WslProxyConflict,
    detect_wsl,
    detect_wsl_proxy_conflicts,
    is_loopback_host,
    parse_resolv_conf,
    proxy_host,
)

__all__ = [
    "INTERNET_SETTINGS_KEY",
    "INTERNET_SETTINGS_ORIGIN",
    "CertExportResult",
    "GitSslDiagnosis",
    "OverrideRule",
    "PathInspection",
    "ProxyEndpoint",
    "ProxyServerConfig",
    "StoreExportStats",
    "TerminalEncodingInfo",
    "WinInetSettings",
    "WslInfo",
    "WslProxyConflict",
    "classify_tun_adapters",
    "configure_utf8_streams",
    "der_to_pem",
    "detect_terminal_encoding",
    "detect_windows_tun_adapters",
    "detect_wsl",
    "detect_wsl_proxy_conflicts",
    "diagnose_git_ssl_backend",
    "export_windows_ca_bundle",
    "export_windows_certificates",
    "inspect_windows_path",
    "is_host_bypassed",
    "is_loopback_host",
    "parse_git_config_text",
    "parse_proxy_endpoint",
    "parse_proxy_override",
    "parse_proxy_server",
    "parse_resolv_conf",
    "proxy_host",
    "read_git_config",
    "read_wininet_settings",
    "redact_structure",
    "redact_value",
    "safe_error",
    "safe_write",
    "sanitize_for_encoding",
    "verify_cert_chain_windows",
]
