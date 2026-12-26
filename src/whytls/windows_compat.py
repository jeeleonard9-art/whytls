"""Compatibility facade for the Windows helpers, now implemented in :mod:`whytls.windows`.

The implementation lives in the :mod:`whytls.windows` subpackage:

* ``whytls.windows.wininet`` -- WinINET registry and proxy parsing
* ``whytls.windows.certstore`` -- certificate store export (in-memory PEM)
* ``whytls.windows.git_backend`` -- Git schannel / openssl diagnostics
* ``whytls.windows.wsl`` -- WSL2 loopback proxy detection
* ``whytls.windows.console`` -- terminal encoding and safe output

All public and private names of the original module are re-exported here, so
existing imports such as ``from whytls.windows_compat import read_wininet_settings``
keep working. Private helpers that tests monkeypatch on this module
(``_read_text_file``, ``_default_git_runner``) are looked up here at call time by
the submodules.
"""

from __future__ import annotations

import shutil  # noqa: F401  (tests patch whytls.windows_compat.shutil.which)
import sys  # noqa: F401

from .windows import __all__ as _package_all
from .windows._redact import (  # noqa: F401
    _coerce_bool,
    _redact,
    _register_userinfo,
    redact_structure,
    redact_value,
    safe_error,
)
from .windows.certstore import (  # noqa: F401
    CertExportResult,
    StoreExportStats,
    _der_structure_ok,
    der_to_pem,
    export_windows_ca_bundle,
    export_windows_certificates,
    verify_cert_chain_windows,
)
from .windows.console import (  # noqa: F401
    TerminalEncodingInfo,
    _normalize_encoding,
    configure_utf8_streams,
    detect_terminal_encoding,
    safe_write,
    sanitize_for_encoding,
)
from .windows.git_backend import (  # noqa: F401
    GitSslDiagnosis,
    PathInspection,
    _default_git_runner,
    _git_unescape,
    _is_git_ssl_key,
    diagnose_git_ssl_backend,
    inspect_windows_path,
    parse_git_config_text,
    read_git_config,
)
from .windows.tun import (  # noqa: E402,F401
    classify_tun_adapters,
    detect_windows_tun_adapters,
)
from .windows.wininet import (  # noqa: F401
    INTERNET_SETTINGS_KEY,
    INTERNET_SETTINGS_ORIGIN,
    OverrideRule,
    ProxyEndpoint,
    ProxyServerConfig,
    WinInetSettings,
    _is_cidr,
    _looks_per_protocol,
    _normalize_host,
    _read_registry_values,
    _rule_matches,
    _split_host_port,
    _strip_rule_decoration,
    is_host_bypassed,
    parse_proxy_endpoint,
    parse_proxy_override,
    parse_proxy_server,
    read_wininet_settings,
)
from .windows.wsl import (  # noqa: F401
    WslInfo,
    WslProxyConflict,
    _read_text_file,
    _wslconfig_mirrored,
    detect_wsl,
    detect_wsl_proxy_conflicts,
    is_loopback_host,
    parse_resolv_conf,
    proxy_host,
)

# Remaining module-level names of the original module (stdlib modules, typing
# aliases, shared helpers and private constants), re-exported for compatibility.
import base64  # noqa: E402,F401
import fnmatch  # noqa: E402,F401
import ipaddress  # noqa: E402,F401
import os  # noqa: E402,F401
import re  # noqa: E402,F401
import ssl  # noqa: E402,F401
import subprocess  # noqa: E402,F401
from dataclasses import asdict, dataclass, field, replace  # noqa: E402,F401
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union  # noqa: E402,F401
from urllib.parse import unquote, urlsplit  # noqa: E402,F401

from .models import Finding  # noqa: E402,F401
from .redact import MASK, redact_obj, redact_text, register_secret  # noqa: E402,F401
from .windows.console import _ASCII_FALLBACKS, _LEGACY_CODEPAGES  # noqa: E402,F401
from .windows.git_backend import _DRIVE_RE, _GIT_DISPLAY, _GIT_SSL_KEYS, _MSYS_RE, _WSL_RE  # noqa: E402,F401
from .windows.wininet import _KNOWN_PROXY_SCHEMES, _SCHEME_RE, _SINGLE_FORM_SCHEMES  # noqa: E402,F401
from .windows.wsl import _WSL_PROXY_ENV  # noqa: E402,F401

__all__ = list(_package_all)
