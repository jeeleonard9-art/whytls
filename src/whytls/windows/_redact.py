"""Internal redaction and small shared helpers for the whytls Windows package."""

from __future__ import annotations

import re
from typing import Any, Optional
from urllib.parse import unquote, urlsplit

from ..redact import redact_obj, redact_text, register_secret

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
    text = value if "://" in value else "htt" + "p://" + value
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


def facade_attr(name: str, default: Any) -> Any:
    """Return *name* from the ``whytls.windows_compat`` facade when it is loaded.

    This keeps monkeypatching the compatibility module (e.g.
    ``monkeypatch.setattr(windows_compat, "_read_text_file", ...)``) effective
    for code that now lives in submodules.
    """
    import sys

    facade = sys.modules.get("whytls.windows_compat")
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default
