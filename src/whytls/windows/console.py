"""Windows terminal encoding detection, UTF-8 stream setup and safe output."""

from __future__ import annotations

import os
import sys
from dataclasses import asdict, dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional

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
