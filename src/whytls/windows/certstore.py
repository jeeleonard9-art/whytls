"""Windows ROOT/CA certificate store export to an in-memory PEM bundle."""

from __future__ import annotations

import base64
import ssl
import sys
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

from ..redact import redact_text
from ._redact import redact_structure, safe_error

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
