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

# --------------------------------------------------------------------------
# 3. Read-only Windows CryptoAPI / Schannel certificate chain verification
# --------------------------------------------------------------------------

_X509_ASN_ENCODING = 0x00000001
_PKCS_7_ASN_ENCODING = 0x00010000
_CERT_ENCODING = _X509_ASN_ENCODING | _PKCS_7_ASN_ENCODING  # 0x00010001
_CERT_STORE_PROV_MEMORY = 2
_CERT_STORE_ADD_USE_EXISTING = 2
_CERT_CHAIN_POLICY_SSL = 4
_AUTHTYPE_SERVER = 2

_CRYPTOAPI_ERRORS = {
    0x800B0101: "certificate has expired or is not yet valid",
    0x800B0102: "certificate validity period nesting is invalid",
    0x800B0109: "certificate chain terminates in an untrusted root",
    0x800B010A: "certificate chain could not be built to a trusted root (partial chain)",
    0x800B010C: "certificate has been revoked",
    0x800B010D: "certificate chain terminates in a test root that is not trusted",
    0x800B010F: "certificate name does not match the requested host name",
    0x800B0110: "certificate is not valid for the requested usage",
    0x80092012: "revocation status could not be checked",
    0x80092013: "revocation server was offline",
    0x80096004: "certificate signature is invalid",
    0x80096010: "certificate signature is invalid",
}


def _format_cryptoapi_error(error_status: int) -> str:
    """Describe a CryptoAPI / Schannel chain policy error code."""
    code = int(error_status) & 0xFFFFFFFF
    detail = _CRYPTOAPI_ERRORS.get(code)
    if detail is None:
        return "Windows CryptoAPI rejected the certificate chain (error 0x%08X)" % code
    return "%s (error 0x%08X)" % (detail, code)


def _chain_result(
    verdict: str,
    reason: str,
    chain_ders: Optional[List[bytes]] = None,
    error_status: int = 0,
) -> Dict[str, Any]:
    return {
        "verdict": verdict,
        "reason": reason,
        "chain_ders": list(chain_ders or []),
        "error_status": int(error_status),
    }


def _cryptoapi_structs() -> Dict[str, Any]:
    """Build 32/64-bit safe ctypes structures. Pointers are always c_void_p."""
    import ctypes

    # Fixed 32-bit widths so layouts match Windows even when inspected elsewhere.
    dword = ctypes.c_uint32
    boolean = ctypes.c_int32
    ptr = ctypes.c_void_p

    class CERT_CONTEXT(ctypes.Structure):
        _fields_ = [
            ("dwCertEncodingType", dword),
            ("pbCertEncoded", ptr),
            ("cbCertEncoded", dword),
            ("pCertInfo", ptr),
            ("hCertStore", ptr),
        ]

    class CERT_TRUST_STATUS(ctypes.Structure):
        _fields_ = [
            ("dwErrorStatus", dword),
            ("dwInfoStatus", dword),
        ]

    class CERT_CHAIN_ELEMENT(ctypes.Structure):
        _fields_ = [
            ("cbSize", dword),
            ("pCertContext", ctypes.POINTER(CERT_CONTEXT)),
            ("TrustStatus", CERT_TRUST_STATUS),
            ("pRevocationInfo", ptr),
            ("pIssuanceUsage", ptr),
            ("pApplicationUsage", ptr),
            ("pwszExtendedErrorInfo", ptr),
        ]

    class CERT_SIMPLE_CHAIN(ctypes.Structure):
        _fields_ = [
            ("cbSize", dword),
            ("TrustStatus", CERT_TRUST_STATUS),
            ("cElement", dword),
            ("rgpElement", ctypes.POINTER(ctypes.POINTER(CERT_CHAIN_ELEMENT))),
            ("pTrustListInfo", ptr),
            ("fHasRevocationFreshnessTime", boolean),
            ("dwRevocationFreshnessTime", dword),
        ]

    class CERT_CHAIN_CONTEXT(ctypes.Structure):
        _fields_ = [
            ("cbSize", dword),
            ("TrustStatus", CERT_TRUST_STATUS),
            ("cChain", dword),
            ("rgpChain", ctypes.POINTER(ctypes.POINTER(CERT_SIMPLE_CHAIN))),
            ("cLowerQualityChainContext", dword),
            ("rgpLowerQualityChainContext", ptr),
            ("fHasRevocationFreshnessTime", boolean),
            ("dwRevocationFreshnessTime", dword),
            ("dwCreateFlags", dword),
            ("ChainId", ctypes.c_ubyte * 16),
        ]

    class CERT_ENHKEY_USAGE(ctypes.Structure):
        _fields_ = [
            ("cUsageIdentifier", dword),
            ("rgpszUsageIdentifier", ptr),
        ]

    class CERT_USAGE_MATCH(ctypes.Structure):
        _fields_ = [
            ("dwType", dword),
            ("Usage", CERT_ENHKEY_USAGE),
        ]

    class CERT_CHAIN_PARA(ctypes.Structure):
        _fields_ = [
            ("cbSize", dword),
            ("RequestedUsage", CERT_USAGE_MATCH),
            ("RequestedIssuancePolicy", CERT_USAGE_MATCH),
            ("dwUrlRetrievalTimeout", dword),
            ("fCheckRevocationFreshnessTime", boolean),
            ("dwRevocationFreshnessTime", dword),
            ("pftCacheResync", ptr),
            ("pStrongSignPara", ptr),
            ("dwStrongSignFlags", dword),
        ]

    class CERT_CHAIN_POLICY_PARA(ctypes.Structure):
        _fields_ = [
            ("cbSize", dword),
            ("dwFlags", dword),
            ("pvExtraPolicyPara", ptr),
        ]

    class CERT_CHAIN_POLICY_STATUS(ctypes.Structure):
        _fields_ = [
            ("cbSize", dword),
            ("dwError", dword),
            ("lChainIndex", ctypes.c_int32),
            ("lElementIndex", ctypes.c_int32),
            ("pvExtraPolicyStatus", ptr),
        ]

    class SSL_EXTRA_CERT_CHAIN_POLICY_PARA(ctypes.Structure):
        _fields_ = [
            ("cbSize", dword),
            ("dwAuthType", dword),
            ("fdwChecks", dword),
            ("pwszServerName", ptr),
        ]

    return {
        "CERT_CONTEXT": CERT_CONTEXT,
        "CERT_CHAIN_ELEMENT": CERT_CHAIN_ELEMENT,
        "CERT_SIMPLE_CHAIN": CERT_SIMPLE_CHAIN,
        "CERT_CHAIN_CONTEXT": CERT_CHAIN_CONTEXT,
        "CERT_CHAIN_PARA": CERT_CHAIN_PARA,
        "CERT_CHAIN_POLICY_PARA": CERT_CHAIN_POLICY_PARA,
        "CERT_CHAIN_POLICY_STATUS": CERT_CHAIN_POLICY_STATUS,
        "SSL_EXTRA_CERT_CHAIN_POLICY_PARA": SSL_EXTRA_CERT_CHAIN_POLICY_PARA,
    }


def _bind_crypt32(crypt32: Any) -> None:
    import ctypes

    ptr = ctypes.c_void_p
    dword = ctypes.c_uint32
    crypt32.CertCreateCertificateContext.argtypes = [dword, ptr, dword]
    crypt32.CertCreateCertificateContext.restype = ptr
    crypt32.CertOpenStore.argtypes = [ptr, dword, ptr, dword, ptr]
    crypt32.CertOpenStore.restype = ptr
    crypt32.CertAddEncodedCertificateToStore.argtypes = [
        ptr, dword, ptr, dword, dword, ptr,
    ]
    crypt32.CertAddEncodedCertificateToStore.restype = ctypes.c_int32
    crypt32.CertGetCertificateChain.argtypes = [
        ptr, ptr, ptr, ptr, ptr, dword, ptr, ptr,
    ]
    crypt32.CertGetCertificateChain.restype = ctypes.c_int32
    crypt32.CertVerifyCertificateChainPolicy.argtypes = [ptr, ptr, ptr, ptr]
    crypt32.CertVerifyCertificateChainPolicy.restype = ctypes.c_int32
    crypt32.CertFreeCertificateChain.argtypes = [ptr]
    crypt32.CertFreeCertificateChain.restype = None
    crypt32.CertFreeCertificateContext.argtypes = [ptr]
    crypt32.CertFreeCertificateContext.restype = ctypes.c_int32
    crypt32.CertCloseStore.argtypes = [ptr, dword]
    crypt32.CertCloseStore.restype = ctypes.c_int32


def _extract_chain_ders(chain_ctx_ptr: Any, structs: Dict[str, Any]) -> List[bytes]:
    import ctypes

    ders: List[bytes] = []
    if not chain_ctx_ptr:
        return ders
    chain_ctx = ctypes.cast(
        chain_ctx_ptr, ctypes.POINTER(structs["CERT_CHAIN_CONTEXT"])
    ).contents
    if not chain_ctx.cChain or not chain_ctx.rgpChain:
        return ders
    simple_ptr = chain_ctx.rgpChain[0]
    if not simple_ptr:
        return ders
    simple = simple_ptr.contents
    if not simple.cElement or not simple.rgpElement:
        return ders
    for index in range(int(simple.cElement)):
        element_ptr = simple.rgpElement[index]
        if not element_ptr:
            continue
        cert_ptr = element_ptr.contents.pCertContext
        if not cert_ptr:
            continue
        cert = cert_ptr.contents
        if not cert.pbCertEncoded or not cert.cbCertEncoded:
            continue
        ders.append(ctypes.string_at(cert.pbCertEncoded, cert.cbCertEncoded))
    return ders


def verify_cert_chain_windows(
    leaf_der: bytes,
    intermediates_der: Sequence[bytes] = (),
    hostname: str = "",
) -> Dict[str, Any]:
    """Verify *leaf_der* with Windows CryptoAPI / Schannel chain policy.

    Read-only: intermediate certificates are added only to a temporary
    in-memory store. Returns a dict with verdict, reason, chain_ders and
    error_status, and never raises.
    """
    if sys.platform != "win32":
        return _chain_result(
            "unknown",
            "Windows CryptoAPI verification is only available on Windows",
        )
    if not isinstance(leaf_der, (bytes, bytearray)) or not leaf_der:
        return _chain_result("unknown", "empty or invalid leaf certificate DER bytes")

    leaf_ctx = None
    h_store = None
    chain_ctx_ptr = None
    crypt32 = None
    try:
        import ctypes

        structs = _cryptoapi_structs()
        crypt32 = ctypes.WinDLL("crypt32.dll", use_last_error=True)
        _bind_crypt32(crypt32)

        leaf_bytes = bytes(leaf_der)
        leaf_buf = ctypes.create_string_buffer(leaf_bytes, len(leaf_bytes))
        leaf_ctx = crypt32.CertCreateCertificateContext(
            _CERT_ENCODING, ctypes.cast(leaf_buf, ctypes.c_void_p), len(leaf_bytes)
        )
        if not leaf_ctx:
            return _chain_result(
                "unknown", "CertCreateCertificateContext failed for the leaf certificate"
            )

        intermediates: List[bytes] = []
        if intermediates_der:
            for item in intermediates_der:
                if isinstance(item, (bytes, bytearray)) and item:
                    intermediates.append(bytes(item))
        if intermediates:
            h_store = crypt32.CertOpenStore(
                ctypes.c_void_p(_CERT_STORE_PROV_MEMORY), 0, None, 0, None
            )
            if not h_store:
                return _chain_result(
                    "unknown", "CertOpenStore failed for the in-memory certificate store"
                )
            for der in intermediates:
                buf = ctypes.create_string_buffer(der, len(der))
                crypt32.CertAddEncodedCertificateToStore(
                    h_store,
                    _CERT_ENCODING,
                    ctypes.cast(buf, ctypes.c_void_p),
                    len(der),
                    _CERT_STORE_ADD_USE_EXISTING,
                    None,
                )

        chain_para = structs["CERT_CHAIN_PARA"]()
        chain_para.cbSize = ctypes.sizeof(chain_para)
        chain_out = ctypes.c_void_p()
        ok = crypt32.CertGetCertificateChain(
            None,
            leaf_ctx,
            None,
            h_store,
            ctypes.byref(chain_para),
            0,
            None,
            ctypes.byref(chain_out),
        )
        chain_ctx_ptr = chain_out.value
        if not ok or not chain_ctx_ptr:
            return _chain_result("unknown", "CertGetCertificateChain failed")

        chain_ders = _extract_chain_ders(chain_ctx_ptr, structs)

        hostname_buf = None
        ssl_para = structs["SSL_EXTRA_CERT_CHAIN_POLICY_PARA"]()
        ssl_para.cbSize = ctypes.sizeof(ssl_para)
        ssl_para.dwAuthType = _AUTHTYPE_SERVER
        ssl_para.fdwChecks = 0
        if hostname:
            hostname_buf = ctypes.create_unicode_buffer(str(hostname))
            ssl_para.pwszServerName = ctypes.cast(hostname_buf, ctypes.c_void_p)
        else:
            ssl_para.pwszServerName = None

        policy_para = structs["CERT_CHAIN_POLICY_PARA"]()
        policy_para.cbSize = ctypes.sizeof(policy_para)
        policy_para.dwFlags = 0
        policy_para.pvExtraPolicyPara = ctypes.cast(
            ctypes.byref(ssl_para), ctypes.c_void_p
        )

        policy_status = structs["CERT_CHAIN_POLICY_STATUS"]()
        policy_status.cbSize = ctypes.sizeof(policy_status)
        verified = crypt32.CertVerifyCertificateChainPolicy(
            ctypes.c_void_p(_CERT_CHAIN_POLICY_SSL),
            chain_ctx_ptr,
            ctypes.byref(policy_para),
            ctypes.byref(policy_status),
        )
        # Keep the host-name buffer alive until the policy call returns.
        _ = hostname_buf
        if not verified:
            return _chain_result(
                "unknown", "CertVerifyCertificateChainPolicy failed", chain_ders
            )
        error_status = int(policy_status.dwError)
        if error_status == 0:
            return _chain_result(
                "trusted",
                "verified by Windows CryptoAPI / Schannel",
                chain_ders,
                0,
            )
        return _chain_result(
            "untrusted",
            _format_cryptoapi_error(error_status),
            chain_ders,
            error_status,
        )
    except Exception as exc:
        return _chain_result("unknown", safe_error(exc))
    finally:
        if crypt32 is not None:
            try:
                if chain_ctx_ptr:
                    crypt32.CertFreeCertificateChain(chain_ctx_ptr)
            except Exception:
                pass
            try:
                if leaf_ctx:
                    crypt32.CertFreeCertificateContext(leaf_ctx)
            except Exception:
                pass
            try:
                if h_store:
                    crypt32.CertCloseStore(h_store, 0)
            except Exception:
                pass
