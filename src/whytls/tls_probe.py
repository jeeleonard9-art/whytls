"""Read-only TLS handshake probe (direct or via HTTP CONNECT proxy).

The probe opens a TCP connection, optionally tunnels through a proxy with
CONNECT, performs a TLS handshake and closes the connection. No HTTP request
is sent to the target.
"""

from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import os
import platform
import re
import socket
import ssl
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import unquote, urlsplit

from .redact import redact_text, register_secret

MITM_HINTS = (
    "zscaler", "fortinet", "fortigate", "blue coat", "bluecoat", "palo alto", "charles",
    "mitmproxy", "fiddler", "kaspersky", "eset", "avast", "avg ", "bitdefender", "sophos",
    "checkpoint", "check point", "cisco umbrella", "netskope", "proxy", "do_not_trust",
    "squid", "burp", "portswigger", "forcepoint", "mcafee", "symantec", "websense",
)


class ProbeError(Exception):
    def __init__(self, stage: str, message: str):
        super().__init__(message)
        self.stage = stage
        self.message = message


def _valid_bracketed_ipv6(host: str) -> bool:
    """True if a bracketed proxy host is a real IPv6 address (optional %zone)."""
    import ipaddress

    addr = host.split("%", 1)[0]
    if not addr:
        return False
    try:
        ipaddress.IPv6Address(addr)
    except ValueError:
        return False
    return True


def parse_proxy_url(proxy_url: str) -> Tuple[str, Optional[str], str, int]:
    """Split a proxy URL into (scheme, userinfo, host, port).

    Tolerates unencoded '/', '?', '#', '@' inside passwords by separating the
    userinfo at the rightmost credential '@' (same logic as redaction) before
    parsing host and port. Raises ProbeError with a generic message (never the
    raw value) when the proxy URL cannot be parsed.
    """
    from .redact import _PROXY_MALFORMED_SCHEME_RE, extract_userinfo

    value = (proxy_url or "").strip()
    userinfo = extract_userinfo(value)
    if _PROXY_MALFORMED_SCHEME_RE.match(value):
        raise ProbeError("proxy", "proxy URL has a malformed scheme separator (expected '://')")
    scheme = "http"
    rest = value
    if "://" in value:
        scheme, rest = value.split("://", 1)
        scheme = scheme.lower() or "http"
    if "@" in rest:
        if userinfo is None:
            raise ProbeError("proxy", "proxy URL contains credentials but no valid host (malformed proxy setting)")
        hostport = rest[rest.rfind("@") + 1:]
    else:
        hostport = rest
    hostport = re.split(r"[/?#]", hostport, maxsplit=1)[0]
    if not hostport:
        raise ProbeError("proxy", "proxy URL has no host (malformed proxy setting)")
    try:
        if hostport.startswith("["):
            end = hostport.find("]")
            if end == -1:
                raise ValueError("bad ipv6")
            host = hostport[1:end]
            if not _valid_bracketed_ipv6(host):
                raise ProbeError("proxy", "invalid bracketed IPv6 host in proxy URL")
            tail = hostport[end + 1:]
            port_s = tail[1:] if tail.startswith(":") else ""
        elif hostport.count(":") == 1:
            host, port_s = hostport.rsplit(":", 1)
        elif hostport.count(":") > 1:
            host, port_s = hostport, ""  # bare IPv6 literal without brackets
        else:
            host, port_s = hostport, ""
        if port_s:
            if not port_s.isdigit():
                raise ValueError("bad port")
            port = int(port_s)
        else:
            if scheme.startswith("socks"):
                port = 1080
            elif scheme == "https":
                port = 443
            else:
                port = 80
    except ValueError:
        raise ProbeError("proxy", "proxy URL has an invalid host or port (malformed proxy setting)")
    if not host:
        raise ProbeError("proxy", "proxy URL has no host (malformed proxy setting)")
    from .redact import _valid_host_shape

    had_userinfo = "@" in rest
    check = hostport if hostport.startswith("[") else (host if not port_s else "%s:%s" % (host, port_s))
    # With credentials, a single-label host must carry an explicit port;
    # otherwise a password tail such as "ss" / "ss99" would be used as host.
    if not _valid_host_shape(check, require_port_for_label=had_userinfo):
        raise ProbeError("proxy", "proxy URL has an invalid host or port (malformed proxy setting)")
    return scheme, userinfo, host, port


def _proxy_auth_header(proxy_url: str) -> Optional[str]:
    try:
        _scheme, userinfo, _host, _port = parse_proxy_url(proxy_url)
    except ProbeError:
        return None
    if not userinfo:
        return None
    if ":" in userinfo:
        user, pwd = userinfo.split(":", 1)
    else:
        user, pwd = userinfo, ""
    user = unquote(user)
    pwd = unquote(pwd)
    if pwd:
        register_secret(pwd)
    token = base64.b64encode(("%s:%s" % (user, pwd)).encode("utf-8")).decode("ascii")
    register_secret(token)
    return ("Proxy-Authorization: Basic %s" % token) + chr(13) + chr(10)


def proxy_endpoint(proxy_url: str) -> Tuple[str, str, int]:
    scheme, _userinfo, host, port = parse_proxy_url(proxy_url)
    return scheme, host, port


_SOCKS5_REPLY_REASONS = {
    0x01: "general SOCKS server failure",
    0x02: "connection not allowed by ruleset",
    0x03: "network unreachable",
    0x04: "host unreachable",
    0x05: "connection refused",
    0x06: "TTL expired",
    0x07: "command not supported",
    0x08: "address type not supported",
}


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    """Read exactly *count* bytes from *sock* or raise ProbeError on EOF."""
    chunks: List[bytes] = []
    remaining = count
    while remaining > 0:
        data = sock.recv(remaining)
        if not data:
            raise ProbeError("proxy", "SOCKS5 proxy closed connection unexpectedly")
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def _split_socks_credentials(userinfo: Optional[str]) -> Optional[Tuple[bytes, bytes]]:
    """Decode and register optional SOCKS5 username/password credentials."""
    if not userinfo:
        return None
    if ":" in userinfo:
        user, pwd = userinfo.split(":", 1)
    else:
        user, pwd = userinfo, ""
    user = unquote(user)
    pwd = unquote(pwd)
    if user:
        register_secret(user)
    if pwd:
        register_secret(pwd)
    u_bytes = user.encode("utf-8")
    p_bytes = pwd.encode("utf-8")
    if len(u_bytes) > 255 or len(p_bytes) > 255:
        raise ProbeError("proxy", "SOCKS5 proxy credentials exceed RFC 1929 length limit")
    return u_bytes, p_bytes


def _socks5_target_address(host: str, port: int, remote_dns: bool) -> Tuple[int, bytes]:
    """Build (ATYP, DST.ADDR) for RFC 1928 CONNECT."""
    import ipaddress

    clean_host = (host or "").strip("[]")
    try:
        ip = ipaddress.ip_address(clean_host)
        return (0x01 if ip.version == 4 else 0x04), ip.packed
    except ValueError:
        pass

    if remote_dns:
        try:
            encoded = clean_host.encode("idna")
        except UnicodeError:
            raise ProbeError("proxy", "SOCKS5 target hostname could not be IDNA-encoded")
        if not encoded or len(encoded) > 255:
            raise ProbeError("proxy", "SOCKS5 target hostname length is invalid")
        return 0x03, bytes([len(encoded)]) + encoded

    # socks5:// resolves the target hostname locally before sending IP to proxy.
    try:
        infos = socket.getaddrinfo(clean_host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ProbeError("dns", "DNS resolution failed for %s: %s" % (clean_host, exc))
    for family, _socktype, _proto, _canon, sockaddr in infos:
        if family in (socket.AF_INET, socket.AF_INET6):
            ip_str = sockaddr[0].split("%", 1)[0]
            ip = ipaddress.ip_address(ip_str)
            return (0x01 if ip.version == 4 else 0x04), ip.packed
    raise ProbeError("dns", "DNS resolution returned no usable address for %s" % clean_host)


def _open_socks5_tunnel(
    host: str,
    port: int,
    scheme: str,
    userinfo: Optional[str],
    phost: str,
    pport: int,
    timeout: float,
) -> Tuple[socket.socket, str]:
    """Open a TCP tunnel through a SOCKS5 / SOCKS5H proxy (RFC 1928 / RFC 1929)."""
    creds = _split_socks_credentials(userinfo)
    try:
        sock = socket.create_connection((phost, pport), timeout=timeout)
    except socket.timeout:
        raise ProbeError("proxy", "SOCKS5 proxy connection to %s:%d timed out" % (phost, pport))
    except OSError as exc:
        raise ProbeError(
            "proxy",
            "SOCKS5 proxy connection to %s:%d failed: %s" % (phost, pport, exc.strerror or exc),
        )
    sock.settimeout(timeout)
    try:
        # 1. Greeting & method selection (RFC 1928 Section 3)
        if creds is not None:
            sock.sendall(b"\x05\x02\x00\x02")
        else:
            sock.sendall(b"\x05\x01\x00")
        ver, method = _recv_exact(sock, 2)
        if ver != 0x05:
            raise ProbeError("proxy", "SOCKS5 proxy returned invalid protocol version (0x%02x)" % ver)
        if method == 0xFF:
            raise ProbeError("proxy", "SOCKS5 proxy rejected offered authentication methods")
        if method == 0x02:
            if creds is None:
                raise ProbeError("proxy", "SOCKS5 proxy requires username/password authentication")
            u_bytes, p_bytes = creds
            auth_pkt = b"\x01" + bytes([len(u_bytes)]) + u_bytes + bytes([len(p_bytes)]) + p_bytes
            sock.sendall(auth_pkt)
            auth_ver, status = _recv_exact(sock, 2)
            if auth_ver != 0x01 or status != 0x00:
                raise ProbeError("proxy", "SOCKS5 proxy authentication failed")
        elif method != 0x00:
            raise ProbeError("proxy", "SOCKS5 proxy selected unsupported auth method (0x%02x)" % method)

        # 2. CONNECT request (RFC 1928 Section 4)
        remote_dns = scheme in ("socks5h", "socks")
        atyp, dst_addr = _socks5_target_address(host, port, remote_dns=remote_dns)
        req = b"\x05\x01\x00" + bytes([atyp]) + dst_addr + port.to_bytes(2, "big")
        sock.sendall(req)

        # 3. CONNECT reply (RFC 1928 Section 6)
        rver, rep, _rsv, ratyp = _recv_exact(sock, 4)
        if rver != 0x05:
            raise ProbeError("proxy", "SOCKS5 proxy returned invalid reply version (0x%02x)" % rver)
        if rep != 0x00:
            reason = _SOCKS5_REPLY_REASONS.get(rep, "unknown error")
            raise ProbeError("proxy", "SOCKS5 CONNECT failed: %s (code 0x%02x)" % (reason, rep))
        if ratyp == 0x01:
            _recv_exact(sock, 4 + 2)
        elif ratyp == 0x04:
            _recv_exact(sock, 16 + 2)
        elif ratyp == 0x03:
            dlen = _recv_exact(sock, 1)[0]
            _recv_exact(sock, dlen + 2)
        else:
            raise ProbeError("proxy", "SOCKS5 proxy returned invalid bound address type (0x%02x)" % ratyp)
    except ProbeError:
        sock.close()
        raise
    except socket.timeout:
        sock.close()
        raise ProbeError("proxy", "SOCKS5 handshake with %s:%d timed out" % (phost, pport))
    except OSError as exc:
        sock.close()
        raise ProbeError("proxy", "SOCKS5 handshake failed: %s" % (exc.strerror or exc))
    except Exception:
        sock.close()
        raise
    return sock, "%s proxy %s:%d" % (scheme, phost, pport)


def open_tunnel(host: str, port: int, proxy: Optional[str], timeout: float) -> Tuple[socket.socket, str]:
    """Open a TCP connection to host:port, directly or via HTTP CONNECT."""
    if not proxy:
        try:
            sock = socket.create_connection((host, port), timeout=timeout)
        except socket.gaierror as exc:
            raise ProbeError("dns", "DNS resolution failed for %s: %s" % (host, exc))
        except socket.timeout:
            raise ProbeError("connect", "TCP connection to %s:%d timed out after %.1fs" % (host, port, timeout))
        except OSError as exc:
            raise ProbeError("connect", "TCP connection to %s:%d failed: %s" % (host, port, exc.strerror or exc))
        sock.settimeout(timeout)
        return sock, "direct"

    scheme, userinfo, phost, pport = parse_proxy_url(proxy)
    if scheme in ("socks5", "socks5h", "socks"):
        return _open_socks5_tunnel(host, port, scheme, userinfo, phost, pport, timeout)
    if scheme.startswith("socks"):
        raise ProbeError("proxy", "SOCKS4 proxy %s:%d is not supported by the TLS probe (use socks5:// or socks5h://)" % (phost, pport))
    try:
        sock = socket.create_connection((phost, pport), timeout=timeout)
    except socket.timeout:
        raise ProbeError("proxy", "connection to proxy %s:%d timed out" % (phost, pport))
    except OSError as exc:
        raise ProbeError("proxy", "connection to proxy %s:%d failed: %s" % (phost, pport, exc.strerror or exc))
    sock.settimeout(timeout)
    try:
        if scheme == "https":
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=phost)
        target = "%s:%d" % (host, port)
        req = "CONNECT %s HTTP/1.1\r\nHost: %s\r\n" % (target, target)
        auth = _proxy_auth_header(proxy)
        if auth:
            req += auth
        req += "\r\n"
        sock.sendall(req.encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
            if len(buf) > 65536:
                break
    except ssl.SSLError as exc:
        sock.close()
        raise ProbeError("proxy", "TLS handshake with HTTPS proxy %s:%d failed: %s" % (phost, pport, exc.reason or exc))
    except socket.timeout:
        sock.close()
        raise ProbeError("proxy", "proxy CONNECT to %s:%d timed out" % (phost, pport))
    except OSError as exc:
        sock.close()
        raise ProbeError("proxy", "proxy CONNECT failed: %s" % (exc.strerror or exc))
    status_line = buf.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
    parts = status_line.split(" ", 2)
    code = parts[1] if len(parts) > 1 else ""
    if code != "200":
        sock.close()
        hint = " (proxy requires authentication)" if code == "407" else ""
        raise ProbeError("proxy", "proxy CONNECT failed: %s%s" % (redact_text(status_line) or "no response", hint))
    return sock, "proxy %s:%d" % (phost, pport)


def _name(attrs) -> str:
    out = []
    for rdn in attrs:
        for k, v in rdn:
            out.append("%s=%s" % (k, v))
    return ", ".join(out)


def describe_cert(der: bytes) -> Dict[str, object]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import ExtensionOID, NameOID

    cert = x509.load_der_x509_certificate(der)
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        dns = san.get_values_for_type(x509.DNSName)
        ips = [str(i) for i in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        dns, ips = [], []
    try:
        nb = cert.not_valid_before_utc
        na = cert.not_valid_after_utc
    except AttributeError:  # cryptography < 42
        nb = cert.not_valid_before.replace(tzinfo=_dt.timezone.utc)
        na = cert.not_valid_after.replace(tzinfo=_dt.timezone.utc)
    org = cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    now = _dt.datetime.now(_dt.timezone.utc)
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "issuer_organization": org[0].value if org else None,
        "san_dns": dns,
        "san_ip": ips,
        "not_before": nb.isoformat(),
        "not_after": na.isoformat(),
        "expired": now > na,
        "not_yet_valid": now < nb,
        "serial": format(cert.serial_number, "x"),
        "sha256": ":".join("%02X" % b for b in hashlib.sha256(der).digest()),
        "self_signed": cert.subject == cert.issuer,
        "signature_algorithm": getattr(cert.signature_hash_algorithm, "name", None),
    }


def _extract_chain_attr(ssock: ssl.SSLSocket, attr: str) -> List[bytes]:
    ders: List[bytes] = []
    fn = getattr(ssock, attr, None)
    if fn is None:
        return ders
    try:
        chain = fn() or []
        for c in chain:
            if isinstance(c, (bytes, bytearray)):
                ders.append(bytes(c))
            elif hasattr(c, "public_bytes"):
                ders.append(c.public_bytes())
    except Exception:
        return []
    return ders


def _chain_ders(ssock: ssl.SSLSocket, leaf: Optional[bytes]) -> Tuple[List[bytes], bool]:
    """Return (der_list, chain_complete).

    Python 3.13+ exposes the full server-sent peer chain via
    get_unverified_chain() / get_verified_chain(). Older Python versions
    only return the leaf certificate from getpeercert(binary_form=True).
    """
    has_chain_api = hasattr(ssock, "get_unverified_chain") or hasattr(ssock, "get_verified_chain")
    ders = _extract_chain_attr(ssock, "get_unverified_chain")
    if not ders:
        ders = _extract_chain_attr(ssock, "get_verified_chain")
    if ders:
        return ders, True
    if leaf:
        return [leaf], has_chain_api
    return [], has_chain_api


def _call_windows_cert_verifier(
    leaf_der: bytes,
    intermediates_der: Sequence[bytes],
    hostname: str,
) -> Optional[Dict[str, Any]]:
    """Invoke read-only Windows CryptoAPI chain verification if available."""
    try:
        from . import windows as _win_mod
    except ImportError:
        return None
    fn = getattr(_win_mod, "verify_cert_chain_windows", None)
    if fn is None:
        return None
    try:
        res = fn(leaf_der, list(intermediates_der), hostname)
    except Exception:
        return None
    return res if isinstance(res, dict) else None


def _classify_verify_error(exc: BaseException) -> Tuple[str, str]:
    msg = str(exc)
    low = msg.lower()
    if "hostname mismatch" in low or "doesn't match" in low or "not valid for" in low:
        return "hostname-mismatch", "certificate is not valid for this hostname"
    if "expired" in low:
        return "expired", "certificate has expired or is not yet valid"
    if "self signed" in low or "self-signed" in low:
        return "self-signed", "certificate chain ends in a self-signed certificate that is not trusted"
    if "unable to get local issuer" in low or "unable to get issuer" in low:
        return "unknown-issuer", "issuer not found in this trust store (missing root/intermediate CA)"
    if "certificate verify failed" in low:
        return "verify-failed", "certificate verification failed"
    return "error", msg


def _context_for(kind: str, paths: List[str]) -> ssl.SSLContext:
    if kind == "default":
        return ssl.create_default_context()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    loaded = False
    for p in paths:
        if p and os.path.isfile(os.path.expanduser(p)):
            ctx.load_verify_locations(cafile=os.path.expanduser(p))
            loaded = True
    if not loaded:
        raise FileNotFoundError("CA bundle not found")
    return ctx


def _handshake(host: str, port: int, proxy: Optional[str], timeout: float,
               ctx: ssl.SSLContext) -> ssl.SSLSocket:
    sock, _via = open_tunnel(host, port, proxy, timeout)
    try:
        return ctx.wrap_socket(sock, server_hostname=host)
    except Exception:
        sock.close()
        raise


_WIN_AUTHROOT_UNKNOWN_REASON = (
    "Windows loads root CAs on demand (authroot) and local ROOT store enumeration is "
    "incomplete; cannot confirm trust without Windows CryptoAPI chain verification"
)


def _is_windows() -> bool:
    return sys.platform == "win32" or platform.system() == "Windows"


def _is_windows_system_candidate(candidate: Dict[str, object]) -> bool:
    if candidate.get("windows_store"):
        return True
    if not _is_windows():
        return False
    runtime = str(candidate.get("runtime") or "").lower()
    store = str(candidate.get("store") or "").lower()
    if runtime == "system/browser":
        return True
    if runtime == "git" and "schannel" in store:
        return True
    return False


def verify_against(
    host: str,
    port: int,
    proxy: Optional[str],
    timeout: float,
    candidate: Dict[str, object],
    *,
    peer_ders: Optional[Sequence[bytes]] = None,
    win_verify_result: Optional[Dict[str, Any]] = None,
) -> Dict[str, object]:
    runtime = candidate["runtime"]
    store = candidate["store"]
    kind = str(candidate["kind"])
    result: Dict[str, object] = {"runtime": runtime, "store": store, "verdict": "skipped", "reason": ""}
    if candidate.get("approximate"):
        result["approximate"] = True
    if kind == "insecure":
        result["verdict"] = "warning"
        result["reason"] = "certificate verification is disabled for this runtime (%s)" % store
        return result

    is_win_sys = _is_windows_system_candidate(candidate)
    if is_win_sys and _is_windows():
        wres = win_verify_result
        if wres is None and peer_ders:
            wres = _call_windows_cert_verifier(peer_ders[0], list(peer_ders[1:]), host)
        if isinstance(wres, dict):
            wverdict = str(wres.get("verdict") or "").lower()
            wreason = str(wres.get("reason") or "").strip()
            if wverdict == "trusted":
                result["verdict"] = "trusted"
                result["reason"] = wreason or ("chain verified via Windows CryptoAPI (%s)" % store)
                return result
            if wverdict == "untrusted":
                result["verdict"] = "untrusted"
                result["reason"] = wreason or "Windows CryptoAPI rejected the certificate chain"
                return result
            if wverdict == "unknown":
                result["verdict"] = "unknown"
                result["reason"] = wreason or _WIN_AUTHROOT_UNKNOWN_REASON
                return result

    try:
        ctx = _context_for(kind, list(candidate.get("paths") or []))
    except (FileNotFoundError, ssl.SSLError, OSError) as exc:
        result["verdict"] = "skipped"
        result["reason"] = "CA bundle unavailable: %s" % (getattr(exc, "strerror", None) or exc)
        return result
    try:
        ssock = _handshake(host, port, proxy, timeout, ctx)
        ssock.close()
        result["verdict"] = "trusted"
        result["reason"] = "chain verified against %s" % store
    except ssl.SSLCertVerificationError as exc:
        code, why = _classify_verify_error(exc)
        if _is_windows() and kind == "default" and code == "unknown-issuer":
            wres = win_verify_result
            if wres is None and peer_ders:
                wres = _call_windows_cert_verifier(peer_ders[0], list(peer_ders[1:]), host)
            wverdict = str((wres or {}).get("verdict") or "").lower()
            wreason = str((wres or {}).get("reason") or "").strip()
            if wverdict == "trusted":
                result["verdict"] = "trusted"
                result["reason"] = wreason or (
                    "chain verified via Windows CryptoAPI (local ssl.enum_certificates ROOT cache is partial)"
                )
                return result
            if wverdict != "untrusted":
                result["verdict"] = "unknown"
                result["reason"] = wreason or _WIN_AUTHROOT_UNKNOWN_REASON
                return result
        result["verdict"] = "untrusted"
        result["reason"] = why
        result["error_code"] = code
    except ssl.SSLError as exc:
        result["verdict"] = "skipped"
        result["reason"] = "TLS error: %s" % redact_text(str(exc))
    except ProbeError as exc:
        result["verdict"] = "skipped"
        result["reason"] = "%s: %s" % (exc.stage, redact_text(exc.message))
    except OSError as exc:
        result["verdict"] = "skipped"
        result["reason"] = "connection error: %s" % (exc.strerror or exc)
    return result


def probe(host: str, port: int, proxy: Optional[str], timeout: float,
          candidates: List[Dict[str, object]]) -> Dict[str, object]:
    """Perform the unverified handshake to collect the chain, then verify per runtime."""
    out: Dict[str, object] = {
        "attempted": True,
        "host": host,
        "port": port,
        "via": None,
        "proxy": redact_text(proxy) if proxy else None,
        "success": False,
        "error": None,
        "tls_version": None,
        "cipher": None,
        "certificate": None,
        "chain": [],
        "trust": [],
        "notes": [],
    }
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        sock, via = open_tunnel(host, port, proxy, timeout)
        out["via"] = via
        try:
            ssock = ctx.wrap_socket(sock, server_hostname=host)
        except Exception:
            sock.close()
            raise
        with ssock:
            leaf = ssock.getpeercert(binary_form=True)
            ders, chain_complete = _chain_ders(ssock, leaf)
            out["tls_version"] = ssock.version()
            cipher = ssock.cipher()
            out["cipher"] = cipher[0] if cipher else None
        out["success"] = True
    except ProbeError as exc:
        out["error"] = {"stage": exc.stage, "message": redact_text(exc.message)}
        return out
    except ssl.SSLError as exc:
        out["error"] = {"stage": "tls", "message": redact_text(str(exc))}
        return out
    except socket.timeout:
        out["error"] = {"stage": "tls", "message": "TLS handshake timed out"}
        return out
    except OSError as exc:
        out["error"] = {"stage": "connect", "message": "connection error: %s" % (exc.strerror or exc)}
        return out

    win_verify_result: Optional[Dict[str, Any]] = None
    if _is_windows() and ders:
        win_verify_result = _call_windows_cert_verifier(ders[0], ders[1:], host)
        if isinstance(win_verify_result, dict):
            win_chain = win_verify_result.get("chain_ders")
            if isinstance(win_chain, (list, tuple)) and len(win_chain) > len(ders):
                cleaned = [bytes(c) for c in win_chain if isinstance(c, (bytes, bytearray)) and c]
                if len(cleaned) > len(ders):
                    ders = cleaned
                    chain_complete = True

    chain = []
    for der in ders:
        try:
            chain.append(describe_cert(der))
        except Exception as exc:  # pragma: no cover - malformed cert
            chain.append({"error": "unable to parse certificate: %s" % exc.__class__.__name__})
    out["chain"] = chain
    out["certificate"] = chain[0] if chain else None
    out["chain_complete"] = chain_complete

    leaf_info = out["certificate"] or {}
    leaf_only = len(chain) == 1 and not leaf_info.get("self_signed")
    out["leaf_only"] = leaf_only
    issuer_text = " ".join(str(leaf_info.get(k) or "") for k in ("issuer", "subject")).lower()
    if any(h in issuer_text for h in MITM_HINTS):
        out["notes"].append("Certificate issuer/subject contains a name commonly used by TLS-inspecting "
                            "proxies or antivirus software; traffic may be intercepted.")
    if leaf_info.get("self_signed"):
        out["notes"].append("Leaf certificate is self-signed.")
    elif leaf_only:
        if not chain_complete:
            out["notes"].append("Only the leaf certificate was captured (Python <3.13 stdlib does not expose "
                                "peer intermediate certificates).")
        else:
            out["notes"].append("Only the leaf certificate was presented by the server (no intermediate "
                                "certificates in the handshake chain).")
    if leaf_info.get("expired"):
        out["notes"].append("Leaf certificate is expired.")

    trust = [
        verify_against(
            host,
            port,
            proxy,
            timeout,
            c,
            peer_ders=ders,
            win_verify_result=win_verify_result,
        )
        for c in candidates
    ]
    out["trust"] = trust
    verdicts = {t["runtime"]: t["verdict"] for t in trust}
    if verdicts.get("system/browser") == "trusted" and any(
        verdicts.get(r) == "untrusted" for r in ("python/requests", "node", "pip")
    ):
        out["notes"].append("The system store trusts this certificate but certifi/Node bundles do not: "
                            "typical of a corporate root CA installed in the OS but missing from bundled stores.")
    return out
