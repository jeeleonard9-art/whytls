"""Secret redaction helpers applied to every output path.

All human-readable text, JSON output, logs and error messages pass through
:func:`redact_text` (or :func:`redact_obj` for structured data) so that proxy
credentials, bearer/basic tokens, API keys and auth headers never appear in
plaintext.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Optional, Set, Tuple

MASK = "***"

# Secrets registered at runtime (e.g. passwords parsed from proxy URLs) are
# removed verbatim wherever they appear, even outside a recognizable pattern.
_KNOWN_SECRETS: Set[str] = set()

_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://")
# Malformed proxy scheme separators such as single-slash "http:/alice:s3cr3t"
# or triple-slash separators. Scoped to proxy schemes so file:/,
# git:, mailto: and Windows drive paths are never touched.
_PROXY_MALFORMED_SCHEME_RE = re.compile(
    r"\b(?:https?|socks(?:4a?|5h?)?):(?:/{3,}|/(?!/))",
    re.IGNORECASE,
)
_URL_PREFIX_RE = re.compile(
    r"(?:(?i:\b(?:https?|socks(?:4a?|5h?)?):(?:/{3,}|/(?!/)))|[A-Za-z][A-Za-z0-9+.\-]*://)"
)
# Only whitespace and quoting characters end a URL token. "/", "?" and "#" are
# NOT terminators because users often write them unencoded inside passwords.
_AUTH_END = set(" \t\r\n\"'<>|,;")

_HEADER_RE = re.compile(
    r"(?i)\b((?:proxy-)?authorization[\"']?\s*[:=]\s*[\"']?)"
    r"(?:(bearer|basic|digest|negotiate|ntlm|token)\s+)?([^\s\"',;]+)"
)
_BEARER_RE = re.compile(r"(?i)\b(bearer\s+)([A-Za-z0-9\-._~+/=]{4,})")
_BASIC_RE = re.compile(r"(?i)\b(basic\s+)([A-Za-z0-9+/=]{4,})")
_KV_RE = re.compile(
    r"(?i)\b((?:x-)?(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|"
    r"private[_-]?token|client[_-]?secret|secret|password|passwd|pwd|token)"
    r"[\"']?\s*[:=]\s*[\"']?)([^\s\"'&,;}]+)")
_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"sk-[A-Za-z0-9_\-]{8,}|xox[abprs]-[A-Za-z0-9\-]{10,}|AKIA[0-9A-Z]{16}|"
    r"npm_[A-Za-z0-9]{30,}|eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,})"
)
# scheme-less credentials such as ``user:pass@proxy:8080`` (requires a colon so
# plain e-mail addresses are not touched).
_BARE_USERINFO_RE = re.compile(
    r"(?<![\w./@*\-])([^\s/:@]+):([^\s/]*[^\s/@])@(?=[\w.\-\[])"
)

# Host that may follow userinfo: [IPv6], IPv4, localhost or dotted name, optional :port.
_HOST_AFTER_AT_RE = re.compile(
    r"^(?:\[[0-9A-Fa-f:.%]+\]|(?:\d{1,3}\.){3}\d{1,3}|localhost|"
    r"[A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]+)*)(?::\d+)?(?:[/?#].*)?$",
    re.IGNORECASE,
)
_PORT_RE = re.compile(r"^\d{1,5}$")
_HOSTPORT_ONLY_RE = re.compile(
    r"^(?:\[[0-9A-Fa-f:.%]+\]|(?:\d{1,3}\.){3}\d{1,3}|localhost|"
    r"[A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]+)*)(?::\d+)?/?$",
    re.IGNORECASE,
)


def _plausible_proxy_host(rest: str) -> bool:
    """Heuristic for the text after an '@' that follows '/', '?' or '#'.

    A real proxy host is normally ``host[:port]`` with an optional trailing
    '/'. If the remainder carries a query/fragment or path and the host part is
    a bare single label without a port (e.g. ``ss?q=1#frag``), it is more
    likely the tail of a password in a malformed proxy URL.
    """
    if _HOSTPORT_ONLY_RE.match(rest):
        return True
    hostpart = re.split(r"[/?#]", rest, maxsplit=1)[0]
    if hostpart.startswith("[") or "." in hostpart or hostpart.lower() == "localhost":
        return True
    if ":" in hostpart and _PORT_RE.match(hostpart.rsplit(":", 1)[1] or "x"):
        return True
    return False


def _find_userinfo_end(token: str) -> int:
    """Return index of the '@' separating userinfo from host in a URL token, or -1.

    *token* is everything after ``scheme://`` up to whitespace/quote. The
    separator is the last '@' that is followed by something host-like. When the
    '@' appears only after a '/', '?' or '#', the token is treated as credentials
    only if the part before the first delimiter looks like ``user:password``
    rather than ``host:port``; this avoids masking ordinary URLs whose path or
    query contains '@' (e.g. ``https://example.com:8443/users/a@b``).
    """
    if "@" not in token:
        return -1
    delim = len(token)
    for i, ch in enumerate(token):
        if ch in "/?#":
            delim = i
            break
    candidates = [i for i, ch in enumerate(token) if ch == "@"]
    # Normal case: an '@' inside the authority (before any '/', '?' or '#').
    # The host may be malformed (bad port, unclosed IPv6), so do not require a
    # host-like remainder here.
    in_authority = [i for i in candidates if i < delim]
    if in_authority:
        return in_authority[-1]
    # The '@' appears only after '/', '?' or '#': either a password containing
    # those characters, or an ordinary path/query containing '@'.
    for at in reversed(candidates):
        rest = token[at + 1:]
        if not rest or not _HOST_AFTER_AT_RE.match(rest) or not _plausible_proxy_host(rest):
            continue
        head = token[:delim]
        if ":" not in head:
            return -1  # e.g. https://example.com/path@x
        left, right = head.split(":", 1)
        if _PORT_RE.match(right) and ("." in left or left.lower() == "localhost"
                                      or left.startswith("[")):
            return -1  # host:port followed by path containing '@'
        return at
    return -1


_SENSITIVE_KEYS = re.compile(
    r"(?i)^(?:password|passwd|pwd|pass|token|secret|api[_-]?key|apikey|"
    r"authorization|proxy[_-]?authorization|access[_-]?token|auth[_-]?token|"
    r"client[_-]?secret|credentials?)$"
)


# Characters that commonly delimit fragments inside passwords. Parser errors
# may quote only a fragment (e.g. "Port ... as 's3cr3t'"), so fragments of
# registered secrets are masked as well.
_FRAGMENT_SPLIT_RE = re.compile(r"[/?#@:;,&=+\s]+")
_MIN_FRAGMENT = 4


_NON_SECRET_FRAGMENTS = {
    "http", "https", "socks", "socks4", "socks5", "socks5h", "localhost", "proxy",
    "user", "admin", "none", "true", "false",
}


def _fragment_is_safe(frag: str) -> bool:
    """Avoid registering fragments that are ordinary URL syntax (schemes, hosts, ports)."""
    low = frag.lower()
    if low in _NON_SECRET_FRAGMENTS or frag.isdigit():
        return False
    if "=" in frag:
        return False  # e.g. WinINET "http=host" segments
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", frag):
        return False
    return True


def register_secret(value: str, fragments: bool = True) -> None:
    """Remember a secret so it is masked verbatim in all later output.

    With *fragments*, pieces of the secret split on URL delimiters (length >= 4)
    are registered too, so partial leaks through parser error messages are
    masked.
    """
    if value and len(value) >= 3 and value != MASK:
        _KNOWN_SECRETS.add(value)
        if fragments:
            for frag in _FRAGMENT_SPLIT_RE.split(value):
                if len(frag) >= _MIN_FRAGMENT and frag != MASK and _fragment_is_safe(frag):
                    _KNOWN_SECRETS.add(frag)


def clear_registered_secrets() -> None:
    _KNOWN_SECRETS.clear()


_IPV6_CHARS_RE = re.compile(r"^[0-9A-Fa-f:.]*$")


def _bracket_inner_is_ipv6_like(inner: str) -> bool:
    """True if bracket content uses only IPv6 characters (optional %zone)."""
    addr = inner.split("%", 1)[0]
    return bool(_IPV6_CHARS_RE.match(addr))


def _bracketed_credentials(token: str) -> Optional[bool]:
    """Classify a ``[...]`` token.

    Returns True if it is a bracketed credential shape (``[user:pass]`` or
    ``[user:pass``) whose content is not IPv6-like, False if it is an IPv6
    literal (valid or merely malformed, e.g. ``[invalid-ipv6``), and None if
    the token is not bracketed.
    """
    if not token.startswith("["):
        return None
    inner = token[1:]
    if "]" in inner:
        inner = inner[: inner.index("]")]
    if _bracket_inner_is_ipv6_like(inner):
        return False
    if "::" in inner:
        return False  # malformed IPv6 attempt, not user:pass
    if ":" not in inner:
        return False  # colonless: not a credential shape
    left, right = inner.split(":", 1)
    return bool(left) and bool(right.strip("]"))


def _malformed_credentials(token: str) -> bool:
    """True if *token* (after ``scheme://``) looks like credentials without a valid host.

    Examples: ``alice:s3cr3t/P@ss?q=1#frag`` (missing host) and
    ``[alice:s3cr3t`` (bracket-prefixed ``user:pass``).
    """
    if not token or ":" not in token:
        return False
    bracketed = _bracketed_credentials(token)
    if bracketed is not None:
        return bracketed
    body = token
    delim = len(body)
    for i, ch in enumerate(body):
        if ch in "/?#":
            delim = i
            break
    head = body[:delim]
    if ":" not in head:
        return False
    if "@" not in body and delim == len(body):
        return False  # plain host:port or bare token without credential markers
    left, right = head.split(":", 1)
    if _PORT_RE.match(right) and ("." in left or left.lower() == "localhost"):
        return False  # host:port followed by a path/query
    return "@" in body


def _mask_userinfo(userinfo: str) -> str:
    if ":" in userinfo:
        user, pwd = userinfo.split(":", 1)
        register_secret(pwd)
        try:
            from urllib.parse import unquote

            register_secret(unquote(pwd))
        except Exception:  # pragma: no cover - defensive
            pass
        if user:
            register_secret(user)
        return "%s:%s" % (MASK, MASK)
    register_secret(userinfo)
    return MASK


def _first_delim(text: str) -> int:
    idx = len(text)
    for i, ch in enumerate(text):
        if ch in "/?#":
            idx = i
            break
    return idx


def _authority_head_is_host(head: str) -> bool:
    """True if *head* (before '/', '?' or '#') is a host or host:port, not user:pass."""
    if not head:
        return True
    if ":" not in head:
        return True
    if head.startswith("["):
        return not _bracketed_credentials(head)
    if _is_ipv6(head):
        return True
    host, port = head.rsplit(":", 1)
    if port.isdigit():
        return True
    # non-numeric "port": a real host name followed by a bad port, e.g. example.com:bad
    return host.lower() == "localhost" or _is_ipv4(host) or ("." in host and _valid_host_shape(host, False))


def redact_authority(authority: str) -> str:
    """Redact credentials in a URL authority / bare proxy token (shared logic).

    *authority* is the text after ``scheme://`` (or a schemeless proxy token),
    up to whitespace. Rules:

    * with '@': split at the rightmost '@' into (userinfo, hostpart). Keep
      ``***:***@hostpart`` only if hostpart is a valid host shape; otherwise
      scrub the whole authority to ``***``. An '@' that appears only after
      '/', '?' or '#' is userinfo only when the head before that delimiter is
      ``user:pass`` rather than ``host[:port]``.
    * without '@': keep ``host:numeric_port`` (1..65535), bracketed IPv6 and
      host names with an invalid port; scrub other ``xxx:non_numeric``.
    """
    if not authority:
        return authority
    if authority.startswith("["):
        if _bracketed_credentials(authority):
            _register_bare_credentials(authority.strip("[]"))
            return MASK
        if "]" in authority or "@" not in authority:
            return authority
    if "@" in authority:
        at = authority.rfind("@")
        delim = _first_delim(authority)
        userinfo, hostpart = authority[:at], authority[at + 1:]
        if at > delim:
            head = authority[:delim]
            if ":" not in head or _authority_head_is_host(head):
                return authority  # '@' inside a path/query of an ordinary URL
            # credentials whose password contains '/', '?' or '#'
            if _valid_host_shape(hostpart):
                return _mask_userinfo(userinfo) + "@" + hostpart
            _register_bare_credentials(authority)
            _mask_userinfo(head)
            return MASK
        if ":" not in userinfo:
            if not userinfo:
                return authority
            if hostpart and (_valid_host_shape(hostpart) or _valid_host_shape(hostpart, False)):
                return _mask_userinfo(userinfo) + "@" + hostpart
            if not hostpart:
                return _mask_userinfo(userinfo) + "@"
            return authority
        if _valid_host_shape(hostpart):
            return _mask_userinfo(userinfo) + "@" + hostpart
        _register_bare_credentials(authority)
        _mask_userinfo(userinfo)
        return MASK
    if ":" not in authority:
        return authority
    delim = _first_delim(authority)
    head = authority[:delim]
    if ":" not in head:
        return authority
    if head.startswith("["):
        return authority
    if _is_ipv6(head):
        return authority
    if _authority_head_is_host(head):
        host, port = head.rsplit(":", 1)
        if port.isdigit() or port == "" or not port.isdigit():
            # host:port (any digits) or dotted/localhost host with bad port
            if port.isdigit() or host.lower() == "localhost" or _is_ipv4(host) or "." in host:
                return authority
    _register_bare_credentials(authority)
    return MASK


def _redact_url_userinfo(text: str) -> str:
    out = []
    pos = 0
    for m in _URL_PREFIX_RE.finditer(text):
        if m.start() < pos:
            continue
        start = m.end()
        end = start
        while end < len(text) and text[end] not in _AUTH_END:
            end += 1
        authority = text[start:end]
        out.append(text[pos:start])
        out.append(redact_authority(authority))
        pos = end
    out.append(text[pos:])
    return "".join(out)


_TOKEN_SPLIT_RE = re.compile(r'(\s+|["<>|,;]+)')


def _looks_like_host(left: str) -> bool:
    low = left.lower()
    return ("." in left or low == "localhost" or left.startswith("[")
            or bool(re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", left)))


def _valid_port(text: str) -> bool:
    return bool(text) and text.isdigit() and len(text) <= 5 and 1 <= int(text) <= 65535


def _is_ipv4(text: str) -> bool:
    import ipaddress

    try:
        ipaddress.IPv4Address(text)
    except ValueError:
        return False
    return True


def _is_ipv6(text: str) -> bool:
    import ipaddress

    addr = text.split("%", 1)[0]
    if ":" not in addr:
        return False
    try:
        ipaddress.IPv6Address(addr)
    except ValueError:
        return False
    return True


def _is_ipv6_or_cidr(text: str) -> bool:
    """True for bare IPv6, bracketed IPv6 (optional :port), or IPv6 CIDR (e.g. fc00::/7)."""
    import ipaddress

    if not text or ":" not in text:
        return False
    s = text.strip()
    if s.startswith("["):
        end = s.find("]")
        if end == -1:
            return False
        inner = s[1:end]
        tail = s[end + 1:]
        if not _is_ipv6(inner):
            return False
        if not tail:
            return True
        if tail.startswith(":"):
            return _valid_port(tail[1:])
        if tail.startswith("/"):
            prefix = tail[1:]
            return prefix.isdigit() and 0 <= int(prefix) <= 128
        return False
    if _is_ipv6(s):
        return True
    if "/" in s:
        addr, prefix = s.split("/", 1)
        if ":" in addr and prefix.isdigit() and 0 <= int(prefix) <= 128:
            try:
                ipaddress.IPv6Network(s, strict=False)
                return True
            except ValueError:
                return False
    return False


_LABEL_RE = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_\-]*[A-Za-z0-9_])?$")


def _split_host_port(hostpart: str) -> Tuple[str, Optional[str]]:
    """Split ``host[:port]``; bracketed IPv6 keeps its brackets in the host."""
    hp = hostpart
    if hp.startswith("["):
        end = hp.find("]")
        if end == -1:
            return hp, None
        tail = hp[end + 1:]
        if tail.startswith(":"):
            return hp[: end + 1], tail[1:]
        return hp, (None if not tail else "")
    if hp.count(":") == 1:
        host, port = hp.rsplit(":", 1)
        return host, port
    return hp, None


def _valid_host_shape(hostpart: str, require_port_for_label: bool = True) -> bool:
    """True if *hostpart* is a plausible proxy host (optionally ``:port``)."""
    hp = re.split(r"[/?#]", hostpart, maxsplit=1)[0]
    if not hp:
        return False
    host, port = _split_host_port(hp)
    if port is not None and not _valid_port(port):
        return False
    if host.startswith("["):
        return host.endswith("]") and _is_ipv6(host[1:-1])
    if _is_ipv6(host):
        return port is None
    if host.lower() == "localhost" or _is_ipv4(host):
        return True
    labels = host.split(".")
    if not all(_LABEL_RE.match(lbl) for lbl in labels if lbl) or host.endswith("."):
        return False
    if len(labels) > 1:
        return True
    # single label: only a host when it carries an explicit numeric port
    return port is not None or not require_port_for_label


def _is_windows_drive_path(token: str) -> bool:
    return bool(re.search(r"(?:^|[^A-Za-z])[A-Za-z]:[/\\]", token))


_SOURCE_LABELS = {
    "file", "git", "env", "npm", "pip", "os", "wsl", "registry", "config", "cli",
}

_FINGERPRINT_RE = re.compile(r"^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){3,}$")
_TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?")
_TIME_RE = re.compile(r"^\d{1,2}:\d{2}(?::\d{2})?$")


def _register_bare_credentials(token: str) -> None:
    """Register a bare ``user:pass`` proxy value and its parts as secrets."""
    register_secret(token)
    if ":" in token:
        user, pwd = token.split(":", 1)
        if user:
            register_secret(user)
        if pwd:
            register_secret(pwd)


_PS_LIKE_CRED_RE = re.compile(
    r"^(?:\$?env:|(?:cert|variable|alias|function|hkcu|hklm|hkcr|hku|hkcc):\\?)(.+)$",
    re.IGNORECASE,
)


def _mask_powershell_like_or_bare(token: str) -> str:
    """Mask a bare credential, keeping a PowerShell provider prefix visible.

    Returning MASK for env:s3cr3t makes extract_userinfo treat the whole value
    as user:password, and the scanner then registers env as a secret, which
    mangles ordinary words such as environment. Keeping the provider prefix
    avoids that while still removing the secret tail.
    """
    m = _PS_LIKE_CRED_RE.match(token)
    _register_powershell_like_or_bare(token)
    if m:
        return token[: m.start(1)] + MASK
    return MASK


def _register_powershell_like_or_bare(token: str) -> None:
    """Register a scrubbed bare token without poisoning shared prefixes.

    For PowerShell-looking values such as ``$env:s3cr3t``, ``env:s3cr3t`` or
    ``cert:\\s3cr3t``, only the secret tail is registered so later output of
    legitimate ``$env:HTTPS_PROXY`` / ``Cert:\\CurrentUser\\Root`` stays intact.
    """
    m = _PS_LIKE_CRED_RE.match(token)
    if m:
        # fragments=False: splitting "$env:s3cr3t" on ":" would register "$env"
        # and later mask legitimate "$env:HTTPS_PROXY" suggested fixes.
        register_secret(token, fragments=False)
        tail = (m.group(1) or "").lstrip("\\")
        if tail:
            register_secret(tail)
        return
    _register_bare_credentials(token)


# PowerShell environment references are safe only for names whytls itself
# emits (Suggested fix templates and env:<NAME> source labels). Arbitrary
# "$env:<anything>" / "env:<anything>" values are treated as credentials.
_PS_SAFE_ENV_NAMES = frozenset(n.lower() for n in (
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY",
    "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS", "NODE_USE_SYSTEM_CA", "NODE_TLS_REJECT_UNAUTHORIZED",
    "PIP_PROXY", "PIP_CERT", "PIP_TRUSTED_HOST",
    "GIT_SSL_NO_VERIFY", "GIT_SSL_CAINFO", "GIT_SSL_BACKEND",
    "NPM_CONFIG_PROXY", "NPM_CONFIG_HTTPS_PROXY", "NPM_CONFIG_CAFILE",
    "AWS_CA_BUNDLE", "DENO_CERT", "CARGO_HTTP_CAINFO",
))
# Exact safe glob used by the proxy-mismatch Suggested fix: Get-ChildItem Env:*PROXY*
_PS_SAFE_ENV_GLOBS = frozenset({"*proxy*"})
_PS_ENV_VAR_RE = re.compile(r"^(\$?)env:([A-Za-z_*][A-Za-z0-9_*]*)$", re.IGNORECASE)

# Standard Windows certificate-store provider paths only.
_PS_CERT_STORES = ("Root", "CA", "My", "AuthRoot", "TrustedPeople", "TrustedPublisher")
_PS_CERT_PATHS = frozenset(
    p.lower()
    for loc in ("CurrentUser", "LocalMachine")
    for p in ("Cert:\\" + loc, *("Cert:\\%s\\%s" % (loc, s) for s in _PS_CERT_STORES))
)


def _ps_env_ref_is_safe(token: str) -> bool:
    """True for $env:NAME / env:NAME / Env:*PROXY* with an allowlisted NAME."""
    m = _PS_ENV_VAR_RE.match(token)
    if not m:
        return False
    name = m.group(2).lower()
    return name in _PS_SAFE_ENV_NAMES or name in _PS_SAFE_ENV_GLOBS


def _ps_cert_path_is_safe(token: str) -> bool:
    """True only for allowlisted Cert:\\ store paths (optional trailing backslash)."""
    t = token[:-1] if token.endswith("\\") and len(token) > 1 else token
    return t.lower() in _PS_CERT_PATHS


def _bare_colon_token_is_safe(token: str) -> bool:
    """True if a schemeless token containing ':' is not a bare credential."""
    if token.endswith(":"):
        return True  # prose label such as "Error:" / "Status:"
    label = token.split(":", 1)[0].lower()
    if label == "env":
        # Source labels such as env:https_proxy are safe; env:<secret> is not.
        return _ps_env_ref_is_safe(token)
    if label in _SOURCE_LABELS:
        return True  # source identifiers such as git:http.proxy, file:.gitconfig
    if _ps_env_ref_is_safe(token) or _ps_cert_path_is_safe(token):
        return True
    if _is_windows_drive_path(token):
        return True
    if _FINGERPRINT_RE.match(token) or _TIMESTAMP_RE.match(token) or _TIME_RE.match(token):
        return True
    core = token.rstrip("/")
    if _is_ipv6_or_cidr(core):
        return True
    if core.startswith("["):
        return not _bracketed_credentials(core)
    if ":" not in core:
        return True
    # host[:port][/path]
    delim = len(token)
    for i, ch in enumerate(token):
        if ch in "/?#":
            delim = i
            break
    head = token[:delim]
    if ":" not in head:
        return True  # e.g. example.com/a:b
    if _is_ipv6(head):
        return True
    host, port = head.rsplit(":", 1)
    if host.startswith("["):
        return True
    if _valid_port(port):
        return True  # host:numeric_port (single-label hosts included)
    if port == "" and delim < len(token):
        return True
    if port.isdigit():
        return False  # numeric but outside 1..65535
    return False


def _redact_bare_token(token: str) -> str:
    """Scrub schemeless bare proxy credentials such as ``alice:s3cr3t``.

    With '@': split at the rightmost '@'; keep ``***:***@host`` only when the
    part after '@' is a valid host shape, otherwise scrub the whole token.
    Without '@': keep only host:numeric_port, IPv6, Windows drive paths and
    WinINET segments; scrub other ``xxx:non_numeric`` values.
    """
    if not token or "://" in token or ":" not in token:
        return token
    if _PROXY_MALFORMED_SCHEME_RE.match(token):
        return token
    # Surrounding punctuation/quotes such as parentheses or single quotes are not part of the value.
    lead = ""
    trail = ""
    core_tok = token
    while core_tok and core_tok[0] in "({<'":
        lead += core_tok[0]
        core_tok = core_tok[1:]
    while core_tok and core_tok[-1] in ")}>.'":
        trail = core_tok[-1] + trail
        core_tok = core_tok[:-1]
    if (lead or trail) and core_tok:
        return lead + _redact_bare_token(core_tok) + trail
    # prefix like "proxy=" (WinINET segment) is kept
    prefix = ""
    m = re.match(r"^([A-Za-z_][A-Za-z0-9_\-]*=)(.+)$", token)
    if m and ":" in m.group(2):
        prefix, token = m.group(1), m.group(2)
    if "@" not in token:
        if _bare_colon_token_is_safe(token):
            return prefix + token
        masked = _mask_powershell_like_or_bare(token)
        return prefix + masked
    if ":" not in token.split("@", 1)[0] and ":" not in token:
        return prefix + token
    if _is_windows_drive_path(token):
        return prefix + token
    return prefix + redact_authority(token)


def _redact_schemeless(text: str) -> str:
    parts = _TOKEN_SPLIT_RE.split(text)
    return "".join(p if i % 2 else _redact_bare_token(p) for i, p in enumerate(parts))


def redact_text(text: Any) -> Any:
    """Return *text* with credentials masked. Non-strings are returned unchanged."""
    if not isinstance(text, str) or not text:
        return text
    s = _redact_url_userinfo(text)
    s = _redact_schemeless(s)
    s = _BARE_USERINFO_RE.sub(lambda m: "%s:%s@" % (MASK, MASK), s)
    s = _HEADER_RE.sub(
        lambda m: m.group(1) + ((m.group(2) + " ") if m.group(2) else "") + MASK, s
    )
    s = _BEARER_RE.sub(lambda m: m.group(1) + MASK, s)
    s = _BASIC_RE.sub(lambda m: m.group(1) + MASK, s)
    s = _KV_RE.sub(lambda m: m.group(1) + MASK, s)
    s = _TOKEN_PREFIX_RE.sub(MASK, s)
    for secret in sorted(_KNOWN_SECRETS, key=len, reverse=True):
        if secret in s:
            s = s.replace(secret, MASK)
    return s


def redact_obj(obj: Any, key: str = "") -> Any:
    """Recursively redact strings inside dicts/lists/tuples."""
    if isinstance(obj, dict):
        return {k: redact_obj(v, str(k)) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact_obj(v, key) for v in obj]
    if isinstance(obj, str):
        if key and _SENSITIVE_KEYS.match(key) and "://" not in obj and obj:
            register_secret(obj)
            return MASK
        return redact_text(obj)
    if isinstance(obj, BaseException):
        return redact_text(str(obj))
    return obj


def contains_any(text: str, secrets: Iterable[str]) -> bool:
    """Test helper: True if any secret appears in text."""
    return any(s and s in text for s in secrets)


def extract_userinfo(value: str) -> Optional[str]:
    """Return the raw ``user[:password]`` part of a proxy URL (with or without scheme).

    Bare schemeless credentials without a host (``alice:s3cr3t``,
    ``alice:s3cr3tP@ss``) are registered as secrets as a side effect so that
    later error messages cannot leak them, and the whole value is returned.
    """
    if not isinstance(value, str):
        return None
    m = _URL_PREFIX_RE.search(value)
    if m:
        start = m.end()
        end = start
        while end < len(value) and value[end] not in _AUTH_END:
            end += 1
        token = value[start:end]
        red = redact_authority(token)  # registers credentials as a side effect
        if "@" not in value:
            return token if red == MASK else None
        if red == MASK:
            return token
        at = _find_userinfo_end(token)
        if at != -1:
            return token[:at]
        at = token.rfind("@")
        if at != -1 and red != token and red.endswith(token[at:]) and token[at + 1:]:
            return token[:at]
        return None
    bare = value.strip()
    if "://" not in bare and ":" in bare and "@" not in bare.split(":", 1)[0]:
        probe = _redact_bare_token(bare)
        if probe == MASK:
            return bare
    if "@" not in value:
        return None
    token = value.strip()
    at = _find_userinfo_end(token)
    if at == -1:
        return None
    userinfo = token[:at]
    return userinfo if ":" in userinfo else None
