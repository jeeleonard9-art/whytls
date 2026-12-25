"""Per-client proxy vs direct decisions and NO_PROXY rule evaluation.

Each client implements slightly different NO_PROXY semantics. The matchers
below reproduce the behaviour observed in curl/libcurl 8.x, Git (libcurl),
Python urllib/requests and npm (@npmcli/agent).
"""

from __future__ import annotations

import ipaddress
import re
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from .models import ProxyEntry, RouteDecision
from .proxy_scan import env_get_lower_preferred

DEFAULT_PORTS = {"http": 80, "https": 443}


class Target:
    def __init__(self, url: str):
        raw = url.strip()
        if "://" not in raw:
            raw = "https://" + raw
        parts = urlsplit(raw)
        self.url = raw
        self.scheme = (parts.scheme or "https").lower()
        host = parts.hostname or ""
        self.host = host.lower()
        self.port = parts.port or DEFAULT_PORTS.get(self.scheme, 443)
        self.explicit_port = parts.port is not None
        self.path = parts.path or "/"
        try:
            self.ip = ipaddress.ip_address(self.host.strip("[]"))
        except ValueError:
            self.ip = None

    @property
    def hostport(self) -> str:
        if ":" in self.host:
            return "[%s]:%d" % (self.host, self.port)
        return "%s:%d" % (self.host, self.port)


def split_list(value: Optional[str], seps: str = ",") -> List[str]:
    if not value:
        return []
    return [p.strip() for p in re.split("[%s]" % re.escape(seps), value) if p.strip()]


# --------------------------------------------------------------------------
# Matchers. Each returns the matching rule or None.
# --------------------------------------------------------------------------

def _strip_dot(s: str) -> str:
    return s[:-1] if s.endswith(".") and len(s) > 1 else s


def match_curl(target: Target, rules: Optional[str]) -> Optional[str]:
    """libcurl semantics (curl 8.x, also used by Git).

    * ``*`` alone bypasses everything.
    * Leading and trailing dots are ignored; a bare suffix matches the domain
      itself and any subdomain on a dot boundary.
    * ``*.example.com`` is NOT special (treated literally, so it does not match).
    * IPv4 literals support CIDR; ``/0`` means exact match.
    * Unbracketed IPv6 literals are compared as host names (exact match);
      bracketed ``[::1]`` entries do not match.
    * A ``:port`` suffix on a host entry prevents matching.
    * Tokens are separated by commas (spaces allowed around commas).
    """
    if not rules or not rules.strip():
        return None
    if rules == "*":
        return "*"
    host = target.host
    p = rules
    tokens: List[str] = []
    # emulate curl tokenisation: blanks allowed around comma-separated tokens;
    # parsing stops at the first non-comma separator.
    i = 0
    while i < len(p):
        while i < len(p) and p[i] in " \t":
            i += 1
        j = i
        while j < len(p) and p[j] not in " \t,":
            j += 1
        if j > i:
            tokens.append(p[i:j])
        i = j
        while i < len(p) and p[i] in " \t":
            i += 1
        if i < len(p) and p[i] != ",":
            break
        while i < len(p) and p[i] == ",":
            i += 1
    is_v4 = isinstance(target.ip, ipaddress.IPv4Address)
    for tok in tokens:
        if is_v4:
            net, _, bits = tok.partition("/")
            try:
                addr = ipaddress.IPv4Address(net)
            except ValueError:
                continue
            if bits:
                try:
                    n = int(bits)
                except ValueError:
                    continue
                if n > 32:
                    continue
            else:
                n = 0
            if n and n != 32:
                mask = (0xFFFFFFFF << (32 - n)) & 0xFFFFFFFF
                if (int(target.ip) ^ int(addr)) & mask == 0:
                    return tok
            elif int(target.ip) == int(addr):
                return tok
            continue
        t = _strip_dot(tok)
        if t.startswith("."):
            t = t[1:]
        h = _strip_dot(host)
        if not t:
            continue
        tl, hl = t.lower(), h.lower()
        if len(tl) == len(hl) and tl == hl:
            return tok
        if len(tl) < len(hl) and hl.endswith(tl) and hl[len(hl) - len(tl) - 1] == ".":
            return tok
    return None


def _splitport(host: str) -> Tuple[str, Optional[str]]:
    m = re.match(r"(.*):([0-9]+)$", host)
    if m:
        return m.group(1), m.group(2)
    return host, None


def match_python(target: Target, rules: Optional[str]) -> Optional[str]:
    """urllib.request.proxy_bypass_environment semantics (used by requests/pip).

    * ``*`` bypasses only when it is the entire value.
    * Leading dots are ignored; suffix match on dot boundary.
    * An entry with ``:port`` matches only when the URL host carries that port.
    * No CIDR support; ``*.example.com`` is literal and never matches.
    """
    if rules is None or rules == "":
        return None
    if rules == "*":
        return "*"
    host = target.hostport.lower() if target.explicit_port else target.host.lower()
    if ":" in target.host and target.explicit_port:
        host = "%s:%d" % (target.host, target.port)
    hostonly, _ = _splitport(host)
    for name in rules.split(","):
        name = name.strip()
        if not name:
            continue
        orig = name
        name = name.lstrip(".").lower()
        if hostonly == name or host == name:
            return orig
        dotted = "." + name
        if hostonly.endswith(dotted) or host.endswith(dotted):
            return orig
    return None


def match_npm(target: Target, rules) -> Optional[str]:
    """npm (@npmcli/agent isNoProxy) semantics.

    * Comma-separated, case-SENSITIVE label suffix match.
    * Leading/trailing dots ignored (empty labels filtered).
    * ``*`` is not a wildcard; ``*.example.com`` does not match.
    * No CIDR and no port support.
    """
    if isinstance(rules, str):
        rules = [p.strip() for p in rules.split(",") if p.strip()]
    if not rules:
        return None
    # @npmcli/agent compares against the WHATWG URL.hostname, which keeps the
    # brackets around IPv6 literals: rule "[::1]" bypasses, "::1" does not.
    host = target.host
    if ":" in host and not host.startswith("["):
        host = "[%s]" % host
    host_segments = host.split(".")[::-1]
    for no in rules:
        segs = [s for s in no.split(".") if s][::-1]
        if not segs:
            continue
        if len(segs) <= len(host_segments) and all(
            host_segments[i] == segs[i] for i in range(len(segs))
        ):
            return no
    return None


def match_node_env(target: Target, rules: Optional[str]) -> Optional[str]:
    """Node.js EnvHttpProxyAgent (NODE_USE_ENV_PROXY / undici) semantics.

    * ``*`` alone bypasses everything; entries split on commas or whitespace.
    * Entries starting with ``.`` or ``*`` are suffix matches (``*.x`` -> ``.x``).
    * Bare host entries match exactly only.
    * Optional ``:port`` suffix.
    """
    if not rules:
        return None
    if rules == "*":
        return "*"
    for entry in re.split(r"[,\s]", rules):
        if not entry:
            continue
        m = re.match(r"^(.+):(\d+)$", entry)
        host = (m.group(1) if m else entry).lower()
        if m and int(m.group(2)) != target.port:
            continue
        h = target.host
        if not re.match(r"^[.*]", host):
            if h == host:
                return entry
        else:
            suffix = re.sub(r"^\*", "", host)
            if h.endswith(suffix):
                return entry
    return None


# --------------------------------------------------------------------------
# Client configuration resolution
# --------------------------------------------------------------------------

def _curl_no_proxy(env: Dict[str, str]) -> Tuple[Optional[str], Optional[str]]:
    if env.get("no_proxy"):
        return env["no_proxy"], "no_proxy"
    if env.get("NO_PROXY"):
        return env["NO_PROXY"], "NO_PROXY"
    return None, None


def _python_no_proxy(env: Dict[str, str]) -> Tuple[Optional[str], Optional[str]]:
    # Python prefers lowercase: empty lowercase disables uppercase.
    if "no_proxy" in env:
        return (env["no_proxy"] or None), "no_proxy"
    if env.get("NO_PROXY"):
        return env["NO_PROXY"], "NO_PROXY"
    return None, None


def _npm_env_no_proxy(env: Dict[str, str]) -> Tuple[Optional[str], Optional[str]]:
    # npm lowercases keys; the last occurrence in the environment wins.
    val, name = None, None
    for k, v in env.items():
        if k.lower() == "no_proxy":
            val, name = v, k
    return (val or None), name


def _curl_proxy_for(env: Dict[str, str], scheme: str) -> Tuple[Optional[str], Optional[str]]:
    order = ["https_proxy", "all_proxy"] if scheme == "https" else ["http_proxy", "all_proxy"]
    for base in order:
        val, name = env_get_lower_preferred(env, base)
        if val:
            return val, name
    return None, None


def _python_proxy_for(env: Dict[str, str], scheme: str) -> Tuple[Optional[str], Optional[str]]:
    proxies: Dict[str, str] = {}
    names: Dict[str, str] = {}
    found = []
    for name, value in env.items():
        if len(name) > 5 and name[-6] == "_" and name[-5:].lower() == "proxy":
            found.append((name, value, name[:-6].lower()))
            if value:
                proxies[name[:-6].lower()] = value
                names[name[:-6].lower()] = name
    if "REQUEST_METHOD" in env:
        proxies.pop("http", None)
    for name, value, pname in found:
        if name[-6:] == "_proxy":
            if value:
                proxies[pname] = value
                names[pname] = name
            else:
                proxies.pop(pname, None)
    for key in (scheme, "all"):
        if proxies.get(key):
            return proxies[key], names.get(key)
    return None, None


def _git_url_proxy(entries: List[ProxyEntry], target: Target) -> Optional[ProxyEntry]:
    """Find the longest matching http.<url>.proxy setting."""
    best: Optional[ProxyEntry] = None
    best_len = -1
    t_url = target.url.lower()
    for e in entries:
        if e.source != "git" or not e.scope:
            continue
        if not e.name.lower().endswith(".proxy"):
            continue
        scope = e.scope.lower()
        s = scope if "://" in scope else "https://" + scope
        sp = urlsplit(s)
        if sp.scheme and sp.scheme != target.scheme:
            continue
        if (sp.hostname or "") != target.host:
            continue
        if sp.port and sp.port != target.port:
            continue
        prefix = s.rstrip("/")
        if not t_url.startswith(prefix) and not (sp.path in ("", "/")):
            continue
        if len(prefix) >= best_len:
            best, best_len = e, len(prefix)
    return best


def evaluate_clients(target_url: str, env: Dict[str, str], entries: List[ProxyEntry],
                     npm_effective: Optional[Dict[str, str]] = None,
                     pip_effective: Optional[Dict[str, str]] = None) -> Dict[str, object]:
    target = Target(target_url)
    npm_effective = npm_effective or {}
    pip_effective = pip_effective or {}
    decisions: List[RouteDecision] = []

    # ---- curl -----------------------------------------------------------
    proxy, psrc = _curl_proxy_for(env, target.scheme)
    npx, nsrc = _curl_no_proxy(env)
    decisions.append(_decide("curl", target, proxy, psrc, npx, nsrc, match_curl))

    # ---- git ------------------------------------------------------------
    g_proxy, g_src = _curl_proxy_for(env, target.scheme)
    git_global = [e for e in entries if e.source == "git" and e.name.lower() == "http.proxy"]
    override_note = ""
    forced_direct = False
    if git_global:
        last = git_global[-1]
        if last.value.strip() == "":
            forced_direct = True
            override_note = "http.proxy is set to an empty string in %s, which disables proxies for Git" % (last.origin or "git config")
        else:
            g_proxy, g_src = last.value, "git %s (%s)" % (last.name, last.origin or "config")
    scoped = _git_url_proxy(entries, target)
    if scoped is not None:
        if scoped.value.strip() == "":
            forced_direct = True
            override_note = "%s is empty, disabling the proxy for this URL" % scoped.name
        else:
            forced_direct = False
            g_proxy, g_src = scoped.value, "git %s (%s)" % (scoped.name, scoped.origin or "config")
    if forced_direct:
        decisions.append(RouteDecision("git", "direct", None, g_src, None, None, override_note))
    else:
        decisions.append(_decide("git", target, g_proxy, g_src, npx, nsrc, match_curl,
                                 matcher_label="libcurl"))

    # ---- python / requests / pip ----------------------------------------
    py_proxy, py_src = _python_proxy_for(env, target.scheme)
    py_np, py_nsrc = _python_no_proxy(env)
    if pip_effective.get("proxy"):
        pip_note = "pip config proxy=%s overrides environment for pip" % pip_effective["proxy"]
        d = _decide("python/requests", target, pip_effective["proxy"], "pip proxy", py_np, py_nsrc, match_python)
        d.reason = pip_note + "; " + d.reason
        decisions.append(d)
    else:
        decisions.append(_decide("python/requests", target, py_proxy, py_src, py_np, py_nsrc, match_python))

    # ---- node / npm -----------------------------------------------------
    npm_proxy = npm_effective.get("https-proxy") if target.scheme == "https" else None
    npm_src = "npm https-proxy" if npm_proxy else None
    if not npm_proxy and npm_effective.get("proxy"):
        npm_proxy, npm_src = npm_effective["proxy"], "npm proxy"
    if npm_proxy is None:
        # @npmcli/agent env fallback
        envl: Dict[str, str] = {}
        for k, v in env.items():
            if k.lower() in ("https_proxy", "http_proxy", "proxy"):
                envl[k.lower()] = v
        if target.scheme == "https":
            if envl.get("https_proxy"):
                npm_proxy, npm_src = envl["https_proxy"], "https_proxy"
        else:
            for key in ("https_proxy", "http_proxy", "proxy"):
                if envl.get(key):
                    npm_proxy, npm_src = envl[key], key
                    break
    if npm_effective.get("noproxy"):
        n_np, n_nsrc = npm_effective["noproxy"], "npm noproxy"
    else:
        n_np, n_nsrc = _npm_env_no_proxy(env)
    decisions.append(_decide("node/npm", target, npm_proxy or None, npm_src, n_np, n_nsrc, match_npm))

    kinds = {d.decision for d in decisions}
    divergence = len(kinds) > 1
    groups: Dict[str, List[str]] = {"proxy": [], "direct": []}
    for d in decisions:
        groups[d.decision].append(d.client)
    return {
        "target": {
            "url": target.url,
            "scheme": target.scheme,
            "host": target.host,
            "port": target.port,
        },
        "decisions": decisions,
        "divergence": divergence,
        "groups": groups,
    }


def _decide(client: str, target: Target, proxy: Optional[str], psrc: Optional[str],
            npx: Optional[str], nsrc: Optional[str], matcher, matcher_label: str = "") -> RouteDecision:
    if not proxy:
        return RouteDecision(client, "direct", None, None, npx, nsrc,
                             "no proxy configured for %s, so the connection is direct" % target.scheme)
    rule = matcher(target, npx) if npx else None
    if rule is not None:
        return RouteDecision(
            client, "direct", proxy, psrc, npx, nsrc,
            "%s matches NO_PROXY rule '%s' from %s, so %s bypasses the proxy" % (
                target.host, rule, nsrc, client),
            rule,
        )
    if npx:
        reason = "proxy %s from %s is used; %s (%s) does not match host %s under %s rules" % (
            proxy, psrc, nsrc, npx, target.host, matcher_label or client)
    else:
        reason = "proxy %s from %s is used; no NO_PROXY rules apply" % (proxy, psrc)
    return RouteDecision(client, "proxy", proxy, psrc, npx, nsrc, reason)
