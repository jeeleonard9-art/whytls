import pytest

from whytls.noproxy import (
    Target, evaluate_clients, match_curl, match_node_env, match_npm, match_python,
)


def m(fn, url, rules):
    return fn(Target(url), rules) is not None


# ---------------- curl / libcurl ----------------

@pytest.mark.parametrize("rules,url,expected", [
    ("corp.com", "https://corp.com", True),
    ("corp.com", "https://api.corp.com", True),
    (".corp.com", "https://api.corp.com", True),
    (".corp.com", "https://corp.com", True),
    ("corp.com", "https://notcorp.com", False),
    ("*.corp.com", "https://api.corp.com", False),   # curl does not treat *. as wildcard
    ("*", "https://anything.example", True),
    ("CORP.COM", "https://api.corp.com", True),       # case-insensitive
    ("st", "https://api.corp.com", False),            # must match on dot boundary
    ("x, corp.com", "https://api.corp.com", True),
    ("corp.com.", "https://api.corp.com", True),      # trailing dot ignored
    ("corp.com", "https://api.corp.com.", True),
    ("corp.com:8443", "https://api.corp.com:8443", False),  # port suffix prevents match
    ("10.0.0.0/8", "https://10.1.2.3", True),
    ("10.0.0.0/8", "https://10.255.255.255", True),
    ("10.0.0.0/8", "https://11.0.0.1", False),
    ("192.168.1.0/24", "https://192.168.2.1", False),
    ("10.0.0.0/8", "https://intranet.local", False),  # CIDR never matches names
    ("0.0.0.0/0", "https://8.8.8.8", False),          # /0 means exact match in curl
    ("127.0.0.1", "https://127.0.0.1:8443", True),
    ("::1", "https://[::1]", True),
    ("[::1]", "https://[::1]", False),
    ("::1/128", "https://[::1]", False),
    ("", "https://corp.com", False),
    (None, "https://corp.com", False),
])
def test_curl_rules(rules, url, expected):
    assert m(match_curl, url, rules) is expected


def test_curl_space_separated_without_comma_stops():
    # curl stops parsing at a blank that is not followed by a comma
    assert m(match_curl, "https://127.0.0.1", "x 127.0.0.1") is False


# ---------------- python / requests ----------------

@pytest.mark.parametrize("rules,url,expected", [
    ("corp.com", "https://api.corp.com", True),
    (".corp.com", "https://api.corp.com", True),
    ("*.corp.com", "https://api.corp.com", False),
    ("*", "https://api.corp.com", True),
    ("*,zzz", "https://api.corp.com", False),          # '*' only alone
    ("CORP.COM", "https://api.corp.com", True),
    ("10.0.0.0/8", "https://10.1.2.3", False),         # no CIDR in urllib
    ("api.corp.com:8443", "https://api.corp.com:8443", True),
    ("api.corp.com:8443", "https://api.corp.com", False),
    ("api.corp.com", "https://api.corp.com:8443", True),
    ("::1", "https://[::1]", True),
    ("[::1]", "https://[::1]", False),
    ("0.0.1", "https://127.0.0.1", True),              # suffix match applies to IP strings
])
def test_python_rules(rules, url, expected):
    assert m(match_python, url, rules) is expected


# ---------------- npm ----------------

@pytest.mark.parametrize("rules,url,expected", [
    ("corp.com", "https://api.corp.com", True),
    (".corp.com", "https://api.corp.com", True),
    ("*.corp.com", "https://api.corp.com", False),
    ("*", "https://api.corp.com", False),              # npm has no '*' wildcard
    ("CORP.COM", "https://api.corp.com", False),       # case-sensitive
    ("10.0.0.0/8", "https://10.1.2.3", False),
    ("0.0.1", "https://127.0.0.1", True),              # label suffix on IP
    ("api.corp.com:443", "https://api.corp.com", False),
    ("corp.com, other.org", "https://www.other.org", True),
])
def test_npm_rules(rules, url, expected):
    assert m(match_npm, url, rules) is expected


# ---------------- node env proxy agent ----------------

@pytest.mark.parametrize("rules,url,expected", [
    ("corp.com", "https://api.corp.com", False),       # bare entry = exact match only
    ("corp.com", "https://corp.com", True),
    (".corp.com", "https://api.corp.com", True),
    ("*.corp.com", "https://api.corp.com", True),
    ("*", "https://api.corp.com", True),
    ("corp.com:8443", "https://corp.com:8443", True),
    ("corp.com:8443", "https://corp.com", False),
    ("a.com b.com", "https://b.com", True),
])
def test_node_env_rules(rules, url, expected):
    assert m(match_node_env, url, rules) is expected


# ---------------- client decisions & divergence ----------------

def decisions(url, env, entries=(), npm=None, pip=None):
    res = evaluate_clients(url, env, list(entries), npm, pip)
    return {d.client: d for d in res["decisions"]}, res


def test_wildcard_prefix_divergence():
    d, res = decisions("https://api.corp.com", {
        "HTTPS_PROXY": "http://proxy:8080", "NO_PROXY": "*.corp.com"})
    assert res["divergence"] is False
    assert all(x.decision == "proxy" for x in d.values())


def test_leading_dot_all_bypass():
    d, res = decisions("https://api.corp.com", {
        "https_proxy": "http://proxy:8080", "no_proxy": ".corp.com"})
    assert res["divergence"] is False
    assert all(x.decision == "direct" for x in d.values())
    assert "matches NO_PROXY rule" in d["curl"].reason


def test_star_diverges_npm():
    d, res = decisions("https://example.com", {"HTTPS_PROXY": "http://p:1", "NO_PROXY": "*"})
    assert res["divergence"] is True
    assert d["node/npm"].decision == "proxy"
    assert d["curl"].decision == d["git"].decision == d["python/requests"].decision == "direct"


def test_cidr_diverges_non_curl():
    d, res = decisions("https://10.2.3.4", {"HTTPS_PROXY": "http://p:1", "NO_PROXY": "10.0.0.0/8"})
    assert d["curl"].decision == "direct"
    assert d["git"].decision == "direct"
    assert d["python/requests"].decision == "proxy"
    assert d["node/npm"].decision == "proxy"
    assert res["divergence"]


def test_case_sensitive_npm_divergence():
    d, res = decisions("https://api.corp.com", {"https_proxy": "http://p:1", "no_proxy": "CORP.COM"})
    assert d["curl"].decision == "direct"
    assert d["node/npm"].decision == "proxy"


def test_curl_lowercase_precedence():
    d, _ = decisions("https://api.corp.com", {
        "https_proxy": "http://p:1", "no_proxy": "zzz", "NO_PROXY": "corp.com"})
    assert d["curl"].decision == "proxy"
    assert d["curl"].no_proxy_source == "no_proxy"
    d, _ = decisions("https://api.corp.com", {
        "https_proxy": "http://p:1", "no_proxy": "corp.com", "NO_PROXY": "zzz"})
    assert d["curl"].decision == "direct"


def test_curl_empty_lowercase_falls_back_to_upper():
    d, _ = decisions("https://api.corp.com", {
        "https_proxy": "http://p:1", "no_proxy": "", "NO_PROXY": "corp.com"})
    assert d["curl"].decision == "direct"


def test_python_empty_lowercase_disables_upper():
    d, _ = decisions("https://api.corp.com", {
        "https_proxy": "http://p:1", "no_proxy": "", "NO_PROXY": "corp.com"})
    assert d["python/requests"].decision == "proxy"


def test_python_all_proxy_fallback():
    d, _ = decisions("https://example.com", {"all_proxy": "http://p:1"})
    assert d["python/requests"].decision == "proxy"
    assert d["python/requests"].proxy_source == "all_proxy"
    assert d["curl"].decision == "proxy"


def test_no_proxy_configured_means_direct():
    d, res = decisions("https://example.com", {})
    assert all(x.decision == "direct" for x in d.values())
    assert res["divergence"] is False


def test_npm_config_noproxy_overrides_env():
    d, _ = decisions("https://api.corp.com", {"https_proxy": "http://p:1", "no_proxy": "zzz"},
                     npm={"noproxy": "corp.com"})
    assert d["node/npm"].decision == "direct"
    assert d["node/npm"].no_proxy_source == "npm noproxy"
    assert d["curl"].decision == "proxy"


def test_npm_config_proxy():
    d, _ = decisions("https://example.com", {}, npm={"proxy": "http://npmproxy:8080"})
    assert d["node/npm"].decision == "proxy"
    assert d["curl"].decision == "direct"


def test_pip_proxy_config():
    d, _ = decisions("https://example.com", {}, pip={"proxy": "http://pipproxy:8080"})
    assert d["python/requests"].decision == "proxy"
    assert "pip config proxy" in d["python/requests"].reason


def test_git_empty_proxy_disables():
    from whytls.models import ProxyEntry

    entries = [ProxyEntry("git", "http.proxy", "", "file:.gitconfig", "proxy")]
    d, _ = decisions("https://example.com", {"https_proxy": "http://p:1"}, entries)
    assert d["git"].decision == "direct"
    assert "empty" in d["git"].reason
    assert d["curl"].decision == "proxy"


def test_git_url_scoped_proxy():
    from whytls.models import ProxyEntry

    entries = [ProxyEntry("git", "http.https://example.com.proxy", "http://scoped:3128",
                          "file:.gitconfig", "proxy", "https://example.com")]
    d, _ = decisions("https://example.com/repo.git", {}, entries)
    assert d["git"].decision == "proxy"
    assert d["git"].proxy == "http://scoped:3128"
    d, _ = decisions("https://other.example", {}, entries)
    assert d["git"].decision == "direct"


def test_git_honors_no_proxy_with_config_proxy():
    from whytls.models import ProxyEntry

    entries = [ProxyEntry("git", "http.proxy", "http://gitproxy:3128", "file:.gitconfig", "proxy")]
    d, _ = decisions("https://api.corp.com", {"no_proxy": "corp.com"}, entries)
    assert d["git"].decision == "direct"


def test_port_in_url_python_matches_port_rule():
    d, _ = decisions("https://api.corp.com:8443", {
        "https_proxy": "http://p:1", "no_proxy": "api.corp.com:8443"})
    assert d["python/requests"].decision == "direct"
    assert d["curl"].decision == "proxy"
    assert d["node/npm"].decision == "proxy"


def test_target_parsing_defaults():
    t = Target("example.com")
    assert t.scheme == "https" and t.port == 443 and t.host == "example.com"
    t = Target("https://[::1]:8443/x")
    assert t.host == "::1" and t.port == 8443


def test_npm_ipv6_bracket_rules_follow_npmcli_agent():
    # @npmcli/agent uses WHATWG URL.hostname, which keeps IPv6 brackets.
    assert m(match_npm, "https://[::1]", "[::1]") is True
    assert m(match_npm, "https://[::1]", "::1") is False
