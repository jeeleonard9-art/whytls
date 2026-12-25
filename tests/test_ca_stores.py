import os

from whytls.ca_stores import discover_ca, discover_system, trust_candidates


def codes(ca):
    return {w.code for w in ca["warnings"]}


def test_system_discovery_has_store():
    info = discover_system()
    assert "store" in info
    assert "bundles" in info


def test_python_defaults_to_certifi():
    ca = discover_ca({}, {}, {}, {})
    assert ca["python"]["requests_bundle_source"] == "certifi"
    assert ca["python"]["certifi"]["exists"]


def test_requests_ca_bundle_override(tmp_path):
    bundle = tmp_path / "corp.pem"
    bundle.write_text("")
    ca = discover_ca({"REQUESTS_CA_BUNDLE": str(bundle)}, {}, {}, {})
    assert ca["python"]["requests_bundle_source"] == "REQUESTS_CA_BUNDLE"
    cands = trust_candidates(ca, {"REQUESTS_CA_BUNDLE": str(bundle)})
    req = [c for c in cands if c["runtime"] == "python/requests"][0]
    assert req["paths"] == [str(bundle)]


def test_missing_bundle_warning(tmp_path):
    ca = discover_ca({"SSL_CERT_FILE": str(tmp_path / "missing.pem")}, {}, {}, {})
    assert "ca-bundle-missing" in codes(ca)


def test_node_reject_unauthorized_warning():
    env = {"NODE_TLS_REJECT_UNAUTHORIZED": "0"}
    ca = discover_ca(env, {}, {}, {})
    assert "node-tls-reject-unauthorized" in codes(ca)
    node = [c for c in trust_candidates(ca, env) if c["runtime"] == "node"][0]
    assert node["kind"] == "insecure"


def test_npm_strict_ssl_false_warning():
    ca = discover_ca({}, {}, {"strict-ssl": "false"}, {})
    assert "npm-strict-ssl-false" in codes(ca)
    npm = [c for c in trust_candidates(ca, {}) if c["runtime"] == "npm"][0]
    assert npm["kind"] == "insecure"


def test_git_sslverify_false_warning():
    ca = discover_ca({}, {"http.sslverify": "false"}, {}, {})
    assert "git-sslverify-false" in codes(ca)
    git = [c for c in trust_candidates(ca, {}) if c["runtime"] == "git"][0]
    assert git["kind"] == "insecure"


def test_git_ssl_no_verify_env_warning():
    ca = discover_ca({"GIT_SSL_NO_VERIFY": "true"}, {}, {}, {})
    assert "git-ssl-no-verify" in codes(ca)


def test_git_cainfo_used(tmp_path):
    ca_file = tmp_path / "git-ca.pem"
    ca_file.write_text("")
    ca = discover_ca({}, {"http.sslcainfo": str(ca_file), "http.sslbackend": "openssl"}, {}, {})
    git = [c for c in trust_candidates(ca, {}) if c["runtime"] == "git"][0]
    assert git["store"] == "http.sslCAInfo" and git["paths"] == [str(ca_file)]


def test_node_extra_ca_missing_warning(tmp_path):
    ca = discover_ca({"NODE_EXTRA_CA_CERTS": str(tmp_path / "nope.pem")}, {}, {}, {})
    assert "node-extra-ca-missing" in codes(ca)


def test_node_extra_ca_added(tmp_path):
    extra = tmp_path / "extra.pem"
    extra.write_text("")
    env = {"NODE_EXTRA_CA_CERTS": str(extra)}
    ca = discover_ca(env, {}, {}, {})
    node = [c for c in trust_candidates(ca, env) if c["runtime"] == "node"][0]
    assert str(extra) in node["paths"]


def test_pip_trusted_host_warning():
    ca = discover_ca({}, {}, {}, {"trusted-host": "pypi.local"})
    assert "pip-trusted-host" in codes(ca)


def test_windows_default_git_backend():
    ca = discover_ca({}, {}, {}, {}, system="Windows")
    assert ca["git"]["http.sslBackend"] == "schannel"
