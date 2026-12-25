import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))


PROXY_ENV_KEYS = [
    "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy",
    "FTP_PROXY", "ftp_proxy", "NO_PROXY", "no_proxy", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS", "NODE_TLS_REJECT_UNAUTHORIZED",
    "NODE_USE_SYSTEM_CA", "PIP_PROXY", "PIP_CERT", "PIP_TRUSTED_HOST", "PIP_CONFIG_FILE",
    "GIT_SSL_NO_VERIFY", "GIT_SSL_CAINFO",
]


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    """Isolate tests from proxy/CA variables of the host environment."""
    for key in list(os.environ):
        if key in PROXY_ENV_KEYS or key.lower().startswith("npm_config_"):
            monkeypatch.delenv(key, raising=False)
    from whytls import redact

    redact.clear_registered_secrets()
    yield
    redact.clear_registered_secrets()
