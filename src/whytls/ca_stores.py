"""Read-only discovery of CA trust sources for each runtime."""

from __future__ import annotations

import os
import platform
import ssl
import sys
from typing import Dict, List, Optional

from .models import Finding
from .windows_compat import diagnose_git_ssl_backend, export_windows_certificates

LINUX_BUNDLES = [
    "/etc/ssl/certs/ca-certificates.crt",  # Debian/Ubuntu/Gentoo
    "/etc/pki/tls/certs/ca-bundle.crt",  # Fedora/RHEL
    "/etc/ssl/ca-bundle.pem",  # openSUSE
    "/etc/pki/tls/cacert.pem",  # OpenELEC
    "/etc/ssl/cert.pem",  # Alpine/macOS style
]


def _count_pems(path: str) -> Optional[int]:
    try:
        with open(path, "r", encoding="ascii", errors="ignore") as fh:
            return fh.read().count("-----BEGIN CERTIFICATE-----")
    except OSError:
        return None


def _file_info(path: Optional[str]) -> Dict[str, object]:
    if not path:
        return {"path": None, "exists": False, "certificates": None}
    expanded = os.path.expanduser(path)
    exists = os.path.isfile(expanded)
    return {"path": path, "exists": exists, "certificates": _count_pems(expanded) if exists else None}


def windows_root_count() -> Optional[int]:  # pragma: no cover - Windows only
    if sys.platform != "win32" or not hasattr(ssl, "enum_certificates"):
        return None
    try:
        count = 0
        for _cert, encoding, trust in ssl.enum_certificates("ROOT"):
            if encoding == "x509_asn" and (trust is True or (isinstance(trust, set) and (ssl.Purpose.SERVER_AUTH.oid in trust))):
                count += 1
        return count
    except Exception:
        return None


def windows_ca_export(enum_certificates=None) -> Dict[str, object]:
    """Export the Windows ROOT/CA stores in memory and verify the PEM loads.

    Strictly in-memory: the PEM bundle is passed to
    ``ssl.SSLContext.load_verify_locations(cadata=...)`` and never written to
    disk. Returns availability, counts and whether the bundle loaded.
    """
    info: Dict[str, object] = {"available": False, "exported_count": 0, "skipped_count": 0,
                               "duplicate_count": 0, "loaded_in_memory": False, "errors": []}
    try:
        result = export_windows_certificates(enum_certificates=enum_certificates)
    except Exception as exc:  # pragma: no cover - defensive
        info["errors"] = ["export failed (%s)" % exc.__class__.__name__]
        return info
    info.update({
        "available": result.available,
        "exported_count": result.exported_count,
        "skipped_count": result.skipped_count,
        "duplicate_count": result.duplicate_count,
        "per_store": {k: {"exported_count": v.exported_count, "skipped_count": v.skipped_count}
                      for k, v in result.per_store.items()},
        "errors": list(result.errors),
    })
    if result.pem_bundle:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.load_verify_locations(cadata=result.pem_bundle)
            info["loaded_in_memory"] = True
            info["loaded_certificates"] = ctx.cert_store_stats().get("x509")
        except (ssl.SSLError, ValueError) as exc:
            info["errors"] = list(result.errors) + ["in-memory load failed (%s)" % exc.__class__.__name__]
    return info


def discover_system(system: Optional[str] = None) -> Dict[str, object]:
    system = system or platform.system()
    paths = ssl.get_default_verify_paths()
    info: Dict[str, object] = {
        "platform": system,
        "openssl_cafile": paths.openssl_cafile,
        "openssl_capath": paths.openssl_capath,
        "env_ssl_cert_file": paths.cafile,
        "env_ssl_cert_dir": paths.capath,
        "bundles": [],
    }
    bundles: List[Dict[str, object]] = []
    if system == "Windows":
        info["store"] = "Windows certificate store (ROOT)"
        info["root_certificates"] = windows_root_count()
        export = windows_ca_export()
        if export["available"]:
            info["windows_ca_export"] = export
    elif system == "Darwin":
        info["store"] = "macOS trust store (Keychain / Security framework)"
        for p in ("/etc/ssl/cert.pem",):
            if os.path.exists(p):
                bundles.append(_file_info(p))
        info["note"] = ("macOS tools linked against SecureTransport/Network.framework use the Keychain; "
                        "OpenSSL builds (python.org, Homebrew) often use /etc/ssl/cert.pem or certifi.")
    else:
        info["store"] = "OpenSSL default paths"
        for p in LINUX_BUNDLES:
            if os.path.exists(p):
                bundles.append(_file_info(p))
    info["bundles"] = bundles
    return info


def certifi_path() -> Optional[str]:
    try:
        import certifi

        return certifi.where()
    except Exception:
        return None


def discover_ca(env: Dict[str, str], git_settings: Dict[str, str], npm_effective: Dict[str, str],
                pip_effective: Dict[str, str], system: Optional[str] = None) -> Dict[str, object]:
    system = system or platform.system()
    warnings: List[Finding] = []

    system_info = discover_system(system)

    # Python / pip / requests
    py_vars = {k: env.get(k) for k in ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "SSL_CERT_FILE", "SSL_CERT_DIR")}
    cpath = certifi_path()
    python_bundle = None
    python_source = None
    for k in ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
        if env.get(k):
            python_bundle, python_source = env[k], k
            break
    if python_bundle is None and env.get("SSL_CERT_FILE"):
        python_bundle, python_source = env["SSL_CERT_FILE"], "SSL_CERT_FILE"
    if python_bundle is None:
        python_bundle, python_source = cpath, "certifi"
    pip_cert = pip_effective.get("cert")
    python_info = {
        "env": py_vars,
        "certifi": _file_info(cpath),
        "pip_cert": pip_cert,
        "pip_trusted_host": pip_effective.get("trusted-host"),
        "requests_bundle": _file_info(python_bundle),
        "requests_bundle_source": python_source,
        "ssl_default": "system default verify paths (ssl.create_default_context)",
    }
    for k in ("REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "SSL_CERT_FILE"):
        v = env.get(k)
        if v and not os.path.exists(os.path.expanduser(v)):
            warnings.append(Finding("error", "ca-bundle-missing",
                                    "%s points to %s which does not exist; Python/curl TLS verification will fail." % (k, v),
                                    ["env:%s" % k]))
    if pip_cert and not os.path.exists(os.path.expanduser(pip_cert)):
        warnings.append(Finding("error", "ca-bundle-missing",
                                "pip cert=%s does not exist." % pip_cert, ["pip:cert"]))
    if pip_effective.get("trusted-host"):
        warnings.append(Finding("warning", "pip-trusted-host",
                                "pip trusted-host=%s disables certificate verification for those hosts."
                                % pip_effective["trusted-host"], ["pip:trusted-host"]))

    # Node / npm
    extra = env.get("NODE_EXTRA_CA_CERTS")
    node_info = {
        "builtin": "Mozilla CA bundle compiled into Node.js",
        "NODE_EXTRA_CA_CERTS": _file_info(extra) if extra else None,
        "NODE_USE_SYSTEM_CA": env.get("NODE_USE_SYSTEM_CA"),
        "NODE_OPTIONS": env.get("NODE_OPTIONS"),
        "NODE_TLS_REJECT_UNAUTHORIZED": env.get("NODE_TLS_REJECT_UNAUTHORIZED"),
        "npm_cafile": npm_effective.get("cafile"),
        "npm_strict_ssl": npm_effective.get("strict-ssl"),
    }
    if extra and not os.path.exists(os.path.expanduser(extra)):
        warnings.append(Finding("warning", "node-extra-ca-missing",
                                "NODE_EXTRA_CA_CERTS points to %s which does not exist; Node ignores it." % extra,
                                ["env:NODE_EXTRA_CA_CERTS"]))
    node_opts = env.get("NODE_OPTIONS", "") or ""
    if env.get("NODE_TLS_REJECT_UNAUTHORIZED") == "0":
        warnings.append(Finding("warning", "node-tls-reject-unauthorized",
                                "NODE_TLS_REJECT_UNAUTHORIZED=0 disables TLS certificate verification in Node.js; "
                                "connections are vulnerable to man-in-the-middle attacks.",
                                ["env:NODE_TLS_REJECT_UNAUTHORIZED"]))
    strict = npm_effective.get("strict-ssl")
    if strict is not None and str(strict).strip().lower() in ("false", "0", "no"):
        warnings.append(Finding("warning", "npm-strict-ssl-false",
                                "npm strict-ssl=%s disables certificate verification for npm registry requests." % strict,
                                ["npm:strict-ssl"]))
    npm_cafile = npm_effective.get("cafile")
    if npm_cafile and not os.path.exists(os.path.expanduser(npm_cafile)):
        warnings.append(Finding("error", "ca-bundle-missing", "npm cafile=%s does not exist." % npm_cafile, ["npm:cafile"]))

    # Git
    backend = git_settings.get("http.sslbackend")
    if not backend:
        backend = "schannel" if system == "Windows" else ("secure-transport" if system == "Darwin" else "openssl")
        backend_source = "default for %s" % system
    else:
        backend_source = "http.sslBackend"
    git_info: Dict[str, object] = {
        "http.sslBackend": backend,
        "backend_source": backend_source,
        "http.sslCAInfo": git_settings.get("http.sslcainfo"),
        "http.sslCAPath": git_settings.get("http.sslcapath"),
        "http.sslVerify": git_settings.get("http.sslverify"),
        "GIT_SSL_CAINFO": env.get("GIT_SSL_CAINFO"),
        "GIT_SSL_NO_VERIFY": env.get("GIT_SSL_NO_VERIFY"),
    }
    verify = git_settings.get("http.sslverify")
    if verify is not None and str(verify).strip().lower() in ("false", "0", "no", "off"):
        warnings.append(Finding("warning", "git-sslverify-false",
                                "git http.sslVerify=%s disables certificate verification for Git HTTPS operations." % verify,
                                ["git:http.sslVerify"]))
    if env.get("GIT_SSL_NO_VERIFY", "").lower() in ("1", "true", "yes"):
        warnings.append(Finding("warning", "git-ssl-no-verify",
                                "GIT_SSL_NO_VERIFY is set; Git skips certificate verification.",
                                ["env:GIT_SSL_NO_VERIFY"]))
    for label, v in (("http.sslCAInfo", git_settings.get("http.sslcainfo")), ("GIT_SSL_CAINFO", env.get("GIT_SSL_CAINFO"))):
        if v and not os.path.exists(os.path.expanduser(v)):
            warnings.append(Finding("error", "ca-bundle-missing", "Git %s=%s does not exist." % (label, v), ["git:%s" % label]))

    # schannel vs openssl trust-store ownership (windows_compat diagnostics).
    diagnosis = diagnose_git_ssl_backend(dict(git_settings), system=system, env=env)
    git_info["trust_store"] = diagnosis.trust_store
    git_info["trust_store_ownership"] = diagnosis.ownership
    git_info.update({
        "uses_windows_store": diagnosis.uses_windows_store,
        "sslCAInfo_effective": diagnosis.cainfo_effective,
    })
    existing = {w.code for w in warnings}
    for f in diagnosis.findings:
        if f.code in ("git-sslverify-false", "git-ssl-no-verify") and f.code in existing:
            continue
        if f.code == "ca-bundle-missing":
            continue
        warnings.append(f)
        existing.add(f.code)

    return {
        "system": system_info,
        "python": python_info,
        "node": node_info,
        "git": git_info,
        "warnings": warnings,
    }


def trust_candidates(ca: Dict[str, object], env: Dict[str, str]) -> List[Dict[str, object]]:
    """Return runtime trust stores to verify the peer chain against.

    Each item: runtime, store, kind (default|file|files|insecure), paths.
    """
    out: List[Dict[str, object]] = []
    system = ca["system"]  # type: ignore[index]
    is_win_sys = str(system.get("platform") or "") == "Windows"
    sys_cand: Dict[str, object] = {"runtime": "system/browser", "store": system["store"], "kind": "default", "paths": []}
    if is_win_sys:
        sys_cand["windows_store"] = True
    out.append(sys_cand)

    py = ca["python"]  # type: ignore[index]
    src = py["requests_bundle_source"]
    bundle = py["requests_bundle"]["path"]
    if src == "certifi":
        out.append({"runtime": "python/requests", "store": "certifi", "kind": "file" if bundle else "default", "paths": [bundle] if bundle else []})
    else:
        out.append({"runtime": "python/requests", "store": src, "kind": "file", "paths": [bundle]})
    out.append({"runtime": "python/ssl", "store": "ssl default verify paths", "kind": "default", "paths": []})
    if py.get("pip_cert"):
        out.append({"runtime": "pip", "store": "pip cert", "kind": "file", "paths": [py["pip_cert"]]})

    node = ca["node"]  # type: ignore[index]
    if env.get("NODE_TLS_REJECT_UNAUTHORIZED") == "0":
        out.append({"runtime": "node", "store": "NODE_TLS_REJECT_UNAUTHORIZED=0", "kind": "insecure", "paths": []})
    elif str(node.get("NODE_USE_SYSTEM_CA") or "").lower() in ("1", "true"):
        paths = []
        extra = env.get("NODE_EXTRA_CA_CERTS")
        node_cand: Dict[str, object] = {"runtime": "node", "store": "system CA (NODE_USE_SYSTEM_CA)", "kind": "default", "paths": paths}
        if is_win_sys:
            node_cand["windows_store"] = True
        out.append(node_cand)
    else:
        # Node bundles Mozilla roots; certifi is the closest redistributable equivalent.
        paths = []
        cp = certifi_path()
        if cp:
            paths.append(cp)
        extra = env.get("NODE_EXTRA_CA_CERTS")
        if extra and os.path.exists(os.path.expanduser(extra)):
            paths.append(extra)
        label = "Node built-in Mozilla CA (approximated by certifi)"
        if len(paths) > 1:
            label += " + NODE_EXTRA_CA_CERTS"
        out.append({"runtime": "node", "store": label, "kind": "files" if paths else "default",
                    "paths": paths, "approximate": True})
    npm_cafile = node.get("npm_cafile")
    strict = node.get("npm_strict_ssl")
    if strict is not None and str(strict).strip().lower() in ("false", "0", "no"):
        out.append({"runtime": "npm", "store": "strict-ssl=false", "kind": "insecure", "paths": []})
    elif npm_cafile:
        out.append({"runtime": "npm", "store": "npm cafile", "kind": "file", "paths": [npm_cafile]})

    git = ca["git"]  # type: ignore[index]
    verify = git.get("http.sslVerify")
    if (verify is not None and str(verify).strip().lower() in ("false", "0", "no", "off")) or \
            env.get("GIT_SSL_NO_VERIFY", "").lower() in ("1", "true", "yes"):
        out.append({"runtime": "git", "store": "http.sslVerify=false", "kind": "insecure", "paths": []})
    else:
        cainfo = git.get("http.sslCAInfo") or env.get("GIT_SSL_CAINFO")
        backend = str(git.get("http.sslBackend") or "").lower()
        if cainfo:
            out.append({"runtime": "git", "store": "http.sslCAInfo", "kind": "file", "paths": [cainfo]})
        elif backend in ("schannel", "secure-transport"):
            git_cand: Dict[str, object] = {"runtime": "git", "store": "%s (system store)" % backend, "kind": "default", "paths": []}
            if backend == "schannel":
                git_cand["windows_store"] = True
            out.append(git_cand)
        else:
            out.append({"runtime": "git", "store": "openssl default (%s backend)" % (backend or "openssl"), "kind": "default", "paths": []})
    return out
