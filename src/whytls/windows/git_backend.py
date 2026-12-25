"""Git for Windows schannel vs openssl trust-store diagnostics and path inspection."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple, Union

from ..models import Finding
from ..redact import redact_text
from ._redact import _coerce_bool, facade_attr, redact_structure, safe_error

# --------------------------------------------------------------------------
# 3. Git for Windows schannel vs openssl diagnostics
# --------------------------------------------------------------------------

_GIT_SSL_KEYS = (
    "http.sslbackend",
    "http.sslcainfo",
    "http.sslcapath",
    "http.sslverify",
    "http.schannelusesslcainfo",
    "http.schannelcheckrevoke",
)
_GIT_DISPLAY = {
    "http.sslbackend": "http.sslBackend",
    "http.sslcainfo": "http.sslCAInfo",
    "http.sslcapath": "http.sslCAPath",
    "http.sslverify": "http.sslVerify",
    "http.schannelusesslcainfo": "http.schannelUseSSLCAInfo",
    "http.schannelcheckrevoke": "http.schannelCheckRevoke",
}


@dataclass
class PathInspection:
    original: str
    normalized: str
    style: str  # windows | msys | wsl | posix | relative | unc | unknown
    windows_form: Optional[str]
    issues: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return dict(redact_structure(asdict(self)))


@dataclass
class GitSslDiagnosis:
    backend: str  # effective backend (lower-case)
    backend_configured: Optional[str]
    backend_source: str
    trust_store: str
    ownership: str
    settings: Dict[str, str] = field(default_factory=dict)
    origins: Dict[str, str] = field(default_factory=dict)
    paths: Dict[str, PathInspection] = field(default_factory=dict)
    uses_windows_store: Optional[bool] = None
    cainfo_effective: Optional[bool] = None
    notes: List[str] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    git_available: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return dict(redact_structure(asdict(self)))


def _git_unescape(value: str) -> str:
    """Undo Git config quoting/escapes for a value read from a config *file*."""
    out: List[str] = []
    i = 0
    in_quote = False
    mapping = {"n": "\n", "t": "\t", "b": "\b", "\\": "\\", '"': '"'}
    while i < len(value):
        ch = value[i]
        if ch == '"':
            in_quote = not in_quote
            i += 1
            continue
        if ch == "\\" and i + 1 < len(value):
            nxt = value[i + 1]
            out.append(mapping.get(nxt, "\\" + nxt))
            i += 2
            continue
        if ch in ";#" and not in_quote:
            break  # comment
        out.append(ch)
        i += 1
    return "".join(out).strip()


def _is_git_ssl_key(k: str) -> bool:
    if k in _GIT_SSL_KEYS:
        return True
    # URL-scoped variants such as http.https://example.com.sslbackend
    return k.startswith("http.") and k.endswith((".sslbackend", ".sslcainfo", ".sslcapath", ".sslverify"))


def parse_git_config_text(text: Optional[str], from_file: bool = False) -> Tuple[Dict[str, str], Dict[str, str]]:
    """Parse Git configuration text into (settings, origins) for TLS-related keys.

    Supported inputs:

    * ``git config --list --show-origin -z`` (NUL separated records),
    * ``git config --list --show-origin`` (``origin<TAB>key=value`` lines),
    * plain ``git config --list`` (``key=value`` lines),
    * raw config file text with ``[section]`` headers (escapes are decoded).

    Keys are lower-cased; later entries override earlier ones, as Git does.
    """
    settings: Dict[str, str] = {}
    origins: Dict[str, str] = {}
    if not text:
        return settings, origins

    records: List[Tuple[str, str, str]] = []  # (origin, key, value)
    if "\0" in text:
        for rec in text.split("\0"):
            if not rec:
                continue
            if "\n" in rec:
                origin, rest = rec.split("\n", 1)
            else:
                origin, rest = "", rec
            if "\n" in rest:
                key, value = rest.split("\n", 1)
            else:
                key, value = rest, "true"
            records.append((origin, key, value))
    else:
        section = ""
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith(";"):
                continue
            origin = ""
            if "\t" in line:
                head, tail = line.split("\t", 1)
                if head.lower().startswith(("file:", "blob:", "standard input:", "command line:")):
                    origin, line = head, tail.strip()
            if line.startswith("[") and line.endswith("]"):
                inner = line[1:-1].strip()
                m = re.match(r'^([A-Za-z0-9.\-]+)(?:\s+"(.*)")?$', inner)
                if m:
                    section = m.group(1).lower()
                    if m.group(2) is not None:
                        section += "." + m.group(2)
                else:
                    section = inner.lower()
                from_file = True
                continue
            if "=" in line:
                key, value = line.split("=", 1)
                key, value = key.strip(), value.strip()
                if from_file:
                    value = _git_unescape(value)
            else:
                pieces = line.split(None, 1)
                if from_file and len(pieces) == 2 and "." not in pieces[0]:
                    key, value = pieces[0], _git_unescape(pieces[1])
                else:
                    key, value = line, "true"
            if section and "." not in key:
                key = section + "." + key
            records.append((origin, key, value))

    for origin, key, value in records:
        k = key.strip().lower()
        if _is_git_ssl_key(k):
            settings[k] = value.strip()
            if origin:
                origins[k] = str(redact_text(origin))
    return {k: str(redact_text(v)) for k, v in settings.items()}, origins


def _default_git_runner(cmd: List[str], cwd: Optional[str] = None) -> Optional[str]:
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=5.0, cwd=cwd, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8", errors="replace")


def read_git_config(
    runner: Optional[Callable[[List[str]], Optional[str]]] = None,
    cwd: Optional[str] = None,
) -> Tuple[Dict[str, str], Dict[str, str], List[str], bool]:
    """Run ``git config --list --show-origin -z`` read-only.

    Returns (settings, origins, notes, git_available). Never raises.
    """
    if runner is None:
        if not shutil.which("git"):
            return {}, {}, ["Git: git executable not found"], False
        out = facade_attr("_default_git_runner", _default_git_runner)(["git", "config", "--list", "--show-origin", "-z"], cwd)
    else:
        try:
            out = runner(["git", "config", "--list", "--show-origin", "-z"])
        except FileNotFoundError:
            return {}, {}, ["Git: git executable not found"], False
        except Exception as exc:
            return {}, {}, ["Git: configuration unavailable (%s)" % safe_error(exc)], True
    if out is None:
        return {}, {}, ["Git: configuration unavailable (git failed or not a repository)"], True
    settings, origins = parse_git_config_text(out)
    return settings, origins, [], True


_DRIVE_RE = re.compile(r"^([A-Za-z]):(.*)$", re.S)
_MSYS_RE = re.compile(r"^/([A-Za-z])(?:/(.*))?$", re.S)
_WSL_RE = re.compile(r"^/mnt/([A-Za-z])(?:/(.*))?$", re.S)


def inspect_windows_path(path: Optional[str]) -> PathInspection:
    """Classify and normalize a path that may be Windows, MSYS or WSL style.

    Detects unescaped-backslash pitfalls (control characters produced by Git
    escape sequences such as ``\\t`` or ``\\b``) and mixed separators.
    """
    original = "" if path is None else str(path)
    issues: List[str] = []
    p = original.strip()
    if len(p) >= 2 and p[0] == p[-1] and p[0] in "\"'":
        p = p[1:-1]
        issues.append("path was quoted")
    if any(ord(c) < 32 for c in p):
        issues.append("path contains control characters; an unescaped backslash in Git config "
                      "(e.g. \\t, \\b, \\n) was probably interpreted as an escape sequence")
    style = "unknown"
    windows_form: Optional[str] = None
    normalized = p
    if p.startswith("\\\\") or (p.startswith("//") and not p.startswith("///")):
        style = "unc"
        windows_form = "\\\\" + p[2:].replace("/", "\\")
    else:
        wsl = _WSL_RE.match(p)
        msys = _MSYS_RE.match(p)
        drive = _DRIVE_RE.match(p)
        if wsl:
            style = "wsl"
            windows_form = "%s:\\%s" % (wsl.group(1).upper(), (wsl.group(2) or "").replace("/", "\\"))
        elif drive:
            style = "windows"
            rest = drive.group(2)
            if "\\\\" in p:
                issues.append("path contains doubled backslashes (escaped form); normalized to single backslashes")
            if "/" in p and "\\" in p:
                issues.append("path mixes forward and back slashes")
            if rest and rest[0] not in "\\/":
                issues.append("drive-relative path (no separator after drive letter)")
            rest = re.sub(r"\\{2,}", lambda _m: "\\", rest).replace("/", "\\").lstrip("\\")
            windows_form = "%s:\\%s" % (drive.group(1).upper(), rest)
        elif msys:
            style = "msys"
            windows_form = "%s:\\%s" % (msys.group(1).upper(), (msys.group(2) or "").replace("/", "\\"))
        elif p.startswith("/"):
            style = "posix"
        elif p:
            style = "relative"
            if "\\" in p:
                windows_form = re.sub(r"\\{2,}", lambda _m: "\\", p)
    if windows_form is not None:
        if len(windows_form) > 3:
            windows_form = windows_form.rstrip("\\")
        normalized = windows_form
    elif style == "posix":
        normalized = re.sub(r"/{2,}", "/", p)
    return PathInspection(str(redact_text(original)), str(redact_text(normalized)), style,
                          str(redact_text(windows_form)) if windows_form is not None else None,
                          [str(redact_text(i)) for i in issues])


def diagnose_git_ssl_backend(
    config: Union[None, str, Mapping[str, str]] = None,
    runner: Optional[Callable[[List[str]], Optional[str]]] = None,
    system: Optional[str] = None,
    cwd: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
) -> GitSslDiagnosis:
    """Explain which trust store Git uses (schannel vs openssl) and why.

    *config* may be Git config text, a mapping of settings (e.g. the
    ``git_settings`` dict from ``proxy_scan.scan_git``) or None to run
    ``git config`` via *runner* (injectable).
    """
    import platform as _platform

    system = system or _platform.system()
    environ: Mapping[str, str] = os.environ if env is None else env
    notes: List[str] = []
    findings: List[Finding] = []
    origins: Dict[str, str] = {}
    git_available = True

    if isinstance(config, Mapping):
        settings = {str(k).lower(): str(redact_text(str(v))) for k, v in config.items() if v is not None}
    elif isinstance(config, str):
        settings, origins = parse_git_config_text(config)
    else:
        settings, origins, notes, git_available = read_git_config(runner, cwd)

    configured = settings.get("http.sslbackend")
    configured_norm = configured.strip().lower() if configured is not None else None
    if configured_norm:
        backend = configured_norm
        source = "http.sslBackend"
    else:
        configured_norm = None
        backend = "schannel" if system == "Windows" else ("secure-transport" if system == "Darwin" else "openssl")
        source = "default for %s" % system
        notes.append("http.sslBackend is not set; assuming the %s default '%s'. Check with: "
                     "git config --show-origin --get http.sslBackend" % (system, backend))

    cainfo = settings.get("http.sslcainfo") or None
    capath = settings.get("http.sslcapath") or None
    env_cainfo = environ.get("GIT_SSL_CAINFO") or None
    use_cainfo = _coerce_bool(settings.get("http.schannelusesslcainfo"))
    verify = settings.get("http.sslverify")
    paths: Dict[str, PathInspection] = {}
    for label, value in (("http.sslCAInfo", cainfo), ("http.sslCAPath", capath), ("GIT_SSL_CAINFO", env_cainfo)):
        if value:
            info = inspect_windows_path(value)
            paths[label] = info
            for issue in info.issues:
                if "quoted" not in issue:
                    findings.append(Finding("warning", "git-ca-path-suspicious",
                                            "%s=%s: %s" % (label, info.normalized, issue), ["git:%s" % label]))
            if system == "Windows" and info.style in ("msys", "wsl"):
                notes.append("%s uses %s-style path %s; Git for Windows accepts it, but native Windows tools "
                             "may not. Windows form: %s" % (label, info.style.upper(), info.original, info.windows_form))

    cainfo_label = "http.sslCAInfo" if cainfo else "GIT_SSL_CAINFO"
    uses_store: Optional[bool]
    cainfo_effective: Optional[bool]
    if backend == "schannel":
        trust_store = "Windows Certificate Store (ROOT/CA)"
        uses_store = True
        if cainfo or env_cainfo:
            if use_cainfo:
                cainfo_effective = True
                ownership = ("schannel: trusts the Windows Certificate Store (ROOT/CA); because "
                             "http.schannelUseSSLCAInfo=true, certificates from %s are also used." % cainfo_label)
            else:
                cainfo_effective = False
                ownership = ("schannel: trusts the Windows Certificate Store (ROOT/CA) and ignores %s "
                             "unless http.schannelUseSSLCAInfo=true." % cainfo_label)
                findings.append(Finding(
                    "warning", "git-schannel-cainfo-ignored",
                    "Git uses the schannel backend, so %s is ignored (http.schannelUseSSLCAInfo is not true). "
                    "A corporate/proxy CA placed only in that file is not trusted by Git; import it into the "
                    "Windows ROOT store or set http.schannelUseSSLCAInfo=true." % cainfo_label,
                    ["git:http.sslBackend", "git:%s" % cainfo_label]))
        else:
            cainfo_effective = False
            ownership = ("schannel: trusts the Windows Certificate Store (ROOT/CA); http.sslCAInfo is not set "
                         "and would be ignored unless http.schannelUseSSLCAInfo=true.")
        if capath:
            notes.append("http.sslCAPath is an OpenSSL option and has no effect with schannel.")
    elif backend == "openssl":
        trust_store = "OpenSSL CA bundle (http.sslCAInfo or bundled ca-bundle.crt)"
        uses_store = False
        effective = cainfo or env_cainfo
        cainfo_effective = bool(effective)
        if effective:
            ownership = ("openssl: verifies against %s (%s); it does NOT read the Windows Certificate Store."
                         % (cainfo_label, inspect_windows_path(effective).normalized))
        else:
            ownership = ("openssl: verifies against the CA bundle shipped with Git "
                         "(mingw64/etc/ssl/certs/ca-bundle.crt) or http.sslCAPath; it does NOT read the "
                         "Windows Certificate Store.")
        if system == "Windows":
            notes.append("If a corporate or TLS-inspecting proxy CA is installed only in the Windows certificate "
                         "store, browsers succeed while Git (openssl) fails with 'unable to get local issuer "
                         "certificate'. Point http.sslCAInfo at a bundle containing that CA, or switch to "
                         "schannel: git config --global http.sslBackend schannel")
        if use_cainfo is not None:
            notes.append("http.schannelUseSSLCAInfo only affects the schannel backend.")
    elif backend == "secure-transport":
        trust_store = "macOS Keychain"
        uses_store = False
        cainfo_effective = False
        ownership = "secure-transport: trusts the macOS Keychain; http.sslCAInfo is ignored."
    elif backend == "gnutls":
        trust_store = "GnuTLS default CA bundle / http.sslCAInfo"
        uses_store = False
        cainfo_effective = bool(cainfo or env_cainfo)
        ownership = "gnutls: verifies against its CA bundle or http.sslCAInfo; it does not read the Windows store."
    else:
        trust_store = "unknown"
        uses_store = None
        cainfo_effective = None
        ownership = ("Unknown http.sslBackend '%s'. Supported values are openssl, schannel, secure-transport "
                     "(and gnutls in some builds). Check with: git config --show-origin --get http.sslBackend"
                     % backend)
        findings.append(Finding("warning", "git-sslbackend-unknown",
                                "Unrecognized git http.sslBackend value '%s'." % backend, ["git:http.sslBackend"]))

    if not configured_norm and system == "Windows":
        notes.append("To pin the backend explicitly: git config --global http.sslBackend schannel|openssl")
    if verify is not None and str(verify).strip().lower() in ("false", "0", "no", "off"):
        findings.append(Finding("warning", "git-sslverify-false",
                                "git http.sslVerify=%s disables certificate verification." % verify,
                                ["git:http.sslVerify"]))
    if str(environ.get("GIT_SSL_NO_VERIFY", "")).lower() in ("1", "true", "yes"):
        findings.append(Finding("warning", "git-ssl-no-verify", "GIT_SSL_NO_VERIFY is set; Git skips verification.",
                                ["env:GIT_SSL_NO_VERIFY"]))

    display_settings = {_GIT_DISPLAY.get(k, k): v for k, v in settings.items()}
    return GitSslDiagnosis(
        backend=backend,
        backend_configured=configured_norm,
        backend_source=source,
        trust_store=trust_store,
        ownership=str(redact_text(ownership)),
        settings=display_settings,
        origins=origins,
        paths=paths,
        uses_windows_store=uses_store,
        cainfo_effective=cainfo_effective,
        notes=[str(redact_text(n)) for n in notes],
        findings=findings,
        git_available=git_available,
    )
