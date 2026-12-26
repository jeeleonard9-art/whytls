"""Exit-code contract for default mode and --strict / --check."""

from __future__ import annotations

import io
import json
import os
from contextlib import redirect_stderr, redirect_stdout

import pytest

from tls_helpers import TLSServer, make_self_signed
from whytls import cli


@pytest.fixture
def isolated_home(tmp_path, monkeypatch):
    """Keep tool config lookups inside an empty temporary home."""
    home = tmp_path / "home"
    home.mkdir()
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("NPM_CONFIG_USERCONFIG", str(home / ".npmrc"))
    monkeypatch.setenv("NPM_CONFIG_GLOBALCONFIG", str(home / "global-npmrc"))
    monkeypatch.setenv("PIP_CONFIG_FILE", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(home / ".gitconfig"))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.chdir(cwd)
    return home


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = cli.main(list(argv))
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


def configure_conflict(monkeypatch):
    """Trigger a warning that exists on Windows, Linux and macOS.

    Do not set both HTTPS_PROXY and https_proxy: Windows os.environ is
    case-insensitive, so the second assignment overwrites the first and
    never produces env-case-conflict. NODE_TLS_REJECT_UNAUTHORIZED=0 is a
    CA/TLS warning on every platform and makes --strict/--check exit 3.
    """
    monkeypatch.setenv("NODE_TLS_REJECT_UNAUTHORIZED", "0")


def configure_divergence(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:8080")
    monkeypatch.setenv("NO_PROXY", "[::1]")


# --------------------------------------------------------------------------
# Default mode always exits 0 after a completed diagnosis
# --------------------------------------------------------------------------

def test_default_exit_zero_on_proxy_conflict(isolated_home, monkeypatch):
    configure_conflict(monkeypatch)
    code, out, err = run_cli(["--offline", "--no-color"])
    assert "Traceback" not in err
    assert code == 0


def test_default_exit_zero_on_no_proxy_divergence(isolated_home, monkeypatch):
    configure_divergence(monkeypatch)
    code, out, err = run_cli(["https://[::1]", "--offline", "--no-color"])
    assert "Traceback" not in err
    assert code == 0


def test_default_exit_zero_on_untrusted_certificate(isolated_home, tmp_path):
    cert, key = make_self_signed("localhost")
    server = TLSServer(cert, key, tmp_path)
    try:
        code, out, err = run_cli([
            "https://localhost:%d" % server.port, "--no-color", "--timeout", "3",
        ])
        assert "Traceback" not in err
        assert code == 0
    finally:
        server.close()


# --------------------------------------------------------------------------
# --strict and --check
# --------------------------------------------------------------------------

@pytest.mark.parametrize("flag", ["--strict", "--check"])
def test_strict_exit_zero_when_clean(flag, isolated_home):
    code, out, err = run_cli(["--offline", "--no-color", flag])
    assert "Traceback" not in err
    assert code == 0, "%s clean environment exited %r; stderr=%r" % (flag, code, err)


@pytest.mark.parametrize("flag", ["--strict", "--check"])
def test_strict_exit_three_on_proxy_conflict(flag, isolated_home, monkeypatch):
    configure_conflict(monkeypatch)
    code, out, err = run_cli(["--offline", "--no-color", flag])
    assert "Traceback" not in err
    assert code == 3, "%s proxy conflict exited %r; stderr=%r" % (flag, code, err)


@pytest.mark.parametrize("flag", ["--strict", "--check"])
def test_strict_exit_three_on_no_proxy_divergence(flag, isolated_home, monkeypatch):
    configure_divergence(monkeypatch)
    code, out, err = run_cli(["https://[::1]", "--offline", "--no-color", flag])
    assert "Traceback" not in err
    assert code == 3, "%s NO_PROXY divergence exited %r; stderr=%r" % (flag, code, err)


@pytest.mark.parametrize("flag", ["--strict", "--check"])
def test_strict_exit_three_on_untrusted_certificate(flag, isolated_home, tmp_path):
    cert, key = make_self_signed("localhost")
    server = TLSServer(cert, key, tmp_path)
    try:
        code, out, err = run_cli([
            "https://localhost:%d" % server.port,
            "--no-color",
            "--timeout",
            "3",
            flag,
        ])
        assert "Traceback" not in err
        assert code == 3, "%s untrusted certificate exited %r; stderr=%r" % (flag, code, err)
    finally:
        server.close()


@pytest.mark.parametrize("flag", ["--strict", "--check"])
def test_strict_exit_three_on_probe_failure(flag, isolated_home):
    code, out, err = run_cli([
        "https://127.0.0.1:1", "--no-color", "--timeout", "0.5", flag,
    ])
    assert "Traceback" not in err
    assert code == 3, "%s probe failure exited %r; stderr=%r" % (flag, code, err)


@pytest.mark.parametrize("flag", ["--strict", "--check"])
def test_strict_json_is_valid_when_exiting_three(flag, isolated_home, monkeypatch):
    configure_conflict(monkeypatch)
    code, out, err = run_cli(["--offline", "--json", flag])
    assert "Traceback" not in err
    assert code == 3, "%s --json conflict exited %r; stderr=%r" % (flag, code, err)
    data = json.loads(out)
    assert isinstance(data, dict)

    configure_divergence(monkeypatch)
    code, out, err = run_cli(["https://[::1]", "--offline", "--json", flag])
    assert code == 3
    json.loads(out)


@pytest.mark.parametrize("flag", ["--strict", "--check"])
def test_strict_json_valid_for_untrusted_certificate(flag, isolated_home, tmp_path):
    cert, key = make_self_signed("localhost")
    server = TLSServer(cert, key, tmp_path)
    try:
        code, out, err = run_cli([
            "https://localhost:%d" % server.port,
            "--json",
            "--timeout",
            "3",
            flag,
        ])
        assert "Traceback" not in err
        assert code == 3, "%s --json untrusted exited %r" % (flag, code)
        data = json.loads(out)
        assert isinstance(data, dict)
    finally:
        server.close()
