"""Local RFC 1928 / RFC 1929 SOCKS5 and SOCKS5H TLS probe regressions."""

from __future__ import annotations

import io
import json
import os
import select
import socket
import struct
import threading
from contextlib import redirect_stderr, redirect_stdout

import pytest

from tls_helpers import TLSServer, make_self_signed
from whytls import cli, tls_probe


SOCKS_USER = "alice"
SOCKS_PASSWORD = "s3cr3t"
SECRET_FRAGMENTS = (SOCKS_USER, SOCKS_PASSWORD)


class Socks5Server:
    """Minimal loopback SOCKS5 server that forwards CONNECT to a local TLS port.

    Supports no-auth (METHOD 0x00) and username/password auth (METHOD 0x02).
    Records the ATYP and destination of every CONNECT request.
    """

    def __init__(self, upstream_port, require_auth=False, reject_auth=False):
        self.upstream_port = upstream_port
        self.require_auth = require_auth
        self.reject_auth = reject_auth
        self.requests = []
        self.auth_attempts = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.stop = False
        self._clients = []
        self._workers = []
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self._clients.append(conn)
            worker = threading.Thread(target=self._handle, args=(conn,), daemon=True)
            self._workers.append(worker)
            worker.start()

    def _recv_exact(self, conn, size):
        buf = b""
        while len(buf) < size:
            chunk = conn.recv(size - len(buf))
            if not chunk:
                raise ConnectionError("short SOCKS read")
            buf += chunk
        return buf

    def _handle(self, conn):
        upstream = None
        try:
            conn.settimeout(5)
            header = self._recv_exact(conn, 2)
            if header[0] != 5:
                return
            methods = self._recv_exact(conn, header[1])
            if self.require_auth:
                if 2 not in methods:
                    conn.sendall(b"\x05\xff")
                    return
                conn.sendall(b"\x05\x02")
                ver_ulen = self._recv_exact(conn, 2)
                username = self._recv_exact(conn, ver_ulen[1]).decode("utf-8", "replace")
                plen = self._recv_exact(conn, 1)[0]
                password = self._recv_exact(conn, plen).decode("utf-8", "replace")
                self.auth_attempts.append((username, password))
                ok = (
                    not self.reject_auth
                    and username == SOCKS_USER
                    and password == SOCKS_PASSWORD
                )
                conn.sendall(b"\x01" + (b"\x00" if ok else b"\x01"))
                if not ok:
                    return
            else:
                if 0 not in methods:
                    conn.sendall(b"\x05\xff")
                    return
                conn.sendall(b"\x05\x00")

            req = self._recv_exact(conn, 4)
            if req[0] != 5 or req[1] != 1:
                conn.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            atyp = req[3]
            if atyp == 1:
                raw = self._recv_exact(conn, 4)
                host = socket.inet_ntoa(raw)
            elif atyp == 3:
                length = self._recv_exact(conn, 1)[0]
                host = self._recv_exact(conn, length).decode("idna")
            elif atyp == 4:
                raw = self._recv_exact(conn, 16)
                host = socket.inet_ntop(socket.AF_INET6, raw)
            else:
                conn.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            port = struct.unpack("!H", self._recv_exact(conn, 2))[0]
            self.requests.append({"atyp": atyp, "host": host, "port": port})

            # Always forward to the local TLS server. The recorded destination
            # is what the client asked the proxy to resolve.
            upstream = socket.create_connection(("127.0.0.1", self.upstream_port), timeout=5)
            conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            self._relay(conn, upstream)
        except Exception:
            pass
        finally:
            for item in (conn, upstream):
                if item is not None:
                    try:
                        item.close()
                    except Exception:
                        pass

    def _relay(self, left, right):
        sockets = [left, right]
        while not self.stop:
            readable, _, _ = select.select(sockets, [], [], 0.2)
            if not readable:
                # Stop relaying once both sides are idle and the client closed.
                continue
            for src in readable:
                try:
                    data = src.recv(65536)
                except OSError:
                    return
                if not data:
                    return
                dst = right if src is left else left
                try:
                    dst.sendall(data)
                except OSError:
                    return

    def close(self):
        self.stop = True
        try:
            self.sock.close()
        except OSError:
            pass
        self.thread.join(timeout=5)
        for client in list(self._clients):
            try:
                client.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                client.close()
            except OSError:
                pass
        for worker in list(self._workers):
            worker.join(timeout=5)


@pytest.fixture
def isolated_home(tmp_path, monkeypatch):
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


@pytest.fixture
def tls_server(tmp_path):
    cert, key = make_self_signed("localhost")
    server = TLSServer(cert, key, tmp_path)
    try:
        yield server
    finally:
        server.close()


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = cli.main(list(argv))
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


def assert_no_secret(label, *texts):
    blob = "\n".join(t for t in texts if t)
    leaked = [frag for frag in SECRET_FRAGMENTS if frag in blob]
    assert not leaked, "%s leaked %r in: %r" % (label, leaked, blob[:800])


def dump(value):
    return json.dumps(value, default=str, ensure_ascii=False)


def test_socks5_no_auth_tunnels_readonly_tls_probe(tls_server):
    proxy = Socks5Server(tls_server.port, require_auth=False)
    try:
        proxy_url = "socks5://127.0.0.1:%d" % proxy.port
        result = tls_probe.probe("localhost", tls_server.port, proxy_url, 3.0, [])
        assert result.get("success") is True, result
        assert proxy.requests, "SOCKS5 server received no CONNECT request"
    finally:
        proxy.close()


def test_socks5_username_password_auth_and_redaction(tls_server, isolated_home, monkeypatch):
    proxy = Socks5Server(tls_server.port, require_auth=True)
    try:
        proxy_url = "socks5://%s:%s@127.0.0.1:%d" % (SOCKS_USER, SOCKS_PASSWORD, proxy.port)
        result = tls_probe.probe("localhost", tls_server.port, proxy_url, 3.0, [])
        assert result.get("success") is True, result
        assert proxy.auth_attempts == [(SOCKS_USER, SOCKS_PASSWORD)]
        assert_no_secret("probe result", dump(result))

        monkeypatch.setenv("HTTPS_PROXY", proxy_url)
        url = "https://localhost:%d" % tls_server.port
        code, text, err = run_cli([url, "--no-color", "--timeout", "3"])
        assert "Traceback" not in err
        assert_no_secret("cli text", text, err)
        code_j, raw, err_j = run_cli([url, "--json", "--timeout", "3"])
        data = json.loads(raw)
        assert_no_secret("cli json", raw, err_j, dump(data))
    finally:
        proxy.close()


def test_socks5h_sends_domain_atyp(tls_server):
    proxy = Socks5Server(tls_server.port, require_auth=False)
    try:
        proxy_url = "socks5h://127.0.0.1:%d" % proxy.port
        result = tls_probe.probe("localhost", tls_server.port, proxy_url, 3.0, [])
        assert result.get("success") is True, result
        assert proxy.requests, "SOCKS5H server received no CONNECT request"
        seen = proxy.requests[0]
        assert seen["atyp"] == 3, (
            "socks5h must send ATYP=0x03 (domain) so DNS happens remotely; got %r" % seen
        )
        assert seen["host"] == "localhost", seen
    finally:
        proxy.close()


def test_socks5_failed_auth_is_clean_and_redacted(tls_server, isolated_home, monkeypatch):
    proxy = Socks5Server(tls_server.port, require_auth=True, reject_auth=True)
    try:
        proxy_url = "socks5://%s:%s@127.0.0.1:%d" % (SOCKS_USER, SOCKS_PASSWORD, proxy.port)
        result = tls_probe.probe("localhost", tls_server.port, proxy_url, 3.0, [])
        assert result.get("success") is False
        assert result.get("error"), result
        assert_no_secret("failed auth probe", dump(result))

        monkeypatch.setenv("HTTPS_PROXY", proxy_url)
        url = "https://localhost:%d" % tls_server.port
        code, text, err = run_cli([url, "--no-color", "--timeout", "3"])
        assert "Traceback" not in err
        assert_no_secret("failed auth cli text", text, err)
        code_j, raw, err_j = run_cli([url, "--json", "--timeout", "3"])
        json.loads(raw)
        assert_no_secret("failed auth cli json", raw, err_j)
    finally:
        proxy.close()


def test_socks5_connection_error_is_clean_and_redacted(isolated_home, monkeypatch):
    # Bind and close a socket to obtain a loopback port that refuses connections.
    holder = socket.socket()
    holder.bind(("127.0.0.1", 0))
    closed_port = holder.getsockname()[1]
    holder.close()
    proxy_url = "socks5://%s:%s@127.0.0.1:%d" % (SOCKS_USER, SOCKS_PASSWORD, closed_port)
    result = tls_probe.probe("localhost", 443, proxy_url, 0.5, [])
    assert result.get("success") is False
    assert_no_secret("connection error probe", dump(result))

    monkeypatch.setenv("HTTPS_PROXY", proxy_url)
    code, text, err = run_cli(["https://localhost", "--no-color", "--timeout", "0.5"])
    assert "Traceback" not in err
    assert_no_secret("connection error cli text", text, err)
    code_j, raw, err_j = run_cli(["https://localhost", "--json", "--timeout", "0.5"])
    json.loads(raw)
    assert_no_secret("connection error cli json", raw, err_j)
