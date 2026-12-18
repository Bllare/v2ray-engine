"""Run Xray against a local test server that never forwards traffic."""

import socket
import socketserver
import threading
from urllib.parse import unquote

import pytest

from v2ray_engine import BlackoutProxyChecker, open_proxy, resolve_xray, worker_check_xray_only
from v2ray_engine.cli import main
from v2ray_engine.worker import _allocated_ports


class LocalSocksServer(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(4)
        hello = self.rfile.read(2)
        if not hello:
            return
        self.rfile.read(hello[1])
        self.wfile.write(b"\x05\x00")
        header = self.rfile.read(4)
        if not header:
            return
        address_size = {1: 4, 4: 16}.get(header[3])
        if address_size is None:
            address_size = self.rfile.read(1)[0]
        self.rfile.read(address_size + 2)
        self.wfile.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
        line = self.rfile.readline()
        while self.rfile.readline() not in (b"\r\n", b""):
            pass
        status = b"204 No Content" if b"GET /ok " in line else b"503 Service Unavailable"
        self.wfile.write(
            b"HTTP/1.1 " + status + b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )


@pytest.fixture
def local():
    try:
        resolve_xray()
    except FileNotFoundError:
        pytest.skip("Set XRAY_PATH to run local Xray sessions")
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), LocalSocksServer) as server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
        thread.start()
        try:
            yield f"socks5://127.0.0.1:{server.server_address[1]}"
        finally:
            server.shutdown()
            thread.join()
    assert not _allocated_ports


def test_session_cleanup_on_error(local):
    with pytest.raises(RuntimeError, match="client error"):
        with open_proxy(local) as port:
            assert port in _allocated_ports
            raise RuntimeError("client error")
    with socket.socket() as test:
        test.settimeout(0.2)
        assert test.connect_ex(("127.0.0.1", port)) != 0


def test_reject_http_errors(local):
    _, ok, reason = worker_check_xray_only(
        local, None, ["http://127.0.0.1/fail"], timeout=3, request_retries=0
    )
    assert not ok and "503" in reason


def test_byte_threshold_and_metrics(local, tmp_path):
    output = tmp_path / "working.txt"
    checker = BlackoutProxyChecker(
        None,
        ["http://127.0.0.1/ok"],
        timeout=3,
        output=output,
        save_with_metrics=True,
        request_retries=0,
    )
    results = checker.run([local, local])
    assert len(results) == 1
    assert unquote(results[0]).count("DL:") == 1
    assert output.read_text().splitlines() == results
    assert 0 < checker.get_working_records()[0]["stats"]["download_bytes"] < 4096
    checker.min_download = 4096
    assert checker.run([local]) == []
    assert checker.get_working_records() == []
    assert output.read_text() == ""


def test_installed_cli(local, tmp_path):
    source = tmp_path / "links.txt"
    output = tmp_path / "out" / "result.txt"
    source.write_text(local + "\n" + local, encoding="utf-8-sig")
    assert main(["-i", str(source), "-o", str(output), "--test-urls", "http://127.0.0.1/ok"]) == 0
    assert output.read_text().splitlines() == [local]
