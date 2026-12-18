"""Local SOCKS5 responder shared by the Xray tests. It never forwards traffic."""

import socketserver
import threading

import pytest

from v2ray_engine import resolve_xray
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
