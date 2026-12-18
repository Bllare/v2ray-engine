"""Send HTTP traffic through an engine client and an independent Xray server."""

import base64
import hashlib
import json
import re
import socket
import ssl
import subprocess
import time
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from v2ray_engine import SUPPORTED_SCHEMES, build_xray_config, open_proxy, resolve_xray
from v2ray_engine.worker import proxy_session

HOST = "127.0.0.1"
USER_ID = "a18f1049-27c9-4185-9aef-18156637a534"


def encode(value):
    return base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")


def peer(scheme, port):
    """Build matching client links and server settings independently of the parser."""
    endpoint = f"{HOST}:{port}"
    if scheme == "vless":
        return f"vless://{USER_ID}@{endpoint}?encryption=none", {
            "protocol": "vless",
            "settings": {"decryption": "none", "clients": [{"id": USER_ID}]},
        }
    if scheme == "vmess":
        payload = json.dumps({"id": USER_ID, "add": HOST, "port": port, "net": "tcp"})
        return "vmess://" + encode(payload), {
            "protocol": "vmess",
            "settings": {"clients": [{"id": USER_ID}]},
        }
    if scheme == "trojan":
        return f"trojan://p%40ss@{endpoint}?sni=localhost", {
            "protocol": "trojan",
            "settings": {"clients": [{"password": "p@ss"}]},
        }
    if scheme == "ss":
        auth = encode("aes-128-gcm:example")
        return f"ss://{auth}@{endpoint}", {
            "protocol": "shadowsocks",
            "settings": {"method": "aes-128-gcm", "password": "example"},
        }
    if scheme in ("socks", "socks5"):
        return f"{scheme}://test:p%40ss@{endpoint}", {
            "protocol": "socks",
            "settings": {"auth": "password", "accounts": [{"user": "test", "pass": "p@ss"}]},
        }
    if scheme in ("http", "https"):
        return f"{scheme}://test:p%40ss@{endpoint}", {
            "protocol": "http",
            "settings": {"accounts": [{"user": "test", "pass": "p@ss"}]},
        }
    if scheme in ("hysteria2", "hy2"):
        return f"{scheme}://p%40ss@{endpoint}/?sni=localhost", {
            "protocol": "hysteria",
            "settings": {"version": 2, "users": [{"auth": "p@ss"}]},
        }
    raise AssertionError(f"Unknown test scheme: {scheme}")


def configure_tls(binary, inbound, monkeypatch):
    """Trust only the temporary test certificate, without modifying system trust."""
    cert = json.loads(
        subprocess.check_output([binary, "tls", "cert", "-domain=localhost"], timeout=10)
    )
    inbound["streamSettings"] = {
        "security": "tls",
        "tlsSettings": {"certificates": [cert]},
    }
    if inbound["protocol"] == "hysteria":
        stream = inbound["streamSettings"]
        stream["network"] = "hysteria"
        stream["hysteriaSettings"] = {"version": 2}
        stream["tlsSettings"]["alpn"] = ["h3"]
    der = ssl.PEM_cert_to_DER_cert("\n".join(cert["certificate"]))
    fingerprint = hashlib.sha256(der).hexdigest()

    def pin_test_certificate(cfg, port):
        config = build_xray_config(cfg, port)
        stream = config["outbounds"][0]["streamSettings"]
        assert stream["security"] == "tls"
        stream["tlsSettings"]["pinnedPeerCertSha256"] = fingerprint
        return config

    monkeypatch.setattr("v2ray_engine.worker.build_xray_config", pin_test_certificate)


def test_documented_schemes_match_parser():
    readme = Path(__file__).resolve().parents[1] / "README.md"
    section = (
        readme.read_text(encoding="utf-8")
        .split("## Supported protocols", 1)[1]
        .split("\n## ", 1)[0]
    )
    table = "\n".join(line for line in section.splitlines() if line.startswith("|"))
    assert set(re.findall(r"`([a-z0-9+.-]+)://`", table)) == set(SUPPORTED_SCHEMES)


@pytest.mark.parametrize("scheme", SUPPORTED_SCHEMES)
def test_round_trip(scheme, tmp_path, local, monkeypatch):
    try:
        binary = resolve_xray()
    except FileNotFoundError:
        pytest.skip("Set XRAY_PATH to run protocol round trips")

    quic = scheme in ("hysteria2", "hy2")
    with socket.socket(type=socket.SOCK_DGRAM if quic else socket.SOCK_STREAM) as sock:
        sock.bind((HOST, 0))
        port = sock.getsockname()[1]
    link, inbound = peer(scheme, port)
    inbound.update(listen=HOST, port=port)
    if quic or scheme in ("trojan", "https"):
        configure_tls(binary, inbound, monkeypatch)

    # The only outbound is the loopback responder. No DNS or Internet access is needed.
    server = {
        "inbounds": [inbound],
        "outbounds": [
            {
                "protocol": "socks",
                "settings": {"servers": [{"address": HOST, "port": urlsplit(local).port}]},
            }
        ],
    }
    path = tmp_path / "server.json"
    path.write_text(json.dumps(server), encoding="utf-8")
    with subprocess.Popen([binary, "run", "-c", path]) as process:
        try:
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                assert process.poll() is None, "Xray server exited during startup"
                if quic:
                    # UDP has no connect handshake. Wait until the server owns the port.
                    try:
                        with socket.socket(type=socket.SOCK_DGRAM) as probe:
                            probe.bind((HOST, port))
                    except OSError:
                        break
                    time.sleep(0.05)
                    continue
                try:
                    with socket.create_connection((HOST, port), timeout=0.1):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                pytest.fail("Xray server did not start")

            with open_proxy(link) as local_port, proxy_session(local_port) as session:
                response = session.get("http://target.invalid/ok", timeout=5)
                assert response.status_code == 204
        finally:
            process.kill()
            process.wait(timeout=5)
