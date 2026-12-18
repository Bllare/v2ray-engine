import base64
import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch
from urllib.parse import unquote

import pytest

import v2ray_engine as engine
from v2ray_engine.blackout_checker import append_metrics_to_remark
from v2ray_engine.worker import _allocated_ports


def encode(value):
    return base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")


ID = "9aa05cbb-31e7-4257-a29b-8882409c9429"
VMESS = "vmess://" + encode(
    json.dumps(dict(id=ID, add="127.0.0.1", port=443, net="ws", type="none", tls="tls", path="/ws"))
)
LINKS = [
    (f"vless://{ID}@127.0.0.1:443?security=tls&type=ws&path=%2Ftest", "vless"),
    (f"vless://{ID}@127.0.0.1:443?type=tcp&headerType=http&host=example.org", "vless"),
    (VMESS, "vmess"),
    ("trojan://p%40ss@127.0.0.1:443?type=grpc&serviceName=test", "trojan"),
    ("ss://" + encode("aes-128-gcm:password") + "@127.0.0.1:8388", "shadowsocks"),
    ("ss://" + encode("aes-128-gcm:pass@word@127.0.0.1:8388"), "shadowsocks"),
    ("socks5://name:secret@127.0.0.1:1080", "socks"),
    ("http://127.0.0.1:3128", "http"),
    ("https://user:p%40ss@127.0.0.1:8443", "http"),
    ("hysteria2://example@127.0.0.1:4443/?sni=localhost", "hysteria"),
    ("hy2://user:pass@127.0.0.1", "hysteria"),
]


@pytest.mark.parametrize("link,protocol", LINKS)
def test_config(link, protocol):
    data = engine.parse_link(link)
    conf = engine.build_xray_config(data, 10808)
    assert conf["inbounds"][0]["listen"] == "127.0.0.1"
    assert conf["outbounds"][0]["protocol"] == protocol
    assert engine.extract_host(link) == "127.0.0.1"


@pytest.mark.parametrize("link,protocol", LINKS)
def test_xray_accepts_config(tmp_path, link, protocol):
    try:
        binary = engine.resolve_xray()
    except FileNotFoundError:
        pytest.skip("Set XRAY_PATH to validate configurations with Xray")
    path = tmp_path / "test.json"
    path.write_text(json.dumps(engine.build_xray_config(engine.parse_link(link), 10808)))
    result = subprocess.run([binary, "run", "-test", "-c", path], capture_output=True, timeout=10)
    assert result.returncode == 0, (result.stdout, result.stderr)


def test_remark_roundtrip_and_identity():
    renamed = engine.change_remark(VMESS, "A new name")
    assert engine.parse_link(renamed)["ps"] == "A new name"
    assert engine.remove_duplicate_configs([VMESS, renamed]) == [VMESS]
    assert (
        engine.build_xray_config(engine.parse_link(VMESS), 10808)["outbounds"][0]["streamSettings"][
            "wsSettings"
        ]["path"]
        == "/ws"
    )
    first = "socks://user:one@127.0.0.1:1080"
    second = first.replace("one", "two")
    assert engine.remove_duplicate_configs([first, first + "#other", second]) == [first, second]
    assert "DL:8B" in unquote(append_metrics_to_remark(first, {"download_bytes": 8}))


def test_skip_without_geoip(tmp_path):
    updater = engine.RemarkUpdater(db_path=tmp_path / "absent.mmdb")
    with patch.object(updater, "_fetch_real_ip", side_effect=AssertionError):
        assert updater.change_remarks_array([VMESS], use_real_ip=True) == [VMESS]


@pytest.mark.parametrize(
    "link",
    [
        "invalid",
        "hy2://localhost",
        "hy2://test@localhost:0",
        "hy2://test@localhost:4000-5000",
        "hy2://test@localhost?obfs=salamander",
        "hysteria2://test@localhost?insecure=1",
        "http://127.0.0.1:0",
        "http://:secret@localhost",
        "http://example.org/subscription",
        "http://example.org/?token=test",
        "vmess://!!",
        "vmess://W10=",
        "ss://oops",
        "socks://[bad",
        "socks://127.0.0.1:0",
        "ss://aes-128-gcm:test@127.0.0.1:0",
        "vless://user@:443?host=example.org",
        "vless://abc@invalid:bad",
    ],
)
def test_invalid(link):
    with pytest.raises(ValueError):
        engine.parse_link(link)


def test_missing_core(tmp_path):
    with pytest.raises(FileNotFoundError):
        engine.resolve_xray(tmp_path)
    assert not list(tmp_path.iterdir())


def test_launch_failure_cleans_files_and_port():
    paths = []

    def fail(cmd, **kwargs):
        paths.append(Path(cmd[-1]))
        assert paths[-1].is_file()
        raise OSError("launch failed")

    with patch("v2ray_engine.worker.subprocess.Popen", side_effect=fail), pytest.raises(OSError):
        with engine.open_proxy(VMESS, sys.executable):
            pytest.fail("unexpected launch")
    assert not _allocated_ports
    assert not paths[0].exists()


def test_batch_reset_and_dedup(tmp_path):
    output = tmp_path / "nested" / "result.txt"
    checker = engine.ProxyChecker(sys.executable, ["http://localhost"], output=output)
    with patch.object(checker, "_check", side_effect=lambda item: item):
        assert checker.run([VMESS, VMESS, ""]) == 1
        assert checker.run([]) == 0
    assert output.read_text() == ""


def test_metrics_preserve_vmess_label():
    link = engine.change_remark(VMESS, "Example")
    with_metrics = append_metrics_to_remark(link, {"download_bytes": 4})
    assert engine.parse_link(with_metrics)["ps"] == "Example | DL:4B UL:0B 0ms"
    assert engine.normalize_config(link) == engine.normalize_config(with_metrics)


def test_cli_rejects_overwriting_input(tmp_path):
    from v2ray_engine.cli import main

    path = tmp_path / "links.txt"
    path.write_text(VMESS)
    with pytest.raises(SystemExit) as exc:
        main(["-i", str(path), "-o", str(path)])
    assert exc.value.code == 2
    assert path.read_text() == VMESS


def test_http_endpoint():
    cfg = engine.parse_link("http://[::1]/#Local%20proxy")
    server = engine.build_xray_config(cfg, 10808)["outbounds"][0]["settings"]["servers"][0]
    assert server == {"address": "::1", "port": 80}
    assert cfg["remark"] == "Local proxy"


def test_https_endpoint_uses_verified_tls():
    cfg = engine.parse_link("https://proxy.example")
    assert cfg["port"] == 443
    stream = engine.build_xray_config(cfg, 10808)["outbounds"][0]["streamSettings"]
    assert stream["security"] == "tls"
    assert stream["tlsSettings"] == {"serverName": "proxy.example", "alpn": ["http/1.1"]}


def test_hysteria2_credentials_and_transport():
    cfg = engine.parse_link("hy2://user:p%40ss@proxy.example/?sni=example.org&insecure=0")
    outbound = engine.build_xray_config(cfg, 10808)["outbounds"][0]
    assert outbound["settings"] == {"version": 2, "address": "proxy.example", "port": 443}
    stream = outbound["streamSettings"]
    assert stream["network"] == "hysteria"
    assert stream["hysteriaSettings"] == {"version": 2, "auth": "user:p@ss"}
    assert stream["tlsSettings"] == {"serverName": "example.org", "alpn": ["h3"]}
