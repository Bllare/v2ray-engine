"""Run Xray against a local test server that never forwards traffic."""

import socket
from urllib.parse import unquote

import pytest

from v2ray_engine import BlackoutProxyChecker, open_proxy, worker_check_xray_only
from v2ray_engine.cli import main
from v2ray_engine.worker import _allocated_ports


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
