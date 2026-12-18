"""Measure HTTP request and response bytes through a local SOCKS5 tunnel."""

from __future__ import annotations

import ssl
import time
from contextlib import ExitStack
from pathlib import Path
from urllib.parse import urlsplit

import socks

from .worker import open_proxy


def test_socks5_transfer(
    socks_host: str,
    socks_port: int,
    target_url: str,
    timeout: float = 15,
    min_download: int = 1,
    min_upload: int = 1,
) -> tuple[bool, int, int, float, str]:
    """Return success, sent bytes, received bytes, first-byte latency and detail."""
    start = time.monotonic()
    sent = received = 0
    latency = None
    try:
        url = urlsplit(target_url)
        if url.scheme not in ("http", "https") or not url.hostname:
            raise ValueError("Invalid HTTP URL")
        tls = url.scheme == "https"
        target = url.path or "/"
        if url.query:
            target += "?" + url.query
        request = (
            f"GET {target} HTTP/1.1\r\nHost: {url.netloc}\r\n"
            "Accept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        ).encode()
        with ExitStack() as stack:
            sock = stack.enter_context(socks.socksocket())
            sock.set_proxy(socks.SOCKS5, socks_host, socks_port, rdns=True)
            sock.settimeout(timeout)
            sock.connect((url.hostname, url.port or (443 if tls else 80)))
            if tls:
                sock = stack.enter_context(
                    ssl.create_default_context().wrap_socket(sock, server_hostname=url.hostname)
                )
            sock.sendall(request)
            sent = len(request)
            while received < min_download:
                remaining = timeout - (time.monotonic() - start)
                if remaining <= 0:
                    break
                sock.settimeout(remaining)
                chunk = sock.recv(4096)
                if not chunk:
                    break
                if latency is None:
                    latency = (time.monotonic() - start) * 1000
                received += len(chunk)
        detail = f"dl:{received}B,ul:{sent}B"
    except (OSError, ValueError) as exc:
        detail = type(exc).__name__
    if latency is None:
        latency = (time.monotonic() - start) * 1000
    return received >= min_download and sent >= min_upload, sent, received, latency, detail


def worker_check_blackout(
    link: str,
    core_path: str | Path | None,
    test_urls: list[str],
    timeout: float = 15,
    min_download: int = 1,
    min_upload: int = 1,
    core_startup_timeout: float = 8,
    request_retries: int = 1,
    startup_wait_short: float = 1,
    skip_no_tls: bool = False,
) -> tuple[str, bool, str, dict]:
    """Report the metrics of the successful attempt, or the last failed attempt."""
    stats = dict(upload_bytes=0, download_bytes=0, latency_ms=0.0, target="")
    detail = "no_test_urls"
    try:
        with open_proxy(link, core_path, core_startup_timeout, skip_no_tls=skip_no_tls) as port:
            for url in test_urls:
                for attempt in range(request_retries + 1):
                    ok, sent, received, latency, detail = test_socks5_transfer(
                        "127.0.0.1", port, url, timeout, min_download, min_upload
                    )
                    stats.update(
                        upload_bytes=sent, download_bytes=received, latency_ms=latency, target=url
                    )
                    if ok:
                        return link, True, detail, stats
                    if attempt < request_retries:
                        time.sleep(0.2)
    except FileNotFoundError:
        detail = "xray_not_found"
    except (
        ValueError,
        RuntimeError,
        OSError,
        TypeError,
        KeyError,
        AttributeError,
        OverflowError,
    ) as exc:
        detail = type(exc).__name__
    return link, False, detail, stats
