"""Manage a single local Xray process for the lifetime of a proxy session."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

import requests

from .config_maker import build_xray_config, parse_link

_spawn_semaphore = threading.BoundedSemaphore(30)
_port_lock = threading.Lock()
_allocated_ports: set[int] = set()


def resolve_xray(core_path: str | Path | None = None) -> Path:
    """Resolve an explicit executable/directory, XRAY_PATH, or the system PATH."""
    name = "xray.exe" if os.name == "nt" else "xray"
    location = core_path or os.getenv("XRAY_PATH") or shutil.which(name)
    if location:
        binary = Path(location).expanduser().resolve()
        if binary.is_dir():
            binary /= name
        if binary.is_file() and os.access(binary, os.X_OK):
            return binary
    raise FileNotFoundError("Xray not found. Set XRAY_PATH to the Xray executable or directory.")


@contextmanager
def _local_port() -> Iterator[int]:
    # The OS chooses a free port. Reserve its number across concurrent launches.
    with _port_lock:
        for _ in range(100):
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
                if port not in _allocated_ports:
                    _allocated_ports.add(port)
                    break
        else:
            raise OSError("No available local port")
    try:
        yield port
    finally:
        with _port_lock:
            _allocated_ports.discard(port)


@contextmanager
def open_proxy(
    link: str,
    core_path: str | Path | None = None,
    core_timeout: float = 8.0,
    *,
    skip_no_tls: bool = False,
) -> Iterator[int]:
    """Yield the loopback SOCKS5 port and close only this child on exit."""
    config = parse_link(link)
    if skip_no_tls and (config.get("tls") or config.get("security")) not in ("tls", "reality"):
        raise ValueError("skipped_no_tls")
    binary = resolve_xray(core_path)
    with TemporaryDirectory(prefix="v2ray-engine-") as workdir, _local_port() as port:
        path = Path(workdir) / "config.json"
        path.write_text(json.dumps(build_xray_config(config, port)), encoding="utf-8")
        with _spawn_semaphore:
            process = subprocess.Popen(
                [str(binary), "run", "-c", str(path)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        try:
            deadline = time.monotonic() + core_timeout
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError("Xray exited before startup")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                raise TimeoutError("Xray startup timed out")
            yield port
        finally:
            if process.poll() is None:
                process.kill()
            process.wait()


@contextmanager
def proxy_session(port: int) -> Iterator[requests.Session]:
    with requests.Session() as session:
        session.trust_env = False
        session.proxies = dict.fromkeys(("http", "https"), f"socks5h://127.0.0.1:{port}")
        yield session


def worker_check_xray_only(
    link: str,
    core_path: str | Path | None,
    test_urls: list[str],
    timeout: float = 10,
    core_startup_timeout: float = 8,
    request_retries: int = 1,
    startup_wait_short: float = 0,
    skip_no_tls: bool = False,
) -> tuple[str, bool, str]:
    """Return the input link, success flag and status for the first successful URL."""
    last_error = "no_test_urls"
    try:
        with (
            open_proxy(link, core_path, core_startup_timeout, skip_no_tls=skip_no_tls) as port,
            proxy_session(port) as session,
        ):
            for url in test_urls:
                for attempt in range(request_retries + 1):
                    try:
                        with session.get(url, timeout=timeout, stream=True) as response:
                            if 200 <= response.status_code < 400:
                                return link, True, f"ok:{response.status_code}"
                            last_error = f"status:{response.status_code}"
                    except requests.RequestException as exc:
                        last_error = type(exc).__name__
                    if attempt < request_retries:
                        time.sleep(0.1)
    except FileNotFoundError:
        return link, False, "xray_not_found"
    except (
        ValueError,
        RuntimeError,
        OSError,
        TypeError,
        KeyError,
        AttributeError,
        OverflowError,
    ) as exc:
        last_error = type(exc).__name__
    return link, False, f"failed:{last_error}"
