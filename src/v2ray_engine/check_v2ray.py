"""Batch execution shared by HTTP and byte-transfer checks."""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from itertools import islice
from pathlib import Path
from tempfile import NamedTemporaryFile

from .worker import resolve_xray, worker_check_xray_only


def save_links(output: str | Path, links: list[str]) -> None:
    """Atomically replace a UTF-8 output file, including for empty results."""
    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = NamedTemporaryFile(
        dir=path.parent, mode="w", encoding="utf-8", suffix=".tmp", delete=False
    )
    temp = Path(tmp.name)
    try:
        with tmp:
            tmp.writelines(link + "\n" for link in links)
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


class _Batch(ABC):
    def __init__(
        self,
        core_path: str | Path | None,
        test_urls: list[str],
        timeout: float = 10,
        workers: int = 10,
        output: str | Path = "out/works.txt",
        core_startup_timeout: float = 8,
        request_retries: int = 1,
        startup_wait_short: float = 0,
        skip_no_tls: bool = False,
    ):
        if not test_urls or min(timeout, workers, core_startup_timeout) <= 0 or request_retries < 0:
            raise ValueError(
                "Provide test URLs, positive timeouts and workers, and nonnegative retries"
            )
        self.core_path = core_path
        self.test_urls = test_urls
        self.timeout = timeout
        self.workers = workers
        self.output = Path(output)
        self.core_startup_timeout = core_startup_timeout
        self.request_retries = request_retries
        self.skip_no_tls = skip_no_tls

    @abstractmethod
    def _check(self, link: str) -> str | None:
        """Return the link to save on success, otherwise None."""

    def _run(self, links: list[str]) -> list[str]:
        unique = dict.fromkeys(link.strip() for link in links if link.strip())
        if unique:
            resolve_xray(self.core_path)
        remaining = iter(unique)
        working = []
        last_save = time.monotonic()
        pool = ThreadPoolExecutor(max_workers=self.workers)
        try:
            pending = {
                pool.submit(self._check, link) for link in islice(remaining, self.workers * 2)
            }
            while pending:
                done, pending = wait(pending, return_when=FIRST_COMPLETED)
                for future in done:
                    result = future.result()
                    if result:
                        working.append(result)
                    link = next(remaining, None)
                    if link is not None:
                        pending.add(pool.submit(self._check, link))
                if time.monotonic() - last_save >= 4:
                    save_links(self.output, working)
                    last_save = time.monotonic()
        finally:
            pool.shutdown(cancel_futures=True)
        save_links(self.output, working)
        return working


class ProxyChecker(_Batch):
    def _check(self, link: str) -> str | None:
        _, ok, _ = worker_check_xray_only(
            link,
            self.core_path,
            self.test_urls,
            self.timeout,
            self.core_startup_timeout,
            self.request_retries,
            skip_no_tls=self.skip_no_tls,
        )
        return link if ok else None

    def run(self, links: list[str]) -> int:
        """Write passing links and return their count."""
        return len(self._run(links))
