"""Parallel checks based on upload and download thresholds."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

from .blackout_worker import worker_check_blackout
from .check_v2ray import _Batch
from .links import change_remark, normalize_config

get_config_key = normalize_config


def append_metrics_to_remark(config_str: str, stats: dict[str, Any]) -> str:
    """Append transfer metrics to config remark/ps across all protocols."""
    dl = stats.get("download_bytes", 0)
    ul = stats.get("upload_bytes", 0)
    lat = stats.get("latency_ms", 0.0)
    tag = f"DL:{dl}B UL:{ul}B {lat:.0f}ms"
    return change_remark(config_str, tag, append=True)


class BlackoutProxyChecker(_Batch):
    def __init__(
        self,
        core_path: str | Path | None,
        test_urls: list[str],
        timeout: float = 15.0,
        workers: int = 100,
        output: str | Path = "out/works-blackout.txt",
        min_download: int = 1,
        min_upload: int = 1,
        core_startup_timeout: float = 8.0,
        request_retries: int = 1,
        startup_wait_short: float = 1.0,
        skip_no_tls: bool = False,
        save_with_metrics: bool = False,
    ):
        super().__init__(
            core_path,
            test_urls,
            timeout,
            workers,
            output,
            core_startup_timeout,
            request_retries,
            startup_wait_short,
            skip_no_tls,
        )
        if min_download < 1 or min_upload < 0:
            raise ValueError("Require a positive download and nonnegative upload threshold")
        self.min_download = min_download
        self.min_upload = min_upload
        self.save_with_metrics = save_with_metrics
        self._working_records = []
        self._lock = threading.Lock()

    def _check(self, link: str) -> str | None:
        _, ok, detail, stats = worker_check_blackout(
            link,
            self.core_path,
            self.test_urls,
            self.timeout,
            self.min_download,
            self.min_upload,
            self.core_startup_timeout,
            self.request_retries,
            skip_no_tls=self.skip_no_tls,
        )
        if not ok:
            return None
        with self._lock:
            self._working_records.append(dict(link=link, detail=detail, stats=stats))
        return append_metrics_to_remark(link, stats) if self.save_with_metrics else link

    def run(self, links: list[str]) -> list[str]:
        self._working_records.clear()
        return self._run(links)

    def get_working_records(self) -> list[dict]:
        return list(self._working_records)
