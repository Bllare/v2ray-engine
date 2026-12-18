"""Optional GeoIP labels for proxy links."""

from __future__ import annotations

import ipaddress
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from .links import change_remark, extract_host, get_ip_location, remove_duplicate_configs
from .worker import open_proxy, proxy_session


class RemarkUpdater:
    """Label links by server address or by the public exit IP of an Xray session."""

    def __init__(
        self,
        core_path: str | Path | None = None,
        db_path: str | Path | None = None,
        timeout: float = 5,
        request_retries: int = 1,
        brand: str = "",
    ):
        self.core_path = core_path
        self.db_path = Path(db_path or os.getenv("GEOIP_DB_PATH") or "geoip-lite-country.mmdb")
        self.timeout = timeout
        self.request_retries = request_retries
        self.brand = brand

    extract_host = staticmethod(extract_host)
    change_remark = staticmethod(change_remark)
    remove_duplicate_configs = staticmethod(remove_duplicate_configs)

    def get_ip_location(self, ip_or_host: str) -> dict:
        return get_ip_location(ip_or_host, self.db_path)

    def _fetch_real_ip(self, link: str) -> str | None:
        services = [
            "https://api.ipify.org?format=json",
            "https://api.myip.com",
            "https://ipapi.co/json/",
            "https://ifconfig.me/all.json",
        ]
        try:
            with open_proxy(link, self.core_path) as port, proxy_session(port) as session:
                retry = Retry(
                    total=self.request_retries,
                    backoff_factor=0.2,
                    status_forcelist=[500, 502, 503, 504],
                )
                session.mount("https://", HTTPAdapter(max_retries=retry))
                for service in services:
                    try:
                        response = session.get(service, timeout=self.timeout)
                        response.raise_for_status()
                        data = response.json()
                        if isinstance(data, dict):
                            return str(ipaddress.ip_address(data.get("ip") or data.get("ip_addr")))
                    except (requests.RequestException, ValueError):
                        continue
        except (OSError, ValueError, RuntimeError, TypeError, AttributeError, OverflowError):
            return None
        return None

    def change_remarks_array(
        self, configs: list[str], use_real_ip: bool = False, max_threads: int = 200
    ) -> list[str]:
        """Keep input order and original names when location data is unavailable."""
        if not self.db_path.is_file():
            return list(configs)

        def label(link: str) -> str:
            ip = self._fetch_real_ip(link) if use_real_ip else None
            try:
                host = ip or self.extract_host(link)
            except ValueError:
                return link
            info = self.get_ip_location(host) if host else {}
            if not info.get("country_name"):
                return link
            source = "Real IP" if ip else ("Fallback" if use_real_ip else "Hostname")
            remark = f"[{info['country_flag']}] {info['country_name']} ({source}) - {info['id']}"
            if self.brand:
                remark += f" | {self.brand}"
            return self.change_remark(link, remark)

        with ThreadPoolExecutor(
            max_workers=min(max_threads, 15) if use_real_ip else max_threads
        ) as pool:
            return list(pool.map(label, configs))
