"""Python interface to Xray-core."""

from .blackout_checker import BlackoutProxyChecker
from .blackout_worker import test_socks5_transfer, worker_check_blackout
from .check_v2ray import ProxyChecker, save_links
from .config_maker import SUPPORTED_SCHEMES, build_xray_config, parse_link
from .links import change_remark, extract_host, normalize_config, remove_duplicate_configs
from .remark_utils import RemarkUpdater
from .worker import open_proxy, resolve_xray, worker_check_xray_only

__all__ = [
    "SUPPORTED_SCHEMES",
    "BlackoutProxyChecker",
    "ProxyChecker",
    "RemarkUpdater",
    "build_xray_config",
    "change_remark",
    "extract_host",
    "normalize_config",
    "open_proxy",
    "parse_link",
    "remove_duplicate_configs",
    "resolve_xray",
    "save_links",
    "test_socks5_transfer",
    "worker_check_blackout",
    "worker_check_xray_only",
]
