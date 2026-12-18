import base64
import ipaddress
import json
import socket
import threading
from pathlib import Path
from urllib.parse import quote, unquote, urlparse

import geoip2.database

from .config_maker import parse_link, safe_b64decode


def extract_host(config_str: str) -> str:
    """Return a proxy hostname or address without performing a DNS lookup."""
    try:
        config = parse_link(config_str)
        return config.get("add") or config.get("address") or ""
    except (ValueError, KeyError, TypeError):
        try:
            return urlparse(config_str).hostname or ""
        except ValueError:
            return ""


def resolve_hostname(host: str, timeout: float = 5.0) -> str:
    """
    Resolve a hostname to an IP address with a timeout guard.

    socket.gethostbyname() has no timeout parameter and can block for
    30-120 seconds on Windows when DNS is unresponsive.  This wrapper
    runs the lookup in a daemon thread and abandons it after *timeout*
    seconds, returning an empty string so callers can fall back.
    """
    # Fast path: already an IP address -- no DNS needed
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass

    result = [""]

    def _lookup():
        try:
            result[0] = socket.gethostbyname(host)
        except (OSError, UnicodeError):
            pass

    t = threading.Thread(target=_lookup, daemon=True)
    t.start()
    t.join(timeout=timeout)
    return result[0]


def get_ip_location(ip_or_host: str, db_path: str | Path) -> dict:
    """
    Query GeoIP database for the given IP or hostname.

    Returns dict with keys:
        - ip: Resolved IP address
        - id: Sum of IPv4 octets (for sorting/grouping)
        - country_iso_code: Two-letter country code
        - country_name: Full country name
        - country_flag: Flag emoji
    """
    try:
        ip = resolve_hostname(ip_or_host, timeout=5.0)
        if not ip:
            return {}
        ip_obj = ipaddress.ip_address(ip)
        ip_id = sum(int(x) for x in ip.split(".")) if ip_obj.version == 4 else 0

        reader = geoip2.database.Reader(str(db_path))
        try:
            response = reader.country(ip)
            iso = response.country.iso_code or ""
            name = response.country.name or ""
        except geoip2.errors.AddressNotFoundError:
            iso = ""
            name = ""
        finally:
            reader.close()

        flag = _country_code_to_flag(iso)

        return {
            "ip": ip,
            "id": ip_id,
            "country_iso_code": iso,
            "country_name": name,
            "country_flag": flag,
        }
    except Exception:
        return {}


def _country_code_to_flag(code: str) -> str:
    """Convert ISO country code to flag emoji."""
    if code and len(code) == 2:
        return "".join(chr(ord(c.upper()) + 127397) for c in code[:2])
    return "❓"


def change_remark(config_str: str, new_remark: str, *, append: bool = False) -> str:
    """Replace or append a display label without modifying connection settings."""
    base, _, fragment = config_str.partition("#")
    if base.lower().startswith("vmess://"):
        try:
            cfg = json.loads(safe_b64decode(base[8:]))
        except ValueError:
            return config_str
        if not isinstance(cfg, dict):
            return config_str
        old = cfg.get("ps")
        cfg["ps"] = f"{old} | {new_remark}" if append and old else new_remark
        payload = json.dumps(cfg, separators=(",", ":")).encode()
        return "vmess://" + base64.b64encode(payload).decode().rstrip("=")
    if append and fragment:
        new_remark = f"{unquote(fragment)} | {new_remark}"
    return f"{base}#{quote(new_remark)}"


def normalize_config(uri: str) -> str:
    """Ignore display names while retaining credentials and transport options."""
    base = uri.strip().partition("#")[0]
    if base.lower().startswith("vmess://"):
        try:
            data = json.loads(safe_b64decode(base[8:]))
            if isinstance(data, dict):
                data.pop("ps", None)
                return "vmess://" + json.dumps(data, sort_keys=True)
        except ValueError:
            pass
    return base


def remove_duplicate_configs(configs: list[str]) -> list[str]:
    seen = {}
    for link in configs:
        if link.strip():
            seen.setdefault(normalize_config(link), link.strip())
    return list(seen.values())
