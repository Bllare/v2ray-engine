from __future__ import annotations

import base64
import json
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse, urlsplit


def safe_b64decode(s: str) -> bytes:
    """Decode base64 that may be urlsafe and/or missing padding."""
    payload = s.strip().partition("#")[0].replace("\n", "").replace("\r", "")
    return base64.b64decode(payload + "=" * (-len(payload) % 4), altchars=b"-_", validate=True)


def parse_link(link: str) -> dict[str, Any]:
    """Parse a share URI without starting Xray or touching the network."""
    scheme, sep, payload = link.strip().partition("://")
    parser = _PARSERS.get(scheme.lower())
    if not sep or not parser:
        raise ValueError("Unsupported proxy scheme")
    data = parser(f"{scheme.lower()}://{payload}")
    host = data.get("address")
    if scheme.lower() == "vmess":
        host = data.get("add") or host or data.get("host")
    try:
        port = int(data.get("port") or data.get("p") or 0)
    except (ValueError, TypeError, OverflowError) as exc:
        raise ValueError("Invalid server port") from exc
    if not isinstance(host, str) or not host.strip() or not 1 <= port <= 65535:
        raise ValueError("Invalid server address or port")
    return data


def parse_vless(link: str) -> dict[str, Any]:
    """Parse vless://uuid@host:port?query#fragment"""
    u = urlparse(link)
    q = parse_qs(u.query)

    def qget(k, default=""):
        return q.get(k, [default])[0]

    username = unquote(u.username) if u.username else ""

    network_type = qget("type", qget("net", "tcp")).lower()
    if network_type == "http":
        network_type = "tcp"
        header_type = "http"
    else:
        header_type = qget("headerType", qget("header", "none"))

    return {
        "protocol": "vless",
        "address": unquote(u.hostname) if u.hostname else "",
        "port": u.port or 0,
        "id": username,
        "security": qget("security", qget("tls", "none")),
        "type": network_type,
        "host": qget("host"),
        "sni": qget("sni", ""),
        "fp": qget("fp", ""),
        "pbk": qget("pbk", ""),
        "sid": qget("sid", ""),
        "headerType": header_type,
        "path": qget("path", ""),
        "serviceName": qget("serviceName", ""),
        "mode": qget("mode", ""),
        "authority": qget("authority", ""),
        "flow": qget("flow", ""),
        "alpn": qget("alpn", ""),
        "spx": qget("spx", ""),
    }


def parse_vmess(link: str) -> dict[str, Any]:
    """Parse vmess://BASE64JSON."""
    cfg = json.loads(safe_b64decode(link.partition("://")[2]))
    if not isinstance(cfg, dict):
        raise ValueError("Expected a VMess object")

    if cfg.get("type") == "http":
        cfg["type"] = "tcp"
        cfg["headerType"] = "http"

    cfg["protocol"] = "vmess"
    return cfg


def parse_trojan(link: str) -> dict[str, Any]:
    """Parse trojan://password@host:port?query#fragment"""
    u = urlparse(link)
    q = parse_qs(u.query)

    def qget(k, default=""):
        return q.get(k, [default])[0]

    return {
        "protocol": "trojan",
        "address": unquote(u.hostname) if u.hostname else "",
        "port": u.port or 0,
        "password": unquote(u.username) if u.username else "",
        "security": qget("security", "tls"),
        "type": qget("type", "tcp"),
        "host": qget("host", ""),
        "sni": qget("sni", ""),
        "fp": qget("fp", ""),
        "alpn": qget("alpn", ""),
        "headerType": qget("headerType", ""),
        "path": qget("path", ""),
        "serviceName": qget("serviceName", ""),
        "mode": qget("mode", ""),
        "flow": qget("flow", ""),
    }


def parse_shadowsocks_uri(uri: str) -> dict[str, Any]:
    """Parse shadowsocks URI."""
    body, _, fragment = uri.removeprefix("ss://").partition("#")
    body = body.partition("?")[0]
    legacy = "@" not in body
    if legacy:
        body = safe_b64decode(body).decode()
    user, sep, server = body.rpartition("@")
    if not sep:
        raise ValueError("Missing Shadowsocks server")
    if not legacy:
        user = unquote(user)
        if ":" not in user:
            user = safe_b64decode(user).decode()
    method, sep, password = user.partition(":")
    endpoint = urlparse("//" + server)
    if not sep or not method or not password or not endpoint.hostname:
        raise ValueError("Invalid Shadowsocks link")
    return dict(
        protocol="shadowsocks",
        address=endpoint.hostname,
        server=endpoint.hostname,
        port=8388 if endpoint.port is None else endpoint.port,
        method=method.lower(),
        password=password,
        remark=unquote(fragment),
    )


def parse_socks(link: str) -> dict[str, Any]:
    """Parse SOCKS5 credentials, including base64 user info."""
    url = urlparse(link)
    username = unquote(url.username or "")
    password = unquote(url.password or "")
    if username and url.password is None:
        try:
            auth = safe_b64decode(username).decode()
            if ":" in auth:
                username, password = auth.split(":", 1)
        except ValueError:
            pass
    return dict(
        protocol="socks",
        address=url.hostname,
        port=1080 if url.port is None else url.port,
        username=username,
        password=password,
        remark=unquote(url.fragment),
    )


def parse_http(link: str) -> dict[str, Any]:
    """Parse an HTTP CONNECT proxy endpoint, excluding web pages and subscriptions."""
    url = urlsplit(link)
    if url.path not in ("", "/") or url.query:
        raise ValueError("Expected a proxy endpoint without a path or query")
    username = unquote(url.username or "")
    password = unquote(url.password or "")
    if url.username is not None and (not username or url.password is None or ":" in username):
        raise ValueError("Expected user:password for HTTP proxy authentication")
    tls = url.scheme == "https"
    default_port = 443 if tls else 80
    return {
        "protocol": "http",
        "security": "tls" if tls else "none",
        "sni": url.hostname if tls else "",
        # Match the HTTP/1.1 CONNECT wire format used by Xray's HTTP inbound.
        "alpn": "http/1.1" if tls else "",
        "address": url.hostname,
        "port": default_port if url.port is None else url.port,
        "username": username,
        "password": password,
        "remark": unquote(url.fragment),
    }


def parse_hysteria2(link: str) -> dict[str, Any]:
    """Parse a single-port Hysteria 2 endpoint with verified QUIC transport."""
    url = urlsplit(link)
    auth = unquote(url.netloc.rpartition("@")[0])
    if not auth or url.path not in ("", "/"):
        raise ValueError("Expected Hysteria 2 credentials and a server endpoint")
    options = parse_qs(url.query, keep_blank_values=True, strict_parsing=True) if url.query else {}
    if options.keys() - {"sni", "insecure"} or len(options.get("sni", [])) > 1:
        raise ValueError("Unsupported Hysteria 2 option or repeated server name")
    if options.get("insecure", ["0"]) != ["0"]:
        raise ValueError("Hysteria 2 requires certificate verification")
    return {
        "protocol": "hysteria",
        "type": "hysteria",
        "security": "tls",
        "sni": options.get("sni", [""])[0] or url.hostname,
        "alpn": "h3",
        "address": url.hostname,
        "port": 443 if url.port is None else url.port,
        "auth": auth,
        "remark": unquote(url.fragment),
    }


_PARSERS = {
    "vless": parse_vless,
    "vmess": parse_vmess,
    "ss": parse_shadowsocks_uri,
    "trojan": parse_trojan,
    "socks": parse_socks,
    "socks5": parse_socks,
    "http": parse_http,
    "https": parse_http,
    "hy2": parse_hysteria2,
    "hysteria2": parse_hysteria2,
}
SUPPORTED_SCHEMES = tuple(_PARSERS)


def build_xray_config(cfg: dict[str, Any], socks_port: int) -> dict[str, Any]:
    """
    Build an Xray-compatible config dict.
    """
    if not 1 <= socks_port <= 65535:
        raise ValueError("Invalid local SOCKS port")
    protocol = cfg.get("protocol", "")

    network = (cfg.get("type") or cfg.get("net") or "tcp").lower()
    security = (cfg.get("security") or cfg.get("tls") or "").lower()
    if protocol == "vmess":
        network = (cfg.get("net") or "tcp").lower()
        security = (cfg.get("tls") or "none").lower()
    header_type = (cfg.get("headerType") or "").lower()

    stream_settings: dict[str, Any] = {"network": network}
    if security:
        stream_settings["security"] = security

    outbound: dict[str, Any] = {
        "protocol": protocol,
        "settings": {},
        "streamSettings": stream_settings,
    }

    if protocol == "vless":
        address = cfg.get("address") or ""
        port = int(cfg.get("port") or 0)
        uid = cfg.get("id") or ""
        if not address or not port or not uid:
            raise RuntimeError("vless missing address/port/id")

        outbound["settings"]["vnext"] = [
            {
                "address": address,
                "port": int(port),
                "users": [{"id": uid, "encryption": "none", "flow": cfg.get("flow", "")}],
            }
        ]

        if security == "reality":
            reality_settings = {
                "serverName": cfg.get("sni", ""),
                "fingerprint": cfg.get("fp") or "chrome",
                "publicKey": cfg.get("pbk", ""),
                "shortId": cfg.get("sid", ""),
            }
            if cfg.get("spx"):
                reality_settings["spiderX"] = cfg["spx"]
            outbound["streamSettings"]["realitySettings"] = reality_settings
    elif protocol == "vmess":
        address = cfg.get("add") or cfg.get("address") or cfg.get("host") or ""
        port = int(cfg.get("port") or cfg.get("p") or 0)
        uid = cfg.get("id") or cfg.get("uuid") or ""

        if not address or not port or not uid:
            raise RuntimeError("vmess missing address/port/id")

        outbound["settings"]["vnext"] = [
            {
                "address": address,
                "port": int(port),
                "users": [
                    {
                        "id": uid,
                        "alterId": int(cfg.get("aid", cfg.get("alterId", 0)) or 0),
                        "security": (cfg.get("scy") or cfg.get("security") or "auto"),
                    }
                ],
            }
        ]

    elif protocol == "trojan":
        address = cfg.get("address") or ""
        port = int(cfg.get("port") or 0)
        password = cfg.get("password") or ""

        if not address or not port or not password:
            raise RuntimeError("trojan missing address/port/password")

        outbound["settings"]["servers"] = [
            {
                "address": address,
                "port": int(port),
                "password": password,
                "flow": cfg.get("flow", ""),
            }
        ]

        stream_settings["security"] = "tls"

    elif protocol == "shadowsocks":
        server = cfg.get("server") or cfg.get("address") or ""
        port = int(cfg.get("port") or 0)
        method = cfg.get("method") or "chacha20-ietf-poly1305"
        password = cfg.get("password") or ""

        if not server or not port or not method or not password:
            raise RuntimeError("shadowsocks missing server/port/method/password")

        outbound["settings"]["servers"] = [
            {
                "address": server,
                "port": int(port),
                "method": method,
                "password": password,
                "level": 0,
            }
        ]

        outbound.pop("streamSettings", None)

    elif protocol == "hysteria":
        outbound["settings"] = {"version": 2, "address": cfg["address"], "port": cfg["port"]}
        stream_settings["hysteriaSettings"] = {"version": 2, "auth": cfg["auth"]}

    elif protocol == "http":
        server = {"address": cfg["address"], "port": cfg["port"]}
        if cfg.get("username"):
            server["users"] = [{"user": cfg["username"], "pass": cfg["password"]}]
        outbound["settings"]["servers"] = [server]

    elif protocol == "socks":
        address = cfg.get("address") or cfg.get("server") or ""
        port = int(cfg.get("port") or 1080)
        username = cfg.get("username", "")
        password = cfg.get("password", "")

        if not address or not port:
            raise RuntimeError(f"socks missing address/port: address='{address}', port={port}")

        outbound["settings"]["servers"] = [
            {
                "address": address,
                "port": port,
                "users": [] if not username else [{"user": username, "pass": password}],
            }
        ]

    else:
        raise RuntimeError(f"Xray unsupported protocol: {protocol}")

    if stream_settings.get("security") == "tls":
        tls = {}
        if cfg.get("sni"):
            tls["serverName"] = cfg["sni"]
        if cfg.get("fp"):
            tls["fingerprint"] = cfg["fp"]
        if cfg.get("alpn"):
            tls["alpn"] = [v.strip() for v in cfg["alpn"].split(",") if v.strip()]
        stream_settings["tlsSettings"] = tls

    path = cfg.get("path") or "/"
    host = cfg.get("host") or ""
    if network == "tcp" and header_type == "http":
        stream_settings["tcpSettings"] = {
            "header": {
                "type": "http",
                "request": {
                    "version": "1.1",
                    "method": "GET",
                    "path": [path],
                    "headers": {"Host": host.split(",")} if host else {},
                },
            }
        }
    elif network == "ws":
        stream_settings["wsSettings"] = {"path": path, "host": host}
    elif network == "xhttp":
        stream_settings["xhttpSettings"] = {
            "path": path,
            "host": host,
            "mode": cfg.get("mode") or "auto",
        }
    elif network == "grpc":
        stream_settings["grpcSettings"] = {
            "serviceName": cfg.get("serviceName") or cfg.get("path") or "",
            "authority": cfg.get("authority") or "",
            "multiMode": cfg.get("mode") == "multi",
        }

    config = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "socks-inbound",
                "listen": "127.0.0.1",
                "port": socks_port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True, "ip": "127.0.0.1"},
            }
        ],
        "outbounds": [
            {"tag": "proxy", **outbound},
            {"tag": "direct", "protocol": "freedom", "settings": {}},
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [{"type": "field", "inboundTag": ["socks-inbound"], "outboundTag": "proxy"}],
        },
    }

    return config
