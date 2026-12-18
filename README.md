# V2Ray Engine

[![CI](https://github.com/Bllare/v2ray-engine/actions/workflows/ci.yml/badge.svg)](https://github.com/Bllare/v2ray-engine/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/Bllare/v2ray-engine/blob/main/LICENSE)

A standalone Python 3.10+ library and command-line tool for parsing proxy links, generating Xray configurations and running temporary SOCKS5 sessions.

## Supported protocols

Use one proxy link per line in a batch file, or pass a single link to `parse_link` or `open_proxy`.

| Protocol | Link prefix | Supported formats and options |
| --- | --- | --- |
| VLESS | `vless://` | UUID and server address, including TLS and REALITY settings |
| VMess | `vmess://` | Base64-encoded JSON, including the `ps` display name |
| Trojan | `trojan://` | Password and server address over TLS, with optional SNI |
| Shadowsocks | `ss://` | SIP002 user info or legacy Base64 links, without plugins |
| SOCKS5 | `socks://`, `socks5://` | With or without username and password |
| HTTP CONNECT | `http://` | TCP proxy endpoint, optional `user:password@`, default port 80 |
| HTTPS proxy | `https://` | HTTP CONNECT over TLS with server certificate verification, default port 443 |
| Hysteria 2 | `hysteria2://`, `hy2://` | Authenticated QUIC with TLS, optional SNI, single port (default 443) |

Each link describes the **upstream** server. The local endpoint opened by `open_proxy` always speaks SOCKS5 on `127.0.0.1`. The installed Xray-core version must support the selected transport and encryption settings.

For HTTP proxies, use an endpoint such as `http://127.0.0.1:3128`. Paths other than `/` and query strings are rejected. Plain HTTP sends proxy credentials without TLS.

Hysteria 2 requires an Xray build with Hysteria support and UDP connectivity to the server. Use `hy2://password@server.example:443/?sni=server.example` or the equivalent `hysteria2://` prefix. The parser accepts `sni` and `insecure=0`. It rejects port hopping, obfuscation, disabled certificate verification and other unsupported options.

## Install

Install directly from GitHub with Python 3.10+ and Git in an active virtual environment.

```sh
python -m pip install "git+https://github.com/Bllare/v2ray-engine.git"
python -m v2ray_engine --help
```

If you already cloned this repository, run `python -m pip install .` from its root. [Xray-core](https://github.com/XTLS/Xray-core/releases) is an external executable needed to open tunnels or run checks.

The engine looks for an explicit executable or directory, then `XRAY_PATH`, then `xray` on your system `PATH`. Set the environment variable in your shell. The standalone library does not read `.env`.

```powershell
$env:XRAY_PATH = "C:\Tools\Xray\xray.exe"
python -c "from v2ray_engine import resolve_xray; print(resolve_xray())"
```

On Linux or macOS use `export XRAY_PATH=/path/to/xray`.

## Python API

Parsing and config generation work offline. The following example describes a local SOCKS5 server.

```python
from v2ray_engine import build_xray_config, parse_link

link = "socks5://127.0.0.1:1080"
config = build_xray_config(parse_link(link), socks_port=10808)
assert config["inbounds"][0]["listen"] == "127.0.0.1"
```

For a live session, supply a working link you control in `PROXY_LINK`. The context manager yields the local SOCKS port. Leaving the block stops the child process and removes its temporary config.

```python
import os
import requests
from v2ray_engine import open_proxy

with open_proxy(os.environ["PROXY_LINK"]) as port:
    proxy = f"socks5h://127.0.0.1:{port}"
    response = requests.get(
        "https://example.org/",
        proxies={"http": proxy, "https": proxy},
        timeout=10,
    )
    print(response.status_code)
```

## Batch checks

Put one link per line in `links.txt`. Use only endpoints you have permission to test. Output files contain the full links, including any credentials.

```sh
v2ray-engine -i links.txt -o out/working.txt --workers 4 --test-urls https://example.org/
```

The same options work with `python -m v2ray_engine`.

```python
from pathlib import Path
from v2ray_engine import ProxyChecker

links = Path("links.txt").read_text(encoding="utf-8").splitlines()
batch = ProxyChecker(
    core_path=None,
    test_urls=["https://example.org/"],
    workers=4,
    output="out/working.txt",
)
print(batch.run(links))
```

- `ProxyChecker.run` writes passing links and returns their count. A successful response from any configured URL passes the check. Requests follows redirects and accepts final status codes from 200 through 399.
- `BlackoutProxyChecker.run` returns links that meet the upload and download thresholds. Counts include HTTP headers. `get_working_records()` provides per-link measurements.
- `RemarkUpdater(db_path=...)` can label links using a local GeoIP country database. `change_remarks_array(links)` preserves the input order. Opting into `use_real_ip=True` queries external IP services through each link.

## Development

From a local checkout, use a fresh virtual environment and run the following commands.

```sh
python -m pip install -e ".[dev]"
ruff check .
ruff format --check .
python -m pytest -q
```

Set `XRAY_PATH` or put Xray on `PATH` to include configuration validation and loopback tests. Those tests skip when Xray is unavailable. The integration tests use a local SOCKS server that never forwards traffic.

[GitHub Actions](https://github.com/Bllare/v2ray-engine/actions) tests Linux and Windows, builds the source archive and wheel, and validates both distributions. Download the files from the `python-distributions` artifact on a successful run. See the [release checklist](https://github.com/Bllare/v2ray-engine/blob/main/RELEASING.md) to build locally or prepare a future PyPI release.

## License

[MIT](https://github.com/Bllare/v2ray-engine/blob/main/LICENSE). Xray-core is distributed separately under its own license.
