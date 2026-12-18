"""Console entry point for the installed engine."""

import argparse
from pathlib import Path

from .check_v2ray import ProxyChecker


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="v2ray-engine", description="Test proxy links using Xray-core."
    )
    parser.add_argument("-i", "--input", type=Path, default=Path("out/configs.txt"))
    parser.add_argument("-o", "--output", type=Path, default=Path("out/works.txt"))
    parser.add_argument(
        "-c", "--core-path", help="Xray executable or directory (defaults to XRAY_PATH or PATH)"
    )
    parser.add_argument("-w", "--workers", type=int, default=10)
    parser.add_argument("-t", "--timeout", type=float, default=10)
    parser.add_argument("--core-timeout", type=float, default=8)
    parser.add_argument("--retries", type=int, default=1)
    parser.add_argument("--test-urls", nargs="+", default=["https://www.google.com/generate_204"])
    args = parser.parse_args(argv)
    try:
        if args.input.resolve() == args.output.resolve():
            parser.error("Choose different input and output files")
        links = args.input.read_text(encoding="utf-8-sig").splitlines()
        checker = ProxyChecker(
            args.core_path,
            args.test_urls,
            args.timeout,
            args.workers,
            args.output,
            args.core_timeout,
            args.retries,
        )
        count = checker.run(links)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    except KeyboardInterrupt:
        return 130
    print(f"Saved {count} working links to {args.output}")
    return 0
