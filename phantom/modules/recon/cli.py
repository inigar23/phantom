"""CLI runner for Module 01: RECON."""

import argparse
import json

from phantom.core.scope import UnauthorizedTargetError, expand_targets
from phantom.modules.recon.prober import scan_host

DEFAULT_PORTS = [21, 22, 25, 53, 80, 135, 139, 443, 445, 3306, 5432, 8080, 8443]


def parse_ports(raw_ports: str) -> list[int]:
    """Parse comma-separated ports (e.g. '22,80,443') into valid port ints."""
    ports: list[int] = []
    for part in raw_ports.split(","):
        cleaned = part.strip()
        if not cleaned:
            continue
        port = int(cleaned)
        if not 1 <= port <= 65535:
            raise ValueError(f"Port out of range (1-65535): {port}")
        ports.append(port)
    return ports


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="phantom-recon",
        description="PHANTOM Module 01 (RECON) — Authorized TCP Port Discovery",
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Authorized IP, hostname, or CIDR subnet (e.g. 127.0.0.1 or 192.168.1.0/29)",
    )
    parser.add_argument(
        "--ports",
        default="",
        help="Comma-separated ports to scan (default: common service ports)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=0.5,
        help="Socket timeout in seconds (default: 0.5)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output structured JSON instead of plain text",
    )
    args = parser.parse_args()

    ports = parse_ports(args.ports) if args.ports else DEFAULT_PORTS

    try:
        targets = expand_targets(args.target)
    except UnauthorizedTargetError as exc:
        print(f"[BLOCKED] {exc}")
        raise SystemExit(1) from exc

    results = [scan_host(host, ports, timeout=args.timeout) for host in targets]

    if args.json:
        print(json.dumps([r.to_dict() for r in results], indent=2))
    else:
        for res in results:
            print(
                f"[RECON] {res.host} | Open ports: {res.open_ports} "
                f"({res.scanned_ports_count} scanned in {res.duration_seconds}s)"
            )


if __name__ == "__main__":
    main()
