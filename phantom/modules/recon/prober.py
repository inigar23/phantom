from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import socket
import time

from phantom.core.scope import UnauthorizedTargetError, is_authorized_target


@dataclass
class HostScanResult:
    """Structured result for a TCP port scan against a single host."""

    host: str
    open_ports: list[int]
    scanned_ports_count: int
    duration_seconds: float
    scanned_at: str

    def to_dict(self) -> dict:
        return asdict(self)


def is_port_open(host: str, port: int, timeout: float = 1.0) -> bool:
    """Check whether a single TCP port is open on the target host."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            return sock.connect_ex((host, port)) == 0
    except (socket.gaierror, OSError):
        return False


def scan_ports(
    host: str,
    ports: list[int],
    timeout: float = 1.0,
    allow_public: bool = False,
    max_workers: int = 20,
) -> list[int]:
    """Scan a list of TCP ports concurrently on an authorized host."""
    if not is_authorized_target(host, allow_public=allow_public):
        raise UnauthorizedTargetError(
            f"Target '{host}' is outside authorized local/private scope."
        )

    if not ports:
        return []

    worker_count = max(1, min(max_workers, len(ports)))
    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        results = executor.map(lambda p: (p, is_port_open(host, p, timeout)), ports)

    return sorted(port for port, is_open in results if is_open)


def scan_host(
    host: str,
    ports: list[int],
    timeout: float = 1.0,
    allow_public: bool = False,
    max_workers: int = 20,
) -> HostScanResult:
    """Scan a host and return a structured HostScanResult."""
    start = time.perf_counter()
    open_ports = scan_ports(
        host=host,
        ports=ports,
        timeout=timeout,
        allow_public=allow_public,
        max_workers=max_workers,
    )
    duration = round(time.perf_counter() - start, 3)
    timestamp = datetime.now(timezone.utc).isoformat()
    return HostScanResult(
        host=host,
        open_ports=open_ports,
        scanned_ports_count=len(ports),
        duration_seconds=duration,
        scanned_at=timestamp,
    )


if __name__ == "__main__":
    common_ports = [21, 22, 80, 135, 443, 445, 3306, 8080, 8090, 59999]
    found = scan_ports("127.0.0.1", common_ports)
    print(f"Open ports on 127.0.0.1: {found}")
    print("Invalid host test:", is_port_open("not-a-real-host.invalid", 80))
