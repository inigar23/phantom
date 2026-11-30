"""Banner grabbing and regex-based service identification."""

from dataclasses import asdict, dataclass
import re
import socket

from phantom.core.scope import UnauthorizedTargetError, is_authorized_target

WELL_KNOWN_PORTS: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    25: "smtp",
    53: "dns",
    80: "http",
    135: "msrpc",
    139: "netbios-ssn",
    443: "https",
    445: "smb",
    3306: "mysql",
    5432: "postgresql",
    8080: "http-proxy",
    8443: "https-alt",
}


@dataclass
class ServiceFingerprint:
    """Structured service intelligence result for a single open port."""

    host: str
    port: int
    service: str
    version: str
    raw_banner: str

    def to_dict(self) -> dict:
        return asdict(self)


def grab_banner(
    host: str,
    port: int,
    timeout: float = 1.5,
    allow_public: bool = False,
) -> str:
    """Connect to an authorized host:port and return any decoded service banner."""
    if not is_authorized_target(host, allow_public=allow_public):
        raise UnauthorizedTargetError(
            f"Target '{host}' is outside authorized local/private scope."
        )

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            try:
                data = sock.recv(1024)
            except socket.timeout:
                data = b""

            if not data:
                probe = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
                sock.sendall(probe)
                data = sock.recv(1024)

            return data.decode(errors="replace").strip()
    except (socket.gaierror, OSError):
        return ""


def identify_service(banner: str, port: int) -> tuple[str, str]:
    """Extract (service, version) from a banner string, falling back to port hints."""
    ssh_match = re.search(r"SSH-[\d.]+-OpenSSH_([\w.]+)", banner)
    if ssh_match:
        return ("OpenSSH", ssh_match.group(1))

    server_match = re.search(r"Server:\s*([^\r\n]+)", banner, re.IGNORECASE)
    if server_match:
        server_header = server_match.group(1).strip()
        first_token = server_header.split()[0]
        if "/" in first_token:
            name, version = first_token.split("/", 1)
            return (name, version)
        return (first_token, "")

    return (WELL_KNOWN_PORTS.get(port, "unknown"), "")


def fingerprint_port(
    host: str,
    port: int,
    timeout: float = 1.5,
    allow_public: bool = False,
) -> ServiceFingerprint:
    """Grab banner and identify service/version for an authorized host:port."""
    raw_banner = grab_banner(host, port, timeout=timeout, allow_public=allow_public)
    service, version = identify_service(raw_banner, port)
    return ServiceFingerprint(
        host=host,
        port=port,
        service=service,
        version=version,
        raw_banner=raw_banner,
    )
