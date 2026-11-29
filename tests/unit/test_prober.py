import socket
import pytest
from phantom.core.scope import UnauthorizedTargetError
from phantom.modules.recon.prober import HostScanResult, is_port_open, scan_host, scan_ports


def test_open_port_detected():
    """Verify is_port_open returns True for an active listening port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        open_port = server.getsockname()[1]

        assert is_port_open("127.0.0.1", open_port) is True


def test_invalid_host_returns_false():
    """Verify invalid hostnames fail safely without crashing."""
    assert is_port_open("not-a-real-host.invalid", 80) is False


def test_scan_ports_finds_only_open_ports():
    """Verify scan_ports returns only the open port from a mixed list."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        open_port = server.getsockname()[1]

        results = scan_ports("127.0.0.1", [open_port, 59998])
        assert results == [open_port]


def test_scan_ports_blocks_public_ip():
    """Verify scan_ports refuses to scan public IPs by default."""
    with pytest.raises(UnauthorizedTargetError):
        scan_ports("8.8.8.8", [80])


def test_scan_host_returns_structured_result():
    """Verify scan_host returns a HostScanResult with valid metadata and JSON dict."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        open_port = server.getsockname()[1]

        res = scan_host("127.0.0.1", [open_port, 59997], timeout=0.3)
        assert isinstance(res, HostScanResult)
        assert res.host == "127.0.0.1"
        assert res.open_ports == [open_port]
        assert res.scanned_ports_count == 2
        assert res.to_dict()["host"] == "127.0.0.1"