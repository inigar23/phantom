import http.server
import threading
import pytest

from phantom.core.scope import UnauthorizedTargetError
from phantom.modules.fingerprint.banner import (
    ServiceFingerprint,
    fingerprint_port,
    grab_banner,
    identify_service,
)


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass


def test_identify_service_ssh_banner():
    service, version, confidence = identify_service("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3", 22)
    assert service == "OpenSSH"
    assert version == "8.9p1"
    assert confidence == "high"


def test_identify_service_http_server_header():
    banner = "HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n"
    service, version, confidence = identify_service(banner, 80)
    assert service == "Apache"
    assert version == "2.4.49"
    assert confidence == "high"


def test_identify_service_falls_back_to_well_known_port():
    service, version, confidence = identify_service("", 445)
    assert service == "smb"
    assert version == ""
    assert confidence == "low"


def test_grab_banner_blocks_public_ip():
    with pytest.raises(UnauthorizedTargetError):
        grab_banner("8.8.8.8", 80)


def test_fingerprint_port_live_local_http_server():
    srv = http.server.HTTPServer(("127.0.0.1", 0), _QuietHandler)
    port = srv.server_port
    thread = threading.Thread(target=srv.handle_request, daemon=True)
    thread.start()

    try:
        fp = fingerprint_port("127.0.0.1", port, timeout=1.5)
        assert isinstance(fp, ServiceFingerprint)
        assert fp.service == "SimpleHTTP"
        assert fp.version != ""
        assert "Server:" in fp.raw_banner
    finally:
        srv.server_close()
