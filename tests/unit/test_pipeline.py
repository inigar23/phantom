import http.server
import threading
import pytest

from phantom.core.pipeline import HostAssessment, assess_host
from phantom.core.scope import UnauthorizedTargetError


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass


def test_assess_host_chains_recon_and_fingerprint():
    srv = http.server.HTTPServer(("127.0.0.1", 0), _QuietHandler)
    port = srv.server_port
    thread = threading.Thread(target=srv.handle_request, daemon=True)
    thread.start()

    try:
        # Note: handle_request handles 1 request; recon connects first (closes),
        # so let's handle 2 requests (1 for recon connect_ex, 1 for fingerprint HEAD).
        srv2_thread = threading.Thread(target=srv.handle_request, daemon=True)
        srv2_thread.start()

        assessment = assess_host("127.0.0.1", [port, 59996], timeout=1.0)
        assert isinstance(assessment, HostAssessment)
        assert assessment.recon.open_ports == [port]
        assert len(assessment.services) == 1
        assert assessment.services[0].port == port
        assert assessment.services[0].service == "SimpleHTTP"
        assert assessment.services[0].confidence == "high"
    finally:
        srv.server_close()


def test_assess_host_blocks_public_ip():
    with pytest.raises(UnauthorizedTargetError):
        assess_host("8.8.8.8", [80])
