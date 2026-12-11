import http.server
import threading

from fastapi.testclient import TestClient

from phantom.api.app import app

client = TestClient(app)


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass


def test_health_endpoint_returns_ok():
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok", "service": "PHANTOM"}


def test_scan_endpoint_blocks_public_ip_with_403():
    resp = client.post("/api/scan", json={"target": "8.8.8.8", "ports": [80]})
    assert resp.status_code == 403
    assert "outside authorized" in resp.json()["detail"]


def test_scan_endpoint_rejects_invalid_port_with_422():
    resp = client.post("/api/scan", json={"target": "127.0.0.1", "ports": [99999]})
    assert resp.status_code == 422


def test_scan_endpoint_assesses_local_http_server():
    srv = http.server.HTTPServer(("127.0.0.1", 0), _QuietHandler)
    port = srv.server_port
    t1 = threading.Thread(target=srv.handle_request, daemon=True)
    t2 = threading.Thread(target=srv.handle_request, daemon=True)
    t1.start()
    t2.start()

    try:
        resp = client.post(
            "/api/scan",
            json={
                "target": "127.0.0.1",
                "ports": [port],
                "timeout": 1.0,
                "enable_vulnintel": False,
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["target"] == "127.0.0.1"
        assert len(body["hosts"]) == 1
        host_data = body["hosts"][0]
        assert host_data["assessment"]["recon"]["open_ports"] == [port]
        assert host_data["assessment"]["services"][0]["service"] == "SimpleHTTP"
        assert host_data["attack_map"]["stats"]["node_count"] == 3
    finally:
        srv.server_close()
