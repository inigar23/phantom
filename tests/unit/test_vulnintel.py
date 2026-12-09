import io
import json
import urllib.error
import urllib.request

from phantom.modules.vulnintel.cache import NVDCache
from phantom.modules.vulnintel.nvd_client import (
    VulnerabilityMatch,
    lookup_service_cves,
    parse_nvd_response,
    search_cves,
)


SAMPLE_NVD_PAYLOAD = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2021-41773",
                "descriptions": [
                    {"lang": "en", "value": "Path traversal in Apache HTTP Server 2.4.49."}
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "cvssData": {
                                "baseScore": 9.8,
                                "baseSeverity": "CRITICAL",
                            }
                        }
                    ]
                },
            }
        }
    ]
}


def test_parse_nvd_response_extracts_cvss_v31():
    matches = parse_nvd_response(SAMPLE_NVD_PAYLOAD)
    assert len(matches) == 1
    assert isinstance(matches[0], VulnerabilityMatch)
    assert matches[0].cve_id == "CVE-2021-41773"
    assert matches[0].cvss_score == 9.8
    assert matches[0].severity == "CRITICAL"
    assert matches[0].status == "potential"


def test_search_cves_uses_mocked_http_response(monkeypatch):
    class _FakeResp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.close()

    def _fake_urlopen(req, timeout=10.0):
        assert "Apache+2.4.49" in req.full_url
        return _FakeResp(json.dumps(SAMPLE_NVD_PAYLOAD).encode("utf-8"))

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)
    results = search_cves("Apache 2.4.49", max_results=3)
    assert len(results) == 1
    assert results[0].cve_id == "CVE-2021-41773"


def test_search_cves_handles_network_error_gracefully(monkeypatch):
    def _failing_urlopen(req, timeout=10.0):
        raise urllib.error.URLError("network down")

    monkeypatch.setattr(urllib.request, "urlopen", _failing_urlopen)
    assert search_cves("Apache 2.4.49") == []


def test_search_cves_empty_keyword_returns_empty():
    assert search_cves("   ") == []


def test_nvd_cache_hit_avoids_second_network_call(tmp_path, monkeypatch):
    calls = {"count": 0}

    class _FakeResp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.close()

    def _counting_urlopen(req, timeout=10.0):
        calls["count"] += 1
        return _FakeResp(json.dumps(SAMPLE_NVD_PAYLOAD).encode("utf-8"))

    monkeypatch.setattr(urllib.request, "urlopen", _counting_urlopen)
    cache = NVDCache(db_path=tmp_path / "test_cache.db")

    first = search_cves("Apache 2.4.49", cache=cache)
    second = search_cves("Apache 2.4.49", cache=cache)

    assert len(first) == 1
    assert len(second) == 1
    assert second[0].cve_id == "CVE-2021-41773"
    assert calls["count"] == 1


def test_lookup_service_cves_skips_when_version_missing():
    assert lookup_service_cves("msrpc", "") == []
