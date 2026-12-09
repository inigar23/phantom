"""Local SQLite cache for NIST NVD vulnerability lookups."""

from dataclasses import asdict
import json
from pathlib import Path
import sqlite3
import time

from phantom.modules.vulnintel.nvd_client import VulnerabilityMatch


class NVDCache:
    """SQLite-backed cache with TTL expiration to avoid NVD API rate limits."""

    def __init__(self, db_path: str | Path = "phantom_cache.db", ttl_seconds: int = 86400):
        self.db_path = str(db_path)
        self.ttl_seconds = ttl_seconds
        self._init_db()

    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cve_cache (
                    keyword TEXT PRIMARY KEY,
                    payload TEXT NOT NULL,
                    cached_at REAL NOT NULL
                )
                """
            )

    def get(self, keyword: str) -> list[VulnerabilityMatch] | None:
        """Return cached VulnerabilityMatch list if present and fresh, else None."""
        key = keyword.strip().lower()
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT payload, cached_at FROM cve_cache WHERE keyword = ?",
                (key,),
            ).fetchone()

        if not row:
            return None

        payload_json, cached_at = row
        if (time.time() - float(cached_at)) > self.ttl_seconds:
            return None

        items = json.loads(payload_json)
        return [VulnerabilityMatch(**item) for item in items]

    def set(self, keyword: str, matches: list[VulnerabilityMatch]) -> None:
        """Store VulnerabilityMatch list in SQLite cache."""
        key = keyword.strip().lower()
        payload_json = json.dumps([asdict(m) for m in matches])
        now = time.time()
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO cve_cache (keyword, payload, cached_at)
                VALUES (?, ?, ?)
                ON CONFLICT(keyword) DO UPDATE SET
                    payload = excluded.payload,
                    cached_at = excluded.cached_at
                """,
                (key, payload_json, now),
            )
