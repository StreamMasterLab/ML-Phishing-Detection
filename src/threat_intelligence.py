import sqlite3
import hashlib

from contextlib import closing

from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit


PROJECT_ROOT = Path(__file__).resolve().parent.parent

DATABASE_PATH = (
    PROJECT_ROOT
    / "data"
    / "external"
    / "threat_database"
    / "threats.db"
)


class ThreatIntelligence:

    def __init__(self, db_path=DATABASE_PATH):

        self.db_path = Path(db_path)

        self.db_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        self.initialize_database()


    def initialize_database(self):

        with closing(sqlite3.connect(self.db_path)) as conn, conn:

            conn.execute("""
                CREATE TABLE IF NOT EXISTS threats (
                    url_hash TEXT NOT NULL,
                    url TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    source TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    PRIMARY KEY (url_hash, source)
                )
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_domain
                ON threats(domain)
            """)


    @staticmethod
    def normalize_url(url):

        if not isinstance(url, str):
            raise ValueError("URL must be a string")

        url = url.strip()

        if not url:
            raise ValueError("Empty URL")

        if any(c.isspace() for c in url):
            raise ValueError("Invalid whitespace")

        if "\\" in url:
            raise ValueError("Invalid backslash")

        parsed = urlsplit(url)

        if parsed.scheme.lower() not in ("http", "https"):
            raise ValueError("Unsupported URL scheme")

        if not parsed.hostname:
            raise ValueError("Invalid hostname")

        _ = parsed.port

        return urlunsplit((
            parsed.scheme.lower(),
            parsed.netloc,
            parsed.path or "/",
            parsed.query,
            ""
        ))


    @staticmethod
    def generate_hash(url):

        return hashlib.sha256(
            url.encode("utf-8")
        ).hexdigest()


    def add_threat(self, url, source):

        normalized_url = self.normalize_url(url)

        url_hash = self.generate_hash(
            normalized_url
        )

        domain = urlsplit(
            normalized_url
        ).hostname.lower()

        current_time = datetime.now(
            timezone.utc
        ).isoformat()

        with closing(sqlite3.connect(self.db_path)) as conn, conn:

            conn.execute("""
                INSERT INTO threats (
                    url_hash,
                    url,
                    domain,
                    source,
                    first_seen,
                    last_seen
                )
                VALUES (?, ?, ?, ?, ?, ?)

                ON CONFLICT(url_hash, source)
                DO UPDATE SET
                    last_seen = excluded.last_seen
            """, (
                url_hash,
                normalized_url,
                domain,
                source,
                current_time,
                current_time
            ))


    def check_url(self, url):

        normalized_url = self.normalize_url(url)

        url_hash = self.generate_hash(
            normalized_url
        )

        with closing(sqlite3.connect(self.db_path)) as conn, conn:

            conn.row_factory = sqlite3.Row

            records = conn.execute("""
                SELECT *
                FROM threats
                WHERE url_hash = ?
            """, (url_hash,)).fetchall()

        matches = [
            dict(record)
            for record in records
        ]

        return {
            "url": normalized_url,
            "known_threat": bool(matches),
            "match_type": (
                "exact_url"
                if matches
                else "no_match"
            ),
            "sources": [
                record["source"]
                for record in matches
            ],
            "matches": matches
        }


    def get_statistics(self):

        with closing(sqlite3.connect(self.db_path)) as conn, conn:

            total = conn.execute("""
                SELECT COUNT(DISTINCT url_hash)
                FROM threats
            """).fetchone()[0]

            sources = conn.execute("""
                SELECT source, COUNT(*)
                FROM threats
                GROUP BY source
            """).fetchall()

        return {
            "total_threat_urls": total,
            "sources": dict(sources)
        }
    



    def replace_source(self, urls, source):

        current_time = datetime.now(
            timezone.utc
        ).isoformat()

        records = {}

        invalid_count = 0

        for url in urls:

            try:

                normalized = self.normalize_url(url)

                url_hash = self.generate_hash(
                    normalized
                )

                domain = urlsplit(
                    normalized
                ).hostname.lower()

                records[url_hash] = (
                    url_hash,
                    normalized,
                    domain,
                    source,
                    current_time,
                    current_time
                )

            except (ValueError, TypeError):

                invalid_count += 1

        if not records:

            raise ValueError(
                "Feed has no valid URLs. "
                "Existing database preserved."
            )

        with closing(sqlite3.connect(
            self.db_path,
            timeout=30
        )) as conn, conn:

            conn.execute("""
                CREATE TABLE IF NOT EXISTS feed_status (
                    source TEXT PRIMARY KEY,
                    updated_at TEXT NOT NULL,
                    record_count INTEGER NOT NULL
                )
            """)

            conn.execute("""
                DELETE FROM threats
                WHERE source = ?
            """, (source,))

            conn.executemany("""
                INSERT INTO threats (
                    url_hash,
                    url,
                    domain,
                    source,
                    first_seen,
                    last_seen
                )
                VALUES (?, ?, ?, ?, ?, ?)
            """, records.values())

            conn.execute("""
                INSERT INTO feed_status (
                    source,
                    updated_at,
                    record_count
                )
                VALUES (?, ?, ?)

                ON CONFLICT(source)
                DO UPDATE SET
                    updated_at = excluded.updated_at,
                    record_count = excluded.record_count
            """, (
                source,
                current_time,
                len(records)
            ))

        return {

            "source": source,

            "stored_urls": len(records),

            "invalid_urls": invalid_count,

            "updated_at": current_time
        }

    def get_feed_status(self):

        with closing(sqlite3.connect(self.db_path)) as conn, conn:

            conn.row_factory = sqlite3.Row

            conn.execute("""
                CREATE TABLE IF NOT EXISTS feed_status (
                    source TEXT PRIMARY KEY,
                    updated_at TEXT NOT NULL,
                    record_count INTEGER NOT NULL
                )
            """)

            rows = conn.execute("""
                SELECT * FROM feed_status
            """).fetchall()

        return [dict(row) for row in rows]

    @staticmethod
    def _timestamp_is_fresh(updated_at, now, max_age_hours=24):
        try:
            updated = datetime.fromisoformat(updated_at)
            age = (now - updated).total_seconds()
            return 0 <= age < max_age_hours * 3600
        except (ValueError, TypeError, OverflowError):
            return False

    def is_feed_fresh(self, source, max_age_hours=24):
        statuses = self.get_feed_status()
        now = datetime.now(timezone.utc)

        for status in statuses:
            if status["source"] == source:
                return self._timestamp_is_fresh(
                    status["updated_at"],
                    now,
                    max_age_hours
                )

        return False

    def check_fresh_url(self, url):
        normalized = self.normalize_url(url)
        url_hash = self.generate_hash(normalized)

        with closing(sqlite3.connect(self.db_path, timeout=30)) as conn, conn:
            conn.row_factory = sqlite3.Row

            conn.execute("""
                CREATE TABLE IF NOT EXISTS feed_status (
                    source TEXT PRIMARY KEY,
                    updated_at TEXT NOT NULL,
                    record_count INTEGER NOT NULL
                )
            """)

            conn.execute("BEGIN")

            rows = conn.execute("""
                SELECT t.*, f.updated_at AS feed_updated_at
                FROM threats AS t
                LEFT JOIN feed_status AS f
                    ON t.source = f.source
                WHERE t.url_hash = ?
                ORDER BY t.source
            """, (url_hash,)).fetchall()

            now = datetime.now(timezone.utc)

        matches = []
        fresh_sources = []

        for row in rows:
            record = dict(row)
            updated_at = record.pop("feed_updated_at")
            source = record["source"]

            matches.append(record)

            if source in ("OpenPhish", "PhishTank"):
                if self._timestamp_is_fresh(updated_at, now):
                    fresh_sources.append(source)

        return {
            "url": normalized,
            "known_threat": bool(matches),
            "match_type": "exact_url" if matches else "no_match",
            "sources": [record["source"] for record in matches],
            "matches": matches,
            "fresh_sources": fresh_sources,
            "fresh_threat_match": bool(fresh_sources)
        }

    def get_fresh_threat_urls(self, limit=1000):
        snapshot = self.get_threat_rule_snapshot(limit=limit)
        return snapshot["urls"]

    def get_threat_rule_snapshot(self, limit=1000):

        now = datetime.now(timezone.utc)

        valid_sources = []

        expiry_times = []

        with closing(sqlite3.connect(self.db_path)) as conn, conn:

            conn.execute("""
                CREATE TABLE IF NOT EXISTS feed_status (
                    source TEXT PRIMARY KEY,
                    updated_at TEXT NOT NULL,
                    record_count INTEGER NOT NULL
                )
            """)

            conn.execute("BEGIN")

            rows = conn.execute("""
                SELECT source, updated_at
                FROM feed_status
            """).fetchall()

            for source, updated_at in rows:

                if source not in ["OpenPhish", "PhishTank"]:
                    continue

                try:

                    updated = datetime.fromisoformat(
                        updated_at
                    )

                    age = (
                        now - updated
                    ).total_seconds()

                    if 0 <= age < 86400:

                        valid_sources.append(source)

                        expiry_times.append(
                            updated.timestamp() + 86400
                        )

                except (ValueError, TypeError):

                    continue

            if not valid_sources:

                return {
                    "urls": [],
                    "expires_at": None,
                    "fresh_sources": []
                }

            placeholders = ",".join(
                "?" for _ in valid_sources
            )

            query = f"""
                SELECT DISTINCT url
                FROM threats
                WHERE source IN ({placeholders})
                ORDER BY url
                LIMIT ?
            """

            records = conn.execute(
                query,
                (*valid_sources, limit)
            ).fetchall()

        return {
            "urls": [row[0] for row in records],
            "expires_at": min(expiry_times),
            "fresh_sources": valid_sources
        }   