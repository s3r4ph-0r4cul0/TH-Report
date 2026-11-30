"""Camada de persistência SQLite do TH-Report.

Tabelas:
- reports: metadados, hash SHA-256 (deduplicação), caminhos local/extraído, score C2 e status de alerta.
- c2_mentions: trechos com menções relevantes de C2, categoria, termo, página e score.
- iocs: indicadores defanged separados do texto do relatório.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .c2_rules import C2AnalysisResult
from .ioc_extractor import ExtractedIOC


SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS reports (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    published_at TEXT,
    collected_at TEXT NOT NULL,
    url TEXT NOT NULL UNIQUE,
    source TEXT NOT NULL DEFAULT 'google-ti',
    actors_json TEXT NOT NULL DEFAULT '[]',
    malwares_json TEXT NOT NULL DEFAULT '[]',
    content_type TEXT NOT NULL DEFAULT 'html',
    sha256 TEXT,
    raw_path TEXT,
    extracted_path TEXT,
    c2_score REAL NOT NULL DEFAULT 0.0,
    c2_density REAL NOT NULL DEFAULT 0.0,
    c2_hits INTEGER NOT NULL DEFAULT 0,
    matched_frameworks_json TEXT NOT NULL DEFAULT '[]',
    matched_techniques_json TEXT NOT NULL DEFAULT '[]',
    matched_protocols_json TEXT NOT NULL DEFAULT '[]',
    notified INTEGER NOT NULL DEFAULT 0,
    notified_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_reports_sha256 ON reports(sha256);
CREATE INDEX IF NOT EXISTS idx_reports_c2_score ON reports(c2_score DESC);
CREATE INDEX IF NOT EXISTS idx_reports_published ON reports(published_at DESC);

CREATE TABLE IF NOT EXISTS c2_mentions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id TEXT NOT NULL,
    category TEXT NOT NULL,
    matched_term TEXT NOT NULL,
    snippet TEXT NOT NULL,
    page INTEGER,
    score REAL NOT NULL,
    FOREIGN KEY (report_id) REFERENCES reports(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_c2_mentions_report ON c2_mentions(report_id);

CREATE TABLE IF NOT EXISTS iocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id TEXT NOT NULL,
    ioc_type TEXT NOT NULL,
    value_defanged TEXT NOT NULL,
    context TEXT NOT NULL DEFAULT '',
    UNIQUE(report_id, ioc_type, value_defanged),
    FOREIGN KEY (report_id) REFERENCES reports(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_iocs_report ON iocs(report_id);
CREATE INDEX IF NOT EXISTS idx_iocs_value ON iocs(value_defanged);
"""


@dataclass
class ReportRecord:
    report_id: str
    title: str
    published_at: str | None
    url: str
    source: str
    actors: list[str]
    malwares: list[str]
    content_type: str
    sha256: str
    raw_path: str | None
    extracted_path: str | None
    analysis: C2AnalysisResult
    iocs: list[ExtractedIOC]


class ReportDatabase:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA_SQL)

    def has_url(self, url: str) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT 1 FROM reports WHERE url = ?", (url,)).fetchone()
            return row is not None

    def has_sha256(self, sha256: str) -> bool:
        with self._connect() as conn:
            row = conn.execute("SELECT 1 FROM reports WHERE sha256 = ?", (sha256,)).fetchone()
            return row is not None

    def count_reports(self) -> int:
        with self._connect() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0])

    def upsert_report(self, rec: ReportRecord) -> bool:
        """Insere relatório, menções C2 e IOCs. Retorna False se duplicado por URL ou SHA-256."""
        if self.has_url(rec.url) or (rec.sha256 and self.has_sha256(rec.sha256)):
            return False

        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO reports (
                    id, title, published_at, collected_at, url, source,
                    actors_json, malwares_json, content_type, sha256,
                    raw_path, extracted_path, c2_score, c2_density, c2_hits,
                    matched_frameworks_json, matched_techniques_json, matched_protocols_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec.report_id,
                    rec.title,
                    rec.published_at,
                    now,
                    rec.url,
                    rec.source,
                    json.dumps(rec.actors, ensure_ascii=False),
                    json.dumps(rec.malwares, ensure_ascii=False),
                    rec.content_type,
                    rec.sha256,
                    rec.raw_path,
                    rec.extracted_path,
                    rec.analysis.score,
                    rec.analysis.density_per_1k_words,
                    rec.analysis.total_hits,
                    json.dumps(rec.analysis.matched_frameworks, ensure_ascii=False),
                    json.dumps(rec.analysis.matched_techniques, ensure_ascii=False),
                    json.dumps(rec.analysis.matched_protocols, ensure_ascii=False),
                ),
            )

            conn.executemany(
                """
                INSERT INTO c2_mentions (report_id, category, matched_term, snippet, page, score)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                [
                    (rec.report_id, m.category, m.matched_term, m.snippet, m.page, m.score)
                    for m in rec.analysis.mentions
                ],
            )

            conn.executemany(
                """
                INSERT OR IGNORE INTO iocs (report_id, ioc_type, value_defanged, context)
                VALUES (?, ?, ?, ?)
                """,
                [
                    (rec.report_id, ioc.ioc_type, ioc.value_defanged, ioc.context)
                    for ioc in rec.iocs
                ],
            )
        return True

    def mark_notified(self, report_id: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            conn.execute(
                "UPDATE reports SET notified = 1, notified_at = ? WHERE id = ?",
                (now, report_id),
            )

    def get_pending_alerts(self, min_score: float) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM reports
                WHERE notified = 0 AND c2_score >= ?
                ORDER BY published_at ASC, collected_at ASC
                """,
                (min_score,),
            ).fetchall()
            results = []
            for row in rows:
                d = dict(row)
                mentions = conn.execute(
                    """
                    SELECT category, matched_term, snippet, page, score
                    FROM c2_mentions
                    WHERE report_id = ?
                    ORDER BY score DESC
                    LIMIT 3
                    """,
                    (d["id"],),
                ).fetchall()
                d["top_mentions"] = [dict(m) for m in mentions]
                results.append(d)
            return results

    def get_stats(self) -> dict:
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
            c2_rel = conn.execute("SELECT COUNT(*) FROM reports WHERE c2_score >= 3.0").fetchone()[0]
            mentions = conn.execute("SELECT COUNT(*) FROM c2_mentions").fetchone()[0]
            iocs = conn.execute("SELECT COUNT(*) FROM iocs").fetchone()[0]
            top = conn.execute(
                """
                SELECT id, title, published_at, c2_score, actors_json, matched_frameworks_json
                FROM reports
                ORDER BY c2_score DESC
                LIMIT 10
                """
            ).fetchall()
            return {
                "total_reports": total,
                "c2_relevant_reports": c2_rel,
                "total_c2_mentions": mentions,
                "total_iocs": iocs,
                "top_reports": [dict(r) for r in top],
            }
