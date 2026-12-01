"""Testes unitários do pipeline TH-Report (sem necessidade de rede)."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from th_report.c2_rules import analyze_c2_relevance
from th_report.collector import filter_cloudblog_sitemaps, parse_microsoft_wp_posts
from th_report.database import ReportDatabase, ReportRecord
from th_report.downloader import (
    detect_actors_and_malwares,
    extract_from_inline_html,
    extract_text_from_html,
    ingest_local_file,
)
from th_report.ioc_extractor import defang, extract_iocs
from th_report.notifier import format_whatsapp_alert


SAMPLE_REPORT_TEXT = """
--- PAGE 1 ---
APT29 and UNC5174 deployed a custom implant communicating with a Cobalt Strike
teamserver behind an Nginx reverse proxy redirector. The command and control (C2)
channel uses HTTPS (T1071.001) with encrypted channel (T1573) and fallback channels
(T1008). Beaconing occurs with randomized jitter over a staging server.

--- PAGE 2 ---
Observed C2 infrastructure included hxxps://cdn-update[.]evil-infra[.]xyz/api/v2/sync
and IP 185.220.101.42 as well as internal 10.0.0.5 (ignore private IP).
Payload SHA-256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
Reference: https://cloud.google.com/blog/topics/threat-intelligence/sample
"""


class TestTHReportPipeline(unittest.TestCase):
    def test_c2_relevance_scoring_and_mentions(self) -> None:
        res = analyze_c2_relevance(SAMPLE_REPORT_TEXT)
        self.assertGreater(res.score, 15.0)
        self.assertIn("Cobalt Strike", res.matched_frameworks)
        self.assertIn("T1071", res.matched_techniques)
        self.assertIn("T1573", res.matched_techniques)
        self.assertIn("redirector", res.matched_terms)
        self.assertTrue(any(m.page == 1 for m in res.mentions))

    def test_non_c2_article_low_score(self) -> None:
        generic = "This quarterly cloud billing update explains HTTPS pricing and IAM roles."
        res = analyze_c2_relevance(generic)
        self.assertFalse(res.is_c2_relevant)
        self.assertLess(res.score, 3.0)

    def test_ioc_extraction_and_defanging(self) -> None:
        iocs = extract_iocs(SAMPLE_REPORT_TEXT)
        by_type = {}
        for item in iocs:
            by_type.setdefault(item.ioc_type, set()).add(item.value_defanged)

        self.assertIn("185[.]220[.]101[.]42", by_type.get("ipv4", set()))
        # IP privado não deve entrar
        self.assertNotIn("10[.]0[.]0[.]5", by_type.get("ipv4", set()))
        self.assertIn(
            "hxxps://cdn-update[.]evil-infra[.]xyz/api/v2/sync",
            by_type.get("url", set()),
        )
        # Domínio institucional do Google Cloud deve ser filtrado
        self.assertNotIn("cloud[.]google[.]com", by_type.get("domain", set()))
        self.assertIn(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            by_type.get("sha256", set()),
        )
        self.assertEqual(defang("http://1.2.3.4/test", "url"), "hxxp://1[.]2[.]3[.]4/test")

    def test_sqlite_deduplication_and_whatsapp_formatting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sample_file = tmp_path / "apt29_report.txt"
            sample_file.write_text(SAMPLE_REPORT_TEXT, encoding="utf-8")

            dl = ingest_local_file(sample_file, tmp_path / "extracted", published_at="2026-06-15")
            analysis = analyze_c2_relevance(dl.clean_text)
            iocs = extract_iocs(dl.clean_text)

            db = ReportDatabase(tmp_path / "th_report.db")
            rec = ReportRecord(
                report_id=dl.report_id,
                title="APT29 Modern C2 Infrastructure",
                published_at="2026-06-15",
                url="https://cloud.google.com/blog/topics/threat-intelligence/apt29-c2",
                source="test",
                actors=dl.detected_actors,
                malwares=dl.detected_malwares,
                content_type="txt",
                sha256=dl.sha256,
                raw_path=str(sample_file),
                extracted_path=str(dl.extracted_path),
                analysis=analysis,
                iocs=iocs,
            )

            self.assertTrue(db.upsert_report(rec))
            # Segunda inserção com mesma URL ou mesmo SHA-256 deve ser deduplicada
            rec_dup = ReportRecord(**{**rec.__dict__, "report_id": "other-id", "url": "https://other.local/dup"})
            self.assertFalse(db.upsert_report(rec_dup))

            pending = db.get_pending_alerts(min_score=5.0)
            self.assertEqual(len(pending), 1)

            msg = format_whatsapp_alert(pending[0])
            self.assertIn("APT29", msg)
            self.assertIn("Cobalt Strike", msg)
            self.assertIn("Score C2", msg)
            self.assertIn("Trechos relevantes", msg)

            db.mark_notified(rec.report_id)
            self.assertEqual(len(db.get_pending_alerts(min_score=5.0)), 0)

    def test_html_extraction_and_actor_detection(self) -> None:
        html = """
        <html><head><title>Sliver C2 Campaign</title>
        <meta property="article:published_time" content="2025-10-12"/></head>
        <body><article><p>UNC1234 used Sliver C2 over mTLS.</p></article></body></html>
        """
        text, title, pub = extract_text_from_html(html)
        actors, malwares = detect_actors_and_malwares(text)
        self.assertEqual(title, "Sliver C2 Campaign")
        self.assertEqual(pub, "2025-10-12")
        self.assertIn("UNC1234", actors)
        self.assertIn("Sliver", malwares)

    def test_cloudblog_sitemap_filter(self) -> None:
        urls = [
            "https://cloud.google.com/transform/sitemap/cloudblog/en/2024-12-16/2024-12-31",
            "https://cloud.google.com/transform/sitemap/cloudblog/en/2025-01-01/2025-01-15",
            "https://cloud.google.com/transform/sitemap/cloudblog/pt/2025-01-01/2025-01-15",
            "https://cloud.google.com/transform/sitemap/cloudblog/en/2026-11-16/2026-11-30",
        ]
        selected = filter_cloudblog_sitemaps(urls, since_date="2025-01-01", language="en")
        self.assertEqual(len(selected), 2)
        self.assertEqual(selected[0][1], "2026-11-16")
        self.assertEqual(selected[1][1], "2025-01-01")

    def test_microsoft_wp_api_parsing_and_inline_extraction(self) -> None:
        sample_wp = [
            {
                "id": 151158,
                "date_gmt": "2026-11-25T18:09:06",
                "link": "https://www.microsoft.com/en-us/security/blog/2026/11/25/silk-typhoon-c2/",
                "title": {"rendered": "Silk Typhoon &amp; Storm-0558 C2 Analysis"},
                "content": {
                    "rendered": (
                        "<p>Silk Typhoon and Peach Sandstorm deployed a Cobalt Strike beacon "
                        "communicating via HTTPS (T1071.001) behind a reverse proxy. "
                        "See https://learn.microsoft.com/security and hxxps://c2[.]evil-ms[.]xyz/sync</p>"
                    )
                },
            }
        ]
        cands = parse_microsoft_wp_posts(sample_wp)
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0].title, "Silk Typhoon & Storm-0558 C2 Analysis")
        self.assertEqual(cands[0].published_at, "2026-11-25")

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            dl = extract_from_inline_html(
                cands[0].url,
                cands[0].html_content or "",
                t / "raw",
                t / "extracted",
                title=cands[0].title,
                published_at=cands[0].published_at,
            )
            self.assertIn("Silk Typhoon", dl.detected_actors)
            self.assertIn("Peach Sandstorm", dl.detected_actors)
            iocs = extract_iocs(dl.clean_text)
            vals = {i.value_defanged for i in iocs}
            self.assertIn("hxxps://c2[.]evil-ms[.]xyz/sync", vals)
            self.assertNotIn("learn[.]microsoft[.]com", vals)


if __name__ == "__main__":
    unittest.main()
