from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover - fallback sem python-dotenv
    def load_dotenv(*_args, **_kwargs) -> bool:
        return False


DEFAULT_RSS_URL = "https://feeds.feedburner.com/threatintelligence/pvexyqv7v0v"
DEFAULT_BLOG_INDEX_URL = "https://cloud.google.com/blog/topics/threat-intelligence"
DEFAULT_SITEMAP_URL = "https://cloud.google.com/transform/sitemapsummary/cloudblog"
DEFAULT_MS_RSS_URL = "https://www.microsoft.com/en-us/security/blog/topic/threat-intelligence/feed/"
DEFAULT_MS_WP_API_URL = "https://www.microsoft.com/en-us/security/blog/wp-json/wp/v2/posts"
DEFAULT_MS_WP_TOPIC_ID = 3687
DEFAULT_QX_RSS_URL = "https://blog.quimerax.com/archive/rss/"
DEFAULT_QX_SITEMAP_URL = "https://blog.quimerax.com/sitemap-posts.xml"


@dataclass(frozen=True)
class Settings:
    rss_url: str
    blog_index_url: str
    sitemap_url: str
    ms_rss_url: str
    ms_wp_api_url: str
    ms_wp_topic_id: int
    qx_rss_url: str
    qx_sitemap_url: str
    whatsapp_phone: str
    whatsapp_api_key: str
    data_dir: Path
    db_path: Path
    raw_dir: Path
    extracted_dir: Path
    min_c2_score: float
    min_alert_score: float
    request_timeout: int
    user_agent: str

    @classmethod
    def from_env(cls, base_dir: Path | None = None) -> "Settings":
        root = base_dir or Path.cwd()
        load_dotenv(root / ".env")

        data_dir = Path(os.getenv("TH_DATA_DIR", str(root / "data")))
        if not data_dir.is_absolute():
            data_dir = (root / data_dir).resolve()

        db_path = Path(os.getenv("TH_DB_PATH", str(data_dir / "th_report.db")))
        if not db_path.is_absolute():
            db_path = (root / db_path).resolve()

        return cls(
            rss_url=os.getenv("TH_RSS_URL", DEFAULT_RSS_URL),
            blog_index_url=os.getenv("TH_BLOG_INDEX_URL", DEFAULT_BLOG_INDEX_URL),
            sitemap_url=os.getenv("TH_SITEMAP_URL", DEFAULT_SITEMAP_URL),
            ms_rss_url=os.getenv("TH_MS_RSS_URL", DEFAULT_MS_RSS_URL),
            ms_wp_api_url=os.getenv("TH_MS_WP_API_URL", DEFAULT_MS_WP_API_URL),
            ms_wp_topic_id=int(os.getenv("TH_MS_WP_TOPIC_ID", str(DEFAULT_MS_WP_TOPIC_ID))),
            qx_rss_url=os.getenv("TH_QX_RSS_URL", DEFAULT_QX_RSS_URL),
            qx_sitemap_url=os.getenv("TH_QX_SITEMAP_URL", DEFAULT_QX_SITEMAP_URL),
            whatsapp_phone=os.getenv("WHATSAPP_PHONE", "").strip(),
            whatsapp_api_key=os.getenv("WHATSAPP_API_KEY", "").strip(),
            data_dir=data_dir,
            db_path=db_path,
            raw_dir=data_dir / "raw",
            extracted_dir=data_dir / "extracted",
            min_c2_score=float(os.getenv("TH_MIN_C2_SCORE", "3.0")),
            min_alert_score=float(os.getenv("TH_MIN_ALERT_SCORE", "5.0")),
            request_timeout=int(os.getenv("TH_REQUEST_TIMEOUT", "30")),
            user_agent=os.getenv(
                "TH_USER_AGENT",
                "TH-Report/2.0 (+https://github.com/s3r4ph-0r4cul0/TH-Report)",
            ),
        )

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.raw_dir.mkdir(parents=True, exist_ok=True)
        self.extracted_dir.mkdir(parents=True, exist_ok=True)
