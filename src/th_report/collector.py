"""Coleta de relatórios novos (RSS FeedBurner) e backfill histórico (2025 -> hoje)."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urljoin

try:
    import feedparser
except ImportError:  # pragma: no cover
    feedparser = None

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None

try:
    from bs4 import BeautifulSoup
except ImportError:  # pragma: no cover
    BeautifulSoup = None


@dataclass
class FeedCandidate:
    title: str
    url: str
    published_at: str | None = None
    source: str = "google-ti"
    tags: list[str] = field(default_factory=list)


def _normalize_date(raw_date: str | None) -> str | None:
    if not raw_date:
        return None
    raw_date = raw_date.strip()
    # ISO-8601
    m = re.match(r"(\d{4}-\d{2}-\d{2})", raw_date)
    if m:
        return m.group(1)
    # RFC-2822 (comum em RSS)
    try:
        dt = parsedate_to_datetime(raw_date)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%d")
    except Exception:
        return raw_date[:10]


def fetch_rss_candidates(rss_url: str, timeout: int = 30, user_agent: str = "TH-Report/2.0") -> list[FeedCandidate]:
    """Lê o feed RSS do Google Cloud Threat Intelligence (FeedBurner)."""
    if feedparser is not None:
        feed = feedparser.parse(rss_url, agent=user_agent)
        items: list[FeedCandidate] = []
        for entry in feed.entries:
            link = (entry.get("link") or "").strip()
            if not link:
                continue
            tags = [t.get("term", "") for t in entry.get("tags", []) if t.get("term")]
            pub = _normalize_date(entry.get("published") or entry.get("updated"))
            items.append(
                FeedCandidate(
                    title=(entry.get("title") or "Sem título").strip(),
                    url=link,
                    published_at=pub,
                    source="google-ti-rss",
                    tags=tags,
                )
            )
        return items

    if requests is None:
        raise RuntimeError("Instale `feedparser` e `requests` via `pip install -r requirements.txt`.")

    resp = requests.get(rss_url, timeout=timeout, headers={"User-Agent": user_agent})
    resp.raise_for_status()
    root = ET.fromstring(resp.content)
    items = []
    for item in root.findall(".//item"):
        title = (item.findtext("title") or "Sem título").strip()
        link = (item.findtext("link") or "").strip()
        pub = _normalize_date(item.findtext("pubDate"))
        tags = [c.text.strip() for c in item.findall("category") if c.text]
        if link:
            items.append(FeedCandidate(title=title, url=link, published_at=pub, source="google-ti-rss", tags=tags))
    return items


def discover_historical_urls(
    *,
    sitemap_url: str,
    blog_index_url: str,
    since_date: str = "2025-01-01",
    max_items: int = 200,
    timeout: int = 30,
    user_agent: str = "TH-Report/2.0",
) -> list[FeedCandidate]:
    """Descobre URLs históricas de Threat Intelligence a partir de 2025.

    Estratégia em 2 etapas:
    1. Consulta o sitemap XML do Google Cloud filtrando caminhos `/blog/topics/threat-intelligence/`
       e `lastmod >= since_date`.
    2. Complementa raspando links da página índice do tópico Threat Intelligence.
    """
    if requests is None:
        raise RuntimeError("Instale `requests` via `pip install -r requirements.txt`.")

    discovered: dict[str, FeedCandidate] = {}
    headers = {"User-Agent": user_agent}

    def _parse_sitemap(url: str, depth: int = 0) -> None:
        if depth > 2 or len(discovered) >= max_items:
            return
        try:
            resp = requests.get(url, timeout=timeout, headers=headers)
            resp.raise_for_status()
            root = ET.fromstring(resp.content)
        except Exception:
            return

        ns_strip = lambda tag: tag.split("}", 1)[-1]
        root_name = ns_strip(root.tag)

        if root_name == "sitemapindex":
            for sm in root:
                loc = next((c.text.strip() for c in sm if ns_strip(c.tag) == "loc" and c.text), "")
                if loc and ("blog" in loc.lower() or depth == 0):
                    _parse_sitemap(loc, depth=depth + 1)
        elif root_name == "urlset":
            for url_el in root:
                if len(discovered) >= max_items:
                    break
                loc = next((c.text.strip() for c in url_el if ns_strip(c.tag) == "loc" and c.text), "")
                lastmod = next((c.text.strip() for c in url_el if ns_strip(c.tag) == "lastmod" and c.text), None)
                if "/blog/topics/threat-intelligence/" not in loc:
                    continue
                if loc.rstrip("/").endswith("/threat-intelligence"):
                    continue
                norm_date = _normalize_date(lastmod)
                if norm_date and norm_date < since_date:
                    continue
                if loc not in discovered:
                    slug_title = loc.rstrip("/").split("/")[-1].replace("-", " ").title()
                    discovered[loc] = FeedCandidate(
                        title=slug_title,
                        url=loc,
                        published_at=norm_date,
                        source="google-ti-backfill",
                    )

    _parse_sitemap(sitemap_url)

    # Complementa com a página índice do blog caso o sitemap omita URLs recentes
    if len(discovered) < max_items and BeautifulSoup is not None:
        try:
            resp = requests.get(blog_index_url, timeout=timeout, headers=headers)
            resp.raise_for_status()
            soup = BeautifulSoup(resp.text, "html.parser")
            for a in soup.find_all("a", href=True):
                href = urljoin(blog_index_url, a["href"])
                if "/blog/topics/threat-intelligence/" not in href:
                    continue
                clean_href = href.split("#")[0].split("?")[0]
                if clean_href.rstrip("/").endswith("/threat-intelligence"):
                    continue
                if clean_href not in discovered:
                    title = a.get_text(" ", strip=True) or clean_href.rstrip("/").split("/")[-1].replace("-", " ").title()
                    discovered[clean_href] = FeedCandidate(
                        title=title,
                        url=clean_href,
                        published_at=None,
                        source="google-ti-index",
                    )
                    if len(discovered) >= max_items:
                        break
        except Exception:
            pass

    results = list(discovered.values())
    results.sort(key=lambda c: c.published_at or "9999-99-99", reverse=True)
    return results[:max_items]
