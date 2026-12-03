"""Coleta de relatórios novos (RSS FeedBurner) e backfill histórico (2025 -> hoje)."""

from __future__ import annotations

import html as html_lib
import re
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urljoin, urlparse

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


RE_CLOUDBLOG_SITEMAP = re.compile(
    r"/sitemap/cloudblog/([a-z\-]+)/(\d{4}-\d{2}-\d{2})/(\d{4}-\d{2}-\d{2})",
    re.IGNORECASE,
)


@dataclass
class FeedCandidate:
    title: str
    url: str
    published_at: str | None = None
    source: str = "google-ti"
    tags: list[str] = field(default_factory=list)
    html_content: str | None = None


def normalize_url(url: str) -> str:
    return url.strip().split("#")[0].split("?")[0].rstrip("/")


def _normalize_date(raw_date: str | None) -> str | None:
    if not raw_date:
        return None
    raw_date = raw_date.strip()
    m = re.match(r"(\d{4}-\d{2}-\d{2})", raw_date)
    if m:
        return m.group(1)
    try:
        dt = parsedate_to_datetime(raw_date)
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%d")
    except Exception:
        return raw_date[:10]


def filter_cloudblog_sitemaps(
    sitemap_urls: list[str],
    *,
    since_date: str = "2025-01-01",
    language: str = "en",
) -> list[tuple[str, str | None]]:
    """Filtra sub-sitemaps quinzenais do Google Cloud Blog por idioma e janela >= since_date."""
    selected: list[tuple[str, str | None]] = []
    for loc in sitemap_urls:
        m = RE_CLOUDBLOG_SITEMAP.search(loc)
        if m:
            lang, start_d, end_d = m.group(1).lower(), m.group(2), m.group(3)
            if lang != language.lower():
                continue
            if end_d < since_date:
                continue
            selected.append((loc, start_d))
        else:
            # Sitemap genérico (não-cloudblog)
            selected.append((loc, None))
    # Mais recentes primeiro para priorizar o recorte atual
    selected.sort(key=lambda item: item[1] or "9999-99-99", reverse=True)
    return selected


def fetch_rss_candidates(
    rss_url: str,
    timeout: int = 30,
    user_agent: str = "TH-Report/2.0",
    *,
    source: str = "google-ti-rss",
) -> list[FeedCandidate]:
    """Lê um feed RSS (Google Cloud TI, Microsoft TI ou outro feed compatível)."""
    if feedparser is not None:
        feed = feedparser.parse(rss_url, agent=user_agent)
        items: list[FeedCandidate] = []
        for entry in feed.entries:
            link = normalize_url(entry.get("link") or "")
            if not link:
                continue
            tags = [t.get("term", "") for t in entry.get("tags", []) if t.get("term")]
            pub = _normalize_date(entry.get("published") or entry.get("updated"))
            items.append(
                FeedCandidate(
                    title=html_lib.unescape((entry.get("title") or "Sem título").strip()),
                    url=link,
                    published_at=pub,
                    source=source,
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
        title = html_lib.unescape((item.findtext("title") or "Sem título").strip())
        link = normalize_url(item.findtext("link") or "")
        pub = _normalize_date(item.findtext("pubDate"))
        tags = [c.text.strip() for c in item.findall("category") if c.text]
        if link:
            items.append(FeedCandidate(title=title, url=link, published_at=pub, source=source, tags=tags))
    return items


def parse_microsoft_wp_posts(posts_json: list[dict], *, source: str = "microsoft-ti-wp") -> list[FeedCandidate]:
    """Converte o JSON da WordPress REST API da Microsoft em FeedCandidates limpos."""
    candidates: list[FeedCandidate] = []
    for post in posts_json:
        if not isinstance(post, dict):
            continue
        link = normalize_url(str(post.get("link") or ""))
        if not link:
            continue
        raw_title = (post.get("title") or {}).get("rendered") or "Sem título"
        title = html_lib.unescape(re.sub(r"<[^>]+>", "", str(raw_title)).strip())
        pub = _normalize_date(post.get("date_gmt") or post.get("date"))
        content_html = (post.get("content") or {}).get("rendered")
        candidates.append(
            FeedCandidate(
                title=title,
                url=link,
                published_at=pub,
                source=source,
                html_content=str(content_html) if content_html else None,
            )
        )
    return candidates


def discover_microsoft_wp_posts(
    *,
    api_url: str,
    topic_id: int = 3687,
    since_date: str = "2025-01-01",
    max_items: int = 200,
    per_page: int = 50,
    timeout: int = 30,
    user_agent: str = "TH-Report/2.0",
) -> list[FeedCandidate]:
    """Coleta relatórios históricos da Microsoft Threat Intelligence via WordPress REST API."""
    if requests is None:
        raise RuntimeError("Instale `requests` via `pip install -r requirements.txt`.")

    discovered: dict[str, FeedCandidate] = {}
    headers = {"User-Agent": user_agent}
    after_iso = f"{since_date}T00:00:00"
    page = 1
    total_pages = 1

    while page <= total_pages and len(discovered) < max_items:
        params = {
            "topic": topic_id,
            "after": after_iso,
            "per_page": min(per_page, max_items - len(discovered)),
            "page": page,
            "_fields": "id,date,date_gmt,link,title,content",
        }
        resp = requests.get(api_url, params=params, timeout=timeout, headers=headers)
        if resp.status_code == 400:
            break
        resp.raise_for_status()
        total_pages = int(resp.headers.get("X-WP-TotalPages", "1"))
        batch = parse_microsoft_wp_posts(resp.json(), source="microsoft-ti-wp")
        if not batch:
            break
        for cand in batch:
            discovered.setdefault(cand.url, cand)
        page += 1

    results = list(discovered.values())
    results.sort(key=lambda c: c.published_at or "9999-99-99", reverse=True)
    return results[:max_items]


def discover_historical_urls(
    *,
    sitemap_url: str,
    blog_index_url: str,
    since_date: str = "2025-01-01",
    max_items: int = 300,
    timeout: int = 30,
    user_agent: str = "TH-Report/2.0",
) -> list[FeedCandidate]:
    """Descobre URLs históricas de Threat Intelligence a partir de 2025.

    Estratégia:
    1. Lê o sitemapindex do Google Cloud Blog (`transform/sitemapsummary/cloudblog`),
       filtra apenas os sub-sitemaps `/en/YYYY-MM-DD/YYYY-MM-DD` com data >= since_date
       e coleta todas as URLs de `/blog/topics/threat-intelligence/`.
    2. Complementa com links da página índice do tópico se necessário.
    """
    if requests is None:
        raise RuntimeError("Instale `requests` via `pip install -r requirements.txt`.")

    discovered: dict[str, FeedCandidate] = {}
    headers = {"User-Agent": user_agent}
    ns_strip = lambda tag: tag.split("}", 1)[-1]

    def _parse_urlset(url: str, fallback_date: str | None = None) -> None:
        if len(discovered) >= max_items:
            return
        try:
            resp = requests.get(url, timeout=timeout, headers=headers)
            resp.raise_for_status()
            root = ET.fromstring(resp.content)
        except Exception:
            return

        root_name = ns_strip(root.tag)
        if root_name == "sitemapindex":
            raw_locs = [
                next((c.text.strip() for c in sm if ns_strip(c.tag) == "loc" and c.text), "")
                for sm in root
            ]
            filtered = filter_cloudblog_sitemaps([u for u in raw_locs if u], since_date=since_date)
            print(f"🗺️  {len(filtered)} sub-sitemap(s) em inglês encontrados desde {since_date}.")
            for sub_url, period_start in filtered:
                if len(discovered) >= max_items:
                    break
                _parse_urlset(sub_url, fallback_date=period_start)
        elif root_name == "urlset":
            for url_el in root:
                if len(discovered) >= max_items:
                    break
                loc_raw = next((c.text.strip() for c in url_el if ns_strip(c.tag) == "loc" and c.text), "")
                lastmod = next((c.text.strip() for c in url_el if ns_strip(c.tag) == "lastmod" and c.text), None)
                loc = normalize_url(loc_raw)
                if "/blog/topics/threat-intelligence/" not in loc:
                    continue
                if loc.endswith("/threat-intelligence"):
                    continue
                norm_date = _normalize_date(lastmod) or fallback_date
                if norm_date and norm_date < since_date:
                    continue
                if loc not in discovered:
                    slug_title = loc.split("/")[-1].replace("-", " ").title()
                    discovered[loc] = FeedCandidate(
                        title=slug_title,
                        url=loc,
                        published_at=norm_date,
                        source="google-ti-backfill",
                    )

    _parse_urlset(sitemap_url)

    # Complementa com a página índice do blog caso o sitemap omita URLs muito recentes
    if len(discovered) < max_items and BeautifulSoup is not None:
        try:
            resp = requests.get(blog_index_url, timeout=timeout, headers=headers)
            resp.raise_for_status()
            soup = BeautifulSoup(resp.text, "html.parser")
            for a in soup.find_all("a", href=True):
                href = normalize_url(urljoin(blog_index_url, a["href"]))
                if "/blog/topics/threat-intelligence/" not in href:
                    continue
                if href.endswith("/threat-intelligence"):
                    continue
                if href not in discovered:
                    title = a.get_text(" ", strip=True) or href.split("/")[-1].replace("-", " ").title()
                    discovered[href] = FeedCandidate(
                        title=title,
                        url=href,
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


_PT_SLUG_MARKERS = {
    "como", "para", "pelo", "pela", "pelos", "pelas", "entre", "sobre", "quando",
    "porque", "voce", "seu", "sua", "nossa", "nosso", "todos", "toda", "mais",
    "falha", "falhas", "risco", "critica", "criticas", "vulnerabilidades",
    "vazamento", "exposicao", "conheca", "entenda", "anatomia", "servidor",
    "servidores", "fornecedor", "fornecedores", "terceiros", "setor", "financeiro",
    "saude", "bancario", "fraude", "ameacas", "pt", "nao", "que", "uma", "dos",
    "das", "nos", "nas", "aos", "com", "sem", "por", "em", "no", "na", "do", "da",
    "os", "as", "de", "e", "o", "a",
}
_EN_SLUG_MARKERS = {
    "how", "the", "with", "for", "and", "from", "into", "over", "under", "between",
    "when", "why", "your", "every", "more", "than", "critical", "vulnerabilities",
    "breaches", "exposure", "meet", "inside", "exposed", "analysis", "depth",
    "hidden", "vendors", "third", "party", "risk", "financial", "sector",
    "healthcare", "environments", "blind", "spot", "bank", "brand", "fraud",
    "trojanized", "used", "fake", "police", "letter", "campaign", "delivered",
    "at", "least", "organizations", "en", "what", "is", "are", "to", "in", "of",
    "an", "on", "by", "as",
}
_STOP_SLUG_TOKENS = _PT_SLUG_MARKERS | _EN_SLUG_MARKERS | {
    "2", "1", "a", "o", "e", "de", "in", "to", "of", "the", "and", "for", "with",
    "how", "what", "why", "who", "new", "two", "five", "one",
}


def detect_slug_language(url: str) -> str:
    """Heurística leve para distinguir slugs EN vs PT-BR no QuimeraX."""
    slug = urlparse(url).path.strip("/").split("/")[-1].lower()
    tokens = [t for t in slug.split("-") if t]
    if not tokens:
        return "unknown"
    if tokens[0] == "en":
        return "en"
    if tokens[0] == "pt":
        return "pt"
    en_score = sum(1 for t in tokens if t in _EN_SLUG_MARKERS)
    pt_score = sum(1 for t in tokens if t in _PT_SLUG_MARKERS)
    if en_score > pt_score:
        return "en"
    if pt_score > en_score:
        return "pt"
    return "unknown"


def _slug_anchor_tokens(url: str) -> set[str]:
    slug = urlparse(url).path.strip("/").split("/")[-1].lower()
    tokens = [t for t in slug.split("-") if len(t) >= 3 and t not in _STOP_SLUG_TOKENS]
    return set(tokens)


def _dates_within_days(d1: str | None, d2: str | None, max_days: int = 3) -> bool:
    if not d1 or not d2:
        return False
    try:
        dt1 = datetime.strptime(d1[:10], "%Y-%m-%d")
        dt2 = datetime.strptime(d2[:10], "%Y-%m-%d")
        return abs((dt1 - dt2).days) <= max_days
    except ValueError:
        return False


def deduplicate_quimerax_bilingual(
    entries: list[dict[str, str | None]],
) -> list[dict[str, str | None]]:
    """Remove duplicatas PT/EN do mesmo relatório QuimeraX, priorizando a versão EN.

    Cada item em `entries` tem chaves: `url`, `published_at`, `image_url` (opcional).
    Artigos que existem apenas em PT-BR (ex.: Turla/Exchange C2, LummaC2) são preservados.
    """
    enriched = []
    for item in entries:
        url = normalize_url(str(item.get("url") or ""))
        if not url:
            continue
        img = normalize_url(str(item.get("image_url") or "")) if item.get("image_url") else ""
        enriched.append(
            {
                "url": url,
                "published_at": _normalize_date(item.get("published_at")),
                "image_url": img,
                "lang": detect_slug_language(url),
                "anchors": _slug_anchor_tokens(url),
            }
        )

    # Ordena de forma determinística: EN antes de PT na mesma data
    enriched.sort(
        key=lambda x: (
            x["published_at"] or "0000-00-00",
            1 if x["lang"] == "en" else 0,
            x["url"],
        ),
        reverse=True,
    )

    kept: list[dict] = []
    for cand in enriched:
        matched_idx: int | None = None
        for idx, prev in enumerate(kept):
            # Regra 1: mesma URL de imagem destacada no sitemap Ghost
            same_img = bool(cand["image_url"] and prev["image_url"] and cand["image_url"] == prev["image_url"])
            # Regra 2: mesma janela de data (±3 dias) + idiomas diferentes + âncora distintiva compartilhada
            close_date = _dates_within_days(cand["published_at"], prev["published_at"], max_days=3)
            diff_lang = cand["lang"] != prev["lang"] and "unknown" not in {cand["lang"], prev["lang"]}
            shared_anchors = cand["anchors"] & prev["anchors"]
            # Exige >=1 âncora rara (nome de campanha/malware/número) ou >=2 âncoras comuns
            has_strong_anchor = any(len(tok) >= 6 or tok.isdigit() for tok in shared_anchors) or len(shared_anchors) >= 2
            # Caso especial: slug quase idêntico com prefixo en-/pt- (ex.: en-the-brazilian... vs the-brazilian...)
            same_base_slug = (
                urlparse(cand["url"]).path.strip("/").removeprefix("en-").removeprefix("pt-")
                == urlparse(prev["url"]).path.strip("/").removeprefix("en-").removeprefix("pt-")
            )

            if same_img or same_base_slug or (close_date and diff_lang and has_strong_anchor):
                matched_idx = idx
                break

        if matched_idx is None:
            kept.append(cand)
        else:
            prev = kept[matched_idx]
            # Prefere sempre a versão EN quando há par bilíngue
            if prev["lang"] != "en" and cand["lang"] == "en":
                kept[matched_idx] = cand

    return [
        {
            "url": item["url"],
            "published_at": item["published_at"],
            "image_url": item["image_url"],
            "lang": item["lang"],
        }
        for item in kept
    ]


def parse_quimerax_sitemap_xml(
    xml_bytes: bytes,
    *,
    since_date: str = "2025-01-01",
    source: str = "quimerax-sitemap",
) -> list[FeedCandidate]:
    """Faz o parse do `sitemap-posts.xml` (Ghost) do QuimeraX com deduplicação PT/EN."""
    root = ET.fromstring(xml_bytes)
    ns_strip = lambda tag: tag.split("}", 1)[-1]
    raw_entries: list[dict[str, str | None]] = []

    for url_el in root:
        if ns_strip(url_el.tag) != "url":
            continue
        loc = ""
        lastmod: str | None = None
        image_loc: str | None = None
        for child in url_el:
            cname = ns_strip(child.tag)
            if cname == "loc" and child.text:
                loc = normalize_url(child.text)
            elif cname == "lastmod" and child.text:
                lastmod = _normalize_date(child.text)
            elif cname == "image":
                for sub in child:
                    if ns_strip(sub.tag) == "loc" and sub.text:
                        image_loc = normalize_url(sub.text)
                        break

        if not loc:
            continue
        path = urlparse(loc).path.strip("/")
        if not path or path.startswith(("tag/", "author/", "about", "archive")):
            continue
        if lastmod and lastmod < since_date:
            continue
        raw_entries.append({"url": loc, "published_at": lastmod, "image_url": image_loc})

    deduped = deduplicate_quimerax_bilingual(raw_entries)
    candidates: list[FeedCandidate] = []
    for item in deduped:
        url = str(item["url"])
        lang_tag = f"lang:{item['lang']}" if item.get("lang") else "lang:unknown"
        candidates.append(
            FeedCandidate(
                title="",
                url=url,
                published_at=item.get("published_at"),
                source=source,
                tags=["quimerax", lang_tag],
            )
        )
    return candidates


def discover_quimerax_sitemap_posts(
    *,
    sitemap_url: str,
    since_date: str = "2025-01-01",
    max_items: int = 150,
    timeout: int = 30,
    user_agent: str = "TH-Report/2.0",
    source: str = "quimerax-sitemap",
) -> list[FeedCandidate]:
    """Coleta URLs deduplicadas (PT/EN) do Ghost `sitemap-posts.xml` do QuimeraX."""
    if requests is not None:
        resp = requests.get(sitemap_url, timeout=timeout, headers={"User-Agent": user_agent})
        resp.raise_for_status()
        xml_bytes = resp.content
    else:
        req = urllib.request.Request(sitemap_url, headers={"User-Agent": user_agent, "Accept": "*/*"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            xml_bytes = resp.read()

    cands = parse_quimerax_sitemap_xml(xml_bytes, since_date=since_date, source=source)
    cands.sort(key=lambda c: c.published_at or "9999-99-99", reverse=True)
    return cands[:max_items]
