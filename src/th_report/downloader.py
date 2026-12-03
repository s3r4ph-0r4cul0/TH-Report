"""Download de relatórios (HTML/PDF), extração de texto limpo, SHA-256 e metadados."""

from __future__ import annotations

import hashlib
import html as html_lib
import re
import urllib.request
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path
from urllib.parse import urlparse

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None

try:
    from bs4 import BeautifulSoup
except ImportError:  # pragma: no cover
    BeautifulSoup = None

try:
    from pypdf import PdfReader
except ImportError:  # pragma: no cover
    PdfReader = None


# Padrões de nomenclatura de Threat Actors (Mandiant / Google TI / Microsoft Weather Taxonomy)
RE_ACTOR_PATTERNS = [
    re.compile(r"\b(?:APT|UNC|FIN)\d{1,4}\b"),
    re.compile(r"\bTEMP\.[A-Za-z0-9_]+\b"),
    re.compile(r"\bStorm-\d{4}\b", re.IGNORECASE),
    re.compile(
        r"\b(?:Volt|Salt|Flax|Silk|Brass|Charcoal|Violet|Vanguard|Storm)\s+Typhoon\b|"
        r"\b(?:Midnight|Forest|Star|Secret|Aqua|Cadet|Seashell)\s+Blizzard\b|"
        r"\b(?:Peach|Mint|Cotton|Hazel|Mango|Pink|Lemon)\s+Sandstorm\b|"
        r"\b(?:Octo|Lace|Vanilla|Sangria|Periwinkle|Storm)\s+Tempest\b|"
        r"\b(?:Emerald|Sapphire|Diamond|Onyx|Citrine|Ruby|Moonstone|Jade)\s+Sleet\b|"
        r"\b(?:Lazarus|Kimsuky|Sandworm|Turla|Cozy\s+Bear|Fancy\s+Bear|"
        r"Scattered\s+Spider|ShinyHunters|MuddyWater|OilRig|Charming\s+Kitten|"
        r"Mustang\s+Panda|Equation\s+Group|Gamaredon|COLDRIVER|Koi\s+Loader|Shadow\s+Ledger)\b",
        re.IGNORECASE,
    ),
]

# Famílias de malware / implantes frequentemente ligados a C2 em relatórios TI
RE_MALWARE_PATTERNS = [
    re.compile(
        r"\b(?:Cobalt\s+Strike|Sliver|Havoc|Brute\s+Ratel|Mythic|AdaptixC2|Nighthawk|"
        r"BEACON|SUNBURST|BRICKSTORM|GULP|SOAPHound|QakBot|IcedID|Pikabot|DarkGate|"
        r"Lumma(?:C2)?|RedLine|AsyncRAT|Remcos|njRAT|PlugX|ShadowPad|Gh0st\s+RAT|Bumblebee|"
        r"Latrodectus|SocGholish|Rhadamanthys|XWorm|VenomRAT|Agent\s+Tesla|BTMOB)\b",
        re.IGNORECASE,
    ),
]


@dataclass
class DownloadedReport:
    report_id: str
    content_type: str   # html | pdf | txt
    raw_bytes: bytes
    sha256: str
    clean_text: str
    raw_path: Path | None
    extracted_path: Path | None
    detected_actors: list[str]
    detected_malwares: list[str]
    inferred_title: str | None = None
    inferred_date: str | None = None


def compute_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_report_id(url: str) -> str:
    slug = urlparse(url).path.strip("/").split("/")[-1] or "report"
    slug = re.sub(r"[^a-zA-Z0-9\-_]+", "-", slug)[:50].strip("-")
    short_hash = hashlib.sha256(url.encode("utf-8")).hexdigest()[:10]
    return f"{slug}-{short_hash}" if slug else short_hash


def extract_text_from_html(raw_html: str) -> tuple[str, str | None, str | None]:
    """Extrai texto limpo, título e data (se encontrada) de uma página HTML."""
    inferred_title: str | None = None
    inferred_date: str | None = None

    if BeautifulSoup is not None:
        soup = BeautifulSoup(raw_html, "html.parser")
        if soup.title and soup.title.string:
            inferred_title = soup.title.string.strip()

        # Tenta meta tags de publicação comuns em blogs (Google Cloud / Mandiant / etc.)
        for attr, key in [
            ("property", "article:published_time"),
            ("name", "publish-date"),
            ("name", "date"),
            ("itemprop", "datePublished"),
        ]:
            meta = soup.find("meta", attrs={attr: key})
            if meta and meta.get("content"):
                inferred_date = str(meta["content"]).strip()
                break

        if not inferred_date:
            time_tag = soup.find("time")
            if time_tag and (time_tag.get("datetime") or time_tag.text.strip()):
                inferred_date = (time_tag.get("datetime") or time_tag.text).strip()

        for tag in soup(["script", "style", "noscript", "svg", "nav", "footer", "header", "aside"]):
            tag.decompose()
        for noisy in soup.select(".gh-read-next, .read-next, .gh-subscribe, .related-posts, .post-card"):
            noisy.decompose()

        container = (
            soup.select_one(".qx-content, .gh-content, .entry-content, .post-content")
            or None
        )
        if container is None:
            articles = soup.find_all("article")
            if articles:
                container = max(articles, key=lambda el: len(el.get_text(" ", strip=True)))
            else:
                container = soup.find("main") or soup.body or soup
        text = container.get_text(separator="\n")
    else:
        title_match = re.search(r"<title[^>]*>(.*?)</title>", raw_html, re.IGNORECASE | re.DOTALL)
        if title_match:
            inferred_title = html_lib.unescape(title_match.group(1)).strip()
        date_match = re.search(
            r'<meta[^>]+(?:property|name|itemprop)=["\'](?:article:published_time|publish-date|date|datePublished)["\'][^>]+content=["\']([^"\']+)["\']',
            raw_html,
            re.IGNORECASE,
        )
        if date_match:
            inferred_date = date_match.group(1).strip()
        # Tenta isolar corpo Ghost (.qx-content / .gh-content) quando BeautifulSoup não está instalado
        body_source = raw_html
        qx_match = re.search(
            r'<div[^>]+class=["\'][^"\']*(?:qx-content|gh-content)[^"\']*["\'][^>]*>(.*?)</article>',
            raw_html,
            re.IGNORECASE | re.DOTALL,
        )
        if qx_match:
            body_source = qx_match.group(1)
        cleaned = re.sub(
            r"<(script|style|noscript|nav|footer|header|aside)[^>]*>.*?</\1>",
            " ",
            body_source,
            flags=re.IGNORECASE | re.DOTALL,
        )
        cleaned = re.sub(r"<[^>]+>", "\n", cleaned)
        text = html_lib.unescape(cleaned)

    lines = [re.sub(r"\s+", " ", line).strip() for line in text.splitlines()]
    clean_text = "\n".join(line for line in lines if line)
    return clean_text, inferred_title, inferred_date


def extract_text_from_pdf(raw_bytes: bytes) -> str:
    """Extrai texto de PDF preservando marcador de página para c2_mentions."""
    if PdfReader is None:
        raise RuntimeError(
            "pypdf não está instalado. Instale as dependências com `pip install -r requirements.txt`."
        )
    reader = PdfReader(BytesIO(raw_bytes))
    parts: list[str] = []
    for idx, page in enumerate(reader.pages, start=1):
        page_text = (page.extract_text() or "").strip()
        if page_text:
            parts.append(f"--- PAGE {idx} ---\n{page_text}")
    return "\n\n".join(parts)


def detect_actors_and_malwares(text: str, extra_tags: list[str] | None = None) -> tuple[list[str], list[str]]:
    actors: set[str] = set()
    malwares: set[str] = set()
    corpus = text + "\n" + " ".join(extra_tags or [])

    for pat in RE_ACTOR_PATTERNS:
        for m in pat.findall(corpus):
            val = m.strip()
            if val.upper().startswith(("APT", "UNC", "FIN")):
                val = val.upper()
            actors.add(val)

    for pat in RE_MALWARE_PATTERNS:
        for m in pat.findall(corpus):
            malwares.add(m.strip())

    return sorted(actors), sorted(malwares)


def download_and_extract(
    url: str,
    raw_dir: Path,
    extracted_dir: Path,
    *,
    timeout: int = 30,
    user_agent: str = "TH-Report/2.0",
    save_raw: bool = True,
    extra_tags: list[str] | None = None,
) -> DownloadedReport:
    if requests is not None:
        resp = requests.get(
            url,
            timeout=timeout,
            headers={"User-Agent": user_agent},
            allow_redirects=True,
        )
        resp.raise_for_status()
        raw_bytes = resp.content
        ctype_header = resp.headers.get("Content-Type", "").lower()
        html_str_fetched = resp.text
    else:
        req = urllib.request.Request(url, headers={"User-Agent": user_agent, "Accept": "*/*"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw_bytes = resp.read()
            ctype_header = (resp.headers.get("Content-Type") or "").lower()
        html_str_fetched = raw_bytes.decode("utf-8", errors="replace")

    sha256 = compute_sha256(raw_bytes)
    report_id = make_report_id(url)

    is_pdf = "application/pdf" in ctype_header or url.lower().endswith(".pdf") or raw_bytes[:4] == b"%PDF"
    inferred_title: str | None = None
    inferred_date: str | None = None

    if is_pdf:
        content_type = "pdf"
        ext = ".pdf"
        clean_text = extract_text_from_pdf(raw_bytes)
    else:
        content_type = "html"
        ext = ".html"
        clean_text, inferred_title, inferred_date = extract_text_from_html(html_str_fetched)

    raw_path: Path | None = None
    if save_raw:
        raw_dir.mkdir(parents=True, exist_ok=True)
        raw_path = raw_dir / f"{report_id}{ext}"
        raw_path.write_bytes(raw_bytes)

    extracted_dir.mkdir(parents=True, exist_ok=True)
    extracted_path = extracted_dir / f"{report_id}.txt"
    extracted_path.write_text(clean_text, encoding="utf-8")

    actors, malwares = detect_actors_and_malwares(clean_text, extra_tags=extra_tags)
    return DownloadedReport(
        report_id=report_id,
        content_type=content_type,
        raw_bytes=raw_bytes,
        sha256=sha256,
        clean_text=clean_text,
        raw_path=raw_path,
        extracted_path=extracted_path,
        detected_actors=actors,
        detected_malwares=malwares,
        inferred_title=inferred_title,
        inferred_date=inferred_date,
    )


def extract_from_inline_html(
    url: str,
    html_content: str,
    raw_dir: Path,
    extracted_dir: Path,
    *,
    title: str | None = None,
    published_at: str | None = None,
    save_raw: bool = True,
    extra_tags: list[str] | None = None,
) -> DownloadedReport:
    """Processa HTML já entregue por API (ex.: WordPress `content.rendered`), sem boilerplate de sidebar."""
    raw_bytes = html_content.encode("utf-8")
    sha256 = compute_sha256(raw_bytes)
    report_id = make_report_id(url)
    clean_text, html_title, html_date = extract_text_from_html(html_content)

    raw_path: Path | None = None
    if save_raw:
        raw_dir.mkdir(parents=True, exist_ok=True)
        raw_path = raw_dir / f"{report_id}.html"
        raw_path.write_bytes(raw_bytes)

    extracted_dir.mkdir(parents=True, exist_ok=True)
    extracted_path = extracted_dir / f"{report_id}.txt"
    extracted_path.write_text(clean_text, encoding="utf-8")

    actors, malwares = detect_actors_and_malwares(clean_text, extra_tags=extra_tags)
    return DownloadedReport(
        report_id=report_id,
        content_type="html",
        raw_bytes=raw_bytes,
        sha256=sha256,
        clean_text=clean_text,
        raw_path=raw_path,
        extracted_path=extracted_path,
        detected_actors=actors,
        detected_malwares=malwares,
        inferred_title=title or html_title,
        inferred_date=published_at or html_date,
    )


def ingest_local_file(
    file_path: Path,
    extracted_dir: Path,
    *,
    source: str = "local",
    title: str | None = None,
    published_at: str | None = None,
) -> DownloadedReport:
    """Ingere PDF, HTML ou TXT já baixado localmente no mesmo pipeline."""
    raw_bytes = file_path.read_bytes()
    sha256 = compute_sha256(raw_bytes)
    suffix = file_path.suffix.lower()
    report_id = make_report_id(f"local://{file_path.name}")

    inferred_title = title or file_path.stem.replace("-", " ").replace("_", " ")
    inferred_date = published_at

    if suffix == ".pdf" or raw_bytes[:4] == b"%PDF":
        content_type = "pdf"
        clean_text = extract_text_from_pdf(raw_bytes)
    elif suffix in {".html", ".htm"}:
        content_type = "html"
        clean_text, html_title, html_date = extract_text_from_html(raw_bytes.decode("utf-8", errors="ignore"))
        inferred_title = title or html_title or inferred_title
        inferred_date = published_at or html_date
    else:
        content_type = "txt"
        clean_text = raw_bytes.decode("utf-8", errors="ignore")

    extracted_dir.mkdir(parents=True, exist_ok=True)
    extracted_path = extracted_dir / f"{report_id}.txt"
    extracted_path.write_text(clean_text, encoding="utf-8")

    actors, malwares = detect_actors_and_malwares(clean_text)
    return DownloadedReport(
        report_id=report_id,
        content_type=content_type,
        raw_bytes=raw_bytes,
        sha256=sha256,
        clean_text=clean_text,
        raw_path=file_path.resolve(),
        extracted_path=extracted_path,
        detected_actors=actors,
        detected_malwares=malwares,
        inferred_title=inferred_title,
        inferred_date=inferred_date,
    )
