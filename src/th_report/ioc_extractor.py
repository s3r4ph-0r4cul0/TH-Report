"""Extração e defanging seguro de IOCs a partir do texto limpo dos relatórios.

Usa `ioc-finder` quando disponível no ambiente, com fallback regex nativo
para IPs, domínios, URLs e hashes (MD5, SHA-1, SHA-256).
Todos os IOCs de rede são armazenados em formato defanged (`hxxp://`, `[.]`).
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

try:
    from ioc_finder import find_iocs as _ioc_finder_find
except ImportError:  # pragma: no cover
    _ioc_finder_find = None


# Domínios institucionais / ruído comum em blogs de Threat Intel que não são IOCs
BENIGN_DOMAINS = {
    "cloud.google.com",
    "google.com",
    "www.google.com",
    "microsoft.com",
    "www.microsoft.com",
    "learn.microsoft.com",
    "docs.microsoft.com",
    "aka.ms",
    "azure.microsoft.com",
    "mandiant.com",
    "www.mandiant.com",
    "quimerax.com",
    "www.quimerax.com",
    "blog.quimerax.com",
    "hakai.security",
    "hakaisecurity.io",
    "attack.mitre.org",
    "mitre.org",
    "virustotal.com",
    "www.virustotal.com",
    "github.com",
    "twitter.com",
    "x.com",
    "linkedin.com",
    "youtube.com",
    "feeds.feedburner.com",
    "w3.org",
    "schema.org",
    "example.com",
    "localhost",
}

RE_URL = re.compile(
    r"\b(?:hxxps?|https?)://(?:[^\s\"'<>)]+|\[\.\])+",
    re.IGNORECASE,
)
RE_IPV4 = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\[\.\]|\.)){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
RE_DOMAIN = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\[\.\]|\.))+(?:com|net|org|io|ru|cn|info|biz|xyz|top|cc|pw|me|co|uk|de|fr|br|gov|edu|mil|cloud|site|online|tech|app|dev|live|pro|shop|club|icu|vip|onion)\b",
    re.IGNORECASE,
)
RE_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
RE_SHA1 = re.compile(r"\b[a-fA-F0-9]{40}\b")
RE_MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")


@dataclass(frozen=True)
class ExtractedIOC:
    ioc_type: str       # ipv4 | domain | url | md5 | sha1 | sha256
    value_defanged: str
    context: str = ""


def refang(value: str) -> str:
    cleaned = value.strip().rstrip(".,;:)")
    cleaned = re.sub(r"^hxxp", "http", cleaned, flags=re.IGNORECASE)
    cleaned = cleaned.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
    return cleaned


def defang(value: str, ioc_type: str) -> str:
    raw = refang(value)
    if ioc_type == "url":
        raw = re.sub(r"^http", "hxxp", raw, flags=re.IGNORECASE)
        # Defanga apenas o host/domínio na URL mantendo caminho legível
        parts = raw.split("://", 1)
        if len(parts) == 2:
            scheme, rest = parts
            host_and_path = rest.split("/", 1)
            host = host_and_path[0].replace(".", "[.]")
            if len(host_and_path) == 2:
                return f"{scheme}://{host}/{host_and_path[1]}"
            return f"{scheme}://{host}"
        return raw.replace(".", "[.]")
    if ioc_type in {"ipv4", "domain"}:
        return raw.replace(".", "[.]")
    return raw.lower()


def _is_public_ipv4(ip_str: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(refang(ip_str))
        return not (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        return False


def _is_relevant_domain(domain: str) -> bool:
    d = refang(domain).lower().strip(".")
    if not d or d in BENIGN_DOMAINS:
        return False
    if any(d.endswith("." + benign) for benign in BENIGN_DOMAINS):
        return False
    # Filtra falsos positivos de versões/arquivos comuns (ex: cmd.exe, lib.so)
    if d.endswith((".exe", ".dll", ".sys", ".py", ".js", ".json", ".pdf", ".html", ".txt")):
        return False
    return True


def _is_relevant_url(url: str) -> bool:
    u = refang(url).lower()
    for benign in BENIGN_DOMAINS:
        if f"://{benign}" in u or f".{benign}/" in u:
            return False
    return True


def extract_iocs(text: str) -> list[ExtractedIOC]:
    """Extrai e normaliza IOCs (defanged) deduplicados de um texto."""
    if not text or not text.strip():
        return []

    found: dict[tuple[str, str], ExtractedIOC] = {}

    def _add(ioc_type: str, raw_val: str) -> None:
        if ioc_type == "ipv4" and not _is_public_ipv4(raw_val):
            return
        if ioc_type == "domain" and not _is_relevant_domain(raw_val):
            return
        if ioc_type == "url" and not _is_relevant_url(raw_val):
            return
        df = defang(raw_val, ioc_type)
        key = (ioc_type, df)
        if key not in found:
            found[key] = ExtractedIOC(ioc_type=ioc_type, value_defanged=df)

    if _ioc_finder_find is not None:
        parsed = _ioc_finder_find(text, parse_urls_without_scheme=False)
        for ip in parsed.get("ipv4s", []):
            _add("ipv4", ip)
        for domain in parsed.get("domains", []):
            _add("domain", domain)
        for url in parsed.get("urls", []):
            _add("url", url)
        for h in parsed.get("sha256s", []):
            _add("sha256", h)
        for h in parsed.get("sha1s", []):
            _add("sha1", h)
        for h in parsed.get("md5s", []):
            _add("md5", h)
    else:
        for m in RE_URL.findall(text):
            _add("url", m)
        for m in RE_IPV4.findall(text):
            _add("ipv4", m)
        for m in RE_DOMAIN.findall(text):
            _add("domain", m)
        for m in RE_SHA256.findall(text):
            _add("sha256", m)
        for m in RE_SHA1.findall(text):
            _add("sha1", m)
        for m in RE_MD5.findall(text):
            _add("md5", m)

    return sorted(found.values(), key=lambda x: (x.ioc_type, x.value_defanged))
