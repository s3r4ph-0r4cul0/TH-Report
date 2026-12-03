"""Motor de regras e pontuação de relevância para Command & Control (C2).

Combina:
1. Termos arquiteturais e operacionais de C2
2. Frameworks C2 conhecidos (comerciais e open-source)
3. Técnicas MITRE ATT&CK da tática TA0011 (Command and Control)
4. Protocolos e mecanismos comuns de transporte C2

Calcula pontuação ponderada levando em conta frequência, diversidade de sinais
e densidade no documento, além de extrair trechos (evidências) com página/seção.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class RuleCategory:
    name: str
    weight: float
    patterns: dict[str, str]


C2_TERMS: dict[str, str] = {
    "command and control": r"\bcommand[\s\-]+(?:and|&)\s+control\b|\bcomando\s+e\s+controle\b",
    "C&C": r"\bc&c\b",
    "C2": r"\bc2\b",
    "beacon": r"\bbeacon(?:s|ing)?\b",
    "callback": r"\bcall[\-\s]?back(?:s)?\b",
    "implant": r"\bimplant(?:s|e|es)?\b",
    "staging server": r"\bstaging\s+server(?:s)?\b|\bservidor(?:es)?\s+(?:de\s+)?(?:c2|comando|staging)\b",
    "teamserver": r"\bteam\s?server(?:s)?\b",
    "redirector": r"\bredirector(?:s)?\b|\bredirecionador(?:es)?\b",
    "malleable profile": r"\bmalleable\s+(?:c2\s+)?profile(?:s)?\b",
    "domain fronting": r"\bdomain\s+fronting\b",
    "dead drop resolver": r"\bdead[\-\s]+drop\s+resolver(?:s)?\b",
    "reverse proxy c2": r"\breverse\s+proxy\b|\bproxy\s+reverso\b|\bt[uú]nel\s+reverso\b",
    "jitter": r"\bjitter\b",
    "sleep obfuscation": r"\bsleep\s+(?:mask|obfuscation)\b",
    "external c2": r"\bexternal\s+c2\b",
    "backdoor c2": r"\bbackdoor\b|\bremote\s+access\s+trojan\b|\btrojan\s+de\s+acesso\s+remoto\b",
}

C2_FRAMEWORKS: dict[str, str] = {
    "Cobalt Strike": r"\bcobalt\s+strike\b",
    "Sliver": r"\bsliver(?:\s+c2|\s+implant|\s+beacon)?\b",
    "Havoc": r"\bhavoc(?:\s+c2|\s+demon|\s+framework)?\b",
    "Brute Ratel": r"\b(?:brute\s+ratel|brc4)\b",
    "Mythic": r"\bmythic(?:\s+c2|\s+agent|\s+framework)?\b",
    "AdaptixC2": r"\badaptix(?:\s?c2)?\b",
    "Nighthawk": r"\bnighthawk(?:\s+c2)?\b",
    "Metasploit": r"\b(?:metasploit|meterpreter)\b",
    "Empire": r"\b(?:powershell\s+empire|bc[\-\s]?security\s+empire)\b",
    "Covenant": r"\bcovenant(?:\s+c2|\s+grunt)\b",
    "PoshC2": r"\bposhc2\b",
    "Merlin": r"\bmerlin\s+c2\b",
    "Villain": r"\bvillain\s+c2\b",
    "Viper": r"\bviper\s+c2\b",
    "SharpC2": r"\bsharpc2\b",
    "Nimplant": r"\bnimplant\b",
    "Koadic": r"\bkoadic\b",
    "DeimosC2": r"\bdeimosc2\b",
    "TrevorC2": r"\btrevorc2\b",
    "Goshawk": r"\bgoshawk\b",
    "VShell": r"\bvshell\b",
    "Chisel": r"\bchisel\b",
    "Ligolo-ng": r"\bligolo(?:\-ng)?\b",
    "FRP": r"\bfast\s+reverse\s+proxy\b|\bfrpc?\b",
    "Ngrok": r"\bngrok\b",
    "Cloudflare Tunnel": r"\b(?:cloudflare\s+tunnel|cloudflared)\b",
}

# Tática TA0011 (Command and Control) e sub-técnicas relevantes
ATTACK_TA0011: dict[str, str] = {
    "TA0011": r"\bTA0011\b",
    "T1071": r"\bT1071(?:\.\d{3})?\b",  # Application Layer Protocol
    "T1092": r"\bT1092\b",              # Communication Through Removable Media
    "T1132": r"\bT1132(?:\.\d{3})?\b",  # Data Encoding
    "T1001": r"\bT1001(?:\.\d{3})?\b",  # Data Obfuscation
    "T1568": r"\bT1568(?:\.\d{3})?\b",  # Dynamic Resolution (DGA / Fast Flux / DNS Calc)
    "T1573": r"\bT1573(?:\.\d{3})?\b",  # Encrypted Channel
    "T1008": r"\bT1008\b",              # Fallback Channels
    "T1105": r"\bT1105\b",              # Ingress Tool Transfer
    "T1104": r"\bT1104\b",              # Multi-Stage Channels
    "T1095": r"\bT1095\b",              # Non-Application Layer Protocol
    "T1571": r"\bT1571\b",              # Non-Standard Port
    "T1572": r"\bT1572\b",              # Protocol Tunneling
    "T1090": r"\bT1090(?:\.\d{3})?\b",  # Proxy (Internal/External/Multi-hop/Domain Fronting)
    "T1219": r"\bT1219\b",              # Remote Access Software
    "T1205": r"\bT1205(?:\.\d{3})?\b",  # Traffic Signaling
    "T1102": r"\bT1102(?:\.\d{3})?\b",  # Web Service (Dead Drop / Bidirectional / One-Way)
}

C2_PROTOCOLS: dict[str, str] = {
    "HTTP/HTTPS": r"\bhttps?/(?:1\.1|2|3)\b|\bhttps?\b",
    "DNS": r"\bdns\s+(?:tunnel(?:ing)?|c2|exfil|txt\s+record)\b|\bdns[\-\s]over[\-\s]https\b|\bdoh\b",
    "WebSockets": r"\bweb\s?socket(?:s)?\b|\bwss://",
    "gRPC": r"\bgrpc\b",
    "QUIC": r"\bquic\b",
    "mTLS": r"\bmtls\b|\bmutual\s+tls\b",
    "WireGuard": r"\bwireguard\b",
    "SMB/Named Pipes": r"\bnamed\s+pipe(?:s)?\b|\bsmb\s+(?:beacon|pivot|c2)\b",
    "ICMP": r"\bicmp\s+(?:tunnel(?:ing)?|c2)\b",
    "SSH Tunnel": r"\bssh\s+(?:tunnel(?:ing)?|reverse\s+proxy)\b",
    "SaaS/Web Service": r"\b(?:github|dropbox|onedrive|google\s+drive|slack|discord|telegram|microsoft\s+graph|notion|trello)\s+(?:api|c2|channel|command)\b",
}

RULE_CATEGORIES: list[RuleCategory] = [
    RuleCategory(name="term", weight=1.5, patterns=C2_TERMS),
    RuleCategory(name="framework", weight=4.0, patterns=C2_FRAMEWORKS),
    RuleCategory(name="attack", weight=3.5, patterns=ATTACK_TA0011),
    RuleCategory(name="protocol", weight=1.2, patterns=C2_PROTOCOLS),
]

COMPILED_RULES: list[tuple[str, float, str, re.Pattern[str]]] = [
    (cat.name, cat.weight, label, re.compile(pattern, re.IGNORECASE))
    for cat in RULE_CATEGORIES
    for label, pattern in cat.patterns.items()
]


@dataclass
class C2Mention:
    category: str
    matched_term: str
    snippet: str
    page: int | None
    score: float


@dataclass
class C2AnalysisResult:
    score: float
    density_per_1k_words: float
    total_hits: int
    matched_terms: list[str] = field(default_factory=list)
    matched_frameworks: list[str] = field(default_factory=list)
    matched_techniques: list[str] = field(default_factory=list)
    matched_protocols: list[str] = field(default_factory=list)
    mentions: list[C2Mention] = field(default_factory=list)

    @property
    def is_c2_relevant(self) -> bool:
        return self.score >= 3.0


def _split_pages(text: str) -> list[tuple[int | None, str]]:
    """Divide texto por marcadores de página (\f ou --- PAGE N ---) quando disponíveis."""
    if "\f" in text:
        return [(idx + 1, part) for idx, part in enumerate(text.split("\f")) if part.strip()]
    page_marker = re.compile(r"---\s*PAGE\s+(\d+)\s*---", re.IGNORECASE)
    if page_marker.search(text):
        chunks = page_marker.split(text)
        pages: list[tuple[int | None, str]] = []
        # chunks = [prefix, page_num_1, content_1, page_num_2, content_2, ...]
        if chunks[0].strip():
            pages.append((1, chunks[0]))
        for i in range(1, len(chunks) - 1, 2):
            pages.append((int(chunks[i]), chunks[i + 1]))
        return pages
    return [(None, text)]


def _extract_snippet(text: str, start: int, end: int, radius: int = 140) -> str:
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    snippet = text[left:right].replace("\n", " ").strip()
    snippet = re.sub(r"\s+", " ", snippet)
    if left > 0:
        snippet = "..." + snippet
    if right < len(text):
        snippet = snippet + "..."
    return snippet


def analyze_c2_relevance(text: str, max_mentions: int = 25) -> C2AnalysisResult:
    """Pontua um relatório quanto à relevância sobre arquitetura C2 e extrai trechos."""
    if not text or not text.strip():
        return C2AnalysisResult(score=0.0, density_per_1k_words=0.0, total_hits=0)

    words = re.findall(r"\b\w+\b", text)
    word_count = max(len(words), 1)
    pages = _split_pages(text)

    hits_by_key: dict[tuple[str, str], int] = {}
    candidate_mentions: list[C2Mention] = []
    seen_snippets: set[str] = set()

    for page_num, page_text in pages:
        for category, weight, label, pattern in COMPILED_RULES:
            matches = list(pattern.finditer(page_text))
            if not matches:
                continue

            key = (category, label)
            hits_by_key[key] = hits_by_key.get(key, 0) + len(matches)

            # Extrai no máximo 2 trechos representativos por termo/página
            for m in matches[:2]:
                snippet = _extract_snippet(page_text, m.start(), m.end())
                norm = snippet.lower()[:90]
                if norm in seen_snippets:
                    continue
                seen_snippets.add(norm)
                # Menções com termos fortes ganham score maior para ordenação
                mention_score = round(weight * (1.0 + 0.15 * min(len(matches), 5)), 2)
                candidate_mentions.append(
                    C2Mention(
                        category=category,
                        matched_term=label,
                        snippet=snippet,
                        page=page_num,
                        score=mention_score,
                    )
                )

    if not hits_by_key:
        return C2AnalysisResult(score=0.0, density_per_1k_words=0.0, total_hits=0)

    # Pontuação: combina peso * log2(1 + freq) para evitar explosão por repetição de um só termo
    raw_score = 0.0
    total_hits = 0
    matched_terms: set[str] = set()
    matched_frameworks: set[str] = set()
    matched_techniques: set[str] = set()
    matched_protocols: set[str] = set()

    weight_lookup = {cat.name: cat.weight for cat in RULE_CATEGORIES}

    for (category, label), count in hits_by_key.items():
        total_hits += count
        w = weight_lookup[category]
        raw_score += w * math.log2(1 + count)
        if category == "term":
            matched_terms.add(label)
        elif category == "framework":
            matched_frameworks.add(label)
        elif category == "attack":
            matched_techniques.add(label)
        elif category == "protocol":
            matched_protocols.add(label)

    # Bônus de diversidade: se combina múltiplas dimensões (ex.: termo + framework + ATT&CK)
    dimensions_hit = sum(
        1
        for group in (matched_terms, matched_frameworks, matched_techniques, matched_protocols)
        if group
    )
    diversity_bonus = (dimensions_hit - 1) * 2.0

    # Evita falsos positivos onde só aparece "HTTP/HTTPS" genérico sem nenhum sinal de C2
    strong_signal = bool(matched_terms or matched_frameworks or matched_techniques)
    if not strong_signal:
        raw_score *= 0.2
        diversity_bonus = 0.0

    density_per_1k = (total_hits / word_count) * 1000.0
    density_bonus = min(density_per_1k * 0.5, 5.0) if strong_signal else 0.0

    final_score = round(raw_score + diversity_bonus + density_bonus, 2)

    candidate_mentions.sort(key=lambda m: (-m.score, m.page or 0))
    return C2AnalysisResult(
        score=final_score,
        density_per_1k_words=round(density_per_1k, 2),
        total_hits=total_hits,
        matched_terms=sorted(matched_terms),
        matched_frameworks=sorted(matched_frameworks),
        matched_techniques=sorted(matched_techniques),
        matched_protocols=sorted(matched_protocols),
        mentions=candidate_mentions[:max_mentions],
    )
