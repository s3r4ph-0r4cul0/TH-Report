"""Notificador WhatsApp (CallMeBot) enriquecido para triagem rápida de C2."""

from __future__ import annotations

import json
from urllib.parse import quote_plus

try:
    import requests
except ImportError:  # pragma: no cover
    requests = None


def format_whatsapp_alert(report_row: dict, max_snippets: int = 3, max_chars: int = 1600) -> str:
    """Formata alerta com título, actor, score de C2, frameworks/ATT&CK e 2-3 trechos."""
    title = report_row.get("title", "Sem título")
    url = report_row.get("url", "")
    score = report_row.get("c2_score", 0.0)
    published = report_row.get("published_at") or "N/D"

    actors = json.loads(report_row.get("actors_json") or "[]")
    frameworks = json.loads(report_row.get("matched_frameworks_json") or "[]")
    techniques = json.loads(report_row.get("matched_techniques_json") or "[]")
    mentions = report_row.get("top_mentions") or []

    actor_str = ", ".join(actors[:4]) if actors else "Não identificado"
    fw_str = ", ".join(frameworks[:4]) if frameworks else "Nenhum explícito"
    tech_str = ", ".join(techniques[:5]) if techniques else "N/D"

    lines = [
        "🚨 *TH-Report | Alerta C2* 🚨",
        f"*Título:* {title}",
        f"*Data:* {published} | *Score C2:* {score:.1f}",
        f"*Actors:* {actor_str}",
        f"*Frameworks:* {fw_str}",
        f"*ATT&CK (TA0011):* {tech_str}",
        "",
        "*Trechos relevantes:*",
    ]

    for idx, m in enumerate(mentions[:max_snippets], start=1):
        term = m.get("matched_term", "C2")
        page = f" (p.{m['page']})" if m.get("page") else ""
        snippet = m.get("snippet", "").strip()
        if len(snippet) > 190:
            snippet = snippet[:187].rstrip() + "..."
        lines.append(f"{idx}. [{term}{page}] \"{snippet}\"")

    if not mentions:
        lines.append("• Menções detectadas via score combinado.")

    lines.extend(["", f"*Link:* {url}"])
    message = "\n".join(lines)

    if len(message) > max_chars:
        message = message[: max_chars - 30].rstrip() + f"...\n\n*Link:* {url}"
    return message


def send_whatsapp_message(
    phone: str,
    api_key: str,
    text: str,
    *,
    timeout: int = 30,
) -> bool:
    if not phone or not api_key:
        raise ValueError("WHATSAPP_PHONE e WHATSAPP_API_KEY são obrigatórios para enviar alertas.")
    if requests is None:
        raise RuntimeError("Instale `requests` via `pip install -r requirements.txt`.")

    encoded = quote_plus(text)
    url = f"https://api.callmebot.com/whatsapp.php?phone={phone}&text={encoded}&apikey={api_key}"
    resp = requests.get(url, timeout=timeout)
    return resp.status_code == 200
