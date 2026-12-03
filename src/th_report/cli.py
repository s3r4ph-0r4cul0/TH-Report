"""Interface de linha de comando (CLI) do TH-Report v2."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from .c2_rules import analyze_c2_relevance
from .collector import (
    FeedCandidate,
    discover_historical_urls,
    discover_microsoft_wp_posts,
    discover_quimerax_sitemap_posts,
    fetch_rss_candidates,
)
from .config import Settings
from .database import ReportDatabase, ReportRecord
from .downloader import download_and_extract, extract_from_inline_html, ingest_local_file
from .ioc_extractor import extract_iocs
from .notifier import format_whatsapp_alert, send_whatsapp_message


def _process_candidate(
    candidate: FeedCandidate,
    db: ReportDatabase,
    settings: Settings,
    *,
    save_raw: bool = True,
) -> tuple[bool, float]:
    if db.has_url(candidate.url) or db.has_url(candidate.url.rstrip("/") + "/"):
        return False, 0.0

    if candidate.html_content:
        dl = extract_from_inline_html(
            candidate.url,
            candidate.html_content,
            settings.raw_dir,
            settings.extracted_dir,
            title=candidate.title,
            published_at=candidate.published_at,
            save_raw=save_raw,
            extra_tags=candidate.tags,
        )
    else:
        dl = download_and_extract(
            candidate.url,
            settings.raw_dir,
            settings.extracted_dir,
            timeout=settings.request_timeout,
            user_agent=settings.user_agent,
            save_raw=save_raw,
            extra_tags=candidate.tags,
        )

    if db.has_sha256(dl.sha256):
        print(f"↩️  Duplicado por SHA-256 ignorado: {candidate.url}")
        return False, 0.0

    analysis = analyze_c2_relevance(dl.clean_text)
    iocs = extract_iocs(dl.clean_text)

    title = candidate.title if candidate.title and candidate.title != "Sem título" else (dl.inferred_title or candidate.url)
    published_at = candidate.published_at or dl.inferred_date

    rec = ReportRecord(
        report_id=dl.report_id,
        title=title,
        published_at=published_at,
        url=candidate.url,
        source=candidate.source,
        actors=dl.detected_actors,
        malwares=dl.detected_malwares,
        content_type=dl.content_type,
        sha256=dl.sha256,
        raw_path=f"data/raw/{dl.raw_path.name}" if dl.raw_path else None,
        extracted_path=f"data/extracted/{dl.extracted_path.name}" if dl.extracted_path else None,
        analysis=analysis,
        iocs=iocs,
    )
    inserted = db.upsert_report(rec)
    if inserted:
        print(
            f"💾 Salvo [{dl.report_id}] score={analysis.score:.1f} "
            f"iocs={len(iocs)} actors={dl.detected_actors[:3]} :: {title}"
        )
    return inserted, analysis.score


def cmd_monitor(args: argparse.Namespace, settings: Settings, db: ReportDatabase) -> int:
    was_empty = db.count_reports() == 0
    candidates: list[FeedCandidate] = []
    source_filter = getattr(args, "source", "all")

    if source_filter in {"all", "google"}:
        print(f"🌐 Lendo RSS Google TI: {settings.rss_url}")
        try:
            candidates.extend(
                fetch_rss_candidates(
                    settings.rss_url,
                    timeout=settings.request_timeout,
                    user_agent=settings.user_agent,
                    source="google-ti-rss",
                )
            )
        except Exception as exc:
            print(f"⚠️ Erro lendo RSS Google TI: {exc}", file=sys.stderr)

    if source_filter in {"all", "microsoft"}:
        print(f"🌐 Lendo WordPress REST API Microsoft TI (topic={settings.ms_wp_topic_id}): {settings.ms_wp_api_url}")
        try:
            candidates.extend(
                discover_microsoft_wp_posts(
                    api_url=settings.ms_wp_api_url,
                    topic_id=settings.ms_wp_topic_id,
                    since_date="2025-01-01",
                    max_items=15,
                    per_page=15,
                    timeout=settings.request_timeout,
                    user_agent=settings.user_agent,
                )
            )
        except Exception as exc:
            print(f"⚠️ Erro na WP API Microsoft TI ({exc}); tentando fallback RSS...", file=sys.stderr)
            try:
                candidates.extend(
                    fetch_rss_candidates(
                        settings.ms_rss_url,
                        timeout=settings.request_timeout,
                        user_agent=settings.user_agent,
                        source="microsoft-ti-rss",
                    )
                )
            except Exception as rss_exc:
                print(f"⚠️ Erro no fallback RSS Microsoft TI: {rss_exc}", file=sys.stderr)

    if source_filter in {"all", "quimerax"}:
        print(f"🌐 Lendo Sitemap QuimeraX (dedup PT/EN): {settings.qx_sitemap_url}")
        try:
            candidates.extend(
                discover_quimerax_sitemap_posts(
                    sitemap_url=settings.qx_sitemap_url,
                    since_date="2025-01-01",
                    max_items=20,
                    timeout=settings.request_timeout,
                    user_agent=settings.user_agent,
                    source="quimerax-sitemap",
                )
            )
        except Exception as exc:
            print(f"⚠️ Erro lendo QuimeraX TI: {exc}", file=sys.stderr)

    if not candidates:
        print("⚠️ Nenhum item retornado pelos feeds RSS.")
        return 0

    candidates.sort(key=lambda c: c.published_at or "0000-00-00")
    new_count = 0
    for cand in candidates:
        try:
            inserted, _ = _process_candidate(cand, db, settings, save_raw=not args.no_raw)
            if inserted:
                new_count += 1
        except Exception as exc:
            print(f"❌ Erro processando {cand.url}: {exc}", file=sys.stderr)

    print(f"📊 Novos relatórios processados: {new_count}")

    if args.no_notify:
        return 0

    min_alert = args.min_alert_score if args.min_alert_score is not None else settings.min_alert_score
    pending = db.get_pending_alerts(min_score=min_alert)
    if not pending:
        print(f"☕ Nenhum relatório novo acima do score mínimo de alerta ({min_alert}).")
        return 0

    # Na primeira execução com banco vazio, evita rajada no CallMeBot:
    # marca os mais antigos como já processados e alerta apenas o(s) mais recente(s).
    if was_empty and len(pending) > args.max_alerts:
        older = pending[: -args.max_alerts]
        for row in older:
            db.mark_notified(row["id"])
        pending = pending[-args.max_alerts :]
        print(
            f"ℹ️ Primeira carga detectada: {len(older)} relatório(s) antigos marcados no SQLite "
            f"sem flood; enviando os {len(pending)} alerta(s) mais recentes."
        )
    elif len(pending) > args.max_alerts:
        pending = pending[: args.max_alerts]
        print(f"ℹ️ Limitando envios desta rodada a {args.max_alerts} alerta(s) (restante segue no próximo ciclo).")

    print(f"📡 Preparando {len(pending)} alerta(s) C2 para WhatsApp...")
    for idx, row in enumerate(pending):
        msg = format_whatsapp_alert(row)
        if args.dry_run:
            print("\n--- DRY RUN WHATSAPP ---")
            print(msg)
            print("------------------------\n")
            continue

        ok = send_whatsapp_message(
            settings.whatsapp_phone,
            settings.whatsapp_api_key,
            msg,
            timeout=settings.request_timeout,
        )
        if ok:
            db.mark_notified(row["id"])
            print(f"✅ Alerta enviado: {row['title']}")
            if idx < len(pending) - 1:
                time.sleep(args.alert_delay)
        else:
            print(f"❌ Falha ao enviar alerta para: {row['title']}", file=sys.stderr)
            return 1

    return 0


def cmd_backfill(args: argparse.Namespace, settings: Settings, db: ReportDatabase) -> int:
    source_filter = getattr(args, "source", "all")
    candidates: list[FeedCandidate] = []

    if source_filter in {"all", "google"}:
        print(f"🔎 Descobrindo relatórios Google TI desde {args.since} (máx. {args.limit})...")
        google_cands = discover_historical_urls(
            sitemap_url=settings.sitemap_url,
            blog_index_url=settings.blog_index_url,
            since_date=args.since,
            max_items=args.limit,
            timeout=settings.request_timeout,
            user_agent=settings.user_agent,
        )
        print(f"📚 Google TI: {len(google_cands)} URL(s) descobertas.")
        candidates.extend(google_cands)

    if source_filter in {"all", "microsoft"}:
        print(f"🔎 Descobrindo relatórios Microsoft TI (WP API topic={settings.ms_wp_topic_id}) desde {args.since}...")
        ms_cands = discover_microsoft_wp_posts(
            api_url=settings.ms_wp_api_url,
            topic_id=settings.ms_wp_topic_id,
            since_date=args.since,
            max_items=args.limit,
            timeout=settings.request_timeout,
            user_agent=settings.user_agent,
        )
        print(f"📚 Microsoft TI: {len(ms_cands)} relatório(s) descobertos.")
        candidates.extend(ms_cands)

    if source_filter in {"all", "quimerax"}:
        print(f"🔎 Descobrindo relatórios QuimeraX TI (Ghost Sitemap + dedup PT/EN) desde {args.since}...")
        qx_cands = discover_quimerax_sitemap_posts(
            sitemap_url=settings.qx_sitemap_url,
            since_date=args.since,
            max_items=args.limit,
            timeout=settings.request_timeout,
            user_agent=settings.user_agent,
            source="quimerax-sitemap",
        )
        print(f"📚 QuimeraX TI: {len(qx_cands)} relatório(s) únicos descobertos.")
        candidates.extend(qx_cands)

    print(f"📚 Total de {len(candidates)} candidato(s) para processar.")

    inserted_total = 0
    for cand in candidates:
        try:
            inserted, _ = _process_candidate(cand, db, settings, save_raw=not args.no_raw)
            if inserted:
                inserted_total += 1
        except Exception as exc:
            print(f"⚠️ Erro em {cand.url}: {exc}", file=sys.stderr)

    # Marca relatórios antigos de backfill como já notificados para não disparar spam no WhatsApp
    if args.mark_notified:
        for row in db.get_pending_alerts(min_score=0.0):
            db.mark_notified(row["id"])

    print(f"✅ Backfill concluído: {inserted_total} novos relatórios inseridos em {settings.db_path}")
    return 0


def cmd_ingest_local(args: argparse.Namespace, settings: Settings, db: ReportDatabase) -> int:
    target = Path(args.path)
    files = [target] if target.is_file() else sorted(target.rglob("*"))
    valid_exts = {".pdf", ".html", ".htm", ".txt"}
    inserted = 0

    for fp in files:
        if not fp.is_file() or fp.suffix.lower() not in valid_exts:
            continue
        dl = ingest_local_file(
            fp,
            settings.extracted_dir,
            source=args.source,
            published_at=args.date,
        )
        analysis = analyze_c2_relevance(dl.clean_text)
        iocs = extract_iocs(dl.clean_text)
        rec = ReportRecord(
            report_id=dl.report_id,
            title=dl.inferred_title or fp.stem,
            published_at=dl.inferred_date,
            url=f"local://{fp.name}",
            source=args.source,
            actors=dl.detected_actors,
            malwares=dl.detected_malwares,
            content_type=dl.content_type,
            sha256=dl.sha256,
            raw_path=str(dl.raw_path) if dl.raw_path else None,
            extracted_path=str(dl.extracted_path) if dl.extracted_path else None,
            analysis=analysis,
            iocs=iocs,
        )
        if db.upsert_report(rec):
            inserted += 1
            print(f"📥 Ingerido {fp.name} | score={analysis.score:.1f} | iocs={len(iocs)}")

    print(f"✅ Total ingerido localmente: {inserted}")
    return 0


def cmd_stats(_args: argparse.Namespace, _settings: Settings, db: ReportDatabase) -> int:
    stats = db.get_stats()
    print(json.dumps(stats, indent=2, ensure_ascii=False))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="th-report",
        description="Coletor e triagem de relatórios Threat Intelligence com foco em C2.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_mon = sub.add_parser("monitor", help="Executa monitoramento contínuo via RSS/Sitemap + alerta WhatsApp.")
    p_mon.add_argument("--source", choices=["all", "google", "microsoft", "quimerax"], default="all", help="Fonte(s) a consultar.")
    p_mon.add_argument("--dry-run", action="store_true", help="Imprime alertas sem enviar ao WhatsApp.")
    p_mon.add_argument("--no-notify", action="store_true", help="Apenas coleta e salva no SQLite.")
    p_mon.add_argument("--no-raw", action="store_true", help="Não salva HTML/PDF bruto em data/raw/.")
    p_mon.add_argument("--min-alert-score", type=float, default=None, help="Score mínimo de C2 para notificar.")
    p_mon.add_argument("--max-alerts", type=int, default=3, help="Máximo de alertas WhatsApp por execução (evita rate-limit).")
    p_mon.add_argument("--alert-delay", type=float, default=4.0, help="Pausa em segundos entre envios ao CallMeBot.")

    p_bf = sub.add_parser("backfill", help="Coleta histórica de relatórios desde 2025.")
    p_bf.add_argument("--source", choices=["all", "google", "microsoft", "quimerax"], default="all", help="Fonte(s) do backfill.")
    p_bf.add_argument("--since", default="2025-01-01", help="Data inicial YYYY-MM-DD (padrão: 2025-01-01).")
    p_bf.add_argument("--limit", type=int, default=150, help="Limite máximo de URLs por fonte.")
    p_bf.add_argument("--no-raw", action="store_true", help="Não salva HTML/PDF bruto em data/raw/.")
    p_bf.add_argument(
        "--mark-notified",
        action="store_true",
        default=True,
        help="Marca itens do backfill como notificados para evitar spam no WhatsApp.",
    )

    p_loc = sub.add_parser("ingest-local", help="Ingere PDF/HTML/TXT baixados manualmente.")
    p_loc.add_argument("path", help="Caminho de arquivo ou diretório.")
    p_loc.add_argument("--source", default="local-report", help="Identificador da fonte.")
    p_loc.add_argument("--date", default=None, help="Data opcional YYYY-MM-DD.")

    sub.add_parser("stats", help="Exibe estatísticas do banco SQLite.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    settings = Settings.from_env()
    settings.ensure_dirs()
    db = ReportDatabase(settings.db_path)

    if args.command == "monitor":
        return cmd_monitor(args, settings, db)
    if args.command == "backfill":
        return cmd_backfill(args, settings, db)
    if args.command == "ingest-local":
        return cmd_ingest_local(args, settings, db)
    if args.command == "stats":
        return cmd_stats(args, settings, db)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
