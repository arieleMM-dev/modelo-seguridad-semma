"""Notificaciones seguras mediante Telegram Bot API (Sección 4.5 DevSecOps)."""

from __future__ import annotations

import html
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

TELEGRAM_API_BASE = "https://api.telegram.org"
SEVERITY_ICONS = {
    "critica": "🔴",
    "alta": "🟠",
    "media": "🟡",
    "baja": "🔵",
    "pendiente": "⚪",
}
SEVERITY_ORDER = ("critica", "alta", "media", "baja", "pendiente")


def _esc(value: object) -> str:
    return html.escape(str(value if value is not None else ""), quote=False)


def _sanitize_error(message: str, token: str | None) -> str:
    text = str(message)
    if token:
        text = text.replace(token, "[TOKEN_REDACTADO]")
    return text


def format_alert(
    report: dict,
    *,
    repo: str,
    actor: str,
    pr_number: str,
    source_branch: str,
    target_branch: str,
    run_url: str,
    commit_sha: str | None = None,
    max_items: int = 8,
) -> str:
    """Construye la notificación estructurada (10 campos obligatorios, sin fragmentos de código ni secretos)."""
    findings = report.get("hallazgos", [])
    policy = report.get("politica_bloqueo", {})
    blocking = [item for item in findings if item.get("bloqueante")]
    shown = blocking if blocking else findings

    commit = (commit_sha or report.get("commit") or "no_disponible").strip()
    short_commit = commit[:10] if commit and commit != "no_disponible" else commit

    affected_services = sorted({item.get("microservicio", "raíz") for item in shown}) or ["ninguno"]
    total_vulns = len(findings)
    blocking_count = policy.get("hallazgos_bloqueantes", len(blocking))

    state_label = (
        "Integración rechazada — Merge bloqueado"
        if policy.get("bloquear_merge", bool(blocking))
        else "Análisis completado"
    )

    lines = [
        "🚨 <b>ALERTA DE SEGURIDAD: MERGE BLOQUEADO</b>",
        "",
        f"• <b>Repositorio:</b> <code>{_esc(repo or report.get('proyecto', 'desconocido'))}</code>",
        f"• <b>Desarrollador:</b> <code>{_esc(actor or 'desconocido')}</code>",
        f"• <b>Pull Request:</b> <code>#{_esc(str(pr_number).lstrip('#') or 'N/A')}</code>",
        f"• <b>Commit:</b> <code>{_esc(short_commit)}</code>",
        f"• <b>Integración:</b> <code>{_esc(source_branch or 'N/A')}</code> → <code>{_esc(target_branch or 'N/A')}</code>",
        f"• <b>Microservicios afectados:</b> <code>{_esc(', '.join(affected_services))}</code>",
        "",
        "🔍 <b>Resultados del análisis</b>",
        f"• <b>Total de vulnerabilidades detectadas:</b> <b>{total_vulns}</b> (bloqueantes: <b>{blocking_count}</b>)",
    ]

    ordered = sorted(
        shown,
        key=lambda item: (
            SEVERITY_ORDER.index(item.get("severidad", {}).get("nivel", "pendiente"))
            if item.get("severidad", {}).get("nivel", "pendiente") in SEVERITY_ORDER
            else 99,
            item.get("microservicio", ""),
            item.get("archivo", ""),
            item.get("linea", 0),
        ),
    )

    for idx, item in enumerate(ordered[:max_items], 1):
        sev = item.get("severidad", {}).get("nivel", "pendiente")
        icon = SEVERITY_ICONS.get(sev, "•")
        cats = ", ".join(item.get("categorias_owasp", [])) or "Pendiente"
        desc = item.get("descripcion", "Hallazgo de seguridad")
        service = item.get("microservicio", "raíz")
        location = f"{item.get('archivo', '?')}:{item.get('linea', '?')}"
        lines.append(
            f"{icon} <b>Hallazgo {idx} [{_esc(sev.upper())}]:</b> {_esc(desc)} "
            f"(<code>{_esc(cats)}</code> | <code>{_esc(service)}</code> — <code>{_esc(location)}</code>)"
        )

    remaining = len(ordered) - max_items
    if remaining > 0:
        lines.append(f"• <i>… y {remaining} hallazgo(s) adicional(es) en el reporte adjunto.</i>")

    # Resumir severidades agregadas
    sev_counts = report.get("resumen", {}).get("por_severidad")
    if isinstance(sev_counts, dict) and any(sev_counts.values()):
        parts = [f"{sev}: {sev_counts[sev]}" for sev in SEVERITY_ORDER if sev_counts.get(sev)]
        if parts:
            lines.append(f"• <b>Distribución por severidad:</b> {_esc(' | '.join(parts))}")

    lines.extend([
        "",
        f"🔒 <b>Estado:</b> {_esc(state_label)}",
    ])
    if run_url:
        lines.append(f'🔗 <a href="{html.escape(run_url, quote=True)}">Consultar reporte en GitHub Actions</a>')
    else:
        lines.append("🔗 <b>GitHub Actions:</b> enlace no proporcionado")

    return "\n".join(lines)


def send_telegram_message(
    message: str,
    *,
    token: str,
    chat_id: str,
    api_base: str = TELEGRAM_API_BASE,
    timeout: int = 15,
) -> dict:
    """Envía una notificación por HTTPS a Telegram Bot API sin exponer credenciales."""
    if not token or not token.strip():
        raise ValueError("Falta la credencial TELEGRAM_BOT_TOKEN.")
    if not chat_id or not chat_id.strip():
        raise ValueError("Falta la variable TELEGRAM_CHAT_ID.")
    parsed = urllib.parse.urlparse(api_base)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError("La comunicación con Telegram Bot API debe utilizar HTTPS exclusivamente.")

    url = f"{api_base.rstrip('/')}/bot{token.strip()}/sendMessage"
    payload = json.dumps({
        "chat_id": chat_id.strip(),
        "text": message,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }).encode("utf-8")

    request = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json; charset=utf-8"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8", errors="replace")
            data = json.loads(body)
            if not data.get("ok"):
                raise RuntimeError(f"Telegram rechazó el mensaje: {data.get('description', 'error')}")
            return data
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read().decode("utf-8", errors="replace")[:200]
        except OSError:
            pass
        raise RuntimeError(
            _sanitize_error(f"Error HTTP {exc.code} al notificar por Telegram: {detail}", token)
        ) from None
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise RuntimeError(
            _sanitize_error(f"Error de comunicación con Telegram Bot API: {exc}", token)
        ) from None


def notify_from_report_file(
    report_path: Path,
    *,
    meta_path: Path | None = None,
    repo: str = "",
    actor: str = "",
    pr_number: str = "",
    source_branch: str = "",
    target_branch: str = "",
    run_url: str = "",
    commit_sha: str | None = None,
    only_on_block: bool = True,
    dry_run: bool = False,
    api_base: str = TELEGRAM_API_BASE,
    timeout: int = 15,
) -> tuple[bool, str]:
    """Lee un reporte JSON, genera el mensaje seguro y lo envía por Telegram si corresponde."""
    report = json.loads(report_path.read_text(encoding="utf-8"))
    meta: dict = {}
    if meta_path is not None and meta_path.is_file():
        loaded_meta = json.loads(meta_path.read_text(encoding="utf-8"))
        if isinstance(loaded_meta, dict):
            meta = loaded_meta

    policy = report.get("politica_bloqueo", {})
    should_block = bool(policy.get("bloquear_merge", bool(report.get("hallazgos"))))
    if only_on_block and not should_block:
        return False, "No existen vulnerabilidades bloqueantes; no se requiere notificación."

    resolved_repo = repo or str(meta.get("repository") or "") or os.environ.get("GITHUB_REPOSITORY", report.get("proyecto", ""))
    resolved_actor = actor or str(meta.get("actor") or "") or os.environ.get("GITHUB_ACTOR", "desconocido")
    resolved_pr = pr_number or str(meta.get("pr_number") or "") or os.environ.get("PR_NUMBER", "")
    resolved_source = source_branch or str(meta.get("source_branch") or "") or os.environ.get("GITHUB_HEAD_REF", "")
    resolved_target = target_branch or str(meta.get("target_branch") or "") or os.environ.get("GITHUB_BASE_REF", "")
    resolved_commit = commit_sha or str(meta.get("commit") or "") or None
    resolved_run = run_url or str(meta.get("run_url") or "")
    if not resolved_run and os.environ.get("GITHUB_SERVER_URL") and os.environ.get("GITHUB_REPOSITORY") and os.environ.get("GITHUB_RUN_ID"):
        resolved_run = (
            f"{os.environ['GITHUB_SERVER_URL']}/{os.environ['GITHUB_REPOSITORY']}"
            f"/actions/runs/{os.environ['GITHUB_RUN_ID']}"
        )

    message = format_alert(
        report,
        repo=resolved_repo,
        actor=resolved_actor,
        pr_number=resolved_pr,
        source_branch=resolved_source,
        target_branch=resolved_target,
        run_url=resolved_run,
        commit_sha=resolved_commit,
    )
    if dry_run:
        return False, message

    token = os.environ.get("TELEGRAM_BOT_TOKEN", "")
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "")
    send_telegram_message(message, token=token, chat_id=chat_id, api_base=api_base, timeout=timeout)
    return True, "Notificación de seguridad enviada correctamente por Telegram."
