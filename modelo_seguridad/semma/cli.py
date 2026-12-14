"""Interfaz de línea de comandos DevSecOps para análisis SEMMA y notificaciones Telegram."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .branch_policy import validate_branch_flow
from .catalog import STANDARDS
from .comparison import compare
from .git_diff import (
    changed_files_from_git,
    changed_lines_from_git,
    current_commit,
    normalize_relative_files,
)
from .hve import HVEReview
from .model import load_model
from .pipeline_kit import DEFAULT_MODEL_REF, DEFAULT_MODEL_REPO, init_pipeline
from .reports import report_paths, write_reports
from .scanner import DEFAULT_BLOCKING_SEVERITIES, SEVERITY_LEVELS, scan
from .stage_runner import STAGES, run_stage
from .telegram import TELEGRAM_API_BASE, notify_from_report_file


def selections(parser, source, valid):
    items = tuple(dict.fromkeys(part.strip() for part in source.split(",")))
    if not items or any(part not in valid for part in items):
        parser.error("Opciones admitidas: " + ", ".join(valid))
    return items


def parse_fail_on(parser, source: str) -> tuple[str, ...]:
    cleaned = source.strip().lower()
    if cleaned in {"ninguna", "none", "off"}:
        return ()
    if cleaned in {"todas", "all"}:
        return SEVERITY_LEVELS
    return selections(parser, cleaned, SEVERITY_LEVELS)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="modelo-seguridad")
    subparsers = parser.add_subparsers(dest="comando", required=True)

    scan_parser = subparsers.add_parser("scan", help="Analizar un repositorio o diff de cambios")
    scan_parser.add_argument("ruta", nargs="?", type=Path, default=Path("."))
    scan_parser.add_argument("--standards", default="owasp2025,api2023")
    scan_parser.add_argument("--format", default="json,html")
    scan_parser.add_argument("--output", type=Path, default=Path("reportes"))
    scan_parser.add_argument("--replace", action="store_true",
                             help="Sobrescribir reportes existentes en el directorio de salida")
    scan_parser.add_argument("--base", "--diff-base", dest="diff_base", default=None, metavar="REF",
                             help="Referencia git base para analizar solo archivos modificados (git diff)")
    scan_parser.add_argument("--head", "--diff-head", dest="diff_head", default="HEAD", metavar="REF",
                             help="Referencia git destino para git diff (por defecto: HEAD)")
    scan_parser.add_argument("--files", default=None, metavar="RUTA1,RUTA2",
                             help="Lista explícita de archivos relativos a analizar manteniendo el contexto")
    scan_parser.add_argument("--files-from", type=Path, default=None, metavar="ARCHIVO",
                             help="Archivo de texto con una ruta relativa por línea a analizar")
    scan_parser.add_argument("--commit", default=None, metavar="SHA",
                             help="Identificador del commit a registrar en el reporte JSON")
    scan_parser.add_argument(
        "--fail-on",
        default=",".join(DEFAULT_BLOCKING_SEVERITIES),
        metavar="SEVERIDADES",
        help="Severidades bloqueantes con código de salida 1 (critica,alta,media,baja,todas,ninguna)",
    )
    scan_parser.add_argument("--model-path", type=Path, default=None, metavar="MODELO.json",
                             help="Ruta alternativa al modelo entrenado SEMMA")
    external = scan_parser.add_mutually_exclusive_group()
    external.add_argument("--hve", action="store_true",
                          help="Comparar automáticamente con HVE Core mediante GitHub Copilot")
    external.add_argument("--comparar-skill", type=Path, metavar="REVISION.json",
                          help="Incluir una revisión externa de OWASP Web 2025")

    tg_parser = subparsers.add_parser(
        "notify-telegram",
        help="Enviar alerta estructurada de seguridad a Telegram desde un reporte JSON",
    )
    tg_parser.add_argument("--report", type=Path, required=True, metavar="ANALISIS.json",
                           help="Ruta al reporte JSON generado por modelo-seguridad scan")
    tg_parser.add_argument("--meta", type=Path, default=None, metavar="META.json",
                           help="Metadatos JSON opcionales de la ejecución de CI (repo, actor, PR, ramas, enlace)")
    tg_parser.add_argument("--repo", default="", help="Nombre del repositorio (owner/repo)")
    tg_parser.add_argument("--actor", default="", help="Desarrollador o usuario de GitHub")
    tg_parser.add_argument("--pr", default="", help="Número del Pull Request")
    tg_parser.add_argument("--source-branch", default="", help="Rama de origen")
    tg_parser.add_argument("--target-branch", default="", help="Rama de destino")
    tg_parser.add_argument("--run-url", default="", help="Enlace a la ejecución de GitHub Actions")
    tg_parser.add_argument("--commit", default=None, help="SHA del commit")
    tg_parser.add_argument("--always", action="store_true",
                           help="Enviar notificación incluso si no existen vulnerabilidades bloqueantes")
    tg_parser.add_argument("--dry-run", action="store_true",
                           help="Mostrar el mensaje formateado sin enviarlo a Telegram")
    tg_parser.add_argument("--soft-fail", action="store_true",
                           help="Registrar errores de envío sin devolver código de error (para no alterar el veredicto)")
    tg_parser.add_argument("--timeout", type=int, default=15, help="Tiempo máximo en segundos")
    tg_parser.add_argument("--api-base", default=TELEGRAM_API_BASE, help=argparse.SUPPRESS)

    branch_parser = subparsers.add_parser(
        "check-branch",
        help="Validar el flujo obligatorio de ramas (feature/* -> dev -> test -> main)",
    )
    branch_parser.add_argument("--source", required=True, help="Rama de origen (head_ref)")
    branch_parser.add_argument("--target", required=True, help="Rama de destino (base_ref)")

    stage_parser = subparsers.add_parser(
        "run-stage",
        help="Ejecutar controles progresivos políglotas por etapa (dev, test, main)",
    )
    stage_parser.add_argument("ruta", nargs="?", type=Path, default=Path("."))
    stage_parser.add_argument("--stage", required=True, choices=STAGES, help="Etapa del pipeline (dev, test, main)")
    stage_parser.add_argument("--report", type=Path, default=None, metavar="ANALISIS.json",
                              help="Reporte JSON final a verificar (usado en etapa main)")

    init_parser = subparsers.add_parser(
        "init-pipeline",
        help="Instalar el kit DevSecOps (GitHub Actions, CODEOWNERS y scripts de protección) en cualquier repositorio",
    )
    init_parser.add_argument("ruta", nargs="?", type=Path, default=Path("."))
    init_parser.add_argument("--model-repo", default=DEFAULT_MODEL_REPO,
                             help="URL del repositorio Git del modelo SEMMA")
    init_parser.add_argument("--model-ref", default=DEFAULT_MODEL_REF,
                             help="Rama, tag o commit del repositorio del modelo SEMMA")
    init_parser.add_argument("--codeowners", default="@arieleMM-dev",
                             help="Usuarios o equipos GitHub para .github/CODEOWNERS (separados por espacio)")
    init_parser.add_argument("--fail-on", default=",".join(DEFAULT_BLOCKING_SEVERITIES),
                             help="Severidades bloqueantes por defecto en el workflow")
    init_parser.add_argument("--force", action="store_true",
                             help="Sobrescribir archivos del kit DevSecOps si ya existen")

    return parser


def _run_scan(parser, args) -> int:
    standards = selections(parser, args.standards, STANDARDS)
    formats = selections(parser, args.format, ("json", "html"))
    blocking_severities = parse_fail_on(parser, args.fail_on)
    if (args.hve or args.comparar_skill) and "owasp2025" not in standards:
        parser.error("La comparación con HVE Core requiere OWASP Web 2025.")
    if args.diff_base and (args.files or args.files_from):
        parser.error("No combines --base con --files o --files-from.")

    try:
        root = args.ruta.resolve(strict=True)
        if not root.is_dir():
            parser.error("La ruta debe ser un directorio.")
        output = args.output.resolve()
        if output == root or root.is_relative_to(output):
            parser.error("Selecciona un directorio de reportes separado de la raíz analizada.")
        report_paths(output, formats, replace=args.replace)

        only_files: set[str] | None = None
        diff_meta: dict | None = None
        if args.diff_base:
            changed_files = changed_files_from_git(root, args.diff_base, args.diff_head)
            changed_lines = changed_lines_from_git(root, args.diff_base, args.diff_head)
            only_files = set(changed_files)
            diff_meta = {
                "modo": "diff",
                "base": args.diff_base,
                "head": args.diff_head,
                "archivos_modificados": changed_files,
                "lineas_modificadas_mapa": changed_lines,
            }
        elif args.files is not None or args.files_from is not None:
            raw_list: list[str] = []
            if args.files is not None:
                raw_list.extend(part for part in args.files.split(",") if part.strip())
            if args.files_from is not None:
                raw_list.extend(
                    line.strip()
                    for line in args.files_from.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                )
            normalized = normalize_relative_files(root, raw_list)
            only_files = set(normalized)
            diff_meta = {
                "modo": "archivos",
                "base": None,
                "head": None,
                "archivos_modificados": normalized,
            }

        commit_sha = current_commit(root, args.commit)
        model = load_model(args.model_path)
        hve = HVEReview() if args.hve else None
        report = scan(
            root,
            model,
            standards,
            output,
            on_source=hve.collect if hve else None,
            only_files=only_files,
            diff_meta=diff_meta,
            commit_sha=commit_sha,
            blocking_severities=blocking_severities,
        )
        if hve:
            metadata, comparison = hve.run(report, progress=lambda message: print(message, flush=True))
            report["revision_hve"] = metadata
            if comparison is not None:
                report["comparacion_skill"] = comparison
        if args.comparar_skill:
            report["comparacion_skill"] = compare(report, args.comparar_skill)
        paths = write_reports(report, output, formats, replace=args.replace)
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as error:
        print(f"Error de ejecución del análisis (código 2): {error}", file=sys.stderr)
        return 2
    except Exception as error:  # noqa: BLE001 — Fail-closed obligatorio (Tabla 1, código 2)
        print(f"Error inesperado durante el análisis (código 2): {type(error).__name__}: {error}", file=sys.stderr)
        return 2

    results = report["resumen"]
    policy = report["politica_bloqueo"]
    scope_mode = report["alcance_analisis"]["modo"]
    print(
        f"Proyecto {report['proyecto']} ({scope_mode}) | {results['microservicios']} microservicios | "
        f"{results['archivos_analizados']} archivos | {results['hallazgos_potenciales']} avisos "
        f"({policy['hallazgos_bloqueantes']} bloqueantes)"
    )
    print(
        f"Resultado: {report['resultado_general'].upper()} | Commit: {report['commit']} | "
        f"Pendientes: {results['pendientes_de_revision']} | Omitidos: {results['archivos_omitidos']}"
    )
    for path in paths:
        print(f"Reporte guardado en {path}")

    if hve:
        metadata = report["revision_hve"]
        print(f"HVE Core | {metadata['estado']} | {len(metadata['archivos_revisados'])} archivos revisados")
        if metadata.get("mensaje"):
            print(metadata["mensaje"], file=sys.stderr)
        if metadata["estado"] == "no_disponible":
            if policy["bloquear_merge"]:
                return 1
            return 3 if (results["archivos_analizados"] or only_files is not None) else 2

    if only_files is None and not results["archivos_analizados"]:
        print("No se encontraron archivos analizables en la ruta indicada.", file=sys.stderr)
        return 2
    return 1 if policy["bloquear_merge"] else 0


def _run_notify_telegram(args) -> int:
    try:
        sent, detail = notify_from_report_file(
            args.report,
            meta_path=args.meta,
            repo=args.repo,
            actor=args.actor,
            pr_number=args.pr,
            source_branch=args.source_branch,
            target_branch=args.target_branch,
            run_url=args.run_url,
            commit_sha=args.commit,
            only_on_block=not args.always,
            dry_run=args.dry_run,
            api_base=args.api_base,
            timeout=args.timeout,
        )
        print(detail)
        return 0 if (sent or args.dry_run or not args.always) else 0
    except Exception as error:  # noqa: BLE001
        print(f"Fallo al enviar notificación por Telegram: {error}", file=sys.stderr)
        return 0 if args.soft_fail else 1


def _run_check_branch(args) -> int:
    decision = validate_branch_flow(args.source, args.target)
    stream = sys.stdout if decision.allowed else sys.stderr
    print(decision.reason, file=stream)
    return 0 if decision.allowed else 1


def _run_stage(args) -> int:
    try:
        root = args.ruta.resolve(strict=True)
        passed, results = run_stage(root, args.stage, report_path=args.report)
    except (OSError, ValueError) as error:
        print(f"Error al ejecutar controles de etapa '{args.stage}': {error}", file=sys.stderr)
        return 2
    for item in results:
        icon = "OK" if item.status == "passed" else "FALLO"
        print(f"[{icon}] ({item.stage.upper()} | {item.service} | {item.control}) {item.detail}")
    return 0 if passed else 1


def _run_init_pipeline(args) -> int:
    try:
        written = init_pipeline(
            args.ruta,
            model_repo=args.model_repo,
            model_ref=args.model_ref,
            codeowners=args.codeowners,
            fail_on=args.fail_on,
            force=args.force,
        )
    except (OSError, ValueError) as error:
        print(f"No se pudo inicializar el pipeline DevSecOps: {error}", file=sys.stderr)
        return 2
    print("Kit DevSecOps instalado correctamente:")
    for path in written:
        print(f"  - {path}")
    return 0


def main(argv=None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.comando == "scan":
        return _run_scan(parser, args)
    if args.comando == "notify-telegram":
        return _run_notify_telegram(args)
    if args.comando == "check-branch":
        return _run_check_branch(args)
    if args.comando == "run-stage":
        return _run_stage(args)
    if args.comando == "init-pipeline":
        return _run_init_pipeline(args)
    return 2
