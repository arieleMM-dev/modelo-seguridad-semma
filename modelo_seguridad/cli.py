"""Interfaz local de análisis y emisión de reportes."""

import argparse
import json
import os
import stat
import sys
from collections import Counter, defaultdict
from pathlib import Path

from .analysis import Analyzer, EXTENSIONS, RULES, analyzer_for, controls_for_language, evidence_tokens, location
from .comparison import compare_reports
from .model import Model
from .modules import LOCAL_LANGUAGES, ModuleContext
from .reports import REPORT_FORMATS, save_report, summarize_findings
from .tsconfig import TypeScriptPaths


IGNORED = {".git", ".venv", "venv", "node_modules", "vendor", "dist", "build",
           "__pycache__", "backups", "coverage"}
MAX_BYTES = 1024 * 1024
CODE_WITHOUT_GRAMMAR = {
    ".sql", ".prisma", ".rb", ".rs", ".cs", ".c", ".h", ".cpp", ".kt", ".swift",
    ".vue", ".svelte", ".astro", ".sh", ".ps1",
}


def file_context(path: Path) -> str:
    name = path.name.lower()
    directories = {part.lower() for part in path.parts[:-1]}
    if (directories & {"test", "tests", "__tests__", "spec", "specs"}
            or name.startswith("test_")
            or name.endswith("_test.go")
            or (path.suffix.lower() in EXTENSIONS and path.stem.lower().endswith((".spec", ".test")))):
        return "prueba"
    if directories & {"migration", "migrations", "migraciones"}:
        return "migracion"
    if directories & {"scripts", "tools", "bin"} or ("prisma" in directories and path.stem.lower() == "seed"):
        return "script"
    if ".config." in name or directories & {"config", "configs"}:
        return "configuracion"
    if directories & {"examples", "samples", "docs", "documentation"}:
        return "auxiliar"
    return "fuente"


def is_redirected(path: Path) -> bool:
    info = path.lstat()
    attributes = getattr(info, "st_file_attributes", 0)
    return stat.S_ISLNK(info.st_mode) or bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def read_source(path: Path, max_bytes: int = MAX_BYTES) -> bytes:
    with path.open("rb") as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"Supera el límite de {max_bytes // (1024 * 1024)} MiB.")
    if b"\x00" in data:
        raise ValueError("Contiene bytes nulos.")
    return data.decode("utf-8-sig").encode("utf-8")


def finding_rank(item: dict) -> tuple[bool, float, int]:
    return (item["estado"] == "hallazgo_potencial", item["puntaje_modelo"] or 0,
            len(item["flujo"]))


def scan(root: Path, model: Model, *, max_bytes: int = MAX_BYTES) -> dict:
    root = root.resolve()
    analyzers: dict[str, Analyzer] = {}
    scanned: Counter = Counter()
    scanned_directories: Counter = Counter()
    context_coverage: dict[str, Counter] = defaultdict(Counter)
    outside_coverage: Counter = Counter()
    file_coverage: dict[str, dict] = {}
    issues: list[dict] = []
    findings_by_operation: dict[tuple, dict] = {}
    observed_controls: dict[tuple, dict] = {}
    method_calls: list[dict] = []
    local_modules: set[Path] = set()
    incomplete_imports: set[tuple[Path, int]] = set()
    excluded = 0

    def record_error(error: OSError) -> None:
        path = Path(error.filename) if error.filename else root
        relative = path.relative_to(root).as_posix()
        reason = type(error).__name__
        issues.append({"archivo": relative, "motivo": reason})
        file_coverage[relative] = {"estado": "error", "motivo": reason}

    def excluded_path(path: Path) -> bool:
        nonlocal excluded
        try:
            reason = ""
            if path.name.startswith("."):
                reason = "Ruta oculta."
            elif path.name.lower() in IGNORED:
                reason = "Carpeta o ruta excluida del recorrido."
            elif is_redirected(path):
                reason = "Enlace o redirección del sistema de archivos."
        except OSError as error:
            record_error(error)
            return True
        if reason:
            file_coverage[path.relative_to(root).as_posix()] = {"estado": "excluido", "motivo": reason}
            excluded += 1
        return bool(reason)

    def eligible_module(path: Path) -> bool:
        if not path.is_relative_to(root):
            return False
        current = root
        try:
            for part in path.relative_to(root).parts:
                current = current / part
                if part.startswith(".") or part.lower() in IGNORED or is_redirected(current):
                    return False
            return path.is_file()
        except OSError:
            return False

    aliases = None
    config = root / "tsconfig.json"
    if eligible_module(config):
        try:
            aliases = TypeScriptPaths(root, read_source(config, max_bytes))
        except (OSError, ValueError, RecursionError) as error:
            issues.append({"archivo": config.name, "motivo": f"Alias de TypeScript omitidos: {error}"})

    for directory, dirs, filenames in os.walk(root, followlinks=False, onerror=record_error):
        current = Path(directory)
        dirs[:] = sorted(name for name in dirs if not excluded_path(current / name))
        for name in sorted(filenames):
            path = current / name
            if excluded_path(path) or not path.is_file():
                continue
            relative_path = path.relative_to(root)
            relative = relative_path.as_posix()
            context = file_context(relative_path)
            suffix = path.suffix.lower()
            language = EXTENSIONS.get(suffix)
            if language is None:
                file_coverage[relative] = {"estado": "sin_soporte", "motivo": "Extensión sin analizador."}
                outside_coverage[suffix or "(sin extensión)"] += 1
                if suffix in CODE_WITHOUT_GRAMMAR:
                    context_coverage[context]["codigo_sin_soporte"] += 1
                continue
            file_record = {"estado": "analizado", "lenguaje": language, "contexto": context,
                           "controles": controls_for_language(language)}
            file_coverage[relative] = file_record
            if language not in analyzers:
                analyzers[language] = analyzer_for(language)
            module_context = (
                ModuleContext(root, path, lambda module: read_source(module, max_bytes),
                              eligible_module, aliases)
                if language in LOCAL_LANGUAGES else None
            )
            try:
                candidates = analyzers[language].analyze(
                    read_source(path, max_bytes), module_context=module_context
                )
            except (OSError, ValueError, RecursionError) as error:
                context_coverage[context]["error_analisis"] += 1
                reason = str(error) if type(error) is ValueError else type(error).__name__
                file_record.update(estado="error", motivo=reason, controles=[])
                issues.append({
                    "archivo": relative,
                    "motivo": reason,
                })
                continue
            scanned[language] += 1
            context_coverage[context]["analizados"] += 1
            directory = relative_path.parts[0] if len(relative_path.parts) > 1 else "(raíz)"
            scanned_directories[directory] += 1
            if module_context is not None:
                file_record["importaciones_sin_resolver"] = len(module_context.incomplete)
                local_modules.update(module_context.loaded)
                incomplete_imports.update(module_context.incomplete)
                method_calls.extend(module_context.method_calls.values())

            def locate(node) -> dict:
                if module_context is not None:
                    return module_context.locate(node)
                return {"archivo": relative, **location(node)}

            for candidate in candidates:
                features = candidate.features
                score = model.score(features)
                status = candidate.status(score, model.threshold)
                if status is None:
                    if candidate.parameter_input is not None:
                        operation = locate(candidate.operation)
                        observed_controls[tuple(operation.values())] = {
                            "control": "sql_parametros_separados",
                            "control_evaluado": candidate.rule,
                            "ubicacion": operation,
                            "origen": locate(candidate.parameter_input),
                            "explicacion": "El texto SQL se mantiene fijo y el dato se envía "
                                           "en un argumento separado.",
                        }
                    continue
                contributions = model.contributions(features)
                details = candidate.details(locate)
                operation = details["ubicacion"]
                actual_path = Path(operation["archivo"])
                finding = {
                    "archivo": operation["archivo"],
                    "lenguaje": EXTENSIONS.get(actual_path.suffix.lower(), language),
                    "contexto_archivo": file_context(actual_path),
                    **details,
                    "flujo": candidate.flow(locate),
                    "estado": status,
                    "justificacion_estado": candidate.assessment(score, model.threshold),
                    "puntaje_modelo": round(score * 100, 2) if features else None,
                    "contribuciones_logit": {
                        key: round(value, 4) for key, value in contributions.items()
                    },
                    "senales_modelo": [
                        {
                            "nombre": name,
                            "ubicacion": candidate.signal_location(name, locate),
                            "tokens_asociados": evidence_tokens(candidate.signal_node(name), limit=12),
                            "peso_logit": round(weight, 4),
                            "aporte_puntos": round(
                                (score - model.score({**features, name: False})) * 100, 2
                            ),
                        }
                        for name, weight in contributions.items()
                    ],
                }
                evidence = details["evidencia"]
                key = (candidate.rule, tuple(operation.values()), evidence["archivo"],
                       evidence["linea"], evidence["columna_byte_utf8"],
                       evidence["linea_fin"], evidence["columna_fin_byte_utf8"])
                previous = findings_by_operation.get(key)
                if previous is None or finding_rank(finding) > finding_rank(previous):
                    findings_by_operation[key] = finding
    findings = list(findings_by_operation.values())
    findings.sort(key=lambda item: (
        item["estado"] != "hallazgo_potencial", -(item["puntaje_modelo"] or 0),
        item["archivo"], item["ubicacion"]["linea"], item["ubicacion"]["columna_byte_utf8"],
    ))
    return {
        "proyecto": root.name or str(root),
        "version_modelo": "0.9.0",
        "version_cobertura": 1,
        "escala_puntaje": "0 a 100, salida del clasificador sin calibración externa",
        "umbral_puntaje": model.threshold * 100,
        "cobertura": {
            "lenguajes": sorted(set(EXTENSIONS.values())),
            "controles": {key: coverage for key, (_, _, coverage) in RULES.items()},
            "archivos": file_coverage,
            "categorias_owasp": sorted({owasp for _, owasp, _ in RULES.values()}),
            "analizados_por_lenguaje": dict(scanned),
            "analizados_por_directorio": dict(scanned_directories),
            "por_contexto": {context: dict(counts) for context, counts in context_coverage.items()},
            "fuera_de_cobertura_por_extension": dict(outside_coverage),
            "entradas_excluidas": excluded,
            "archivos_no_analizados": issues,
            "limite_por_archivo_bytes": max_bytes,
            "modulos_locales_leidos": len(local_modules),
            "importaciones_locales_no_resueltas": len(incomplete_imports),
        },
        "estadisticas": summarize_findings(findings),
        "llamadas_rastreadas": method_calls,
        "controles_observados": list(observed_controls.values()),
        "hallazgos": findings,
    }


def format_report(report: dict) -> str:
    coverage = report["cobertura"]
    findings = report["hallazgos"]
    strong = sum(item["estado"] == "hallazgo_potencial" for item in findings)
    scanned = sum(coverage["analizados_por_lenguaje"].values())
    unsupported = sum(coverage["fuera_de_cobertura_por_extension"].values())
    issues = len(coverage["archivos_no_analizados"])
    lines = [
        f"Proyecto {report['proyecto']!r} | {scanned} archivos analizados | "
        f"{strong} hallazgos potenciales | {len(findings) - strong} por revisar",
        f"Fuera de cobertura: {unsupported} archivos. Omitidos por error: {issues}.",
    ]
    if not scanned:
        lines.append("Cobertura efectiva: 0 archivos.")
    for finding in findings:
        loc, evidence = finding["ubicacion"], finding["evidencia"]
        score = finding["puntaje_modelo"]
        score_text = f"{score:.2f}/100" if score is not None else "sin puntaje"
        lines.extend([
            "",
            f"{finding['archivo']!r}:{loc['linea']}  {finding['cwe']}  "
            f"{finding['estado']}  Puntaje {score_text}  Contexto: {finding['contexto_archivo']}",
            f"  Evidencia en {evidence['archivo']}:{evidence['linea']}: {evidence['fragmento']!r}",
            f"  Motivo: {finding['motivo']}",
            f"  Corrección: {finding['correccion']}",
        ])
        if len({step["archivo"] for step in finding["flujo"]}) > 1:
            trace = " -> ".join(
                f"{step['etapa']} {step['archivo']}:{step['linea']}" for step in finding["flujo"]
            )
            lines.append(f"  Flujo: {trace}")
        if finding["senales_modelo"]:
            signals = ", ".join(
                f"{signal['nombre']} {signal['aporte_puntos']:+.2f}"
                for signal in finding["senales_modelo"]
            )
            lines.append(f"  Aporte de cada señal en puntos del modelo: {signals}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    effective = sys.argv[1:] if argv is None else argv
    if effective[:1] == ["scan"]:
        from .semma.cli import main as scan_main
        return scan_main(effective[1:])
    parser = argparse.ArgumentParser(prog="modelo-seguridad")
    parser.epilog = "Escaneo de microservicios con SEMMA: modelo-seguridad scan --help"
    commands = parser.add_subparsers(required=True)
    command = commands.add_parser("analizar", help="Revisar el código de una carpeta local")
    command.add_argument("ruta", type=Path)
    command.add_argument("--json", action="store_true", help="Imprimir el reporte en JSON")
    command.add_argument("--comparar", metavar="LINEA_BASE.json", type=Path,
                         help="Comparar el análisis con un reporte JSON anterior del mismo proyecto")
    output = command.add_mutually_exclusive_group()
    output.add_argument("--guardar", metavar="ARCHIVO",
                        help="Guardar en reportes/ con un nombre .md, .html o .json")
    output.add_argument("--sin-guardar", action="store_true",
                        help="Mostrar el resultado sin crear un archivo")
    command.add_argument("--max-file-mib", type=int, choices=range(1, 65), default=1,
                         metavar="1-64", help="Límite de MiB por archivo (por defecto 1)")
    args = parser.parse_args(argv)
    if args.guardar is not None:
        filename = Path(args.guardar)
        if (filename.name != args.guardar or any(char in args.guardar for char in "\\/:")
                or filename.suffix.lower() not in REPORT_FORMATS):
            command.error("--guardar requiere un nombre de archivo .md, .html o .json, sin ruta.")
    try:
        root = args.ruta.resolve(strict=True)
        if not root.is_dir():
            parser.error("La ruta debe ser un directorio.")
        baseline = json.loads(args.comparar.read_text(encoding="utf-8-sig")) if args.comparar else None
        report = scan(root, Model.load(), max_bytes=args.max_file_mib * 1024 * 1024)
        if args.comparar is not None:
            report["comparacion"] = compare_reports(baseline, report)
    except (OSError, ValueError, RecursionError, ImportError) as exc:
        print(f"No se pudo completar el análisis: {exc}", file=sys.stderr)
        return 2
    saved = None
    if args.guardar is not None or not (args.json or args.sin_guardar):
        try:
            saved = save_report(report, args.guardar)
        except FileExistsError as exc:
            print(f"El reporte ya existe: {exc.filename}. Usa otro nombre o el nombre automático.",
                  file=sys.stderr)
            return 2
        except OSError as exc:
            print(f"No se pudo guardar el reporte: {exc}", file=sys.stderr)
            return 2
    print(json.dumps(report, ensure_ascii=True, indent=2) if args.json else format_report(report))
    if saved is not None:
        print(f"Reporte guardado en {saved}", file=sys.stderr if args.json else sys.stdout)
    return 0 if report["cobertura"]["analizados_por_lenguaje"] else 2
