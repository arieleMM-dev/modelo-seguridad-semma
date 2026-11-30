"""Reportes locales en Markdown y JSON."""

import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from urllib.parse import quote

from .comparison import COMPARISON_LABELS

from .charts import format_charts


STATUS_LABELS = {
    "hallazgo_potencial": "Hallazgo potencial",
    "requiere_revision": "Requiere revisión",
}
STEP_LABELS = {"entrada": "Entrada", "llamada": "Llamada",
               "evidencia": "Evidencia", "operacion": "Operación"}
CONTEXT_LABELS = {
    "fuente": "Código de aplicación",
    "prueba": "Pruebas",
    "script": "Scripts y utilidades",
    "migracion": "Migraciones",
    "configuracion": "Configuración",
    "auxiliar": "Código auxiliar",
}
REPORT_FORMATS = {".md", ".html", ".json"}


def backtick_fence(value: str, minimum: int = 1) -> str:
    longest = max((len(match.group()) for match in re.finditer(r"`+", value)), default=0)
    return "`" * max(minimum, longest + 1)


def inline_code(value: str) -> str:
    safe = value.replace("\r", r"\r").replace("\n", r"\n")
    fence = backtick_fence(safe)
    return f"{fence} {safe} {fence}" if safe else "∅"


def position(location: dict) -> str:
    return inline_code(
        f"{location['archivo']}:{location['linea']}:{location['columna_byte_utf8']}"
    )


def breakdown(counts: dict) -> str:
    return ", ".join(f"{inline_code(name)} ({count})" for name, count in sorted(counts.items())) or "—"


def signal_bars(signals: list[dict]) -> list[str]:
    width = 14
    maximum = max(abs(item["aporte_puntos"]) for item in signals) or 1
    label_width = max(len(item["nombre"]) for item in signals)
    rows = ["```text", f"{'Señal':<{label_width}}  {'Aporte al puntaje':^{width * 2 + 1}}"]
    for signal in signals:
        contribution = signal["aporte_puntos"]
        size = max(1, round(abs(contribution) * width / maximum)) if contribution else 0
        left = "█" * size if contribution < 0 else ""
        right = "█" * size if contribution > 0 else ""
        rows.append(f"{signal['nombre']:<{label_width}}  {left:>{width}}│{right:<{width}}  {contribution:+.2f} pt")
    return [*rows, "```", ""]


def summarize_findings(findings: list[dict]) -> dict:
    contexts: dict[str, Counter] = defaultdict(Counter)
    evidence_by_context: dict[str, set] = defaultdict(set)
    cwes: Counter = Counter()
    for finding in findings:
        context = finding["contexto_archivo"]
        contexts[context][finding["estado"]] += 1
        cwes[finding["cwe"]] += 1
        evidence = finding["evidencia"]
        evidence_by_context[context].add((
            finding["control"], evidence["archivo"], evidence["linea"], evidence["columna_byte_utf8"],
            evidence["linea_fin"], evidence["columna_fin_byte_utf8"],
        ))
    return {
        "por_contexto": {
            context: {**counts, "evidencias_distintas": len(evidence_by_context[context])}
            for context, counts in contexts.items()
        },
        "por_cwe": dict(cwes),
        "evidencias_distintas": sum(len(items) for items in evidence_by_context.values()),
    }


def chart_rows(report: dict) -> list[tuple[str, int, int, int]]:
    scopes = report["cobertura"]["por_contexto"]
    stats = report["estadisticas"]["por_contexto"]
    rows = []
    for context, label in CONTEXT_LABELS.items():
        if context == "fuente" or context in scopes:
            outcomes = stats.get(context, {})
            rows.append((label, scopes.get(context, {}).get("analizados", 0),
                         outcomes.get("hallazgo_potencial", 0),
                         outcomes.get("requiere_revision", 0)))
    return rows


def format_markdown(report: dict, chart_name: str) -> str:
    coverage = report["cobertura"]
    findings = report["hallazgos"]
    potential = sum(item["estado"] == "hallazgo_potencial" for item in findings)
    scanned = sum(coverage["analizados_por_lenguaje"].values())
    unsupported = sum(coverage["fuera_de_cobertura_por_extension"].values())
    issues = coverage["archivos_no_analizados"]
    statistics = report["estadisticas"]
    by_context = statistics["por_contexto"]
    scopes = coverage["por_contexto"]
    lines = [
        "# Reporte de seguridad del código fuente",
        "",
        f"**Proyecto** · {inline_code(report['proyecto'])}  ",
        f"**Versión del modelo** · {report['version_modelo']}",
        "",
        "## Resumen",
        "",
        f"- Archivos analizados · **{scanned}**",
        f"- Hallazgos potenciales · **{potential}**",
        f"- Casos que requieren revisión · **{len(findings) - potential}**",
        f"- Evidencias distintas · **{statistics['evidencias_distintas']}**",
        f"- Archivos con extensión fuera de cobertura · **{unsupported}**",
        f"- Archivos o rutas omitidos por error · **{len(issues)}**",
        "",
        "El puntaje de 0 a 100 expresa la salida del modelo sin calibración externa. "
        f"El umbral de hallazgo potencial es {report['umbral_puntaje']:g}, "
        "junto con evidencia suficiente para el control. Verifica el contexto del código "
        "antes de confirmar un hallazgo.",
        "",
        "## Estadísticas por contexto",
        "",
        f"![Gráficas de archivos y operaciones señaladas por contexto](./{quote(chart_name)})",
        "",
        "| Contexto | Archivos analizados | Con error | Código sin soporte | Hallazgos potenciales | Revisiones | Evidencias distintas |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for context, label in CONTEXT_LABELS.items():
        if context != "fuente" and context not in scopes:
            continue
        covered = scopes.get(context, {})
        outcomes = by_context.get(context, {})
        lines.append(
            f"| {label} | {covered.get('analizados', 0)} | {covered.get('error_analisis', 0)} "
            f"| {covered.get('codigo_sin_soporte', 0)} | {outcomes.get('hallazgo_potencial', 0)} "
            f"| {outcomes.get('requiere_revision', 0)} | {outcomes.get('evidencias_distintas', 0)} |"
        )
    lines.extend([
        "",
        "El contexto se estima por la ruta. Las operaciones se cuentan por llamada. "
        "Varias llamadas pueden compartir una evidencia. La columna de código sin soporte "
        "incluye extensiones conocidas de código y esquemas, como SQL y Prisma.",
        "",
        f"**Operaciones señaladas por CWE** · {breakdown(statistics['por_cwe'])}",
        "",
        "## Detalle de operaciones señaladas",
        "",
    ])
    if not scanned:
        lines.append("No se analizó ningún archivo. Revisa la cobertura y los errores al final del reporte.")
    elif not findings:
        lines.append("No se detectaron hallazgos en los archivos y controles analizados.")
    ordered = sorted(findings, key=lambda item: tuple(CONTEXT_LABELS).index(item["contexto_archivo"]))
    previous_context = None
    for number, finding in enumerate(ordered, 1):
        context = finding["contexto_archivo"]
        if context != previous_context:
            lines.extend([f"### {CONTEXT_LABELS[context]}", ""])
            previous_context = context
        evidence = finding["evidencia"]
        fragment = evidence["fragmento"]
        fence = backtick_fence(fragment, minimum=3)
        score = finding["puntaje_modelo"]
        score_text = f"{score:.2f}/100" if score is not None else "Sin puntaje asignado"
        lines.extend([
            f"#### {number}. {finding['cwe']} · {STATUS_LABELS[finding['estado']]} · {finding['nombre_debilidad']}",
            "",
            f"- **Operación** · {position(finding['ubicacion'])}",
            f"- **Lenguaje** · {inline_code(finding['lenguaje'])}",
            f"- **Control** · {inline_code(finding['control'])} · OWASP {finding['owasp']}",
            f"- **Qué significa** · {finding['que_significa_cwe']} "
            f"[Ficha de {finding['cwe']}]({finding['referencia_cwe']})",
            f"- **Puntaje del modelo** · {score_text}",
            f"- **Por qué tiene este estado** · {finding['justificacion_estado']}",
            f"- **Motivo** · {finding['motivo']}",
            f"- **Impacto potencial** · {finding['impacto_potencial']}",
            f"- **Corrección sugerida** · {finding['correccion']}",
            "",
            f"**Evidencia en** {position(evidence)}",
            "",
            fence,
            fragment,
            fence,
            "",
        ])
        if evidence["tokens"]:
            tokens = ", ".join(inline_code(token["texto"]) for token in evidence["tokens"])
            lines.extend([f"**Tokens de la evidencia** · {tokens}", ""])
        if finding["flujo"]:
            lines.extend(["**Flujo identificado**", ""])
            lines.extend(
                f"- {STEP_LABELS[step['etapa']]} · {position(step)}" for step in finding["flujo"]
            )
            lines.append("")
        if finding["senales_modelo"]:
            signals = finding["senales_modelo"]
            lines.extend(["**Señales que influyen en el puntaje**", "", *signal_bars(signals)])
            lines.extend([
                "Cada barra muestra el cambio en puntos al retirar esa señal por separado. "
                "Los tokens ubican la evidencia de la señal. Una señal puede asociarse a varios tokens.",
                "",
            ])
            lines.extend(
                f"- {inline_code(signal['nombre'])} en {position(signal['ubicacion'])} "
                f"· {signal['aporte_puntos']:+.2f} puntos · peso {signal['peso_logit']:+.4f} en logit"
                f" · Tokens {', '.join(inline_code(token['texto']) for token in signal['tokens_asociados']) or '—'}"
                for signal in signals
            )
            lines.append("")
    if report["controles_observados"]:
        lines.extend(["", "## Controles observados", ""])
        lines.extend(
            f"- {position(item['ubicacion'])} · {item['explicacion']} Entrada en {position(item['origen'])}"
            for item in report["controles_observados"]
        )
    if report["llamadas_rastreadas"]:
        lines.extend([
            "", "## Llamadas con datos de entrada", "",
            "Estas llamadas muestran la propagación que pudo seguir el análisis estático. "
            "La autorización sobre el recurso requiere revisar la política y los controles del proyecto.",
            "",
        ])
        lines.extend(
            f"- Entrada en {position(item['origen'])} · llamada en {position(item['llamada'])} "
            f"· método {inline_code(item['metodo'])} en {position(item['destino'])}"
            for item in report["llamadas_rastreadas"]
        )
    if "comparacion" in report:
        comparison = report["comparacion"]
        lines.extend(["", "## Comparación con la ejecución anterior", ""])
        lines.extend(f"- {label} · {comparison['conteos'][key]}"
                     for key, label in COMPARISON_LABELS.items())
        lines.append("")
        for item in comparison["casos"]:
            finding = item["actual"] or item["anterior"]
            lines.append(f"- {COMPARISON_LABELS[item['resultado']]} · {finding['cwe']} · "
                         f"{position(finding['ubicacion'])} · {item['motivo']}")
    lines.extend([
        "",
        "## Cobertura del análisis",
        "",
        f"- Analizados por lenguaje · {breakdown(coverage['analizados_por_lenguaje'])}",
        f"- Analizados por carpeta principal · {breakdown(coverage['analizados_por_directorio'])}",
        f"- Fuera de cobertura por extensión · {breakdown(coverage['fuera_de_cobertura_por_extension'])}",
        f"- Entradas excluidas · {coverage['entradas_excluidas']}",
        f"- Módulos locales leídos · {coverage['modulos_locales_leidos']}",
        f"- Importaciones locales sin resolver · {coverage['importaciones_locales_no_resueltas']}",
        f"- Límite por archivo · {coverage['limite_por_archivo_bytes'] / (1024 * 1024):g} MiB",
        "",
        "### Controles y lenguajes admitidos",
        "",
    ])
    lines.extend(
        f"- {inline_code(control)} · {', '.join(languages)}"
        for control, languages in coverage["controles"].items()
    )
    if issues:
        lines.extend(["", "### Omisiones por error", ""])
        lines.extend(
            f"- {inline_code(issue['archivo'])} · {inline_code(issue['motivo'])}" for issue in issues
        )
    return "\n".join(lines) + "\n"


def report_directory() -> Path:
    source_root = Path(__file__).resolve().parent.parent
    environment_root = Path(sys.prefix).resolve().parent
    for folder in (source_root, environment_root):
        if (folder / "pyproject.toml").is_file() and (folder / "modelo_seguridad").is_dir():
            return folder / "reportes"
    return Path.cwd() / "reportes"


def default_report_name(project: str) -> str:
    name = re.sub(r"[^a-zA-Z0-9_-]+", "-", project).strip("-")[:64] or "proyecto"
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    return f"reporte-{name}-{stamp}.md"


def save_report(report: dict, name: str | None = None) -> Path:
    path = report_directory() / (name or default_report_name(report["proyecto"]))
    files = {}
    if path.suffix.lower() == ".json":
        files[path] = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    elif path.suffix.lower() == ".html":
        from .html_report import format_html
        files[path] = format_html(report)
    else:
        chart_path = path.with_suffix(".svg")
        files[path] = format_markdown(report, chart_path.name)
        files[chart_path] = format_charts(chart_rows(report))
    path.parent.mkdir(parents=True, exist_ok=True)
    created = []
    try:
        for destination, content in files.items():
            with destination.open("x", encoding="utf-8", newline="\n") as output:
                created.append(destination)
                output.write(content)
    except OSError:
        for destination in created:
            destination.unlink(missing_ok=True)
        raise
    return path.absolute()
