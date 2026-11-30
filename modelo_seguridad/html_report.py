"""Informe autónomo con fichas de evidencia, cobertura y comparación."""

from collections import defaultdict
from html import escape

from .analysis import RULES, WEAKNESSES
from .comparison import COMPARISON_LABELS
from .reports import CONTEXT_LABELS, STATUS_LABELS, STEP_LABELS


FILE_LABELS = {
    "analizado": "Analizado",
    "error": "Omitido por error",
    "excluido": "Excluido del recorrido",
    "sin_soporte": "Extensión sin soporte",
}
VERIFICATIONS = {
    "sql": "Comprueba que el texto de la consulta se mantenga fijo y que los valores lleguen al "
           "controlador por separado. Si el dato es un identificador SQL, comprueba cómo se selecciona.",
    "jwt_firma": "Comprueba con una prueba de autenticación que el servicio exige una firma válida.",
    "jwt_expiracion": "Comprueba que la sesión se rechace después de su fecha de expiración.",
    "tls_certificado": "Comprueba que el cliente rechace certificados no confiables para el servidor.",
    "deserializacion": "Comprueba que los datos externos se lean con un formato y esquema controlados.",
    "xss_dom": "Comprueba que los datos externos que deban mostrarse como texto se conserven como texto.",
    "recurso_sin_tls": "Comprueba que el navegador cargue el recurso desde una dirección HTTPS válida.",
}

STYLE = """
:root {color-scheme: light; --ink:#16253c; --muted:#52637b; --paper:#fff;
--ground:#f4f6fa; --line:#d9e1ec; --accent:#235495; --highlight:#f7dd93;
--review:#814707; --potential:#8d342d; --observed:#225b48; --code:#edf2fa}
* {box-sizing:border-box}
body {margin:0; color:var(--ink); background:var(--ground); font:1rem/1.6 system-ui,sans-serif}
main {max-width:76rem; margin:auto; padding:2.8rem clamp(1rem,4vw,3.5rem) 4rem}
h1,h2,h3,p,dl,dd {margin:0}
h1 {font-size:2rem; line-height:1.18; letter-spacing:-.03em; overflow-wrap:anywhere}
h2 {font-size:1.35rem; line-height:1.3; margin-bottom:.75rem; letter-spacing:-.015em}
h3 {font-size:1rem; line-height:1.35; margin-bottom:.45rem}
p {max-width:74ch}
a {color:var(--accent); text-underline-offset:.16em}
:focus-visible {outline:2px solid var(--accent); outline-offset:3px}
header {padding-bottom:1.3rem; border-bottom:1px solid var(--line)}
header p {color:var(--muted); margin-top:.5rem}
nav {display:flex; flex-wrap:wrap; gap:.4rem 1.25rem; margin-top:1rem}
section {margin-top:2.2rem; scroll-margin-top:1rem}
.metrics {display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:.5rem 1rem; margin:1.2rem 0 0}
.metrics div {display:flex; gap:.45rem; flex-direction:column; border-top:1px solid var(--line); padding-top:.5rem}
.metrics dt,.muted {color:var(--muted)}
.metrics dd {font-size:1.5rem; font-weight:650; font-variant-numeric:tabular-nums}
.review {color:var(--review)} .potential {color:var(--potential)} .observed {color:var(--observed)}
.help {color:var(--muted); margin:.45rem 0 .9rem}
.finding {margin-bottom:.55rem; background:var(--paper); border:1px solid var(--line); border-radius:.75rem; min-width:0}
summary {padding:.85rem 1rem; cursor:pointer; overflow-wrap:anywhere}
summary strong {margin-left:.25rem}
summary .path {display:block; margin:.25rem 0 0 1.05rem; color:var(--muted)}
.finding .content {padding:0 1rem 1rem}
.subhead {margin-top:1.15rem}
code {font-family:ui-monospace,Consolas,monospace; font-size:.9em; overflow-wrap:anywhere}
pre {margin:.5rem 0 .7rem; white-space:pre-wrap; overflow-wrap:anywhere; background:var(--code);
padding:.85rem 1rem; border-radius:.45rem}
mark {background:var(--highlight); color:var(--ink); border-radius:.15rem}
.chart-grid {display:grid; grid-template-columns:1fr 1.35fr; gap:.9rem 1.6rem; margin:1.1rem 0}
.chart-grid > div {min-width:0}
.track {position:relative; height:.75rem; background:var(--code); border-radius:.2rem; overflow:hidden}
.bar {position:absolute; top:0; height:100%; background:var(--accent)}
.threshold,.zero {position:absolute; width:2px; height:100%; background:var(--muted)}
.score-labels {position:relative; display:flex; justify-content:space-between; font-size:.87rem; margin-top:.2rem}
.score-labels .label {position:absolute; transform:translateX(-50%)}
.signal {display:grid; grid-template-columns:minmax(0,1fr) minmax(4rem,1fr) auto;
align-items:center; gap:.6rem; margin-bottom:.45rem}
.signal .number {font-size:.87rem; font-variant-numeric:tabular-nums; min-width:5.5em; text-align:right}
.signal-tokens {grid-column:1/-1; color:var(--muted); margin-top:-.45rem; font-size:.88rem}
.facts {display:grid; grid-template-columns:max-content minmax(0,1fr); gap:.45rem 1rem}
.facts dt {font-weight:650}
ol,ul {margin:.35rem 0; padding-left:1.45rem}
li {overflow-wrap:anywhere}
.table-wrap {overflow-x:auto; margin:.8rem 0; background:var(--paper)}
table {width:100%; border-collapse:collapse; text-align:left; font-size:.92rem}
th,td {border-bottom:1px solid var(--line); padding:.6rem .65rem; vertical-align:top}
th {background:var(--code); white-space:nowrap}
td {overflow-wrap:anywhere} td:first-child {max-width:28rem}
.coverage-controls {margin-top:.35rem; display:block}
.search {margin-top:.9rem}
.search label {display:block; font-weight:650}
.search input {font:inherit; color:var(--ink); background:var(--paper); border:1px solid var(--muted);
border-radius:.35rem; padding:.38rem .6rem; width:min(100%,29rem)}
.search output {display:block; font-size:.9rem; color:var(--muted); margin-top:.25rem}
@media (max-width:40rem) {
main {padding-top:1.6rem}
.metrics {grid-template-columns:repeat(2,minmax(0,1fr))}
.chart-grid,.facts {grid-template-columns:1fr}
.facts {gap:.28rem} .facts dd {margin-bottom:.4rem}
td:first-child {min-width:9rem}
}
@media print {
body {background:#fff} main {max-width:none; padding:0}
nav,.search {display:none} .finding {break-inside:avoid} details:not([open]) > summary {margin:0}
}
"""

FILTER_SCRIPT = r"""
const field = document.getElementById("file-search");
const count = document.getElementById("coverage-count");
const rows = Array.from(document.querySelectorAll("#coverage-files tbody tr"),
  (row) => [row, row.textContent.toLowerCase()]);
field.addEventListener("input", () => {
  const terms = field.value.trim().toLowerCase().split(/\s+/);
  let visible = 0;
  for (const [row, text] of rows) {
    const match = terms.every((term) => text.includes(term));
    row.hidden = !match;
    visible += Number(match);
  }
  count.textContent = visible + " de " + rows.length + " rutas";
});
"""


def code(value: str) -> str:
    return f"<code>{escape(value)}</code>"


def place(point: dict) -> str:
    return code(f"{point['archivo']}:{point['linea']}:{point['columna_byte_utf8']}")


def table(headers: tuple[str, ...], rows: list[tuple[str, ...]], *, identifier: str = "") -> str:
    head = "".join(f'<th scope="col">{escape(value)}</th>' for value in headers)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    attr = f' id="{identifier}"' if identifier else ""
    return f'<div class="table-wrap" tabindex="0" role="region" aria-label="{escape(headers[0], quote=True)}"><table{attr}><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def highlighted_statement(item: dict) -> str:
    statement = item["sentencia"]
    operation, evidence = item["ubicacion"], item["evidencia"]
    rendered = escape(statement)
    if operation["archivo"] == evidence["archivo"]:
        # Tree-sitter usa columnas medidas en bytes de UTF-8.
        buffer = statement.encode("utf-8")
        row_offsets = [0, *(index + 1 for index, byte in enumerate(buffer) if byte == 10)]
        start, stop = evidence["linea"] - operation["linea"], evidence["linea_fin"] - operation["linea"]
        if 0 <= start <= stop < len(row_offsets):
            first_column = operation["columna_byte_utf8"] - 1
            left = row_offsets[start] + evidence["columna_byte_utf8"] - 1 - (first_column if start == 0 else 0)
            right = row_offsets[stop] + evidence["columna_fin_byte_utf8"] - 1 - (first_column if stop == 0 else 0)
            if 0 <= left < right <= len(buffer):
                before, match, after = (escape(part.decode("utf-8"))
                                        for part in (buffer[:left], buffer[left:right], buffer[right:]))
                rendered = f"{before}<mark>{match}</mark>{after}"
    suffix = "\n…" if item["sentencia_recortada"] else ""
    return f"<pre><code>{rendered}{suffix}</code></pre>"


def score_chart(score: float | None, threshold: float) -> str:
    if score is None:
        return "<p>Puntaje sin asignar.</p>"
    label = f"Puntaje {score:.2f} de 100. Umbral {threshold:g}."
    return (f'<div class="track" role="img" aria-label="{label}">'
            f'<span class="bar" style="left:0;width:{score:g}%"></span>'
            f'<span class="threshold" style="left:{threshold:g}%"></span></div>'
            f'<div class="score-labels"><span>0</span><span class="label" style="left:{threshold:g}%">Umbral {threshold:g}</span>'
            '<span>100</span></div>')


def signal_chart(signals: list[dict]) -> str:
    if not signals:
        return "<p>Sin señales ponderadas para este aviso.</p>"
    rows = []
    for signal in signals:
        points = signal["aporte_puntos"]
        left = 50 + min(points, 0) / 2
        width = abs(points) / 2
        tokens = ", ".join(code(token["texto"]) for token in signal["tokens_asociados"])
        rows.append(f'<div class="signal">{code(signal["nombre"])}<span class="track" aria-hidden="true">'
                    f'<span class="zero" style="left:50%"></span><span class="bar" style="left:{left:g}%;width:{width:g}%"></span></span>'
                    f'<span class="number">{points:+.2f} pt</span>'
                    f'<span class="signal-tokens">{place(signal["ubicacion"])} · {tokens}</span></div>')
    return "".join(rows) + '<p class="help">Cambio en puntos al retirar cada señal. Su ubicación identifica los tokens relacionados.</p>'


def finding_card(item: dict, threshold: float, opening: bool) -> str:
    status = STATUS_LABELS[item["estado"]]
    status_style = "potential" if item["estado"] == "hallazgo_potencial" else "review"
    evidence = item["evidencia"]
    score = item["puntaje_modelo"]
    score_text = f"{score:.2f}/100" if score is not None else "Sin puntaje"
    cwe = escape(item["cwe"])
    reference = f'<a href="https://cwe.mitre.org/data/definitions/{int(item["cwe"][4:])}.html">{cwe}</a>'
    shown = {"evidencia": "Fragmento de evidencia de la ficha", "operacion": "Sentencia de la ficha"}
    flow = "".join(f"<li>{shown[step['etapa']]}</li>" if step["etapa"] in shown
                   else f"<li>{STEP_LABELS[step['etapa']]} · {place(step)}</li>"
                   for step in item["flujo"])
    return f"""<details class="finding"{' open' if opening else ''}>
<summary><strong>{escape(item['nombre_debilidad'])} · {cwe}</strong> ·
<span class="{status_style}">{status}</span> · {score_text}
<span class="path">{place(item['ubicacion'])} · {CONTEXT_LABELS[item['contexto_archivo']]}</span></summary>
<div class="content">
<h3 class="subhead">Sentencia analizada</h3>{highlighted_statement(item)}
<p class="muted">Evidencia en {place(evidence)} · {code(evidence['fragmento'])}</p>
<div class="chart-grid">
<div><h3>Puntaje de la sentencia</h3>{score_chart(score, threshold)}</div>
<div><h3>Aporte de las señales</h3>{signal_chart(item['senales_modelo'])}</div></div>
<dl class="facts">
<dt>Qué significa</dt><dd>{escape(item['que_significa_cwe'])} {reference} · OWASP {escape(item['owasp'])}</dd>
<dt>Por qué se señaló</dt><dd>{escape(item['motivo'])} {escape(item['justificacion_estado'])}</dd>
<dt>Impacto potencial</dt><dd>{escape(item['impacto_potencial'])}</dd>
<dt>Corrección sugerida</dt><dd>{escape(item['correccion'])}</dd>
<dt>Cómo comprobarla</dt><dd>{VERIFICATIONS[item['control']]}</dd>
</dl><h3 class="subhead">Flujo identificado</h3><ol>{flow}</ol>
</div></details>"""


def coverage_table(report: dict) -> str:
    outcomes = defaultdict(set)
    for finding in report["hallazgos"]:
        outcomes[finding["archivo"], finding["control"]].add(STATUS_LABELS[finding["estado"]])
    for protection in report["controles_observados"]:
        outcomes[protection["ubicacion"]["archivo"], protection["control_evaluado"]].add("Protección observada")
    rows = []
    for path, item in sorted(report["cobertura"]["archivos"].items()):
        controls = []
        for control in item.get("controles", []):
            name = WEAKNESSES[RULES[control][0]][0]
            states = " · ".join(sorted(outcomes[path, control])) or "Sin avisos"
            controls.append(f"<li>{name} · {states}</li>")
        results = f"<ul>{''.join(controls)}</ul>" if controls else escape(item.get("motivo", ""))
        unknown = item.get("importaciones_sin_resolver", 0)
        note = f'<small class="coverage-controls">Importaciones sin resolver · {unknown}</small>' if unknown else ""
        context = CONTEXT_LABELS.get(item.get("contexto"), "")
        rows.append((code(path), escape(item.get("lenguaje", "")), context, FILE_LABELS[item["estado"]], results + note))
    return (
        '<details><summary>Controles y perfiles admitidos</summary>'
        + table(("Control", "Alcance"), [
            (WEAKNESSES[RULES[control][0]][0], escape(", ".join(profiles)))
            for control, profiles in report["cobertura"]["controles"].items()
        ]) + '</details>'
        +
        '<div class="search"><label for="file-search">Buscar por archivo, lenguaje o control</label>'
        '<input id="file-search" type="search" autocomplete="off">'
        f'<output id="coverage-count" aria-live="polite" for="file-search">{len(rows)} rutas</output></div>'
        + table(("Archivo o ruta", "Lenguaje", "Contexto", "Estado", "Control y resultado"), rows,
                identifier="coverage-files")
    )


def comparison_section(comparison: dict) -> str:
    def location_cell(item: dict | None) -> str:
        return f"{place(item['ubicacion'])}<br>{STATUS_LABELS[item['estado']]}" if item else "Sin aviso asociado"

    rows = [
        (COMPARISON_LABELS[item["resultado"]], escape((item["actual"] or item["anterior"])["nombre_debilidad"]),
         location_cell(item["anterior"]), location_cell(item["actual"]), escape(item["motivo"]))
        for item in comparison["casos"]
    ]
    counts = " · ".join(f"{label} <strong>{comparison['conteos'][key]}</strong>"
                        for key, label in COMPARISON_LABELS.items())
    detail = table(("Resultado", "Debilidad", "Antes", "Ahora", "Motivo"), rows) if rows else "<p>Ambas ejecuciones quedaron sin avisos.</p>"
    return (f'<section id="comparacion"><h2>Comparación con la ejecución anterior</h2>'
            f'<p>Línea base · {code(comparison["proyecto_base"])}</p><p>{counts}</p>'
            '<p class="help">La comparación enlaza la misma ruta, control y evidencia textual. '
            'Los cambios de código pueden aparecer como evidencia nueva. Confirma las correcciones '
            'sin evidencia repetida con una prueba del control.</p>' + detail + "</section>")


def format_html(report: dict) -> str:
    findings = report["hallazgos"]
    protections = report["controles_observados"]
    files = report["cobertura"]["archivos"]
    analyzed = sum(value["estado"] == "analizado" for value in files.values())
    potential = sum(value["estado"] == "hallazgo_potencial" for value in findings)
    cards = "".join(finding_card(item, report["umbral_puntaje"], index == 0)
                    for index, item in enumerate(findings))
    if not cards:
        cards = "<p>La ejecución no emitió avisos. Consulta los archivos y controles cubiertos.</p>"
    protection_rows = [(place(item["ubicacion"]), place(item["origen"]), escape(item["explicacion"]))
                       for item in protections]
    observed = (table(("Operación", "Entrada", "Protección observada"), protection_rows)
                if protection_rows else "<p>La ejecución no registró protecciones explícitas para los patrones instrumentados.</p>")
    edges = table(("Entrada", "Llamada", "Método de destino"), [
        (place(item["origen"]), place(item["llamada"]), code(item["metodo"]) + " · " + place(item["destino"]))
        for item in report["llamadas_rastreadas"]
    ]) if report["llamadas_rastreadas"] else ""
    comparison = report.get("comparacion")
    comparison_link = '<a href="#comparacion">Comparación</a>' if comparison else ""
    project = escape(report["proyecto"])
    return f"""<!doctype html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Informe de seguridad · {project}</title><style>{STYLE}</style></head>
<body><main><header><h1>Informe de seguridad · {project}</h1>
<p>Análisis estático con Modelo Seguridad v{escape(report['version_modelo'])}</p>
<nav aria-label="Secciones del informe"><a href="#hallazgos">Hallazgos</a><a href="#protecciones">Protecciones observadas</a>
<a href="#cobertura">Cobertura por archivo</a>{comparison_link}</nav>
<dl class="metrics"><div><dt>Archivos analizados</dt><dd>{analyzed}</dd></div>
<div><dt>Hallazgos potenciales</dt><dd class="potential">{potential}</dd></div>
<div><dt>Requieren revisión</dt><dd class="review">{len(findings)-potential}</dd></div>
<div><dt>Protecciones observadas</dt><dd class="observed">{len(protections)}</dd></div></dl></header>
<section id="hallazgos"><h2>Hallazgos y avisos</h2>
<p class="help">El puntaje de 0 a 100 es la salida del clasificador. La decisión combina el puntaje con la evidencia disponible.</p>
{cards}</section>
<section id="protecciones"><h2>Protecciones observadas</h2>{observed}</section>
{comparison_section(comparison) if comparison else ''}
<section id="cobertura"><h2>Cobertura por archivo y control</h2>
<p class="help">«Sin avisos» indica que el control no emitió avisos para el archivo dentro de los patrones admitidos.
Las carpetas excluidas aparecen como una ruta y el recorrido omite su contenido.</p>
{coverage_table(report)}</section>
{f'<section><h2>Llamadas con datos de entrada</h2>{edges}</section>' if edges else ''}
</main><script>{FILTER_SCRIPT}</script></body></html>
"""
