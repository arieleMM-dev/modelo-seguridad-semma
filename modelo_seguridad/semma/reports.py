"""Informes HTML autónomos de SEMMA y exportación JSON."""

import json
from base64 import b64encode
from collections import Counter
from hashlib import sha256
from html import escape

from .comparison import METHODS


STATES = {
    "requiere_verificacion": "Requiere verificación",
    "pendiente_de_revision": "Pendiente de revisión",
    "con_patrones_entrenados": "Con patrones entrenados",
    "no_evaluada": "No evaluada",
}
FILE_TYPES = {
    "codigo_fuente": "Código fuente",
    "configuracion": "Configuración",
    "contenedor": "Contenedores",
    "definicion_api": "Definición de API",
    "manifiesto_dependencias": "Dependencias",
}
MODEL_LABELS = {
    "regresion_logistica": "Regresión logística",
    "svm_lineal": "SVM lineal calibrado",
    "random_forest": "Random Forest",
    "extra_trees": "Extra Trees",
}
STANDARD_LABELS = {"owasp2025": "OWASP Web 2025", "api2023": "OWASP API 2023"}

STYLE = """
:root {
  color-scheme: dark;
  --bg: #15161c; --panel: #1f212a; --deep: #181a21; --hover: #2b2e3a;
  --line: #393d4a; --text: #f3f1f5; --muted: #b3b6c4;
  --accent: #efaa90; --gold: #e7cc8d; --teal: #8ad1c0; --blue: #aabde2;
  --mono: Consolas, "Cascadia Mono", ui-monospace, monospace;
}
* { box-sizing: border-box; }
[hidden] { display: none !important; }
body { margin: 0; background: var(--bg); color: var(--text); font: 15px/1.5 system-ui, sans-serif; }
a { color: var(--blue); text-underline-offset: .2em; }
a:hover { color: var(--text); }
:focus-visible { outline: 2px solid var(--gold); outline-offset: 3px; }
h1, h2, h3, p, dl, dd { margin: 0; }
h1, h2, h3, strong, code { overflow-wrap: anywhere; }
h1 { font-size: clamp(1.85rem, 4vw, 2.7rem); letter-spacing: -.035em; line-height: 1.12; }
h2 { font-size: 1.25rem; letter-spacing: -.015em; }
h3 { font-size: .94rem; }
main { min-width: 0; }
.masthead {
  min-height: 56px; padding: 10px 22px; background: var(--deep); border-bottom: 1px solid var(--line);
  display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;
}
.wordmark { display: flex; gap: 10px; align-items: center; color: var(--text); font-weight: 700; text-decoration: none; }
.wordmark::before { content: ""; width: 13px; height: 13px; background: var(--accent); border-radius: 2px; transform: rotate(45deg); }
.masthead .muted { font-size: .85rem; }
.layout { display: grid; grid-template-columns: 228px minmax(0, 1fr); max-width: 1540px; margin: auto; }
aside { background: var(--deep); border-right: 1px solid var(--line); min-width: 0; }
.side { position: sticky; top: 0; padding: 20px 14px; }
.side nav { display: grid; gap: 3px; }
.side nav a, .service-button { display: flex; align-items: center; min-height: 44px; padding: 8px 10px; border-radius: 5px; }
.side nav a { text-decoration: none; color: var(--muted); }
.side nav a:hover, .service-button:hover { color: var(--text); background: var(--hover); }
.side h2 { color: var(--muted); font-size: .8rem; margin: 19px 10px 5px; }
.side hr { border: 0; border-top: 1px solid var(--line); margin: 16px 10px; }
.service-button {
  background: transparent; color: var(--text); font: inherit; border: 0; width: 100%; text-align: left;
  justify-content: space-between; gap: 6px; overflow-wrap: anywhere; cursor: pointer;
}
.service-button[aria-pressed="true"] { background: #393039; color: #ffcab7; }
.service-button b { font-variant-numeric: tabular-nums; color: var(--accent); }
.side .muted { font-size: .84rem; padding: 5px 10px; }
.workspace { padding: 22px clamp(16px, 2vw, 28px) 44px; min-width: 0; }
section { scroll-margin-top: 14px; }
.heading { padding: 18px 20px 0; border: 1px solid var(--line); border-radius: 7px; background: var(--panel); }
.heading p { margin-top: 5px; }
.muted, small { color: var(--muted); }
.metrics { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); margin-top: 15px; border-top: 1px solid var(--line); }
.metrics div { padding: 12px 12px 14px 0; }
.metrics div + div { padding-left: 14px; border-left: 1px solid var(--line); }
.metrics dt { color: var(--muted); font-size: .82rem; }
.metrics dd { font-size: 1.75rem; line-height: 1.2; font-weight: 650; font-variant-numeric: tabular-nums; }
.metrics .emphasis dd { color: var(--accent); }
.overview { display: grid; grid-template-columns: 1fr 1.15fr 1fr; gap: 12px; margin-top: 12px; }
.panel { background: var(--panel); border: 1px solid var(--line); border-radius: 7px; padding: 14px 16px; min-width: 0; }
.panel h2 { font-size: 1rem; margin-bottom: 10px; }
.panel-note { font-size: .8rem; color: var(--muted); margin-top: 7px; }
.chart { list-style: none; margin: 0; padding: 0; }
.chart li { margin: 7px 0; }
.chart .label { display: flex; justify-content: space-between; align-items: baseline; gap: 10px; font-size: .83rem; }
.chart .number { white-space: nowrap; font-variant-numeric: tabular-nums; }
.track { position: relative; min-width: 0; height: 5px; background: #353845; border-radius: 3px; overflow: hidden; margin-top: 4px; }
.bar { position: absolute; top: 0; height: 100%; background: var(--blue); }
.bar.warm { background: var(--accent); }
.bar.medium { background: var(--gold); }
.bar.covered { background: var(--teal); }
.bar.neutral { background: #a5a9bb; }
.zero { position: absolute; left: 50%; width: 1px; height: 100%; background: var(--muted); }
.coverage-chart li + li { margin-top: 13px; }
.coverage-chart .label { font-weight: 600; }
.coverage-chart small { display: block; margin-top: 3px; font-size: .78rem; }
.section-title { margin: 24px 0 7px; display: flex; justify-content: space-between; align-items: baseline; flex-wrap: wrap; gap: 4px 16px; }
.section-title p { color: var(--muted); font-size: .86rem; }
.filters { display: grid; grid-template-columns: minmax(0, 1.6fr) repeat(5, minmax(0, 1fr)) auto; align-items: end; gap: 8px; margin: 12px 0; }
.filters label, .inventory-filter label { display: block; color: var(--muted); font-size: .82rem; min-width: 0; }
input, select, .filters button {
  display: block; width: 100%; min-width: 0; min-height: 44px; margin-top: 4px; padding: 6px 9px;
  color: var(--text); background: var(--deep); border: 1px solid #595e70; border-radius: 5px; font: inherit;
}
input::placeholder { color: #a3a8b7; }
.filters button { cursor: pointer; padding-inline: 12px; }
.filters button:hover { background: var(--hover); }
.empty { padding: 13px 16px; color: var(--muted); background: var(--panel); border: 1px solid var(--line); border-radius: 5px; }
.finding { background: var(--panel); border: 1px solid var(--line); border-radius: 6px; margin-bottom: 7px; }
summary { cursor: pointer; }
.finding summary {
  display: grid; grid-template-columns: 5.8rem minmax(0, 1fr) auto; align-items: center;
  gap: 10px; min-height: 62px; padding: 9px 13px; list-style: none;
}
.finding summary::-webkit-details-marker { display: none; }
.finding summary:hover, .finding details[open] > summary { background: var(--hover); border-radius: 5px 5px 0 0; }
.finding details[open] > summary .arrow { transform: rotate(90deg); }
.finding summary .arrow { display: inline-block; color: var(--muted); }
.severity { font-size: .77rem; font-weight: 650; width: fit-content; padding: 4px 8px; border-radius: 4px; background: #353947; }
.severity.warm { color: #ffc6b3; background: #52313a; }
.severity.medium { color: #f2dba1; background: #423927; }
.severity.covered { color: #acf1de; background: #244139; }
.finding-title strong { display: block; }
.finding-title small { display: block; margin-top: 2px; font-size: .8rem; }
.finding-codes { display: flex; gap: 4px 10px; flex-wrap: wrap; justify-content: end; align-items: center; color: var(--blue); font-size: .78rem; max-width: 234px; }
.lab-badge {
  display: inline-block; border: 1px solid #a95d62; border-radius: 5px;
  background: #3e272e; color: #ffb8b9; padding: 2px 7px; font-size: .75rem; font-weight: 650;
}
.finding[data-scope="consigna"] { border-inline-start-color: #a95d62; }
.comparison-note { max-width: 75ch; margin-bottom: 10px; }
.comparison-totals { margin: 12px 0; }
.comparison-source { overflow-wrap: anywhere; }
#comparacion > * + * { margin-top: 8px; }
#comparacion details > summary { padding: 8px 0; color: var(--blue); }
.finding .content { border-top: 1px solid var(--line); padding: 14px; }
.finding-detail { display: grid; grid-template-columns: 1.13fr 1fr; gap: 16px; margin-top: 13px; }
.finding-detail > div { min-width: 0; }
.finding-detail h3 { margin-bottom: 4px; }
.finding-detail p + h3 { margin-top: 10px; }
.finding-id, .finding-detail p, .finding-detail .chart { font-size: .88rem; }
code, pre { font-family: var(--mono); }
pre { background: var(--deep); border: 1px solid var(--line); border-radius: 5px; padding: 12px; margin: 5px 0 12px; white-space: pre-wrap; overflow-wrap: anywhere; }
.compact-track { margin: 6px 0 3px; }
.table-wrap { overflow-x: auto; border: 1px solid var(--line); border-radius: 6px; background: var(--panel); }
table { width: 100%; border-collapse: collapse; text-align: left; font-size: .87rem; }
th, td { padding: 9px 12px; border-bottom: 1px solid var(--line); vertical-align: top; overflow-wrap: anywhere; }
th { color: var(--muted); font-weight: 600; background: var(--deep); }
tbody tr:last-child td { border-bottom: 0; }
tbody tr:hover { background: var(--hover); }
.inventory-filter { max-width: 350px; margin-bottom: 8px; }
.inventory-filter input { margin-bottom: 5px; }
footer { margin-top: 22px; font-size: .8rem; color: var(--muted); }
@media (max-width: 1100px) {
  .layout { grid-template-columns: 185px minmax(0, 1fr); }
  .filters { grid-template-columns: repeat(3, minmax(0, 1fr)); }
  .finding-codes { max-width: 160px; }
}
@media (max-width: 830px) {
  .layout { display: block; } aside { border: 0; border-bottom: 1px solid var(--line); }
  .side { position: static; padding: 5px 16px; }
  .side nav { display: flex; gap: 4px; flex-wrap: wrap; }
  .service-nav { display: none; }
}
@media (max-width: 610px) {
  .overview, .finding-detail { grid-template-columns: 1fr; }
  .metrics { grid-template-columns: 1fr 1fr; }
  .metrics div:nth-child(3) { border-left: 0; padding-left: 0; }
  .metrics div:nth-child(n+3) { border-top: 1px solid var(--line); }
  .filters { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .filters label:first-child { grid-column: 1/-1; }
  .finding summary { grid-template-columns: auto minmax(0, 1fr); }
  .finding-title { grid-column: 2; } .finding-codes { grid-column: 2; justify-content: start; max-width: none; }
  .severity { align-self: start; }
}
@media print {
  :root { color-scheme: light; --bg: #fff; --panel: #fff; --deep: #fff; --line: #b9bdc6; --text: #161821; --muted: #424854; --accent: #852f19; --blue: #204d89; }
  aside, .filters, .inventory-filter { display: none; }
  .layout { display: block; } .workspace { padding: 0; } .finding { break-inside: avoid; }
}
"""

SCRIPT = r"""
const fold = text => text.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
const form = document.querySelector('.filters');
const shortcuts = [...document.querySelectorAll('[data-service-filter]')];
if (form) {
    const cards = [...document.querySelectorAll('.finding')];
    const texts = cards.map(card => fold(card.textContent));
    const section = document.getElementById('hallazgos');
    const count = document.getElementById('finding-count');
    const empty = document.getElementById('no-match');
    function update() {
        const query = fold(form.elements.q.value).trim();
        const service = form.elements.service.value;
        const state = form.elements.state.value;
        const severity = form.elements.severity.value;
        const category = form.elements.category.value;
        const scope = form.elements.scope.value;
        let visible = 0;
        cards.forEach((card, index) => {
            const match = (!query || texts[index].includes(query))
                && (!service || card.dataset.service === service)
                && (!state || card.dataset.state === state)
                && (!severity || card.dataset.severity === severity)
                && (!scope || card.dataset.scope === scope)
                && (!category || card.dataset.codes.split(' ').includes(category));
            card.hidden = !match;
            visible += Number(match);
        });
        count.textContent = visible + ' de ' + cards.length + ' avisos';
        empty.hidden = visible > 0;
        shortcuts.forEach(button => {
            button.setAttribute('aria-pressed', String(button.dataset.serviceFilter === service));
        });
    }
    form.addEventListener('submit', event => event.preventDefault());
    form.addEventListener('input', update);
    form.addEventListener('reset', () => queueMicrotask(update));
    shortcuts.forEach(button => button.addEventListener('click', () => {
        form.reset();
        form.elements.service.value = button.dataset.serviceFilter;
        update();
        section.focus({preventScroll: true});
        section.scrollIntoView();
    }));
    shortcuts.forEach(button => { button.hidden = false; });
    form.hidden = false;
    update();
}
const inventory = document.querySelector('.inventory-filter');
if (inventory) {
    const field = document.getElementById('inventory-query');
    const rows = [...document.querySelectorAll('#archivos tbody tr')];
    const texts = rows.map(row => fold(row.textContent));
    field.addEventListener('input', () => {
        const query = fold(field.value).trim();
        let visible = 0;
        rows.forEach((row, index) => {
            row.hidden = !texts[index].includes(query);
            visible += Number(!row.hidden);
        });
        document.getElementById('file-count').textContent = visible + ' de ' + rows.length + ' archivos';
    });
    inventory.hidden = false;
}
"""
SCRIPT_HASH = b64encode(sha256(SCRIPT.encode("utf-8")).digest()).decode("ascii")


def esc(value):
    return escape(str(value), quote=True)


def state_label(value):
    return STATES.get(value, value.replace("_", " ").capitalize())


def table(headers, rows):
    head = "".join(f'<th scope="col">{esc(value)}</th>' for value in headers)
    body = "".join("<tr>" + "".join(f"<td>{esc(value)}</td>" for value in row) + "</tr>" for row in rows)
    return f'<div class="table-wrap" role="region" aria-label="{esc(headers[0])}" tabindex="0"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def filter_select(name, label, options):
    tags = "".join(f'<option value="{esc(value)}">{esc(title)}</option>' for value, title in options)
    return f'<label>{label}<select name="{name}"><option value="">Todos</option>{tags}</select></label>'


def meter(width, *, left=0, tone="", center=False):
    zero = '<span class="zero"></span>' if center else ""
    return (f'<div class="track" aria-hidden="true">{zero}'
            f'<span class="bar {tone}" style="left:{left:g}%;width:{width:g}%"></span></div>')


def distribution(rows):
    """All bars use the same baseline and the largest count in the section."""
    maximum = max((count for _, count, _ in rows), default=1) or 1
    return '<ul class="chart">' + "".join(
        f'<li><div class="label"><span>{esc(label)}</span><strong class="number">{count}</strong></div>'
        f'{meter(100 * count / maximum, tone=tone)}</li>'
        for label, count, tone in rows
    ) + "</ul>"


def overview(report, by_code, by_severity):
    chart_labels = [("critica", "warm"), ("alta", "warm"), ("media", "medium"), ("baja", "covered"), ("pendiente", "neutral")]
    severities = [(key.capitalize(), by_severity[key], tone) for key, tone in chart_labels
                  if by_severity[key] or key in {"critica", "alta", "media", "baja"}]
    known = {key for key, _ in chart_labels}
    severities.extend((key.capitalize(), count, "neutral") for key, count in sorted(by_severity.items())
                      if key not in known)
    coverage = []
    for suffix, name in ((":2025", "OWASP web"), (":2023", "OWASP API")):
        items = [item for item in report["catalogo"] if item["codigo"].endswith(suffix)]
        if not items:
            continue
        trained = sum(item["estado"] == "con_patrones_entrenados" for item in items)
        detected = sum(bool(by_code[item["codigo"]]) for item in items)
        coverage.append(
            f'<li><div class="label"><span>{name}</span><span class="number">{trained} / {len(items)}</span></div>'
            f'{meter(100 * trained / len(items), tone="covered")}<small>{detected} categorías con avisos en este análisis</small></li>'
        )
    types = Counter(row["tipo"] for row in report["inventario"])
    formats = distribution([(FILE_TYPES.get(key, state_label(key)), value, "")
                            for key, value in sorted(types.items(), key=lambda item: (-item[1], item[0]))])
    return f"""<div class="overview">
<section class="panel"><h2>Avisos por severidad</h2>{distribution(severities)}
<p class="panel-note">Severidad estimada por impacto.</p></section>
<section class="panel"><h2>Categorías con patrones entrenados</h2>
<ul class="chart coverage-chart">{''.join(coverage)}</ul>
<p class="panel-note">Cada categoría incluye ejemplos de patrones específicos.</p></section>
<section class="panel"><h2>Archivos por tipo</h2>{formats if types else '<p class="muted">Sin archivos analizados.</p>'}</section>
</div>"""


SIGNAL_TERMS = {
    "owner": "propietario", "false": "desactivado (false)", "true": "activado (true)",
    "verify": "comprobar", "require": "exigir", "enable": "habilitar", "unset": "sin valor o sin límite",
    "expire": "expiración", "limit": "límite", "rate": "frecuencia", "debug": "depuración",
    "authorize": "autorizar", "authenticate": "autenticar", "request": "solicitud", "session": "sesión",
    "certificate": "certificado", "encrypt": "cifrado", "transport": "transporte",
    "number": "un número distinto de cero", "zero": "cero",
}


STRUCTURAL_DESCRIPTIONS = {
    "sql/interpolacion": "Consulta SQL construida mediante interpolación o concatenación.",
    "sql/parametro": "Consulta SQL con enlace de parámetros.",
    "nosql/raw_user_query": "Consulta NoSQL alimentada directamente con entrada del cliente.",
    "cmd/shell_true": "Invocación de comando del sistema con shell=True.",
    "cmd/exec_dynamic": "Ejecución de comando del sistema con argumentos dinámicos.",
    "cmd/safe_arglist": "Ejecución de proceso con lista fija de argumentos.",
    "code/eval_dynamic": "Evaluación dinámica de código (eval/exec/Function).",
    "code/safe_parse": "Parseo estructurado seguro (JSON/literal_eval).",
    "xss/unsafe_html": "Inserción de HTML o plantilla sin escape contextual.",
    "xss/safe_escape": "Salida HTML escapada o sanitizada.",
    "path/user_fs_access": "Acceso a archivos con ruta derivada de entrada externa.",
    "path/confined_safe": "Ruta de archivo normalizada y confinada al directorio base.",
    "deser/unsafe_loader": "Deserialización insegura (pickle/yaml.load/ObjectInputStream/unserialize).",
    "deser/safe_loader": "Deserialización segura (safe_load/JSON).",
    "secret/known_token_or_key": "Formato compatible con credencial, llave privada o token real.",
    "secret/hardcoded_literal": "Asignación literal de clave o contraseña con entropía significativa.",
    "secret/from_env_safe": "Secreto obtenido desde variable de entorno o gestor de secretos.",
    "crypto/weak_hash": "Uso de función hash obsoleta (MD5 o SHA-1).",
    "crypto/weak_cipher": "Uso de cifrado o modo inseguro (DES/RC4/ECB).",
    "crypto/insecure_prng": "Generador pseudoaleatorio no criptográfico en contexto sensible.",
    "crypto/strong_algo": "Primitiva criptográfica moderna y segura.",
    "jwt/no_verify": "Decodificación de JWT sin verificación de firma o con algoritmo 'none'.",
    "jwt/no_algorithms": "Estrategia o verificación JWT sin restringir explícitamente los algoritmos permitidos.",
    "jwt/verified": "Verificación estricta de firma JWT.",
    "exp/disabled": "Expiración de sesión o token deshabilitada o ignorada.",
    "exp/enforced": "Expiración de sesión o token exigida.",
    "tls/verify_disabled": "Verificación de certificado TLS deshabilitada.",
    "tls/verify_enabled": "Verificación de certificado TLS habilitada.",
    "net/insecure_transport": "Transporte sin cifrado HTTPS/TLS obligatorio.",
    "net/https_enforced": "Transporte cifrado HTTPS/TLS exigido.",
    "cookie/insecure": "Cookie de sesión sin atributo Secure o HttpOnly.",
    "cookie/secure": "Cookie de sesión protegida con atributos seguros.",
    "cors/wildcard": "Política CORS permisiva con comodín '*'.",
    "cors/unsafe_env_fallback": "CORS con variable de entorno opcional sin respaldo seguro (evalúa a origen abierto '*').",
    "cors/allowlist_safe": "Política CORS restringida a orígenes permitidos.",
    "debug/enabled": "Modo depuración o sincronización insegura habilitado.",
    "debug/disabled": "Modo depuración deshabilitado.",
    "docker/privileged_or_root": "Contenedor con privilegios elevados o usuario root.",
    "docker/missing_non_root_user": "Etapa de Dockerfile sin instrucción USER no privilegiada.",
    "docker/non_root_safe": "Contenedor ejecutándose sin privilegios de root.",
    "sc/unpinned_or_no_provenance": "Dependencia o imagen sin versión fijada o sin procedencia.",
    "sc/pinned_or_verified": "Dependencia o imagen fijada por versión/digest.",
    "route/missing_auth": "Endpoint sensible sin guard, middleware ni dependencia de autenticación.",
    "route/has_auth": "Endpoint protegido con control de autenticación.",
    "route/id_no_owner_check": "Ruta por identificador de objeto sin comprobación de propiedad (BOLA).",
    "route/has_owner_check": "Comprobación de propiedad del objeto presente.",
    "route/admin_no_role_check": "Operación administrativa sin validación explícita de rol (BFLA).",
    "route/has_role_check": "Validación de roles/permisos presente.",
    "route/unbounded_list": "Consulta de listado sin paginación ni límite de registros.",
    "route/has_pagination": "Consulta acotada mediante paginación o límite.",
    "prop/mass_assignment": "Asignación masiva directa desde el cuerpo de la solicitud.",
    "prop/implicit_conversion": "Conversión implícita de tipos habilitada en validación de entrada.",
    "prop/sensitive_exposed": "Exposición de campos sensibles (ej. hash de contraseña).",
    "prop/dto_allowlist_safe": "Entrada restringida por DTO o lista blanca de propiedades.",
    "ssrf/dynamic_url": "Petición HTTP saliente hacia URL controlada por entrada sin allowlist.",
    "ssrf/unrestricted_url_validator": "Validador @IsUrl() sin restringir protocolo HTTPS ni esquema obligatorio.",
    "ssrf/allowlist_safe": "Destino saliente validado contra lista permitida.",
    "err/empty_catch": "Bloque catch/except vacío que oculta excepciones.",
    "err/fail_open": "Comportamiento fail-open: concede paso o acceso ante una excepción.",
    "err/guard_fail_open": "Guard de autorización con retorno permisivo (fail-open) ante roles no definidos.",
    "err/stack_leak": "Exposición de traza de error o excepción interna al cliente.",
    "log/disabled_or_secret_leak": "Auditoría deshabilitada o registro de credenciales/tokens en logs.",
    "log/raw_error_console": "Volcado directo de excepciones o detalles crudos de BD por consola en lugar de auditoría estructurada.",
}


def signal_description(feature):
    prefix, _, payload = feature.partition(":")
    separator = "=" if prefix in {"a", "an"} else "/"
    kind, _, other = payload.partition(separator)
    name = SIGNAL_TERMS.get(kind, kind)
    value = SIGNAL_TERMS.get(other, other)
    if prefix == "s":
        return STRUCTURAL_DESCRIPTIONS.get(payload, f"Señal estructural del código ({payload}).")
    if prefix == "k":
        return f"Unidad analizada como bloque sintáctico ({payload})."
    if prefix == "an" and other:
        return f"Una opción en sentido negativo sobre «{name}» tiene el valor «{value}»."
    if prefix == "a" and other:
        return f"Una opción que incluye «{name}» tiene el valor «{value}»."
    if prefix in {"c", "cn"} and other:
        return f"«{name}» y «{value}» aparecen en el mismo fragmento."
    if prefix == "b" and other:
        return f"«{name}» aparece justo antes de «{value}»."
    if prefix == "w" and kind:
        return f"Aparece el término «{name}»."
    return "Patrón de código aprendido por el modelo."


def signal_chart(signals):
    rows = []
    technical = []
    for signal in signals:
        value = signal["aporte_puntos"]
        feature = signal["caracteristica"]
        points = f"{value:+.2f}".replace(".", ",")
        left, width = 50 + min(value, 0) / 2, abs(value) / 2
        rows.append(
            f'<li><div class="label"><span>{esc(signal_description(feature))}</span>'
            f'<span class="number">{points} pts</span></div>'
            f'{meter(width, left=left, tone="warm" if value > 0 else "covered", center=True)}</li>'
        )
        technical.append(f'<li><code>{esc(feature)}</code> · {points} pts</li>')
    if not rows:
        return '<p class="muted">El informe no destaca señales individuales para este aviso.</p>'
    return ('<p class="panel-note">+ Aumenta la sospecha · − La reduce. Cada fila se mide por separado.</p>'
            '<ul class="chart">' + "".join(rows) + '</ul>'
            '<details><summary>Señales y variación del puntaje · detalle técnico</summary>'
            '<p class="panel-note"><code>w:</code> término · <code>b:</code> términos consecutivos · '
            '<code>a:</code> asignación · <code>c:</code> términos en el mismo fragmento · <code>s:</code> estructura</p>'
            '<ul>' + "".join(technical) + '</ul></details>')


def finding_card(item):
    severity = item["severidad"]
    level = severity["nivel"]
    tone = {"critica": "warm", "alta": "warm", "media": "medium", "baja": "covered"}.get(level, "")
    tags = item["categorias_owasp"]
    chips = "".join(f'<span>{esc(tag)}</span>' for tag in tags) or "<span>Sin categoría asignada</span>"
    scope = item.get("alcance") or ""
    badge = '<span class="lab-badge">Consigna</span>' if scope == "consigna" else ""
    score = item["confianza"]
    display_score = f"{100 * score:.2f}".replace(".", ",")
    return f"""<article class="finding" id="{esc(item['id'])}" data-service="{esc(item['microservicio'])}"
 data-state="{esc(item['estado'])}" data-severity="{esc(level)}" data-codes="{esc(' '.join(tags))}" data-scope="{esc(scope)}">
<details>
<summary><span class="severity {tone}">{esc(level.capitalize())}</span>
<span class="finding-title"><strong>{esc(item['descripcion'])}</strong>
<small>{esc(item['microservicio'])} · <code>{esc(item['archivo'])}:{esc(item['linea'])}</code></small></span>
<span class="finding-codes">{badge}{chips}<span class="arrow" aria-hidden="true">▸</span></span></summary>
<div class="content">
<p class="finding-id muted"><code>{esc(item['id'])}</code> · {esc(item['lenguaje'])} ·
{esc(state_label(item['estado']))} · {esc(item['cwe'] or 'Sin CWE asignado')}</p>
<div class="finding-detail"><div>
<h3>Evidencia</h3><pre><code>{esc(item['evidencia']['fragmento'])}</code></pre>
<h3>Remediación</h3><p>{esc(item['remediacion'])}</p>
<h3>Severidad estimada</h3><p>{esc(severity['justificacion'])}</p></div>
<div><h3>Puntaje del aviso <span class="muted">{display_score} / 100</span></h3>
<div class="compact-track">{meter(100 * score)}</div>
<p class="muted">El modelo usa este puntaje para decidir el estado del aviso. La seguridad se verifica en el código.</p>
<h3>¿Qué vio el modelo?</h3>{signal_chart(item['evidencia']['senales_modelo'])}
</div></div>
</div></details></article>"""


def finding_filters(findings, by_service, by_code, by_severity):
    if not findings:
        return ""
    options = (
        filter_select("service", "Microservicio", [(key, key) for key in sorted(by_service)])
        + filter_select("state", "Estado", [(key, state_label(key))
                        for key in sorted({item["estado"] for item in findings})])
        + filter_select("severity", "Severidad", [(key, key.capitalize()) for key in sorted(by_severity)])
        + filter_select("category", "Categoría OWASP", [(key, key) for key in sorted(by_code)])
        + filter_select("scope", "Alcance", [("consigna", "Consigna"), ("ampliacion", "Ampliación")])
    )
    return ('<form class="filters" hidden><label>Buscar avisos'
            '<input name="q" type="search" placeholder="Archivo, evidencia o descripción"></label>'
            + options + '<button type="reset">Limpiar</button></form>'
            '<p class="empty" id="no-match" hidden>Ningún aviso coincide con los filtros.</p>')


def sidebar(by_service, omitted):
    shortcuts = ""
    if by_service:
        shortcuts = "".join(
            f'<button class="service-button" type="button" hidden data-service-filter="{esc(value)}" aria-pressed="false">'
            f'<span>{esc(label)}</span><b>{number}</b></button>'
            for value, label, number in [("", "Todos los avisos", sum(by_service.values())),
                                         *((name, name, by_service[name]) for name in sorted(by_service))]
        )
    omitted_link = '<a href="#omitidos">Archivos omitidos</a>' if omitted else ""
    return f"""<aside><div class="side">
<nav aria-label="Secciones del informe">
<a href="#resumen">Resumen</a><a href="#hallazgos">Hallazgos</a>
<a href="#comparacion">Comparación con HVE Core</a>
<a href="#servicios">Microservicios</a><a href="#categorias">Catálogo OWASP</a><a href="#archivos">Inventario</a>{omitted_link}
</nav>
{f'<div class="service-nav"><hr><h2>Filtrar por servicio</h2>{shortcuts}</div>' if shortcuts else ''}
</div></aside>"""


COMPARISON_LABELS = {"ambos": "Coinciden", "solo_modelo": "Solo el modelo", "solo_skill": "Solo la revisión"}


def comparison_section(report):
    heading = '<h2 class="section-title">Comparación con la skill OWASP de HVE Core</h2>'
    scope = ('<p class="muted comparison-note">OWASP Web 2025 · Coincidencia por archivo, línea y categoría '
             'dentro de los archivos revisados por ambos.</p>')
    data = report.get("comparacion_skill")
    run = report.get("revision_hve")
    status = ""
    if run:
        reviewed = len(run["archivos_revisados"])
        title = {"completada": "Revisión completada", "parcial": "Revisión parcial",
                 "no_disponible": "Revisión no disponible"}[run["estado"]]
        status = (f'<p class="empty"><strong>{title}</strong> · '
                  f'{reviewed} de {len(report["inventario"])} archivos. '
                  f'{esc(run.get("mensaje", ""))}</p>')
        excluded = run["archivos_excluidos"]
        if excluded:
            status += (
                '<details><summary>Archivos fuera de la comparación '
                f'({len(excluded)})</summary>'
                + table(("Archivo", "Motivo"), [(item["archivo"], item["motivo"]) for item in excluded])
                + '</details>'
            )
    if data is None:
        return (f'<section id="comparacion">{heading}{scope}'
                + (status or '<p class="empty">Agrega <code>--hve</code> al escaneo para '
                             'ejecutar la revisión automática con GitHub Copilot.</p>')
                + '</section>')
    totals = data["resumen"]
    rows = [
        (f"{item['archivo']}:{item['linea']}", item["categoria"], COMPARISON_LABELS[item["estado"]],
         ", ".join(item["ids_modelo"]) or "—", " · ".join(item["titulos_skill"]) or "—")
        for item in data["comparaciones"]
    ]
    detail_rows = [
        (f"{item['archivo']}:{item['linea']}", item["categoria"], finding["titulo"],
         finding.get("motivo", ""), finding.get("remediacion", ""))
        for item in data["comparaciones"] for finding in item.get("hallazgos_skill", ())
        if finding.get("motivo") or finding.get("remediacion")
    ]
    details = ('<details><summary>Evidencia y remediación de la revisión HVE</summary>'
               + table(("Ubicación", "Categoría", "Hallazgo HVE", "Motivo", "Remediación"), detail_rows)
               + '</details>') if detail_rows else ""
    scores = "".join(f'<div><dt>{label}</dt><dd>{totals[key]}</dd></div>'
                     for key, label in COMPARISON_LABELS.items())
    reviewed = len(data["archivos_revisados"])
    provenance = esc(METHODS[data["metodo"]] + " · " + data["revision_skill"])
    return (f'<section id="comparacion">{heading}{scope}{status}<div class="panel comparison-source">'
            f'<p>{provenance} · {reviewed} archivos comparados.</p>'
            f'<dl class="metrics comparison-totals">{scores}</dl></div>'
            + (table(("Ubicación", "Categoría", "Resultado", "Aviso del modelo", "Título en revisión"), rows)
               if rows else '<p class="empty">Ambas revisiones terminaron sin avisos web en el alcance compartido.</p>')
            + details + '</section>')


def render_html(report):
    totals, findings = report["resumen"], report["hallazgos"]
    by_service = Counter(item["microservicio"] for item in findings)
    by_code = Counter(code for item in findings for code in item["categorias_owasp"])
    by_severity = Counter(item["severidad"]["nivel"] for item in findings)
    cards = "".join(finding_card(item) for item in findings)
    summary = "".join(f'<div class="{tone}"><dt>{label}</dt><dd>{value}</dd></div>' for label, value, tone in (
        ("Microservicios", totals["microservicios"], ""),
        ("Archivos analizados", totals["archivos_analizados"], ""),
        ("Avisos del análisis", len(findings), "emphasis"),
        ("Pendientes de revisión", totals["pendientes_de_revision"], ""),
    ))
    services = report["microservicios"]
    service_rows = [(item["nombre"], item["directorio"], item["descubrimiento"], ", ".join(item["lenguajes"]),
                     ", ".join(item["tecnologias_detectadas"]), by_service[item["nombre"]]) for item in services]
    if by_service["raíz"]:
        service_rows.append(("raíz", ".", "archivos sin servicio asignado", "", "", by_service["raíz"]))
    category_rows = [(item["codigo"], item["nombre"], state_label(item["estado"]),
                      "Consigna" if item.get("consigna") else "Ampliación", by_code[item["codigo"]])
                     for item in report["catalogo"]]
    inventory = report["inventario"]
    file_rows = [(item["archivo"], item["microservicio"], item["formato"],
                  FILE_TYPES.get(item["tipo"], state_label(item["tipo"])), item["unidades_evaluadas"])
                 for item in inventory]
    file_filter = (f'<div class="inventory-filter" hidden><label for="inventory-query">Buscar en el inventario</label>'
                   f'<input type="search" id="inventory-query" placeholder="Archivo, servicio o formato">'
                   f'<small id="file-count" aria-live="polite">{len(inventory)} archivos</small></div>') if inventory else ""
    skipped = report["archivos_omitidos"]
    omitted = (f'<section id="omitidos"><h2 class="section-title">Archivos omitidos</h2>'
               f'{table(("Archivo", "Motivo"), [(x["archivo"], x["motivo"]) for x in skipped])}</section>') if skipped else ""
    project = esc(report["proyecto"])
    algorithm = report["modelo"]["algoritmo"]
    standards = " · ".join(STANDARD_LABELS.get(name, name) for name in report["estandares"])
    commit_raw = str(report.get("commit") or "")
    commit_note = f" · Commit {esc(commit_raw[:10])}" if commit_raw and commit_raw != "no_disponible" else ""
    scope_mode = str(report.get("alcance_analisis", {}).get("modo", "completo"))
    general_result = str(report.get("resultado_general", "aprobado"))
    blocking_count = int(report.get("politica_bloqueo", {}).get("hallazgos_bloqueantes", 0))
    verdict_note = (
        f" · Resultado: RECHAZADO ({blocking_count} bloqueantes)"
        if general_result == "rechazado"
        else " · Resultado: APROBADO"
    )
    return f"""<!doctype html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{SCRIPT_HASH}'; base-uri 'none'; form-action 'none'">
<title>{project} · Modelo Seguridad</title><style>{STYLE}</style></head>
<body><header class="masthead"><a class="wordmark" href="#resumen">Modelo Seguridad</a>
<span class="muted">{esc(MODEL_LABELS.get(algorithm, algorithm))} · {esc(standards)}</span></header>
<div class="layout">{sidebar(by_service, skipped)}
<main class="workspace">
<section id="resumen" class="heading"><h1>{project}</h1>
<p class="muted">Informe de seguridad estática ({esc(scope_mode)}) · {report["modelo"]["patrones_entrenados"]} patrones entrenados · {len(skipped)} archivos omitidos{commit_note}{verdict_note}</p>
<dl class="metrics">{summary}</dl></section>
{overview(report, by_code, by_severity)}
<section id="hallazgos" tabindex="-1"><div class="section-title"><h2>Hallazgos</h2>
<p id="finding-count" aria-live="polite">{len(findings)} avisos</p></div>
<p class="muted comparison-note"><span class="lab-badge">Consigna</span> identifica los patrones elegidos para demostrar el alcance mínimo del laboratorio.</p>
{finding_filters(findings, by_service, by_code, by_severity)}
{cards or '<p class="empty">El modelo no emitió avisos dentro del alcance analizado.</p>'}</section>
{comparison_section(report)}
<section id="servicios"><h2 class="section-title">Microservicios</h2>
{table(("Servicio", "Directorio", "Descubrimiento", "Lenguajes", "Tecnologías", "Avisos"), service_rows)
 if service_rows else '<p class="empty">No se identificaron microservicios.</p>'}</section>
<section id="categorias"><h2 class="section-title">Catálogo OWASP</h2>
{table(("Código", "Categoría", "Entrenamiento", "Alcance", "Avisos"), category_rows)}</section>
<section id="archivos"><h2 class="section-title">Inventario de archivos y unidades evaluadas</h2>
{file_filter}{table(("Archivo", "Servicio", "Formato", "Tipo", "Unidades"), file_rows)
 if file_rows else '<p class="empty">Sin archivos en el inventario.</p>'}</section>
{omitted}
<footer>Un aviso de análisis estático requiere verificación en el contexto del proyecto.</footer>
</main></div><script>{SCRIPT}</script></body></html>
"""


def report_paths(output, formats, *, replace=False):
    paths = tuple(output / f"analisis.{extension}" for extension in formats)
    if not replace:
        for path in paths:
            if path.exists():
                raise FileExistsError(f"Ya existe {path}. Selecciona otro directorio de salida.")
    return paths


def write_reports(report, output, formats, *, replace=False):
    paths = report_paths(output, formats, replace=replace)
    output.mkdir(parents=True, exist_ok=True)
    payloads = [json.dumps(report, ensure_ascii=False, indent=2) + "\n"
                if path.suffix == ".json" else render_html(report) for path in paths]
    created = []
    try:
        for path, content in zip(paths, payloads):
            with path.open("w" if replace else "x", encoding="utf-8", newline="\n") as target:
                created.append(path)
                target.write(content)
    except OSError:
        if not replace:
            for path in created:
                path.unlink(missing_ok=True)
        raise
    return paths
