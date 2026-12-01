"""Importación local de una revisión independiente basada en OWASP Web 2025."""

import json
from collections import defaultdict

from .catalog import WEB


SOURCE = "microsoft_hve_owasp_web_2025"
METHODS = {"revision_guiada": "Revisión guiada con la skill",
           "agente_externo": "Resultado de un agente externo con la skill",
           "copilot_hve": "Revisión automática de GitHub Copilot con HVE Core"}
MAX_BYTES = 2 * 1024 * 1024


def compare(report, source):
    with source.open("rb") as handle:
        raw = handle.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("La revisión externa excede el límite de 2 MiB.")
    try:
        review = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeError, ValueError) as exc:
        raise ValueError("La revisión externa requiere un archivo JSON UTF-8 válido.") from exc
    if isinstance(review, dict) and review.get("metodo") == "copilot_hve":
        raise ValueError("Usa --hve para ejecutar una revisión automática de Copilot.")
    return compare_review(report, review)


def compare_review(report, review):
    if (not isinstance(review, dict) or review.get("fuente") != SOURCE
            or str(review.get("metodo")) not in METHODS or not isinstance(review.get("revision_skill"), str)
            or not 1 <= len(review["revision_skill"].strip()) <= 120):
        raise ValueError("Identifica la skill, su revisión y el método de la revisión externa.")
    review["revision_skill"].encode("utf-8")
    if "owasp2025" not in report["estandares"]:
        raise ValueError("La comparación requiere habilitar OWASP Web 2025.")
    if review.get("huella_analisis") != report["huella_analisis"]:
        raise ValueError("La huella del repositorio analizado difiere de la indicada en la revisión externa.")

    inventory = {item["archivo"]: item["lineas"] for item in report["inventario"]}
    files = review.get("archivos_revisados")
    if (not isinstance(files, list) or not files
            or any(not isinstance(file, str) or file not in inventory for file in files)):
        raise ValueError("archivos_revisados debe contener rutas del inventario del análisis.")
    files = set(files)
    records = review.get("hallazgos")
    if not isinstance(records, list):
        raise ValueError("hallazgos debe ser una lista, vacía si la revisión terminó sin avisos.")

    external = defaultdict(dict)
    for item in records:
        if not isinstance(item, dict):
            raise ValueError("Cada hallazgo externo debe ser un objeto JSON.")
        path, line, code, title = (item.get(key) for key in ("archivo", "linea", "categoria", "titulo"))
        if (not isinstance(path, str) or path not in files or type(line) is not int or not 1 <= line <= inventory[path]
                or not isinstance(code, str) or code not in WEB
                or not isinstance(title, str) or not 1 <= len(title.strip()) <= 240):
            raise ValueError("Cada hallazgo requiere una ruta revisada, línea, categoría Web 2025 y título.")
        title.encode("utf-8")
        title = title.strip()
        details = {"titulo": title}
        for field in ("motivo", "remediacion"):
            value = item.get(field)
            if isinstance(value, str) and value.strip():
                value.encode("utf-8")
                details[field] = value.strip()[:480]
        external[path, line, code][title] = details

    model = defaultdict(set)
    for finding in report["hallazgos"]:
        if finding["archivo"] in files:
            for code in finding["owasp_2025"]:
                model[finding["archivo"], finding["linea"], code].add(finding["id"])

    counts = dict.fromkeys(("ambos", "solo_modelo", "solo_skill"), 0)
    rows = []
    for path, line, code in sorted(model.keys() | external.keys()):
        key = path, line, code
        status = "ambos" if key in model and key in external else "solo_modelo" if key in model else "solo_skill"
        counts[status] += 1
        reviews = external.get(key, {})
        rows.append({"archivo": path, "linea": line, "categoria": code, "estado": status,
                     "ids_modelo": sorted(model.get(key, ())), "titulos_skill": sorted(reviews),
                     "hallazgos_skill": [reviews[title] for title in sorted(reviews)]})
    return {"fuente": SOURCE, "metodo": review["metodo"], "revision_skill": review["revision_skill"],
            "huella_analisis": report["huella_analisis"], "archivos_revisados": sorted(files),
            "resumen": counts, "comparaciones": rows}

