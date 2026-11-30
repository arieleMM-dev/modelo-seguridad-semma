"""Compara evidencia encontrada en dos análisis del mismo código."""

from collections import defaultdict, deque


COMPARISON_LABELS = {
    "persiste": "Persiste",
    "nuevo": "Nuevo aviso",
    "sin_evidencia": "Sin la evidencia anterior",
    "no_verificable": "Reevaluación incompleta",
}


def evidence_key(item: dict) -> tuple[str, str, str, str]:
    return item["archivo"], item["control"], item["evidencia"]["archivo"], item["huella_evidencia"]


def summary(item: dict) -> dict:
    location = item["ubicacion"]
    if (item["estado"] not in {"requiere_revision", "hallazgo_potencial"}
            or not isinstance(item["nombre_debilidad"], str)
            or not isinstance(location["archivo"], str)
            or not isinstance(location["linea"], int)
            or not isinstance(location["columna_byte_utf8"], int)):
        raise ValueError("La línea base contiene un aviso con estado o ubicación inválidos.")
    return {key: item[key] for key in (
        "archivo", "ubicacion", "cwe", "nombre_debilidad", "control", "estado", "puntaje_modelo",
    )}


def coverage_gap(item: dict, old_files: dict, new_files: dict, new_edges: set[tuple]) -> str:
    file = item["archivo"]
    if item["control"] not in new_files.get(file, {}).get("controles", []):
        return "En esta ejecución el archivo no se analizó con el mismo control."
    flow = item["flujo"]
    for path in {step["archivo"] for step in flow}:
        old, new = old_files.get(path, {}), new_files.get(path, {})
        if new.get("estado") != "analizado":
            return f"El flujo anterior incluía una ruta sin análisis en esta ejecución ({path})."
        if new.get("importaciones_sin_resolver", 0) > old.get("importaciones_sin_resolver", 0):
            return f"Aumentaron las importaciones sin resolver en una ruta del flujo ({path})."
    calls = [step["archivo"] for step in flow if step["etapa"] == "llamada"]
    origins = [step["archivo"] for step in flow if step["etapa"] == "entrada"]
    if origins and any((origins[0], caller, callee) not in new_edges
                       for caller, callee in zip(calls, calls[1:] + [file])):
        return "El rastreo actual no reprodujo todos los enlaces del flujo anterior."
    return ""


def compare_reports(previous: dict | None, current: dict) -> dict:
    if not isinstance(previous, dict) or previous.get("version_cobertura") != current["version_cobertura"]:
        raise ValueError("La línea base debe ser un reporte JSON con cobertura por archivo, generado desde v0.9.")
    if previous.get("version_modelo") != current["version_modelo"]:
        raise ValueError("Genera ambas ejecuciones con la misma versión del modelo.")
    if previous.get("proyecto") != current["proyecto"]:
        raise ValueError("El nombre del proyecto no coincide con el del reporte de línea base.")
    try:
        old_files = previous["cobertura"]["archivos"]
        new_files = current["cobertura"]["archivos"]
        current_by_evidence = defaultdict(deque)
        for index, item in enumerate(current["hallazgos"]):
            current_by_evidence[evidence_key(item)].append(index)
        new_edges = {(edge["origen"]["archivo"], edge["llamada"]["archivo"], edge["destino"]["archivo"])
                     for edge in current["llamadas_rastreadas"]}
        matched = set()
        cases = []
        for old in previous["hallazgos"]:
            matches = current_by_evidence[evidence_key(old)]
            if matches:
                index = matches.popleft()
                matched.add(index)
                cases.append({"resultado": "persiste", "anterior": summary(old),
                              "actual": summary(current["hallazgos"][index]),
                              "motivo": "Se encontró la misma sentencia y evidencia para este control."})
                continue
            gap = coverage_gap(old, old_files, new_files, new_edges)
            cases.append({
                "resultado": "no_verificable" if gap else "sin_evidencia",
                "anterior": summary(old),
                "actual": None,
                "motivo": gap or "Se volvió a aplicar el control. La evidencia anterior no volvió a aparecer.",
            })
        cases.extend({"resultado": "nuevo", "anterior": None, "actual": summary(actual),
                      "motivo": "La sentencia y su evidencia no figuraban en la línea base para este control."}
                     for index, actual in enumerate(current["hallazgos"]) if index not in matched)
        return {
            "proyecto_base": previous["proyecto"],
            "conteos": {key: sum(item["resultado"] == key for item in cases) for key in COMPARISON_LABELS},
            "casos": cases,
        }
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError("El JSON de línea base tiene campos de cobertura o evidencia inválidos.") from error
