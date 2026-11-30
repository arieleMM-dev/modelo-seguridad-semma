"""Verifica el control TLS sobre el archivo real de STEGO y una copia en memoria."""

import argparse
import hashlib
import json
from pathlib import Path

from modelo_seguridad.analysis import analyzer_for
from modelo_seguridad.model import Model


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archivo", type=Path, help="Ruta a ms-stego/app/security.py")
    args = parser.parse_args()
    code = args.archivo.read_bytes()
    anchor = b"verify=ctx,"
    if code.count(anchor) != 1:
        parser.error("El archivo cambió. Se esperaba una sola opción verify=ctx.")

    model = Model.load()
    analyzer = analyzer_for("python")
    outcomes = {}
    for label, data in (
        ("opcion_desactivada_controlada", code.replace(anchor, b"verify=False,", 1)),
        ("implementacion_real_con_contexto_tls", code),
    ):
        candidates = analyzer.analyze(data)
        locations = [candidate.details()["evidencia"]["linea"] for candidate in candidates
                     if candidate.rule == "tls_certificado"
                     and candidate.status(model.score(candidate.features), model.threshold)
                     == "hallazgo_potencial"]
        outcomes[label] = locations
    if len(outcomes["opcion_desactivada_controlada"]) != 1 or outcomes["implementacion_real_con_contexto_tls"]:
        raise SystemExit("El contraste de validación TLS no produjo el resultado esperado.")
    print(json.dumps({"sha256_fuente_real": hashlib.sha256(code).hexdigest(),
                      "lineas_reportadas": outcomes}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
