"""Comando de escaneo de microservicios desde la raíz del repositorio."""

import argparse
import sys
from pathlib import Path

from .catalog import STANDARDS
from .model import load_model
from .reports import write_reports
from .scanner import scan


def selections(parser, source, valid):
    items = tuple(dict.fromkeys(part.strip() for part in source.split(",")))
    if not items or any(part not in valid for part in items):
        parser.error("Opciones admitidas: " + ", ".join(valid))
    return items


def main(argv=None):
    parser = argparse.ArgumentParser(prog="modelo-seguridad")
    parser.add_argument("comando", choices=("scan",), help="Analizar un repositorio")
    parser.add_argument("ruta", nargs="?", type=Path, default=Path("."))
    parser.add_argument("--standards", default="owasp2025,api2023")
    parser.add_argument("--format", default="json,html")
    parser.add_argument("--output", type=Path, default=Path("reportes"))
    args = parser.parse_args(argv)
    standards = selections(parser, args.standards, STANDARDS)
    formats = selections(parser, args.format, ("json", "html"))
    try:
        root = args.ruta.resolve(strict=True)
        if not root.is_dir():
            parser.error("La ruta debe ser un directorio.")
        output = args.output.resolve()
        if output == root or root.is_relative_to(output):
            parser.error("Selecciona un directorio de reportes separado de la raíz analizada.")
        report = scan(root, load_model(), standards, output)
        paths = write_reports(report, output, formats)
    except (OSError, ValueError) as error:
        print(f"El informe no se pudo generar. {error}", file=sys.stderr)
        return 2
    results = report["resumen"]
    print(f"Proyecto {report['proyecto']} | {results['microservicios']} microservicios | "
          f"{results['archivos_analizados']} archivos | {results['hallazgos_potenciales']} avisos")
    print(f"Pendientes de revisión {results['pendientes_de_revision']} | "
          f"Archivos omitidos {results['archivos_omitidos']}")
    for path in paths:
        print(f"Reporte guardado en {path}")
    return 0 if results["archivos_analizados"] else 2
