"""Carga y valida procedencia, anotaciones y particiones del corpus final."""

import csv
import hashlib
import re
from collections import Counter

from pathlib import Path

from modelo_seguridad.semma.catalog import categories
from modelo_seguridad.semma.features import features, without_comment

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "data" / "semma" / "dataset.csv"
PROJECTS = ("train", "validation", "test")


def read(path=DATASET):
    with path.open(encoding="utf-8", newline="") as infile:
        return list(csv.DictReader(infile))


def normalize(rows):
    """Valida anotación y separación y aplica la misma representación de la CLI."""
    seen = set()
    group_partitions = {}
    fingerprints = {}
    cleaned = []
    for row in rows:
        labels = tuple(filter(None, row["patterns"].split("|")))
        api = str(row["api_context"]) == "1"
        expected = sorted({code for label in labels for code in categories(label, api)})
        annotated = sorted(filter(None, row["owasp"].split("|")))
        if expected != annotated or bool(labels) != (str(row["is_vulnerable"]) == "1"):
            raise ValueError(f"Etiquetas inconsistentes en {row['id']}")
        if row["partition"] not in PROJECTS or not all(row[key] for key in ("id", "project", "family", "content")):
            raise ValueError(f"Registro incompleto o partición inválida: {row['id']}")
        for key in ("project", "family"):
            group = (key, row[key])
            if group_partitions.setdefault(group, row["partition"]) != row["partition"]:
                raise ValueError(f"Filtración entre particiones: {group}")
        content = without_comment(row["content"]).strip()
        fingerprint = hashlib.sha256(re.sub(r"\s+", "", content).lower().encode()).hexdigest()
        if fingerprints.setdefault(fingerprint, (row["partition"], labels)) != (row["partition"], labels):
            raise ValueError(f"Texto duplicado entre particiones o con etiquetas contradictorias: {row['id']}")
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        cleaned.append({
            **row, "content": content, "target": labels, "is_api": api,
            "features": features(content),
        })
    return cleaned


def describe(rows):
    return {
        "registros": len(rows),
        "proyectos": len({row["project"] for row in rows}),
        "familias": len({row["family"] for row in rows}),
        "duplicados_exactos": len(rows) - len({row["content"] for row in rows}),
        "faltantes_requeridos": sum(
            not row[key] for row in rows for key in ("id", "project", "source", "path", "content")
        ),
        "particiones": dict(Counter(row["partition"] for row in rows)),
        "lenguajes_formatos": dict(Counter(row["language"] for row in rows)),
        "clases": dict(Counter("vulnerable" if str(row["is_vulnerable"]) == "1" else "no vulnerable" for row in rows)),
        "categorias": dict(sorted(Counter(
            code for row in rows for code in row["owasp"].split("|") if code
        ).items())),
        "longitud_caracteres": {
            "min": min(len(row["content"]) for row in rows),
            "promedio": round(sum(len(row["content"]) for row in rows) / len(rows), 2),
            "max": max(len(row["content"]) for row in rows),
        },
    }


