"""Entrena el modelo y mide la detección con grupos reservados."""

import hashlib
import json
from collections import defaultdict
from pathlib import Path

from modelo_seguridad.analysis import analyzer_for
from modelo_seguridad.model import SCHEMA_VERSION, train


ROOT = Path(__file__).resolve().parent


def write_json(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main() -> None:
    inputs = [ROOT / "data" / name for name in ("casos.json", "ampliacion.json")]
    datasets = [path.read_bytes() for path in inputs]
    rows = [row for dataset in datasets for row in json.loads(dataset)]
    groups = {name: set() for name in ("train", "test", "challenge", "expansion")}
    snippets = {name: set() for name in groups}
    analyzers = {}
    train_rows, test_rows = [], []
    for row in rows:
        language = row["lenguaje"]
        split = row["particion"]
        if language not in analyzers:
            analyzers[language] = analyzer_for(language)
        extract = analyzers[language].analyze(row["codigo"].encode())
        groups[split].add(row["grupo"])
        snippets[split].add(row["codigo"])
        matching = [
            candidate for candidate in extract
            if candidate.rule == row["control"]
            or (row["control"].startswith("jwt") and candidate.features.get("sin_desactivacion_jwt_observada"))
        ]
        if split == "train":
            if len(matching) != 1:
                raise ValueError(f"{row['id']}: se esperaba una operación de entrenamiento identificable.")
            train_rows.append((matching[0].features, int(row["vulnerable"])))
        else:
            test_rows.append((row, matching))
    partitions = tuple(groups)
    for index, left in enumerate(partitions):
        for right in partitions[index + 1:]:
            if groups[left] & groups[right] or snippets[left] & snippets[right]:
                raise ValueError(f"Hay datos compartidos entre {left} y {right}.")

    model = train(train_rows)
    model_path = ROOT / "modelo_seguridad" / "modelo.json"
    write_json(model_path, {
        "schema": SCHEMA_VERSION,
        "algorithm": "logistic_l2",
        "train_examples": len(train_rows),
        "dataset_sha256": hashlib.sha256(b"\x00".join(datasets)).hexdigest(),
        "weights": model.weights,
        "intercept": model.intercept,
        "threshold": model.threshold,
    })

    by_control = defaultdict(lambda: dict(tp=0, fp=0, tn=0, fn=0))
    by_partition = defaultdict(lambda: dict(tp=0, fp=0, tn=0, fn=0, revision=0))
    outcomes = []
    for row, candidates in test_rows:
        dispositions = {c.status(model.score(c.features), model.threshold) for c in candidates}
        detected = "hallazgo_potencial" in dispositions
        status = "hallazgo" if detected else (
            "revision" if "requiere_revision" in dispositions else "sin_hallazgo"
        )
        key = ("tp" if row["vulnerable"] else "fp") if detected else (
            "fn" if row["vulnerable"] else "tn"
        )
        by_control[row["control"]][key] += 1
        by_partition[row["particion"]][key] += 1
        by_partition[row["particion"]]["revision"] += int(status == "revision")
        outcomes.append({"id": row["id"], "control": row["control"],
                         "particion": row["particion"],
                         "referencia_vulnerable": row["vulnerable"], "resultado": status})

    def metrics(counts: dict[str, int]) -> dict:
        tp, fp, tn, fn = (counts[key] for key in ("tp", "fp", "tn", "fn"))
        return {
            **counts,
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "f1": 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else None,
        }

    overall = {key: sum(counts[key] for counts in by_control.values())
               for key in ("tp", "fp", "tn", "fn")}
    report = {
        "entrenamiento": len(train_rows), "prueba": len(test_rows),
        "grupos_entrenamiento": len(groups["train"]),
        "grupos_prueba": len(groups["test"] | groups["challenge"] | groups["expansion"]),
        "metrica": "Hallazgos con evidencia y puntaje mayor o igual al umbral. Revisión no cuenta como detección.",
        "total": metrics(overall), "por_control": {name: metrics(values) for name, values in by_control.items()},
        "por_particion": {name: metrics(values) for name, values in by_partition.items()},
        "casos": outcomes,
    }
    write_json(ROOT / "data" / "evaluacion.json", report)
    print(json.dumps(report["total"], indent=2))


if __name__ == "__main__":
    main()
