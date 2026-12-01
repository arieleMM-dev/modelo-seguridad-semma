"""Entrenamiento, selección, serialización y evaluación con datos reservados."""

import csv
import hashlib
import json
import math
from collections import Counter

import numpy as np
from scipy.sparse import csr_matrix
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression

from modelo_seguridad.semma.catalog import API, LABELS, STANDARDS, WEB, categories
from modelo_seguridad.semma.comparison import compare
from modelo_seguridad.semma.features import FEATURE_VERSION
from modelo_seguridad.semma.model import MODEL_VERSION, confidence, predict, vectorize
from modelo_seguridad.semma.reports import write_reports
from modelo_seguridad.semma.scanner import scan

from . import corpus


ROOT = corpus.ROOT
OUTPUT = ROOT / "evidencias"
MODEL = ROOT / "modelo_seguridad" / "semma" / "modelo.json"
SEED = 42
GRID = {"regresion_logistica": (0.5, 2.0, 8.0), "random_forest": (4, 8, 12)}
THRESHOLDS = (0.45, 0.55, 0.65, 0.75)


def dump(path, value, *, compact=False):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=None if compact else 2) + "\n",
                    encoding="utf-8")


def preprocessing(train):
    document_frequency = Counter(token for row in train for token in row["features"])
    names = sorted(token for token, count in document_frequency.items() if count >= 2)
    return {
        "feature_names": names,
        "vocabulary": {name: i for i, name in enumerate(names)},
        "idf": [1 + math.log((1 + len(train)) / (1 + document_frequency[name])) for name in names],
    }


def matrix(rows, pipeline):
    values, indices, offsets = [], [], [0]
    for row in rows:
        for key, weight in vectorize(row["features"], pipeline["vocabulary"], pipeline["idf"]).items():
            indices.append(key)
            values.append(weight)
        offsets.append(len(values))
    return csr_matrix((values, indices, offsets), shape=(len(rows), len(pipeline["vocabulary"])))


def export_classifier(estimator, algorithm):
    if algorithm == "regresion_logistica":
        return {"intercept": float(estimator.intercept_[0]), "weights": estimator.coef_[0].tolist()}
    trees = []
    for fitted in estimator.estimators_:
        tree = fitted.tree_
        nodes = []
        for i, feature in enumerate(tree.feature):
            values = tree.value[i, 0]
            nodes.append([int(feature), float(tree.threshold[i]), int(tree.children_left[i]),
                          int(tree.children_right[i]), float(values[1] / sum(values))])
        trees.append(nodes)
    return {"trees": trees}


def fit(algorithm, param, rows, input_matrix, pipeline):
    models = {}
    for label in LABELS:
        if algorithm == "regresion_logistica":
            estimator = LogisticRegression(C=param, class_weight="balanced", max_iter=500, random_state=SEED)
        else:
            estimator = RandomForestClassifier(n_estimators=48, max_depth=param, min_samples_leaf=2,
                                               class_weight="balanced", random_state=SEED, n_jobs=1)
        y = [int(label in row["target"]) for row in rows]
        estimator.fit(input_matrix, y)
        portable = export_classifier(estimator, algorithm)
        probe = input_matrix[::max(1, len(rows)//20)]
        actual = [confidence(portable, algorithm, dict(zip(row.indices, row.data))) for row in probe]
        np.testing.assert_allclose(actual, estimator.predict_proba(probe)[:, 1], atol=1e-8)
        models[label] = portable
    return {**pipeline, "algorithm": algorithm, "parameter": param, "classifiers": models}


def measures(actual, predicted, labels):
    per_label = {}
    for label in labels:
        tp, fp, fn, tn = (sum((label in a, label in p) == pair for a, p in zip(actual, predicted))
                          for pair in ((True, True), (False, True), (True, False), (False, False)))
        per_label[label] = {
            "precision": tp / (tp + fp) if tp + fp else 0,
            "recall": tp / (tp + fn) if tp + fn else 0,
            "f1": 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else 0,
            "tp": tp, "fp": fp, "fn": fn, "tn": tn, "support": tp + fn,
            "matrix": [[tn, fp], [fn, tp]],
        }
    return {"macro_f1": sum(row["f1"] for row in per_label.values()) / len(per_label) if per_label else 0,
            "per_label": per_label}


def evaluate(model, rows, *, empty=False):
    actual = [set(row["target"]) for row in rows]
    predicted = [set() if empty else {item[0] for item in predict(model, row["content"], explain=False)}
                 for row in rows]
    expected_owasp = [{code for label in labels for code in categories(label, row["is_api"])}
                      for row, labels in zip(rows, actual)]
    predicted_owasp = [{code for label in labels for code in categories(label, row["is_api"])}
                       for row, labels in zip(rows, predicted)]
    assessed = sorted(set().union(*expected_owasp, *predicted_owasp))
    binary = measures([{"vulnerable"} if row else set() for row in actual],
                      [{"vulnerable"} if row else set() for row in predicted], ["vulnerable"])
    return {
        "registros": len(rows), "binary": binary,
        "patterns": measures(actual, predicted, LABELS),
        "owasp": measures(expected_owasp, predicted_owasp, assessed),
        "categorias_no_evaluadas": sorted((set(WEB) | set(API)) - set().union(*expected_owasp)),
        "errores": [
            {"id": row["id"], "fuente": row["tipo_fuente"], "lenguaje": row["language"],
             "falsos_positivos": sorted(got - want), "falsos_negativos": sorted(want - got)}
            for row, want, got in zip(rows, expected_owasp, predicted_owasp) if want != got
        ],
    }


def write_matrix(rows, pipeline):
    with (OUTPUT / "matriz-caracteristicas.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["id", "particion", "caracteristica", "tf_idf"])
        for row in rows:
            values = vectorize(row["features"], pipeline["vocabulary"], pipeline["idf"])
            writer.writerows((row["id"], row["partition"], pipeline["feature_names"][i], f"{value:.8g}")
                             for i, value in sorted(values.items()))


def run():
    OUTPUT.mkdir(exist_ok=True)
    raw = corpus.read()
    rows = corpus.normalize(raw)
    if set().union(*(set(row["target"]) for row in rows if row["partition"] == "train")) != set(LABELS):
        raise ValueError("Cada patrón del catálogo necesita observaciones positivas de entrenamiento.")
    if len(rows) < 500 or sum(not row["target"] for row in rows) < 100:
        raise ValueError("El corpus limpio no alcanza los mínimos de la consigna.")
    train, validation, test = ([row for row in rows if row["partition"] == part] for part in corpus.PROJECTS)
    pipeline = preprocessing(train)
    input_matrix = matrix(train, pipeline)
    trials, finalists, models, results = [], [], {}, {}

    def rank(item):
        return item["f1_macro_owasp"], -item["fp"], -abs(.55-item["umbral"]), item["algoritmo"] == "regresion_logistica"

    for algorithm, settings in GRID.items():
        best = None
        for param in settings:
            artifact = fit(algorithm, param, train, input_matrix, pipeline)
            for threshold in THRESHOLDS:
                artifact["threshold"] = threshold
                metrics = evaluate(artifact, validation)
                trial = {"algoritmo": algorithm, "hiperparametro": param, "umbral": threshold,
                         "f1_macro_owasp": metrics["owasp"]["macro_f1"],
                         "fp": metrics["binary"]["per_label"]["vulnerable"]["fp"]}
                trials.append(trial)
                if best is None or rank(trial) > rank(best):
                    best = trial
                    models[algorithm] = {**artifact}
        finalists.append(best)
        results[algorithm] = {"configuracion": best,
                              "train": evaluate(models[algorithm], train),
                              "validation": evaluate(models[algorithm], validation),
                              "test": evaluate(models[algorithm], test)}

    selected = max(finalists, key=rank)["algoritmo"]
    artifact = {**models[selected], "version": MODEL_VERSION, "feature_version": FEATURE_VERSION,
                "dataset_sha256": hashlib.sha256(corpus.DATASET.read_bytes()).hexdigest(),
                "seed": SEED, "sklearn": sklearn.__version__}
    write_matrix(rows, pipeline)
    dump(MODEL, artifact, compact=True)
    report = {
        "dataset": {**corpus.describe(rows), "tipos_fuente": dict(Counter(row["tipo_fuente"] for row in rows))},
        "dimensiones": len(pipeline["idf"]), "hash_dataset": artifact["dataset_sha256"],
        "seleccionado": selected, "experimentos_validacion": trials, "algoritmos": results,
        "linea_base_sin_alertas": evaluate(artifact, test, empty=True)["owasp"],
        "criterio": "F1 macro OWASP de validación, menos falsos positivos binarios, "
                    "umbral más cercano a 0.55 y regresión logística si continúa el empate.",
    }
    report["proyectos_reservados"] = evaluate_projects(artifact)
    dump(OUTPUT / "evaluacion.json", report)
    return report


def evaluate_projects(model):
    home = ROOT / "demostracion"
    expected = json.loads((home / "anotaciones.json").read_text(encoding="utf-8"))
    results = {}
    for name, labels in expected.items():
        output = OUTPUT / name
        report = scan(home / name, model, tuple(STANDARDS), output)
        if name == "proyecto-reservado":
            report["comparacion_skill"] = compare(report, home / "revision_hve.json")
        write_reports(report, output, ("json", "html"), replace=True)
        ground = {(x["archivo"], x["linea"], code) for x in labels for code in x["categorias"]}
        predictions = {(x["archivo"], x["linea"], tag)
                       for x in report["hallazgos"] for tag in x["categorias_owasp"]}
        agreed = ground & predictions
        effective = {item[2] for item in agreed}
        tp, fp, fn = len(agreed), len(predictions-ground), len(ground-predictions)
        results[name] = {
            **report["resumen"], "tp": tp, "fp": fp, "fn": fn,
            "precision": tp/(tp+fp) if tp+fp else 0, "recall": tp/(tp+fn) if tp+fn else 0,
            "f1": 2*tp/(2*tp+fp+fn) if tp+fp+fn else 0,
            "falsos_positivos": sorted(predictions-ground), "falsos_negativos": sorted(ground-predictions),
            "categorias_web_demostradas": sorted(effective & WEB.keys()),
            "categorias_api_demostradas": sorted(effective & API.keys()),
        }
    return results


if __name__ == "__main__":
    result = run()
    print("Modelo seleccionado", result["seleccionado"])
    for name, details in result["algoritmos"].items():
        print(name, *(round(details[part]["owasp"]["macro_f1"], 4) for part in ("train", "validation", "test")))
    print(json.dumps(result["proyectos_reservados"], ensure_ascii=False, indent=2))
