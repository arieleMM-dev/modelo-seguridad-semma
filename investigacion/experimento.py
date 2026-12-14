"""Entrenamiento SEMMA v2.0: selección multi-algoritmo, calibración por etiqueta y evaluación reservada."""

from __future__ import annotations

import csv
import hashlib
import json
import math
from collections import Counter, defaultdict

import numpy as np
from scipy.sparse import csr_matrix
import sklearn
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.svm import LinearSVC

from modelo_seguridad.semma.catalog import API, LABELS, STANDARDS, WEB, categories
from modelo_seguridad.semma.comparison import compare
from modelo_seguridad.semma.features import FEATURE_VERSION
from modelo_seguridad.semma.model import LINEAR_ALGORITHMS, MODEL_VERSION, confidence, predict, vectorize
from modelo_seguridad.semma.reports import write_reports
from modelo_seguridad.semma.scanner import scan

from . import corpus

ROOT = corpus.ROOT
OUTPUT = ROOT / "evidencias"
MODEL = ROOT / "modelo_seguridad" / "semma" / "modelo.json"
SEED = 42
GRID = {
    "regresion_logistica": (0.5, 2.0, 6.0),
    "svm_lineal": (0.25, 1.0, 3.0),
    "random_forest": (8, 14),
    "extra_trees": (10, 16),
}
THRESHOLDS = (0.45, 0.50, 0.55, 0.60, 0.65, 0.70, 0.75, 0.80, 0.85)


def dump(path, value, *, compact=False):
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=None if compact else 2) + "\n",
        encoding="utf-8",
    )


def preprocessing(train):
    """Construye vocabulario generalizable (exige presencia en >=2 proyectos o señal estructural)."""
    document_frequency = Counter()
    project_frequency = defaultdict(set)
    for row in train:
        proj = row["project"]
        for token in row["features"]:
            document_frequency[token] += 1
            project_frequency[token].add(proj)

    names = sorted(
        token
        for token, count in document_frequency.items()
        if (count >= 4 and len(project_frequency[token]) >= 2)
        or (token.startswith(("s:", "k:")) and count >= 2)
    )
    return {
        "feature_names": names,
        "vocabulary": {name: i for i, name in enumerate(names)},
        "idf": [round(1.0 + math.log((1 + len(train)) / (1 + document_frequency[name])), 6) for name in names],
    }


def matrix(rows, pipeline):
    values, indices, offsets = [], [], [0]
    vocab = pipeline["vocabulary"]
    idf = pipeline["idf"]
    for row in rows:
        for key, weight in vectorize(row["features"], vocab, idf).items():
            indices.append(key)
            values.append(weight)
        offsets.append(len(values))
    return csr_matrix((values, indices, offsets), shape=(len(rows), len(vocab)))


def _export_trees(estimator):
    trees = []
    for fitted in estimator.estimators_:
        tree = fitted.tree_
        nodes = []
        for i, feature in enumerate(tree.feature):
            values = tree.value[i, 0]
            nodes.append([
                int(feature),
                float(tree.threshold[i]),
                int(tree.children_left[i]),
                int(tree.children_right[i]),
                round(float(values[1] / sum(values)), 6),
            ])
        trees.append(nodes)
    return {"trees": trees}


def fit(algorithm, param, rows, input_matrix, pipeline):
    models = {}
    predict_fns = {}
    for label in LABELS:
        y = np.array([int(label in row["target"]) for row in rows], dtype=np.int32)
        if algorithm == "regresion_logistica":
            estimator = LogisticRegression(
                C=param, class_weight="balanced", max_iter=600, random_state=SEED,
            )
            estimator.fit(input_matrix, y)
            weights = [round(float(w), 6) for w in estimator.coef_[0]]
            intercept = round(float(estimator.intercept_[0]), 6)
            portable = {"intercept": intercept, "weights": weights}
            expected_fn = lambda m, est=estimator: est.predict_proba(m)[:, 1]
        elif algorithm == "svm_lineal":
            base = LinearSVC(C=param, class_weight="balanced", max_iter=2000, random_state=SEED)
            base.fit(input_matrix, y)
            margins = base.decision_function(input_matrix).reshape(-1, 1)
            platt = LogisticRegression(C=10.0, random_state=SEED)
            platt.fit(margins, y)
            scale = float(platt.coef_[0, 0])
            shift = float(platt.intercept_[0])
            weights = [round(scale * float(w), 6) for w in base.coef_[0]]
            intercept = round(scale * float(base.intercept_[0]) + shift, 6)
            portable = {"intercept": intercept, "weights": weights}
            expected_fn = lambda m, b=base, p=platt: p.predict_proba(b.decision_function(m).reshape(-1, 1))[:, 1]
        elif algorithm == "random_forest":
            estimator = RandomForestClassifier(
                n_estimators=48, max_depth=param, min_samples_leaf=2,
                class_weight="balanced", random_state=SEED, n_jobs=-1,
            )
            estimator.fit(input_matrix, y)
            portable = _export_trees(estimator)
            expected_fn = lambda m, est=estimator: est.predict_proba(m)[:, 1]
        else:  # extra_trees
            estimator = ExtraTreesClassifier(
                n_estimators=48, max_depth=param, min_samples_leaf=2,
                class_weight="balanced", random_state=SEED, n_jobs=-1,
            )
            estimator.fit(input_matrix, y)
            portable = _export_trees(estimator)
            expected_fn = lambda m, est=estimator: est.predict_proba(m)[:, 1]

        # Parity check between portable JSON inference and scikit-learn
        step = max(1, len(rows) // 40)
        probe = input_matrix[::step]
        actual = [confidence(portable, algorithm, dict(zip(row.indices, row.data))) for row in probe]
        np.testing.assert_allclose(actual, expected_fn(probe), atol=1e-4)
        models[label] = portable
        predict_fns[label] = expected_fn

    return {**pipeline, "algorithm": algorithm, "parameter": param, "classifiers": models, "_predict_fns": predict_fns}


def _score_matrix(artifact, X):
    """Calcula probabilidades en lote vectorizado (paridad ya verificada contra inferencia portable)."""
    algorithm = artifact["algorithm"]
    scores = {}
    if algorithm in LINEAR_ALGORITHMS:
        for label, clf in artifact["classifiers"].items():
            w = np.array(clf["weights"], dtype=np.float64)
            logits = np.clip(X.dot(w) + clf["intercept"], -40.0, 40.0)
            scores[label] = 1.0 / (1.0 + np.exp(-logits))
    elif "_predict_fns" in artifact:
        for label, fn in artifact["_predict_fns"].items():
            scores[label] = fn(X)
    else:
        n_samples = X.shape[0]
        row_dicts = [dict(zip(X[i].indices, X[i].data)) for i in range(n_samples)]
        for label, clf in artifact["classifiers"].items():
            scores[label] = np.array([confidence(clf, algorithm, d) for d in row_dicts], dtype=np.float64)
    return scores


def calibrate_thresholds(artifact, val_rows, val_matrix):
    """Optimiza el umbral por patrón en validación maximizando F1 y minimizando falsos positivos."""
    scores = _score_matrix(artifact, val_matrix)
    per_label = {}
    for label in LABELS:
        y_true = np.array([int(label in row["target"]) for row in val_rows], dtype=np.int32)
        probs = scores[label]
        best_thr = 0.60
        best_key = (-1.0, -10**9, -1.0)
        for thr in THRESHOLDS:
            y_pred = (probs >= thr).astype(np.int32)
            tp = int(np.sum((y_true == 1) & (y_pred == 1)))
            fp = int(np.sum((y_true == 0) & (y_pred == 1)))
            fn = int(np.sum((y_true == 1) & (y_pred == 0)))
            f1 = (2 * tp / (2 * tp + fp + fn)) if (2 * tp + fp + fn) else 0.0
            key = (round(f1, 6), -fp, -abs(thr - 0.65))
            if key > best_key:
                best_key = key
                best_thr = thr
        per_label[label] = best_thr
    return per_label


def measures(actual, predicted, labels):
    per_label = {}
    for label in labels:
        tp = fp = fn = tn = 0
        for a, p in zip(actual, predicted):
            in_a, in_p = label in a, label in p
            if in_a and in_p:
                tp += 1
            elif not in_a and in_p:
                fp += 1
            elif in_a and not in_p:
                fn += 1
            else:
                tn += 1
        per_label[label] = {
            "precision": tp / (tp + fp) if tp + fp else 0.0,
            "recall": tp / (tp + fn) if tp + fn else 0.0,
            "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else 0.0,
            "tp": tp, "fp": fp, "fn": fn, "tn": tn, "support": tp + fn,
            "matrix": [[tn, fp], [fn, tp]],
        }
    return {
        "macro_f1": sum(row["f1"] for row in per_label.values()) / len(per_label) if per_label else 0.0,
        "per_label": per_label,
    }


def evaluate(model, rows, X=None, *, empty=False):
    actual = [set(row["target"]) for row in rows]
    if empty:
        predicted = [set() for _ in rows]
    elif X is not None:
        scores = _score_matrix(model, X)
        thresholds = model.get("thresholds") or {lbl: model["threshold"] for lbl in LABELS}
        predicted = [set() for _ in rows]
        for label in LABELS:
            thr = thresholds[label]
            hits = np.flatnonzero(scores[label] >= thr)
            for idx in hits:
                predicted[int(idx)].add(label)
    else:
        predicted = [
            {
                item[0]
                for item in predict(
                    model, row["content"], explain=False,
                    kind=row.get("unit_kind", "line"), language=row.get("language", ""),
                )
            }
            for row in rows
        ]

    expected_owasp = [
        {code for label in labels for code in categories(label, row["is_api"])}
        for row, labels in zip(rows, actual)
    ]
    predicted_owasp = [
        {code for label in labels for code in categories(label, row["is_api"])}
        for row, labels in zip(rows, predicted)
    ]
    assessed = sorted(set().union(*expected_owasp, *predicted_owasp))
    binary = measures(
        [{"vulnerable"} if row else set() for row in actual],
        [{"vulnerable"} if row else set() for row in predicted],
        ["vulnerable"],
    )
    return {
        "registros": len(rows),
        "binary": binary,
        "patterns": measures(actual, predicted, LABELS),
        "owasp": measures(expected_owasp, predicted_owasp, assessed),
        "categorias_no_evaluadas": sorted((set(WEB) | set(API)) - set().union(*expected_owasp)),
        "errores": [
            {
                "id": row["id"],
                "fuente": row["tipo_fuente"],
                "lenguaje": row["language"],
                "falsos_positivos": sorted(got - want),
                "falsos_negativos": sorted(want - got),
            }
            for row, want, got in zip(rows, expected_owasp, predicted_owasp)
            if want != got
        ][:200],
    }


def write_matrix(rows, pipeline, max_rows=3000):
    """Guarda muestra estratificada de la matriz TF-IDF para trazabilidad SEMMA."""
    step = max(1, len(rows) // max_rows)
    sample = rows[::step]
    with (OUTPUT / "matriz-caracteristicas.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["id", "particion", "caracteristica", "tf_idf"])
        for row in sample:
            values = vectorize(row["features"], pipeline["vocabulary"], pipeline["idf"])
            writer.writerows(
                (row["id"], row["partition"], pipeline["feature_names"][i], f"{value:.6g}")
                for i, value in sorted(values.items())
            )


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
    X_train = matrix(train, pipeline)
    X_val = matrix(validation, pipeline)
    X_test = matrix(test, pipeline)

    trials, finalists, models, results = [], [], {}, {}

    def rank(item):
        return (
            round(item["f1_macro_owasp"], 5),
            round(item["f1_macro_patrones"], 5),
            -item["fp"],
            item["algoritmo"] in LINEAR_ALGORITHMS,
            item["algoritmo"] == "regresion_logistica",
        )

    for algorithm, settings in GRID.items():
        best = None
        for param in settings:
            artifact = fit(algorithm, param, train, X_train, pipeline)
            per_label_thr = calibrate_thresholds(artifact, validation, X_val)
            artifact["thresholds"] = per_label_thr
            artifact["threshold"] = round(sum(per_label_thr.values()) / len(per_label_thr), 3)
            metrics = evaluate(artifact, validation, X_val)
            trial = {
                "algoritmo": algorithm,
                "hiperparametro": param,
                "umbral": artifact["threshold"],
                "f1_macro_owasp": metrics["owasp"]["macro_f1"],
                "f1_macro_patrones": metrics["patterns"]["macro_f1"],
                "fp": metrics["binary"]["per_label"]["vulnerable"]["fp"],
                "fn": metrics["binary"]["per_label"]["vulnerable"]["fn"],
            }
            trials.append(trial)
            if best is None or rank(trial) > rank(best):
                best = trial
                models[algorithm] = {**artifact}
        finalists.append(best)
        results[algorithm] = {
            "configuracion": best,
            "train": evaluate(models[algorithm], train, X_train),
            "validation": evaluate(models[algorithm], validation, X_val),
            "test": evaluate(models[algorithm], test, X_test),
        }

    selected = max(finalists, key=rank)["algoritmo"]
    best_model = {k: v for k, v in models[selected].items() if k != "_predict_fns"}
    artifact = {
        **best_model,
        "version": MODEL_VERSION,
        "feature_version": FEATURE_VERSION,
        "dataset_sha256": hashlib.sha256(corpus.DATASET.read_bytes()).hexdigest(),
        "seed": SEED,
        "sklearn": sklearn.__version__,
    }
    write_matrix(rows, pipeline)
    dump(MODEL, artifact, compact=True)
    report = {
        "dataset": {**corpus.describe(rows), "tipos_fuente": dict(Counter(row["tipo_fuente"] for row in rows))},
        "dimensiones": len(pipeline["idf"]),
        "hash_dataset": artifact["dataset_sha256"],
        "seleccionado": selected,
        "umbrales_por_patron": artifact["thresholds"],
        "experimentos_validacion": trials,
        "algoritmos": results,
        "linea_base_sin_alertas": evaluate(artifact, test, empty=True)["owasp"],
        "criterio": (
            "F1 macro OWASP y F1 macro por patrón en validación, menos falsos positivos binarios, "
            "y preferencia por modelos lineales interpretables ante empate."
        ),
    }
    report["proyectos_reservados"] = evaluate_projects(artifact)
    dump(OUTPUT / "evaluacion.json", report)
    return report


def evaluate_projects(model):
    home = ROOT / "demostracion"
    expected = json.loads((home / "anotaciones.json").read_text(encoding="utf-8"))
    results = {}
    for name, labels in expected.items():
        if not (home / name).exists():
            continue
        output = OUTPUT / name
        report = scan(home / name, model, tuple(STANDARDS), output)
        if name == "proyecto-reservado":
            report["comparacion_skill"] = compare(report, home / "revision_hve.json")
        write_reports(report, output, ("json", "html"), replace=True)
        ground = {(x["archivo"], x["linea"], code) for x in labels for code in x["categorias"]}
        predictions = {
            (x["archivo"], x["linea"], tag)
            for x in report["hallazgos"]
            for tag in x["categorias_owasp"]
        }
        agreed = ground & predictions
        effective = {item[2] for item in agreed}
        tp, fp, fn = len(agreed), len(predictions - ground), len(ground - predictions)
        results[name] = {
            **report["resumen"],
            "tp": tp, "fp": fp, "fn": fn,
            "precision": tp / (tp + fp) if tp + fp else 0.0,
            "recall": tp / (tp + fn) if tp + fn else 0.0,
            "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else 0.0,
            "falsos_positivos": sorted(predictions - ground),
            "falsos_negativos": sorted(ground - predictions),
            "categorias_web_demostradas": sorted(effective & WEB.keys()),
            "categorias_api_demostradas": sorted(effective & API.keys()),
        }
    return results


if __name__ == "__main__":
    result = run()
    print("Modelo seleccionado:", result["seleccionado"])
    print("Dimensiones vocabulario:", result["dimensiones"])
    for name, details in result["algoritmos"].items():
        print(
            name.ljust(22),
            "OWASP F1 (tr/va/te):",
            *(round(details[part]["owasp"]["macro_f1"], 4) for part in ("train", "validation", "test")),
            "| Pat F1 te:", round(details["test"]["patterns"]["macro_f1"], 4),
            "| FP te:", details["test"]["binary"]["per_label"]["vulnerable"]["fp"],
            "| FN te:", details["test"]["binary"]["per_label"]["vulnerable"]["fn"],
        )
    print(json.dumps(result["proyectos_reservados"], ensure_ascii=False, indent=2))
