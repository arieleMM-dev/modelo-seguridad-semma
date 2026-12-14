"""Inferencia portable v4 con soporte para modelos lineales, SVM calibrado y ensambles de árboles."""

from __future__ import annotations

import json
import math
from importlib.resources import files
from pathlib import Path

from .catalog import LABELS
from .features import FEATURE_VERSION, eligible, features, tokens

MODEL_VERSION = 4
LINEAR_ALGORITHMS = frozenset({"regresion_logistica", "svm_lineal"})


def load_model(model_path: Path | None = None) -> dict:
    try:
        raw = (
            Path(model_path).read_text(encoding="utf-8")
            if model_path is not None
            else files(__package__).joinpath("modelo.json").read_text(encoding="utf-8")
        )
        model = json.loads(raw)
    except (OSError, json.JSONDecodeError, UnicodeError) as exc:
        raise ValueError(f"No se pudo cargar el modelo SEMMA: {exc}") from exc
    if (
        not isinstance(model, dict)
        or model.get("version") != MODEL_VERSION
        or model.get("feature_version") != FEATURE_VERSION
        or not isinstance(model.get("classifiers"), dict)
        or set(model["classifiers"]) != set(LABELS)
    ):
        raise ValueError("El modelo no corresponde a la versión del preprocesamiento.")
    return model


def vectorize(raw, vocabulary: dict[str, int], idf: list[float]) -> dict[int, float]:
    values = {vocabulary[token]: idf[vocabulary[token]] for token in sorted(raw) if token in vocabulary}
    norm = math.sqrt(sum(value * value for value in values.values())) or 1.0
    return {key: value / norm for key, value in values.items()}


def sigmoid(logit: float) -> float:
    return 1.0 / (1.0 + math.exp(-max(-40.0, min(logit, 40.0))))


def confidence(classifier: dict, algorithm: str, vector: dict[int, float]) -> float:
    if algorithm in LINEAR_ALGORITHMS:
        weights = classifier["weights"]
        logit = classifier["intercept"] + sum(weights[key] * value for key, value in vector.items())
        return sigmoid(logit)
    predictions = []
    for tree in classifier["trees"]:
        node = 0
        while tree[node][0] >= 0:
            feature, threshold, left, right, _ = tree[node]
            node = left if vector.get(feature, 0.0) <= threshold else right
        predictions.append(tree[node][4])
    return sum(predictions) / len(predictions)


def label_threshold(model: dict, label: str) -> float:
    per_label = model.get("thresholds")
    if isinstance(per_label, dict) and label in per_label:
        return float(per_label[label])
    return float(model["threshold"])


def predict(
    model: dict,
    text: str,
    include_pending: bool = False,
    *,
    explain: bool = True,
    words=None,
    kind: str = "line",
    language: str = "",
):
    if words is None:
        words = tokens(text)
    if not eligible(text, words, kind=kind, language=language):
        return []
    raw_feats = features(text, words, kind=kind, language=language)
    vector = vectorize(raw_feats, model["vocabulary"], model["idf"])
    has_structural = any(token.startswith("s:") and token in model["vocabulary"] for token in raw_feats)
    if not vector or (len(vector) < 2 and not has_structural):
        return []
    names = model["feature_names"]
    candidates = []
    algorithm = model["algorithm"]
    linear = algorithm in LINEAR_ALGORITHMS
    for label, classifier in model["classifiers"].items():
        thr = label_threshold(model, label)
        if linear:
            weights = classifier["weights"]
            terms = {key: weights[key] * value for key, value in vector.items()}
            logit = classifier["intercept"] + sum(terms.values())
            score = sigmoid(logit)
        else:
            terms = None
            logit = None
            score = confidence(classifier, algorithm, vector)
        pending_floor = max(0.45, thr - 0.08)
        if score >= thr or (include_pending and score >= pending_floor):
            candidates.append((score, thr, label, classifier, terms, logit))

    candidates.sort(key=lambda item: (-(item[0] - item[1]), -item[0], item[2]))
    selected = [item for item in candidates if item[0] >= item[1]]
    if not selected and include_pending and candidates:
        selected = candidates[:1]

    results = []
    for score, thr, label, classifier, terms, logit in selected:
        signals = []
        if explain:
            for key in vector:
                if terms is not None and logit is not None:
                    without = sigmoid(logit - terms[key])
                else:
                    without = confidence(classifier, algorithm, {i: v for i, v in vector.items() if i != key})
                change = score - without
                if abs(change) >= 0.0005:
                    signals.append((abs(change), {"caracteristica": names[key], "aporte_puntos": round(100 * change, 3)}))
        results.append((
            label,
            score,
            score >= thr,
            [detail for _, detail in sorted(signals, key=lambda item: -item[0])[:6]],
        ))
    return results
