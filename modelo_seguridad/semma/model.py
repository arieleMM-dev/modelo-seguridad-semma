"""Inferencia portable con el mismo preprocesamiento del entrenamiento."""

import json
import math
from importlib.resources import files

from .catalog import LABELS
from .features import FEATURE_VERSION, eligible, features, tokens


MODEL_VERSION = 3


def load_model():
    model = json.loads(files(__package__).joinpath("modelo.json").read_text(encoding="utf-8"))
    if (model["version"] != MODEL_VERSION or model["feature_version"] != FEATURE_VERSION
            or set(model["classifiers"]) != set(LABELS)):
        raise ValueError("El modelo no corresponde a la versión del preprocesamiento.")
    return model


def vectorize(raw, vocabulary, idf):
    values = {vocabulary[token]: idf[vocabulary[token]] for token in sorted(raw) if token in vocabulary}
    norm = math.sqrt(sum(value * value for value in values.values())) or 1
    return {key: value / norm for key, value in values.items()}


def sigmoid(logit):
    return 1 / (1 + math.exp(-max(-40, min(logit, 40))))


def confidence(classifier, algorithm, vector):
    if algorithm == "regresion_logistica":
        logit = classifier["intercept"] + sum(classifier["weights"][key] * value
                                               for key, value in vector.items())
        return sigmoid(logit)
    predictions = []
    for tree in classifier["trees"]:
        node = 0
        while tree[node][0] >= 0:
            feature, threshold, left, right, _ = tree[node]
            node = left if vector.get(feature, 0) <= threshold else right
        predictions.append(tree[node][4])
    return sum(predictions) / len(predictions)


def predict(model, text, include_pending=False, *, explain=True, words=None):
    if words is None:
        words = tokens(text)
    if not eligible(words):
        return []
    vector = vectorize(features(text, words), model["vocabulary"], model["idf"])
    if len(vector) < 3:
        return []
    names = model["feature_names"]
    threshold = model["threshold"]
    candidates = []
    algorithm = model["algorithm"]
    linear = algorithm == "regresion_logistica"
    for label, classifier in model["classifiers"].items():
        if linear:
            terms = {key: classifier["weights"][key] * value for key, value in vector.items()}
            logit = classifier["intercept"] + sum(terms.values())
            score = sigmoid(logit)
        else:
            score = confidence(classifier, algorithm, vector)
        if score >= threshold or (include_pending and score >= max(.38, threshold - .04)):
            candidates.append((score, label, classifier, terms if linear else None, logit if linear else None))
    candidates.sort(key=lambda item: (-item[0], item[1]))
    selected = [item for item in candidates if item[0] >= threshold] or candidates[:1]

    results = []
    for score, label, classifier, terms, logit in selected:
        signals = []
        if explain:
            for key in vector:
                if terms is not None:
                    without = sigmoid(logit - terms[key])
                else:
                    without = confidence(classifier, algorithm, {i: v for i, v in vector.items() if i != key})
                change = score - without
                if abs(change) >= .0001:
                    signals.append((abs(change), {"caracteristica": names[key], "aporte_puntos": round(100 * change, 3)}))
        results.append((label, score, score >= threshold,
                        [detail for _, detail in sorted(signals, key=lambda item: -item[0])[:6]]))
    return results
