"""Regresión logística reproducible sobre observaciones del análisis estático."""

import json
import math
from dataclasses import dataclass
from importlib.resources import files


FEATURES = (
    "sql_dinamico",
    "dato_externo",
    "receptor_sql_conocido",
    "sql_fijo",
    "parametros_separados",
    "verificacion_jwt_desactivada",
    "sin_desactivacion_jwt_observada",
    "validacion_tls_desactivada",
    "validacion_tls_activa",
    "deserializador_riesgoso",
    "deserializacion_json",
    "html_interpretado",
    "texto_literal_dom",
    "recurso_http",
    "recurso_https",
)
SCHEMA_VERSION = 2


def sigmoid(value: float) -> float:
    value = min(max(value, -45.0), 45.0)
    return 1.0 / (1.0 + math.exp(-value))


@dataclass(frozen=True)
class Model:
    weights: dict[str, float]
    intercept: float
    threshold: float

    def score(self, features: dict[str, bool]) -> float:
        return sigmoid(self.intercept + sum(self.contributions(features).values()))

    def contributions(self, features: dict[str, bool]) -> dict[str, float]:
        return {
            name: self.weights[name]
            for name in FEATURES
            if features.get(name, False)
        }

    @classmethod
    def load(cls) -> "Model":
        artifact = json.loads(
            files("modelo_seguridad").joinpath("modelo.json").read_text(encoding="utf-8")
        )
        if artifact["schema"] != SCHEMA_VERSION or set(artifact["weights"]) != set(FEATURES):
            raise ValueError("El artefacto del modelo tiene un esquema incompatible.")
        return cls(artifact["weights"], artifact["intercept"], artifact["threshold"])


def train(examples: list[tuple[dict[str, bool], int]]) -> Model:
    """Ajusta pesos e intercepto por descenso de gradiente con regularización L2."""
    if not examples or {label for _, label in examples} != {0, 1}:
        raise ValueError("Se necesitan ejemplos etiquetados de ambas clases.")
    weights = dict.fromkeys(FEATURES, 0.0)
    intercept = 0.0
    for _ in range(1400):
        gradient = dict.fromkeys(FEATURES, 0.0)
        bias_gradient = 0.0
        for features, label in examples:
            prediction = sigmoid(intercept + sum(
                weights[name] for name in FEATURES if features.get(name, False)
            ))
            error = prediction - label
            bias_gradient += error
            for name in FEATURES:
                if features.get(name, False):
                    gradient[name] += error
        intercept -= 0.6 * bias_gradient / len(examples)
        for name in FEATURES:
            weights[name] -= 0.6 * (gradient[name] / len(examples) + 0.008 * weights[name])
    return Model(weights, intercept, 0.65)
