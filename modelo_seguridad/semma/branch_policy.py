"""Validación obligatoria del flujo de ramas DevSecOps (Sección 4.2)."""

from __future__ import annotations

import re
from dataclasses import dataclass

FEATURE_RE = re.compile(r"^feature/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")
PROTECTED_BRANCHES = frozenset({"dev", "test", "main"})


@dataclass(frozen=True)
class BranchDecision:
    allowed: bool
    stage: str
    source: str
    target: str
    reason: str


def validate_branch_flow(source: str, target: str) -> BranchDecision:
    """Valida el flujo estricto: feature/* -> dev -> test -> main (sin saltos)."""
    src = (source or "").strip()
    dst = (target or "").strip()

    if not src or not dst:
        return BranchDecision(
            allowed=False,
            stage="invalida",
            source=src,
            target=dst,
            reason="Faltan la rama de origen o la rama de destino para validar el Pull Request.",
        )

    if dst == "dev":
        if FEATURE_RE.match(src):
            return BranchDecision(
                allowed=True,
                stage="dev",
                source=src,
                target=dst,
                reason=f"Flujo permitido (Etapa DEV): {src} -> dev.",
            )
        return BranchDecision(
            allowed=False,
            stage="dev",
            source=src,
            target=dst,
            reason=(
                f"Flujo bloqueado: hacia 'dev' únicamente se permiten ramas 'feature/*' "
                f"(recibido: '{src}')."
            ),
        )

    if dst == "test":
        if src == "dev":
            return BranchDecision(
                allowed=True,
                stage="test",
                source=src,
                target=dst,
                reason="Flujo permitido (Etapa TEST): dev -> test.",
            )
        return BranchDecision(
            allowed=False,
            stage="test",
            source=src,
            target=dst,
            reason=(
                f"Flujo bloqueado: hacia 'test' únicamente se permite promoción desde 'dev' "
                f"(recibido: '{src} -> test'). No se permiten saltos de etapas."
            ),
        )

    if dst == "main":
        if src == "test":
            return BranchDecision(
                allowed=True,
                stage="main",
                source=src,
                target=dst,
                reason="Flujo permitido (Etapa MAIN): test -> main.",
            )
        return BranchDecision(
            allowed=False,
            stage="main",
            source=src,
            target=dst,
            reason=(
                f"Flujo bloqueado: hacia 'main' únicamente se permite integración desde 'test' "
                f"(recibido: '{src} -> main'). No se permiten saltos de etapas."
            ),
        )

    return BranchDecision(
        allowed=False,
        stage="invalida",
        source=src,
        target=dst,
        reason=(
            f"Flujo bloqueado: destino '{dst}' fuera del flujo obligatorio "
            f"feature/* -> dev -> test -> main."
        ),
    )
