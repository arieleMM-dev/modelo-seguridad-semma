"""Obtención segura de archivos y líneas modificadas mediante git diff."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def _run_git(root: Path, *args: str) -> str:
    try:
        completed = subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError as exc:
        raise ValueError(f"No se pudo ejecutar git: {exc}") from exc
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "error desconocido").strip()
        raise ValueError(f"git {' '.join(args)} falló: {detail}")
    return completed.stdout


def current_commit(root: Path, explicit: str | None = None) -> str | None:
    """Resuelve el SHA del commit actual desde argumento, CI o git rev-parse."""
    if explicit and explicit.strip():
        return explicit.strip()
    env_sha = os.environ.get("GITHUB_SHA", "").strip()
    if env_sha:
        return env_sha
    try:
        completed = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if completed.returncode == 0:
            sha = completed.stdout.strip()
            if sha:
                return sha
    except OSError:
        return None
    return None


def _diff_range(root: Path, base: str, head: str) -> str:
    """Usa merge-base (<base>...<head>) cuando existe; si no, compara directamente (<base>..<head>)."""
    base_clean = base.strip()
    head_clean = (head or "HEAD").strip()
    if not base_clean or base_clean.startswith("-") or head_clean.startswith("-"):
        raise ValueError("Referencias git inválidas para calcular el diff.")
    merge_base = subprocess.run(
        ["git", "-C", str(root), "merge-base", base_clean, head_clean],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if merge_base.returncode == 0 and merge_base.stdout.strip():
        return f"{base_clean}...{head_clean}"
    return f"{base_clean}..{head_clean}"


def changed_files_from_git(root: Path, base: str, head: str = "HEAD") -> list[str]:
    """Devuelve rutas POSIX relativas de archivos añadidos, copiados, modificados o renombrados."""
    spec = _diff_range(root, base, head)
    output = _run_git(root, "diff", "--name-only", "--diff-filter=ACMR", "-z", spec)
    files: list[str] = []
    for raw in output.split("\0"):
        normalized = raw.strip().replace("\\", "/")
        if normalized:
            files.append(normalized)
    return sorted(dict.fromkeys(files))


def changed_lines_from_git(root: Path, base: str, head: str = "HEAD") -> dict[str, set[int]]:
    """Devuelve un mapa archivo -> conjunto de líneas añadidas o modificadas en el diff."""
    spec = _diff_range(root, base, head)
    output = _run_git(root, "diff", "-U0", "--no-color", "--diff-filter=ACMR", spec)
    by_file: dict[str, set[int]] = {}
    current_file: str | None = None
    for line in output.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:].strip().replace("\\", "/")
            by_file.setdefault(current_file, set())
            continue
        if line.startswith("+++ "):
            current_file = None
            continue
        if current_file is None or not line.startswith("@@ "):
            continue
        match = _HUNK_RE.match(line)
        if not match:
            continue
        start = int(match.group(1))
        count = int(match.group(2)) if match.group(2) is not None else 1
        if count > 0:
            by_file[current_file].update(range(start, start + count))
    return by_file


def normalize_relative_files(root: Path, items: list[str]) -> list[str]:
    """Normaliza rutas de archivos relativos dentro de la raíz del proyecto."""
    normalized: list[str] = []
    resolved_root = root.resolve()
    for raw in items:
        text = raw.strip()
        if not text:
            continue
        candidate = Path(text)
        if candidate.is_absolute():
            resolved = candidate.resolve()
            if not resolved.is_relative_to(resolved_root):
                raise ValueError(f"El archivo {text} está fuera de la raíz del repositorio.")
            rel = resolved.relative_to(resolved_root).as_posix()
        else:
            rel = candidate.as_posix().lstrip("./")
            if rel.startswith("../") or rel == "..":
                raise ValueError(f"Ruta relativa fuera del repositorio: {text}")
        normalized.append(rel)
    return sorted(dict.fromkeys(normalized))
