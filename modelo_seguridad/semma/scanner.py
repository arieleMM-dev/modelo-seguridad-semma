"""Descubre servicios y aplica inferencia local políglota (líneas + bloques AST) sin ejecutar el proyecto."""

from __future__ import annotations

import hashlib
import os
import re
import stat
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from .catalog import CONTROLS, LAB_CODES, LAB_PATTERNS, STANDARDS, categories
from .features import api_context, evidence, without_comment
from .model import predict
from .parser import extract_units

COMPOSE = {"compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"}
MANIFESTS = {
    "package.json", "pyproject.toml", "requirements.txt", "Pipfile", "Dockerfile",
    "pom.xml", "build.gradle", "build.gradle.kts", "go.mod", "composer.json",
    "Gemfile", "Cargo.toml",
}
SERVICE_DIR_RE = re.compile(r"^(?:(?:ms|svc|api|service)-[\w-]+|[\w-]+-(?:service|api|ms|svc))$", re.I)
LANGUAGES = {
    ".py": "Python",
    ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript", ".jsx": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript",
    ".java": "Java", ".kt": "Kotlin",
    ".go": "Go",
    ".php": "PHP",
    ".cs": "C#",
    ".rb": "Ruby",
    ".sh": "Shell",
}
CONFIG = {".yml", ".yaml", ".json", ".toml", ".properties", ".ini", ".xml", ".conf"}
EXCLUDED = {
    "node_modules", "vendor", "dist", "build", "__pycache__", "coverage", "reportes",
    "venv", "target", "bin", "obj", ".pytest_cache",
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "poetry.lock", "composer.lock", "go.sum",
}
MAX_BYTES = 1024 * 1024
FRAMEWORKS = {
    "NestJS": "@nestjs/core",
    "Express": "express",
    "Fastify": "fastify",
    "FastAPI": "fastapi",
    "Django": "django",
    "Flask": "flask",
    "Spring Boot": "spring-boot",
    "Gin": "github.com/gin-gonic/gin",
    "Echo": "github.com/labstack/echo",
    "Laravel": "laravel/framework",
    "ASP.NET Core": "Microsoft.AspNetCore",
}


@dataclass(frozen=True)
class Service:
    directory: Path
    name: str
    discovery: str


def is_manifest(path: Path) -> bool:
    name = path.name
    lower = name.lower()
    return (
        name in MANIFESTS
        or lower.startswith(("dockerfile.", "requirements"))
        or path.suffix.lower() == ".csproj"
    )


def file_language(path: Path) -> str | None:
    suffix = path.suffix.lower()
    name = path.name
    lower = name.lower()
    if suffix in LANGUAGES:
        return LANGUAGES[suffix]
    if lower == "dockerfile" or lower.startswith("dockerfile."):
        return "Dockerfile"
    if lower == ".env" or lower.startswith(".env."):
        return "INI"
    if suffix in CONFIG or is_manifest(path):
        return {
            ".yml": "YAML", ".yaml": "YAML", ".json": "JSON", ".toml": "TOML",
            ".properties": "Properties", ".ini": "INI", ".xml": "XML", ".conf": "Configuración",
            ".csproj": "XML",
        }.get(suffix, "Configuración")
    return None


def file_kind(path: Path, source: str) -> str:
    name = path.name.lower()
    if path.suffix.lower() in LANGUAGES:
        return "codigo_fuente"
    if name in COMPOSE or name.startswith("dockerfile"):
        return "contenedor"
    if (
        "openapi" in name
        or "swagger" in name
        or re.search(r'(?m)^\s*["\']?(?:openapi|swagger)["\']?\s*:', source)
    ):
        return "definicion_api"
    if is_manifest(path):
        return "manifiesto_dependencias"
    return "configuracion"


def redirected(path: Path) -> bool:
    info = path.lstat()
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def walk(root: Path, output: Path, skipped: list[dict[str, str]]):
    def error(exc):
        path = Path(exc.filename) if exc.filename else root
        skipped.append({"archivo": path.relative_to(root).as_posix(), "motivo": type(exc).__name__})

    def allowed(path: Path) -> bool:
        lower = path.name.lower()
        is_dotenv = lower == ".env" or lower.startswith(".env.")
        if (path.name.startswith(".") and not is_dotenv) or lower in EXCLUDED or path == output:
            return False
        try:
            return not redirected(path)
        except OSError as exc:
            error(exc)
            return False

    for folder, directories, files in os.walk(root, followlinks=False, onerror=error):
        current = Path(folder)
        directories[:] = sorted(name for name in directories if allowed(current / name))
        for name in sorted(files):
            path = current / name
            if file_language(path) and allowed(path) and path.is_file():
                yield path


def source_text(path: Path) -> tuple[str | None, str]:
    try:
        with path.open("rb") as source:
            content = source.read(MAX_BYTES + 1)
        if len(content) > MAX_BYTES:
            return None, "excede el límite de 1 MiB"
        if b"\x00" in content:
            return None, "archivo con contenido binario"
        return content.decode("utf-8-sig"), ""
    except (OSError, UnicodeError) as exc:
        return None, type(exc).__name__


def compose_services(text: str, base: Path, root: Path) -> list[Service]:
    """Reconoce el subconjunto de Compose con contextos locales literales."""
    services = []
    declared = False
    section_indent = None
    child_indent = None
    service_name = None
    build_indent = None
    for original in text.splitlines():
        line = without_comment(original).rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        clean = line.strip()
        if indent == 0:
            if declared and clean != "services:":
                break
            declared = clean == "services:"
            section_indent = indent
            continue
        if not declared or indent <= section_indent:
            continue
        if child_indent is None:
            child_indent = indent
        if indent == child_indent:
            key = re.fullmatch(r"([\w.-]+):", clean)
            service_name = key.group(1) if key else None
            build_indent = None
            continue
        if not service_name:
            continue
        if build_indent is not None and indent <= build_indent:
            build_indent = None
        key, sep, value = clean.partition(":")
        if key == "build" and not value.strip():
            build_indent = indent
        if key != "build" and not (key == "context" and build_indent is not None):
            continue
        if not sep or not value.strip():
            continue
        value = value.strip().strip("'\042")
        if not value or any(char in value for char in "$\x60{}[]") or "://" in value:
            continue
        location = (base / value).resolve()
        if location.is_dir() and location.is_relative_to(root) and location != root:
            services.append(Service(location, service_name, "Compose"))
    return services


def discover(root: Path, files: list[Path], sources: dict[Path, str]) -> list[Service]:
    selected: dict[Path, Service] = {}
    for path in files:
        if path.name in COMPOSE and path in sources:
            for service in compose_services(sources[path], path.parent, root):
                selected.setdefault(service.directory, service)
    compose_dirs = set(selected)

    manifest_dirs = sorted(
        {path.parent for path in files if is_manifest(path) and path.parent != root},
        key=lambda path: (len(path.parts), path.as_posix()),
    )
    for directory in manifest_dirs:
        if (
            any(directory.is_relative_to(service) for service in selected)
            or any(service.is_relative_to(directory) for service in compose_dirs)
        ):
            continue
        selected[directory] = Service(directory, directory.name, "manifiesto")
    for path in files:
        parts = path.relative_to(root).parts
        if len(parts) >= 3 and parts[0] in {"services", "microservices", "apps", "packages"}:
            directory = root.joinpath(*parts[:2])
            if not any(
                directory.is_relative_to(service) or service.is_relative_to(directory)
                for service in selected
            ):
                selected[directory] = Service(directory, directory.name, "estructura")
        elif len(parts) >= 2 and SERVICE_DIR_RE.match(parts[0]):
            directory = root / parts[0]
            if directory.is_dir() and not any(
                directory.is_relative_to(service) or service.is_relative_to(directory)
                for service in selected
            ):
                selected[directory] = Service(directory, directory.name, "estructura")
    if not selected and any(is_manifest(path) and path.parent == root for path in files):
        selected[root] = Service(root, root.name, "raíz")
    names = Counter(service.name for service in selected.values())
    return sorted(
        (
            Service(
                item.directory,
                item.name if names[item.name] == 1 else item.directory.relative_to(root).as_posix(),
                item.discovery,
            )
            for item in selected.values()
        ),
        key=lambda item: item.directory.relative_to(root).as_posix(),
    )


SEVERITY_LEVELS = ("critica", "alta", "media", "baja")
DEFAULT_BLOCKING_SEVERITIES = ("critica", "alta")


def _deduplicate_file_findings(raw_findings: list[tuple[str, int, int, str, dict]]) -> list[dict]:
    """Conserva el hallazgo más específico por patrón cuando hay líneas o bloques anidados."""
    line_hits: dict[str, list[int]] = {}
    block_spans: dict[str, list[tuple[int, int]]] = {}
    for unit_kind, line, end_line, label, _item in raw_findings:
        if unit_kind == "line":
            line_hits.setdefault(label, []).append(line)
        else:
            block_spans.setdefault(label, []).append((line, max(line, end_line)))

    kept: list[dict] = []
    seen_keys: set[tuple[int, str]] = set()
    ordered = sorted(
        raw_findings,
        key=lambda x: (0 if x[0] == "line" else 1, (max(x[1], x[2]) - x[1]), x[1], x[3]),
    )
    for unit_kind, line, end_line, label, item in ordered:
        hi = max(line, end_line)
        if unit_kind != "line":
            if any(line <= hit <= hi for hit in line_hits.get(label, ())):
                continue
            # Si un bloque más pequeño (contenido dentro de [line..hi]) ya dispara el mismo patrón, omitir el envolvente
            if any(
                (other_lo != line or other_hi != hi)
                and line <= other_lo
                and other_hi <= hi
                for other_lo, other_hi in block_spans.get(label, ())
            ):
                continue
        dedup_key = (line, label)
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)
        kept.append(item)
    return sorted(kept, key=lambda x: (x["linea"], x["patron"] or ""))


def scan(
    root: Path,
    model: dict,
    standards,
    output: Path,
    *,
    on_source=None,
    only_files: set[str] | None = None,
    diff_meta: dict | None = None,
    commit_sha: str | None = None,
    blocking_severities: tuple[str, ...] = DEFAULT_BLOCKING_SEVERITIES,
) -> dict:
    skipped: list[dict[str, str]] = []
    all_paths = list(walk(root, output, skipped))
    compose = {path: source_text(path) for path in all_paths if path.name in COMPOSE}
    services = discover(root, all_paths, {path: text for path, (text, reason) in compose.items() if not reason})
    service_paths = sorted(services, key=lambda service: -len(service.directory.parts))
    selected_catalog = {code: title for standard in standards for code, title in STANDARDS[standard].items()}
    coverage = {code for control in CONTROLS.values() for code in (control.web, control.api) if code}
    findings: list[dict] = []
    snapshot = hashlib.sha256()
    inventory = []
    languages = set()
    service_languages = {service.name: set() for service in services}
    service_frameworks = {service.name: set() for service in services}

    blocking_set = set(blocking_severities)
    diff_lines_map: dict[str, set[int]] = (diff_meta or {}).get("lineas_modificadas_mapa") or {}

    # Recolectar contexto de lenguajes/frameworks del proyecto completo incluso en análisis incremental (--diff)
    if only_files is not None:
        for path in all_paths:
            service = next((item.name for item in service_paths if path.is_relative_to(item.directory)), "raíz")
            if service not in service_languages:
                continue
            lang = file_language(path)
            if lang and path.suffix.lower() in LANGUAGES:
                service_languages[service].add(lang)
            if is_manifest(path):
                src, err = compose.get(path) if path in compose else source_text(path)
                if not err and src:
                    normalized_source = src.lower()
                    for framework, marker in FRAMEWORKS.items():
                        if re.search(r"(?<![\w.-])" + re.escape(marker.lower()) + r"(?![\w.-])", normalized_source):
                            service_frameworks[service].add(framework)

    target_paths = (
        [path for path in all_paths if path.relative_to(root).as_posix() in only_files]
        if only_files is not None
        else all_paths
    )

    for path in target_paths:
        relative = path.relative_to(root).as_posix()
        source, reason = compose.pop(path) if path in compose else source_text(path)
        if reason:
            skipped.append({"archivo": relative, "motivo": reason})
            continue
        service = next((item.name for item in service_paths if path.is_relative_to(item.directory)), "raíz")
        language = file_language(path) or "Desconocido"
        languages.add(language)
        kind = file_kind(path, source)
        if service in service_languages:
            if kind == "codigo_fuente":
                service_languages[service].add(language)
            if kind == "manifiesto_dependencias":
                normalized_source = source.lower()
                for framework, marker in FRAMEWORKS.items():
                    if re.search(r"(?<![\w.-])" + re.escape(marker.lower()) + r"(?![\w.-])", normalized_source):
                        service_frameworks[service].add(framework)
        if on_source is not None:
            on_source(relative, language, source)
        snapshot.update(relative.encode("utf-8") + b"\0" + hashlib.sha256(source.encode("utf-8")).digest())
        is_api = kind == "definicion_api" or api_context(relative, source)
        changed_lines = diff_lines_map.get(relative)

        extracted = extract_units(path, source, language)
        file_raw_findings: list[tuple[str, int, int, str, dict]] = []
        for unit in extracted:
            preds = predict(
                model,
                unit.context,
                include_pending=True,
                words=unit.words,
                kind=unit.kind,
                language=language,
            )
            for label, confidence_score, categorized, signals in preds:
                control = CONTROLS[label]
                codes = [code for code in categories(label, is_api) if code in selected_catalog]
                if not codes:
                    continue
                sev_level = control.severity if categorized else "pendiente"
                severity = {
                    "nivel": sev_level,
                    "justificacion": control.impact if categorized else "La evidencia requiere revisión antes de estimar impacto.",
                }
                is_blocking = bool(categorized and sev_level in blocking_set)
                key = f"{relative}:{unit.line}:{label}"
                finding_item = {
                    "id": "VM-" + hashlib.sha256(key.encode()).hexdigest()[:12],
                    "microservicio": service,
                    "archivo": relative,
                    "linea": unit.line,
                    "lenguaje": language,
                    "unidad": unit.kind,
                    "descripcion": control.description if categorized else "Patrón de seguridad pendiente de clasificación.",
                    "evidencia": {"fragmento": evidence(unit.original), "senales_modelo": signals},
                    "categorias_owasp": codes if categorized else [],
                    "owasp_2025": [code for code in codes if code.endswith(":2025")] if categorized else [],
                    "owasp_api_2023": [code for code in codes if code.endswith(":2023")] if categorized else [],
                    "cwe": (control.cwe or None) if categorized else None,
                    "patron": label if categorized else None,
                    "alcance": ("consigna" if label in LAB_PATTERNS else "ampliacion") if categorized else None,
                    "confianza": round(confidence_score, 4),
                    "severidad": severity,
                    "bloqueante": is_blocking,
                    "remediacion": control.remediation if categorized else "Revisar el contexto y corroborar el control efectivo.",
                    "estado": "requiere_verificacion" if categorized else "pendiente_de_revision",
                }
                if changed_lines is not None:
                    finding_item["en_diff"] = any(
                        unit.line <= ln <= max(unit.line, unit.end_line) for ln in changed_lines
                    )
                file_raw_findings.append((unit.kind, unit.line, unit.end_line, label, finding_item))

        findings.extend(_deduplicate_file_findings(file_raw_findings))
        inventory.append({
            "archivo": relative,
            "microservicio": service,
            "formato": language,
            "tipo": kind,
            "lineas": len(source.splitlines()),
            "unidades_evaluadas": len(extracted),
        })

    by_severity = Counter(item["severidad"]["nivel"] for item in findings)
    severity_summary = {
        level: by_severity.get(level, 0) for level in (*SEVERITY_LEVELS, "pendiente")
    }
    blocking_findings = [item for item in findings if item.get("bloqueante")]
    has_blocking = bool(blocking_findings)
    general_result = "rechazado" if has_blocking else "aprobado"
    affected_services = sorted({item["microservicio"] for item in (blocking_findings or findings)})

    scope_info: dict[str, object] = {"modo": "completo"}
    if diff_meta:
        scope_info = {
            "modo": diff_meta.get("modo", "diff"),
            "base": diff_meta.get("base"),
            "head": diff_meta.get("head"),
            "archivos_modificados": list(diff_meta.get("archivos_modificados", [])),
            "archivos_analizables_en_alcance": len(target_paths),
        }
        if diff_lines_map:
            scope_info["lineas_modificadas"] = {
                file_key: len(lines) for file_key, lines in sorted(diff_lines_map.items())
            }

    return {
        "version_reporte": 4,
        "proyecto": root.name,
        "commit": commit_sha or "no_disponible",
        "alcance_analisis": scope_info,
        "resultado_general": general_result,
        "politica_bloqueo": {
            "severidades_bloqueantes": list(blocking_severities),
            "hallazgos_bloqueantes": len(blocking_findings),
            "bloquear_merge": has_blocking,
            "codigo_salida": 1 if has_blocking else 0,
            "estado": "vulnerabilidades_bloqueantes" if has_blocking else "exitoso",
        },
        "estandares": list(standards),
        "huella_analisis": snapshot.hexdigest(),
        "modelo": {
            "algoritmo": model["algorithm"],
            "version": model["version"],
            "huella_dataset": model["dataset_sha256"],
            "patrones_entrenados": len(model["classifiers"]),
        },
        "resumen": {
            "microservicios": len(services),
            "archivos_analizados": len(inventory),
            "archivos_omitidos": len(skipped),
            "lenguajes_y_formatos": sorted(languages),
            "hallazgos_potenciales": len(findings),
            "hallazgos_bloqueantes": len(blocking_findings),
            "pendientes_de_revision": sum(item["estado"] == "pendiente_de_revision" for item in findings),
            "por_severidad": severity_summary,
            "microservicios_afectados": affected_services,
            "resultado_general": general_result,
        },
        "microservicios": [
            {
                "nombre": service.name,
                "directorio": service.directory.relative_to(root).as_posix(),
                "descubrimiento": service.discovery,
                "lenguajes": sorted(service_languages[service.name]),
                "tecnologias_detectadas": sorted(service_frameworks[service.name]),
            }
            for service in services
        ],
        "catalogo": [
            {
                "codigo": code,
                "nombre": title,
                "estado": "con_patrones_entrenados" if code in coverage else "no_evaluada",
                "consigna": code in LAB_CODES,
                "patrones": [name for name, control in CONTROLS.items() if code in (control.web, control.api)],
            }
            for code, title in selected_catalog.items()
        ],
        "inventario": inventory,
        "archivos_omitidos": skipped,
        "hallazgos": findings,
    }
