"""Descubre servicios y aplica inferencia local sin importar ni ejecutar el proyecto."""

import hashlib
import os
import re
import stat
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from .catalog import CONTROLS, LAB_CODES, LAB_PATTERNS, STANDARDS, categories
from .features import api_context, eligible, evidence, tokens, without_comment
from .model import predict

COMPOSE = {"compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"}
MANIFESTS = {"package.json", "pyproject.toml", "requirements.txt", "Pipfile", "Dockerfile",
             "pom.xml", "build.gradle", "build.gradle.kts"}
LANGUAGES = {".py": "Python", ".js": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
             ".jsx": "JavaScript", ".ts": "TypeScript", ".tsx": "TypeScript"}
CONFIG = {".yml", ".yaml", ".json", ".toml", ".properties", ".ini", ".xml"}
EXCLUDED = {"node_modules", "vendor", "dist", "build", "__pycache__", "coverage", "reportes",
            "venv", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"}
MAX_BYTES = 1024 * 1024
FRAMEWORKS = {
    "NestJS": "@nestjs/core",
    "Express": "express",
    "FastAPI": "fastapi",
    "Django": "django",
    "Flask": "flask",
    "Spring Boot": "spring-boot",
}


@dataclass(frozen=True)
class Service:
    directory: Path
    name: str
    discovery: str


def file_language(path):
    if path.suffix.lower() in LANGUAGES:
        return LANGUAGES[path.suffix.lower()]
    if path.suffix.lower() in CONFIG or path.name in MANIFESTS or path.name.startswith("Dockerfile."):
        return {
            ".yml": "YAML", ".yaml": "YAML", ".json": "JSON", ".toml": "TOML",
            ".properties": "Properties", ".ini": "INI", ".xml": "XML",
        }.get(path.suffix.lower(), "Configuración")
    return None


def file_kind(path, source):
    name = path.name.lower()
    if path.suffix.lower() in LANGUAGES:
        return "codigo_fuente"
    if name in COMPOSE or name.startswith("dockerfile"):
        return "contenedor"
    if ("openapi" in name or "swagger" in name
            or re.search(r'(?m)^\s*["\']?(?:openapi|swagger)["\']?\s*:', source)):
        return "definicion_api"
    if path.name in MANIFESTS:
        return "manifiesto_dependencias"
    return "configuracion"


def redirected(path):
    info = path.lstat()
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0)
                                            & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def walk(root, output, skipped):
    def error(exc):
        path = Path(exc.filename) if exc.filename else root
        skipped.append({"archivo": path.relative_to(root).as_posix(), "motivo": type(exc).__name__})

    def allowed(path):
        if path.name.startswith(".") or path.name.lower() in EXCLUDED or path == output:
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


def source_text(path):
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


def compose_services(text, base, root):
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


def discover(root, files, sources):
    selected = {}
    for path in files:
        if path.name in COMPOSE and path in sources:
            for service in compose_services(sources[path], path.parent, root):
                selected.setdefault(service.directory, service)
    compose_dirs = set(selected)

    manifest_dirs = sorted(
        {path.parent for path in files if path.name in MANIFESTS and path.parent != root},
        key=lambda path: (len(path.parts), path.as_posix()),
    )
    for directory in manifest_dirs:
        if (any(directory.is_relative_to(service) for service in selected)
                or any(service.is_relative_to(directory) for service in compose_dirs)):
            continue
        selected[directory] = Service(directory, directory.name, "manifiesto")
    for path in files:
        parts = path.relative_to(root).parts
        if len(parts) >= 3 and parts[0] in {"services", "microservices", "apps"}:
            directory = root.joinpath(*parts[:2])
            if not any(directory.is_relative_to(service) or service.is_relative_to(directory)
                       for service in selected):
                selected[directory] = Service(directory, directory.name, "estructura")
    names = Counter(service.name for service in selected.values())
    return sorted(
        (Service(item.directory, item.name if names[item.name] == 1 else item.directory.relative_to(root).as_posix(), item.discovery)
         for item in selected.values()),
        key=lambda item: item.directory.relative_to(root).as_posix(),
    )


def units(path, source):
    parents = []
    nested = path.suffix.lower() in {".yaml", ".yml"}
    for number, original in enumerate(source.splitlines(), 1):
        line = without_comment(original).rstrip()
        if not line.strip() or len(line) > 1500:
            continue
        if nested:
            depth = len(line) - len(line.lstrip())
            while parents and parents[-1][0] >= depth:
                parents.pop()
            if re.fullmatch(r"[\w.-]+:", line.strip()):
                parents.append((depth, line.strip()[:-1]))
                continue
        context = " ".join([*(value for _, value in parents), line.strip()])
        words = tokens(context)
        if eligible(words):
            yield number, context, line, words


def scan(root, model, standards, output, *, on_source=None):
    skipped = []
    paths = list(walk(root, output, skipped))
    compose = {path: source_text(path) for path in paths if path.name in COMPOSE}
    services = discover(root, paths, {path: text for path, (text, reason) in compose.items() if not reason})
    service_paths = sorted(services, key=lambda service: -len(service.directory.parts))
    selected_catalog = {code: title for standard in standards for code, title in STANDARDS[standard].items()}
    coverage = {code for control in CONTROLS.values() for code in (control.web, control.api) if code}
    findings = []
    snapshot = hashlib.sha256()
    inventory = []
    languages = set()
    service_languages = {service.name: set() for service in services}
    service_frameworks = {service.name: set() for service in services}
    for path in paths:
        relative = path.relative_to(root).as_posix()
        source, reason = compose.pop(path) if path in compose else source_text(path)
        if reason:
            skipped.append({"archivo": relative, "motivo": reason})
            continue
        service = next((item.name for item in service_paths if path.is_relative_to(item.directory)), "raíz")
        language = file_language(path)
        languages.add(language)
        kind = file_kind(path, source)
        if service in service_languages:
            if kind == "codigo_fuente":
                service_languages[service].add(language)
            if kind == "manifiesto_dependencias":
                normalized_source = source.lower()
                for framework, marker in FRAMEWORKS.items():
                    if re.search(r"(?<![\w.-])" + re.escape(marker) + r"(?![\w.-])", normalized_source):
                        service_frameworks[service].add(framework)
        if on_source is not None:
            on_source(relative, language, source)
        snapshot.update(relative.encode("utf-8") + b"\0" + hashlib.sha256(source.encode("utf-8")).digest())
        is_api = kind == "definicion_api" or api_context(relative, source)
        checked = 0
        for line, context, original, words in units(path, source):
            checked += 1
            for label, confidence, categorized, signals in predict(model, context, include_pending=True, words=words):
                control = CONTROLS[label]
                codes = [code for code in categories(label, is_api) if code in selected_catalog]
                if not codes:
                    continue
                severity = {
                    "nivel": control.severity if categorized else "pendiente",
                    "justificacion": control.impact if categorized else "La evidencia requiere revisión antes de estimar impacto.",
                }
                key = f"{relative}:{line}:{label}"
                findings.append({
                    "id": "VM-" + hashlib.sha256(key.encode()).hexdigest()[:12],
                    "microservicio": service, "archivo": relative, "linea": line, "lenguaje": language,
                    "descripcion": control.description if categorized else "Patrón de seguridad pendiente de clasificación.",
                    "evidencia": {"fragmento": evidence(original), "senales_modelo": signals},
                    "categorias_owasp": codes if categorized else [],
                    "owasp_2025": [code for code in codes if code.endswith(":2025")] if categorized else [],
                    "owasp_api_2023": [code for code in codes if code.endswith(":2023")] if categorized else [],
                    "cwe": (control.cwe or None) if categorized else None,
                    "patron": label if categorized else None,
                    "alcance": ("consigna" if label in LAB_PATTERNS else "ampliacion") if categorized else None,
                    "confianza": round(confidence, 4), "severidad": severity,
                    "remediacion": control.remediation if categorized else "Revisar el contexto y corroborar el control efectivo.",
                    "estado": "requiere_verificacion" if categorized else "pendiente_de_revision",
                })
        inventory.append({"archivo": relative, "microservicio": service,
                          "formato": language, "tipo": kind, "lineas": len(source.splitlines()),
                          "unidades_evaluadas": checked})
    return {
        "version_reporte": 2, "proyecto": root.name, "estandares": list(standards),
        "huella_analisis": snapshot.hexdigest(),
        "modelo": {"algoritmo": model["algorithm"], "version": model["version"],
                   "huella_dataset": model["dataset_sha256"], "patrones_entrenados": len(model["classifiers"])},
        "resumen": {
            "microservicios": len(services), "archivos_analizados": len(inventory),
            "archivos_omitidos": len(skipped), "lenguajes_y_formatos": sorted(languages),
            "hallazgos_potenciales": len(findings),
            "pendientes_de_revision": sum(item["estado"] == "pendiente_de_revision" for item in findings),
        },
        "microservicios": [
            {"nombre": service.name, "directorio": service.directory.relative_to(root).as_posix(),
             "descubrimiento": service.discovery, "lenguajes": sorted(service_languages[service.name]),
             "tecnologias_detectadas": sorted(service_frameworks[service.name])}
            for service in services
        ],
        "catalogo": [
            {"codigo": code, "nombre": title,
             "estado": "con_patrones_entrenados" if code in coverage else "no_evaluada",
             "consigna": code in LAB_CODES,
             "patrones": [name for name, control in CONTROLS.items() if code in (control.web, control.api)]}
            for code, title in selected_catalog.items()
        ],
        "inventario": inventory, "archivos_omitidos": skipped, "hallazgos": findings,
    }
