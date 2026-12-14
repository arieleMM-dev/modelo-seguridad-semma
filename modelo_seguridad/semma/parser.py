"""Extractor políglota de unidades de análisis (líneas, bloques AST, rutas y configuración)."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

from .features import eligible, tokens, without_comment

ROUTE_DECORATOR_RE = re.compile(
    r"""^\s*(?:@(?:Get|Post|Put|Patch|Delete|All|Head|Options|RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping)\b"""
    r"""|@(?:app|router|bp|blueprint|api)\.(?:route|get|post|put|patch|delete)\b"""
    r"""|\[Http(?:Get|Post|Put|Patch|Delete)\b|\[Route\b)""",
    re.IGNORECASE,
)
ROUTE_CALL_RE = re.compile(
    r"""\b(?:app|router|server|fastify|r|g|mux|echo|fiber|Route)\s*(?:\.|::)\s*(?:get|post|put|patch|delete|all|use|handle|handleFunc|GET|POST|PUT|PATCH|DELETE)\s*\(""",
)
FUNC_START_RE = re.compile(
    r"""^\s*(?:export\s+)?(?:default\s+)?(?:public|private|protected|internal|static|final|override|readonly|\s)*"""
    r"""(?:async\s+)?(?:function\s+\w+|func\s+(?:\([^)]*\)\s*)?\w+|(?!(?:if|for|while|switch|catch|else|try|return|new)\b)(?:[\w<>\[\],?\s]+\s+)?\w+\s*\([^;]*\)\s*(?::\s*[\w<>\[\]|?,.\s]+)?(?:throws\s+[\w,\s]+)?\s*\{|(?:const|let|var)\s+\w+\s*=\s*(?:async\s*)?\([^)]*\)\s*=>\s*\{)""",
)
CATCH_START_RE = re.compile(r"""\b(?:catch|except|recover)\b""")


@dataclass(frozen=True)
class Unit:
    line: int
    context: str
    original: str
    kind: str  # "line" | "block" | "container" | "manifest"
    words: tuple[str, ...]
    end_line: int = 0


def _strip_block_comments_preserve_lines(source: str, suffix: str) -> str:
    """Reemplaza comentarios multilínea /* ... */ por espacios preservando los saltos de línea."""
    if suffix in {".py", ".yml", ".yaml", ".toml", ".ini", ".properties", ".txt", ".sh", ".env"}:
        return source
    def _blank(match: re.Match[str]) -> str:
        return "\n" * match.group(0).count("\n")
    return re.sub(r"/\*[\s\S]*?\*/", _blank, source)


def _python_blocks(source: str) -> list[tuple[int, int, str, str]]:
    """Extrae funciones, endpoints y bloques try/except usando ast nativo de Python."""
    blocks: list[tuple[int, int, str, str]] = []
    lines = source.splitlines()
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return blocks

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = min([node.lineno, *(d.lineno for d in node.decorator_list)])
            end = getattr(node, "end_lineno", node.lineno)
            if end - start > 120:
                end = start + 120
            snippet = "\n".join(lines[start - 1 : end])
            header = lines[start - 1].strip() if start - 1 < len(lines) else f"def {node.name}"
            blocks.append((start, end, snippet, header))
        elif isinstance(node, ast.Try):
            start = node.lineno
            end = getattr(node, "end_lineno", start)
            if end - start <= 40:
                snippet = "\n".join(lines[start - 1 : end])
                first_handler = node.handlers[0].lineno if node.handlers else start
                header = lines[first_handler - 1].strip() if first_handler - 1 < len(lines) else "except:"
                blocks.append((first_handler, end, snippet, header))
    return blocks


def _find_brace_end(lines: list[str], start_idx: int, max_span: int = 100) -> int:
    depth = 0
    started = False
    limit = min(len(lines), start_idx + max_span)
    for idx in range(start_idx, limit):
        line = without_comment(lines[idx])
        # Ignore braces inside simple string literals
        scrubbed = re.sub(r"""(["'`])(?:\\.|(?!\1).)*\1""", '""', line)
        opens = scrubbed.count("{")
        closes = scrubbed.count("}")
        if opens > 0:
            started = True
        depth += opens - closes
        if started and depth <= 0:
            return idx + 1  # 1-based inclusive
    return min(len(lines), start_idx + 12)


CLASS_AUTH_RE = re.compile(
    r"""^\s*(?:@(?:UseGuards|Roles|ApiBearerAuth|PreAuthorize|Secured|RolesAllowed|Public)\b|\[Authorize\b)"""
)


def _brace_blocks(source: str) -> list[tuple[int, int, str, str]]:
    """Extrae handlers de rutas, métodos con decoradores/anotaciones y bloques catch en lenguajes con llaves."""
    lines = source.splitlines()
    blocks: list[tuple[int, int, str, str]] = []
    seen_starts: set[int] = set()
    class_decorators: list[str] = []
    i = 0
    n = len(lines)
    while i < n:
        raw = lines[i]
        stripped = raw.strip()
        if not stripped or stripped.startswith("//") or stripped.startswith("*"):
            i += 1
            continue

        # Track class-level auth/security decorators (NestJS, Spring, ASP.NET)
        if re.match(r"^\s*(?:export\s+)?(?:public\s+)?class\s+\w+", raw):
            class_decorators = []
            k = i - 1
            while k >= 0 and (lines[k].strip().startswith("@") or lines[k].strip().startswith("[") or not lines[k].strip()):
                if CLASS_AUTH_RE.match(lines[k]):
                    class_decorators.append(lines[k].strip())
                k -= 1
            class_decorators.reverse()

        # 1. Decorator / Annotation chain (NestJS, Spring, ASP.NET, etc.)
        if ROUTE_DECORATOR_RE.search(raw):
            dec_start = i
            j = i
            while j < n and (
                lines[j].strip().startswith("@")
                or lines[j].strip().startswith("[")
                or not lines[j].strip()
            ):
                j += 1
            k = dec_start - 1
            while k >= 0 and (lines[k].strip().startswith("@") or lines[k].strip().startswith("[")):
                dec_start = k
                k -= 1
            if dec_start not in seen_starts and j < n:
                end = _find_brace_end(lines, j, max_span=90)
                seen_starts.add(dec_start)
                prefix = ("\n".join(class_decorators) + "\n") if class_decorators else ""
                snippet = prefix + "\n".join(lines[dec_start:end])
                header = lines[i].strip()
                blocks.append((i + 1, end, snippet, header))
                i = max(i + 1, j)
                continue

        # 2. Inline route registration (Express, Fastify, Gin, Echo, Laravel, etc.)
        if ROUTE_CALL_RE.search(raw):
            if i not in seen_starts:
                end = _find_brace_end(lines, i, max_span=70)
                seen_starts.add(i)
                snippet = "\n".join(lines[i:end])
                blocks.append((i + 1, end, snippet, stripped))
                i += 1
                continue

        # 3. Catch blocks (for empty catch, stack trace leak, fail-open)
        if CATCH_START_RE.search(raw) and "{" in raw:
            if i not in seen_starts:
                end = _find_brace_end(lines, i, max_span=25)
                seen_starts.add(i)
                snippet = "\n".join(lines[i:end])
                blocks.append((i + 1, end, snippet, stripped))
                i += 1
                continue

        # 4. General functions / methods
        if FUNC_START_RE.search(raw) and "{" in raw:
            if i not in seen_starts:
                end = _find_brace_end(lines, i, max_span=80)
                if end - (i + 1) >= 2:
                    seen_starts.add(i)
                    snippet = "\n".join(lines[i:end])
                    blocks.append((i + 1, end, snippet, stripped))
        i += 1
    return blocks


def _dockerfile_blocks(source: str) -> list[tuple[int, int, str, str]]:
    """Extrae etapas FROM... de un Dockerfile; marca solo la etapa final para exigir USER no root."""
    lines = source.splitlines()
    starts = [idx for idx, line in enumerate(lines) if re.match(r"^\s*FROM\s+", line, re.IGNORECASE)]
    if not starts:
        return [(1, len(lines), source, lines[0].strip() if lines else "Dockerfile")]
    # Only the FINAL stage determines runtime user privileges in multi-stage builds
    last_start = starts[-1]
    snippet = "\n".join(lines[last_start:])
    return [(last_start + 1, len(lines), snippet, lines[last_start].strip())]


def _yaml_service_blocks(source: str) -> list[tuple[int, int, str, str]]:
    """Extrae bloques de servicios/contenedores en Docker Compose o Kubernetes YAML."""
    lines = source.splitlines()
    blocks: list[tuple[int, int, str, str]] = []
    in_services = False
    service_indent: int | None = None
    i = 0
    while i < len(lines):
        clean = without_comment(lines[i]).rstrip()
        if not clean.strip():
            i += 1
            continue
        indent = len(clean) - len(clean.lstrip())
        stripped = clean.strip()
        if indent == 0:
            in_services = stripped == "services:"
            service_indent = None
            i += 1
            continue
        if in_services:
            if service_indent is None:
                service_indent = indent
            if indent == service_indent and re.fullmatch(r"[\w.-]+:", stripped):
                start = i
                j = i + 1
                while j < len(lines):
                    nxt = without_comment(lines[j]).rstrip()
                    if nxt.strip() and (len(nxt) - len(nxt.lstrip())) <= service_indent:
                        break
                    j += 1
                snippet = "\n".join(lines[start:j])
                blocks.append((start + 1, j, snippet, stripped))
                i = j
                continue
        i += 1
    return blocks


def extract_units(path: Path, source: str, language: str) -> list[Unit]:
    """Extrae unidades candidatas a nivel de línea y de bloque sintáctico para el clasificador."""
    suffix = path.suffix.lower()
    name_lower = path.name.lower()
    cleaned_source = _strip_block_comments_preserve_lines(source, suffix)
    raw_lines = source.splitlines()
    clean_lines = cleaned_source.splitlines()
    results: list[Unit] = []

    # --- 1. Line-level units (with YAML parent hierarchy when applicable) ---
    parents: list[tuple[int, str]] = []
    nested_yaml = suffix in {".yaml", ".yml"}
    for number, (original, clean_line) in enumerate(zip(raw_lines, clean_lines), 1):
        line = without_comment(clean_line).rstrip()
        stripped = line.strip()
        if not stripped or len(line) > 1800:
            continue
        if nested_yaml:
            depth = len(line) - len(line.lstrip())
            while parents and parents[-1][0] >= depth:
                parents.pop()
            if re.fullmatch(r"[\w.-]+:", stripped):
                parents.append((depth, stripped[:-1]))
                continue
            context = " ".join([*(value for _, value in parents), stripped])
        else:
            context = stripped
        words = tuple(tokens(context))
        if eligible(context, words, kind="line", language=language):
            results.append(Unit(number, context, original.strip(), "line", words, number))

    # --- 2. Block-level units (AST / Functions / Routes / Catch / Container stages) ---
    block_specs: list[tuple[int, int, str, str, str]] = []
    if suffix == ".py":
        for start, end, snippet, header in _python_blocks(source):
            block_specs.append((start, end, snippet, header, "block"))
    elif suffix in {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".java", ".kt", ".go", ".php", ".cs"}:
        for start, end, snippet, header in _brace_blocks(cleaned_source):
            block_specs.append((start, end, snippet, header, "block"))
    elif name_lower == "dockerfile" or name_lower.startswith("dockerfile."):
        for start, end, snippet, header in _dockerfile_blocks(source):
            block_specs.append((start, end, snippet, header, "container"))
    elif nested_yaml and ("compose" in name_lower or "kind:" in source or "containers:" in source):
        for start, end, snippet, header in _yaml_service_blocks(source):
            block_specs.append((start, end, snippet, header, "container"))

    for start, end, snippet, header, kind in block_specs:
        if len(snippet) > 6000:
            snippet = snippet[:6000]
        words = tuple(tokens(snippet))
        if eligible(snippet, words, kind=kind, language=language):
            results.append(Unit(start, snippet, header, kind, words, end))

    return results
