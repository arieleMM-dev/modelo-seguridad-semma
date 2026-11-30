"""Resuelve funciones importadas del proyecto a partir de su sintaxis."""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from pathlib import Path

from tree_sitter import Node

from .analysis import Analyzer, EXTENSIONS, Value, first_field, location, source
from .tsconfig import TypeScriptPaths


LOCAL_LANGUAGES = {"python", "javascript", "typescript", "tsx"}
MAX_MODULES = 24
MAX_IMPORT_DEPTH = 4
JS_EXTENSIONS = tuple(ext for ext, lang in EXTENSIONS.items()
                      if lang in LOCAL_LANGUAGES - {"python"})
JS_TS_EQUIVALENTS = {
    ".js": (".ts", ".tsx"),
    ".mjs": (".mts",),
    ".cjs": (".cts",),
}


class ModuleContext:
    def __init__(self, root: Path, entry: Path, read: Callable[[Path], bytes],
                 eligible: Callable[[Path], bool], aliases: TypeScriptPaths | None = None):
        self.root = root
        self.entry = entry
        self.read = read
        self.eligible = eligible
        self.aliases = aliases
        self.active = {entry}
        self.loaded: set[Path] = set()
        self.cache: dict[Path, dict[str, Value]] = {}
        self.documents: dict[Node, Path] = {}
        self.incomplete: set[tuple[Path, int]] = set()
        self.method_calls: dict[tuple[Node, Node], dict] = {}

    def register(self, root: Node, path: Path) -> None:
        self.documents[root] = path

    def path_of(self, node: Node) -> Path:
        while node.parent is not None:
            node = node.parent
        return self.documents[node]

    def locate(self, node: Node) -> dict:
        return {"archivo": self.path_of(node).relative_to(self.root).as_posix(), **location(node)}

    def record_method_call(self, site: Node, method: Node, origin: Node) -> None:
        self.method_calls[(site, origin)] = {
            "origen": self.locate(origin),
            "llamada": self.locate(site),
            "destino": self.locate(method),
            "metodo": source(first_field(method, "name")),
        }

    def bind(self, analyzer: Analyzer, node: Node, env: dict[str, Value]) -> bool:
        current = self.path_of(node)
        if analyzer.language == "python":
            if node.type != "import_from_statement":
                return False
            specifier = source(first_field(node, "module_name"))
            choices = self.python_paths(current, specifier)
            names = node.children_by_field_name("name")
            explicit = specifier.startswith(".")
        else:
            specifier = source(first_field(node, "source"))[1:-1]
            if specifier.startswith(("./", "../")):
                choices = self.js_paths(current, specifier)
            else:
                targets = self.aliases.targets(specifier) if self.aliases is not None else None
                if targets is None:
                    return False
                choices = list(dict.fromkeys(path for target in targets
                                             for path in self.js_candidates(target)))
            clause = next((child for child in node.named_children if child.type == "import_clause"), None)
            names = [
                item for group in clause.named_children if group.type == "named_imports"
                for item in group.named_children if item.type == "import_specifier"
            ] if clause is not None else []
            explicit = True

        if any(child.type == "type" for child in node.children):
            return True
        if not names:
            if explicit:
                self.incomplete.add((current, node.start_byte))
            return explicit
        matches = [path for path in choices if self.eligible(path)]
        if not matches and not explicit:
            return False
        exports = self.exports(matches[0]) if len(matches) == 1 else {}
        for name in names:
            original = source(first_field(name, "name") or name)
            alias = source(first_field(name, "alias")) or original
            if any(child.type == "type" for child in name.children):
                continue
            env.pop(alias, None)
            value = exports.get(original)
            if value is not None:
                env[alias] = value
            else:
                self.incomplete.add((current, name.start_byte))
        return True

    def python_paths(self, current: Path, specifier: str) -> list[Path]:
        if not re.fullmatch(r"\.*(?:\w+(?:\.\w+)*)?", specifier):
            return []
        module = specifier.lstrip(".")
        dots = len(specifier) - len(module)
        if dots > len(current.relative_to(self.root).parts) or not specifier:
            return []
        base = current.parents[dots - 1] if dots else self.root
        path = base.joinpath(*module.split(".")) if module else base
        choices = [path / "__init__.py"]
        if module:
            choices.insert(0, path.with_suffix(".py"))
        return choices

    @staticmethod
    def js_paths(current: Path, specifier: str) -> list[Path]:
        if not re.fullmatch(r"(?:\./|\.\./)[\w.@/ -]+", specifier):
            return []
        relative = specifier.removeprefix("./")
        while relative.startswith("../"):
            relative = relative[3:]
        if ".." in relative.split("/"):
            return []
        return ModuleContext.js_candidates(Path(os.path.abspath(current.parent / specifier)))

    @staticmethod
    def js_candidates(path: Path) -> list[Path]:
        suffix = path.suffix.lower()
        if suffix in JS_EXTENSIONS:
            return [path, *(path.with_suffix(ext) for ext in JS_TS_EQUIVALENTS.get(suffix, ()))]
        return [*(Path(f"{path}{ext}") for ext in JS_EXTENSIONS),
                *(path / f"index{ext}" for ext in JS_EXTENSIONS)]

    def exports(self, path: Path) -> dict[str, Value]:
        if path in self.active:
            return {}
        if path in self.cache:
            return self.cache[path]
        if len(self.active) > MAX_IMPORT_DEPTH or len(self.cache) >= MAX_MODULES:
            return {}
        self.cache[path] = {}
        self.active.add(path)
        try:
            analyzer = Analyzer(EXTENSIONS[path.suffix.lower()])
            syntax = analyzer.parser.parse(self.read(path)).root_node
            if not syntax.has_error:
                self.register(syntax, path)
                self.loaded.add(path)
                analyzer.module_context = self
                self.cache[path] = self.declarations(analyzer, syntax)
        except (OSError, ValueError, RecursionError):
            pass
        finally:
            self.active.remove(path)
        return self.cache[path]

    def declarations(self, analyzer: Analyzer, syntax: Node) -> dict[str, Value]:
        python = analyzer.language == "python"
        env: dict[str, Value] = {}
        exported: set[str] = set()
        declared: set[str] = set()
        for child in syntax.named_children:
            kind = child.type
            if kind in {"comment", "type_alias_declaration", "interface_declaration"}:
                continue
            if (python and kind == "expression_statement" and child.named_child_count == 1
                    and child.named_children[0].type == "string"):
                continue
            if kind in {"import_statement", "import_from_statement"}:
                if python:
                    names = {
                        source(first_field(item, "alias"))
                        or source(first_field(item, "name") or item).split(".", 1)[0]
                        for item in child.children_by_field_name("name")
                    }
                    if (declared & names
                            or any(item.type == "wildcard_import" for item in child.named_children)):
                        return {}
                    declared.update(names)
                analyzer.bind_import(child, env)
                continue
            node = child
            if kind == "export_statement" and not python:
                node = first_field(child, "declaration")
                if any(token.type == "default" for token in child.children):
                    return {}
            if node is None:
                return {}
            if node.type in {"type_alias_declaration", "interface_declaration"}:
                continue
            declarations = self.supported_declarations(node)
            if declarations is None:
                return {}
            for name, declaration in declarations:
                if name in declared or name in env:
                    return {}
                declared.add(name)
                if declaration.type in {"class_declaration", "object"}:
                    value = Value(methods=analyzer.describe_methods(declaration, env))
                elif declaration.type == "new_expression":
                    value = analyzer.value(declaration, env)
                    if value.module != "prisma.client":
                        return {}
                elif declaration.type in {"array", "string", "number", "true", "false", "null"}:
                    continue
                else:
                    helper = analyzer.summarize_declaration(declaration, env)
                    if helper is None:
                        continue
                    value = Value(helper=helper)
                env[name] = value
                if python or kind == "export_statement":
                    exported.add(name)
        return {name: env[name] for name in exported if name in env}

    @staticmethod
    def supported_declarations(node: Node) -> list[tuple[str, Node]] | None:
        if node.type in {"function_definition", "function_declaration", "class_declaration"}:
            return [(source(first_field(node, "name")), node)]
        if node.type != "lexical_declaration" or not any(child.type == "const" for child in node.children):
            return None
        declarations = []
        for item in node.named_children:
            if item.type == "comment":
                continue
            name = first_field(item, "name")
            value = first_field(item, "value")
            if (name is None or name.type != "identifier" or value is None
                    or value.type not in {"arrow_function", "function_expression", "new_expression",
                                          "object", "array", "string", "number", "true", "false", "null"}):
                return None
            declarations.append((source(name), value))
        return declarations
