"""Adaptadores de PHP, HTML y CSS para comprobaciones estáticas concretas."""

from urllib.parse import urlsplit

from tree_sitter import Node

from .analysis import Analyzer, Candidate, Value, first_field, source

LARAVEL_DB = "illuminate\\support\\facades\\db"
LARAVEL_REQUEST = "illuminate\\http\\request"


class PHPAnalyzer(Analyzer):
    def value(self, node: Node | None, env: dict[str, Value]) -> Value:
        if node is None:
            return Value()
        if node.type == "variable_name":
            return env.get(source(node), Value())
        if node.type == "subscript_expression" and node.named_child_count:
            base = node.named_children[0]
            if source(base) in {"$_GET", "$_POST", "$_REQUEST", "$_COOKIE"}:
                return Value(external=node)
            return Value(external=self.value(base, env).external)
        if node.type == "object_creation_expression" and node.named_child_count:
            if self.is_pdo(node.named_children[0], env):
                return Value(module="PDO")
        if node.type == "member_call_expression":
            receiver = first_field(node, "object")
            if self.value(receiver, env).module == LARAVEL_REQUEST and source(first_field(node, "name")).lower() in {
                "query", "input", "get", "post", "header", "cookie",
            }:
                return Value(external=node)
        if node.type == "binary_expression" and any(child.type == "." for child in node.children):
            return self.concat([
                self.value(first_field(node, "left"), env),
                self.value(first_field(node, "right"), env),
            ], node)
        if node.type == "encapsed_string":
            parts = [
                Value(text=source(child)) if child.type == "string_content" else self.value(child, env)
                for child in node.named_children
            ]
            return self.concat(parts, node)
        return super().value(node, env)

    @staticmethod
    def is_pdo(node: Node | None, env: dict[str, Value]) -> bool:
        name = source(node).lower()
        return (name == "\\pdo" or (name == "pdo" and "@php:namespace" not in env)
                or env.get(f"@php:use:{name}", Value()).module == "pdo")

    @staticmethod
    def qualified_type(node: Node | None, env: dict[str, Value]) -> str:
        name = source(node).lstrip("\\").lower()
        return env.get(f"@php:use:{name}", Value()).module or name

    def visit(self, node: Node, env: dict[str, Value]) -> None:
        if node.type == "namespace_definition":
            body = first_field(node, "body")
            if body is not None:
                scope = env.copy()
                scope["@php:namespace"] = Value()
                self.visit(body, scope)
            else:
                env["@php:namespace"] = Value()
            return
        if node.type == "namespace_use_declaration":
            for clause in node.named_children:
                if clause.type != "namespace_use_clause" or not clause.named_child_count:
                    continue
                qualified = source(clause.named_children[0]).lstrip("\\").lower()
                if qualified in {LARAVEL_DB, LARAVEL_REQUEST, "pdo"}:
                    alias = source(first_field(clause, "alias")).lower() or qualified.rsplit("\\", 1)[-1]
                    env[f"@php:use:{alias}"] = Value(module=qualified)
            return
        if node.type in {"function_definition", "method_declaration", "anonymous_function"}:
            scope = env.copy()
            parameters = first_field(node, "parameters")
            if parameters is not None:
                for param in parameters.named_children:
                    name = first_field(param, "name")
                    if name is not None:
                        type_node = first_field(param, "type")
                        qualified = self.qualified_type(type_node, scope)
                        declared = ("PDO" if self.is_pdo(type_node, scope) else
                                    LARAVEL_REQUEST if qualified == LARAVEL_REQUEST else "")
                        scope[source(name)] = Value(module=declared)
            body = first_field(node, "body")
            if body is not None:
                self.visit(body, scope)
            return
        if node.type == "assignment_expression":
            target = first_field(node, "left")
            value = first_field(node, "right")
            if value is not None:
                self.visit(value, env)
            if target is not None and target.type == "variable_name":
                env[source(target)] = self.value(value, env)
            return
        if node.type in {"member_call_expression", "scoped_call_expression"}:
            receiver = first_field(node, "object", "scope")
            method = source(first_field(node, "name")).lower()
            arguments = first_field(node, "arguments")
            pdo = (node.type == "member_call_expression" and self.value(receiver, env).module == "PDO"
                   and method in {"query", "exec", "prepare"})
            laravel = (node.type == "scoped_call_expression" and self.qualified_type(receiver, env) == LARAVEL_DB
                       and method in {"select", "selectone", "statement", "unprepared", "insert", "update", "delete"})
            if (pdo or laravel) and arguments:
                args = [arg.named_children[0] for arg in arguments.named_children
                        if arg.type == "argument" and arg.named_child_count == 1]
                if args:
                    self.inspect_sql(node, receiver, args, env, known_receiver=True,
                                     separate_values=laravel and method != "unprepared" and len(args) > 1)
        super().visit(node, env)


class MarkupAnalyzer(Analyzer):
    def visit(self, node: Node, env: dict[str, Value]) -> None:
        if self.language == "html" and node.type in {"start_tag", "self_closing_tag"}:
            self.inspect_tag(node)
        elif self.language == "css" and node.type == "import_statement":
            if node.named_child_count:
                url = node.named_children[0]
                if url.type == "call_expression" and url.named_child_count == 2:
                    name, arguments = url.named_children
                    if source(name).lower() == "url" and arguments.named_child_count == 1:
                        url = arguments.named_children[0]
                if url.type in {"string_value", "plain_value"}:
                    self.record_resource(node, url, source(url).strip("'\042"))
        for child in node.named_children:
            self.visit(child, env)

    def inspect_tag(self, node: Node) -> None:
        if not node.named_child_count:
            return
        tag = source(node.named_children[0]).lower()
        attributes = {}
        for attr in node.named_children[1:]:
            if attr.type == "attribute" and attr.named_child_count == 2:
                name, value = attr.named_children
                attributes.setdefault(source(name).lower(), value)
        rel = source(attributes.get("rel")).strip("'\042").lower().split()
        attribute = "src" if tag == "script" else "href" if tag == "link" and "stylesheet" in rel else ""
        if not attribute or attribute not in attributes:
            return
        value = attributes[attribute]
        self.record_resource(node, value, source(value).strip("'\042"))

    def record_resource(self, operation: Node, evidence: Node, url: str) -> None:
        try:
            parsed = urlsplit(url.strip())
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                return
        except ValueError:
            return
        unsafe = parsed.scheme == "http"
        self.candidates.append(Candidate(
            "recurso_sin_tls", operation, evidence,
            {"recurso_http": unsafe, "recurso_https": not unsafe},
            "La página o la hoja de estilos carga un recurso remoto mediante HTTP.",
            "Usar HTTPS para el recurso remoto o alojarlo en el mismo origen protegido.",
            "En una página HTTPS puede bloquearse como contenido mixto. En HTTP el recurso viaja sin cifrado.",
            strong_evidence=unsafe,
        ))
