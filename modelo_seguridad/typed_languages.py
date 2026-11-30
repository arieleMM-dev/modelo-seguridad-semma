"""Adaptadores SQL para JDBC y database/sql, y políticas TLS de Go."""

import re

from tree_sitter import Node

from .analysis import Analyzer, SQL, Value, first_field, source


GO_PACKAGES = {"database/sql", "net/http", "crypto/tls", "fmt"}
GO_QUERIES = {"Query", "QueryRow", "Exec", "Prepare"}
JAVA_QUERIES = {"execute", "executeQuery", "executeUpdate", "executeLargeUpdate",
                "addBatch", "prepareStatement"}
JDBC_TYPES = {"Statement", "Connection", "PreparedStatement", "CallableStatement"}
SERVLET_TYPES = {"jakarta.servlet.http.HttpServletRequest", "javax.servlet.http.HttpServletRequest"}
SPRING_INPUTS = {"RequestParam", "PathVariable", "RequestHeader", "RequestBody"}


class TypedAnalyzer(Analyzer):
    def type_module(self, type_node: Node | None, env: dict[str, Value]) -> str:
        name = source(type_node).strip()
        if self.language == "go":
            package, _, symbol = name.lstrip("*").partition(".")
            origin = env.get(package, Value()).module
            if origin == "database/sql" and symbol in {"DB", "Conn", "Tx"}:
                return f"{origin}.{symbol}"
            if origin == "net/http" and symbol == "Request":
                return "net/http.Request"
            return ""
        if name.startswith("java.sql.") and name.rsplit(".", 1)[-1] in JDBC_TYPES:
            return name
        if name in JDBC_TYPES and (f"@type:{name}" in env or "@type:java.sql.*" in env):
            return f"java.sql.{name}"
        if name in SERVLET_TYPES or (name == "HttpServletRequest" and f"@type:{name}" in env):
            return "servlet.request"
        return ""

    def value(self, node: Node | None, env: dict[str, Value]) -> Value:
        if node is not None and node.type == "method_invocation" and self.language == "java":
            receiver = first_field(node, "object")
            method = source(first_field(node, "name"))
            module = self.value(receiver, env).module
            if module == "servlet.request" and method in {
                "getParameter", "getHeader", "getQueryString", "getPathInfo",
            }:
                return Value(external=node)
            if module == "java.sql.Connection" and method in {"createStatement", "prepareStatement"}:
                name = "Statement" if method == "createStatement" else "PreparedStatement"
                return Value(module=f"java.sql.{name}")
            if source(receiver) in {"String", "java.lang.String"} and method == "format":
                return self.format_sql(node, env)
        if node is not None and node.type == "call_expression" and self.language == "go":
            function = first_field(node, "function")
            if function is not None and function.type == "selector_expression":
                receiver = first_field(function, "operand")
                method = source(first_field(function, "field"))
                package = self.value(receiver, env).module
                if package == "database/sql" and method in {"Open", "OpenDB"}:
                    return Value(module="database/sql.DB")
                if package == "fmt" and method == "Sprintf":
                    return self.format_sql(node, env)
                access = re.match(
                    r"^(\w+)\s*\.\s*(?:FormValue|PostFormValue|URL\s*\.\s*Query\(\)\s*\.\s*Get|Header\s*\.\s*Get)\s*\(",
                    source(node),
                )
                if access and env.get(access[1], Value()).module == "net/http.Request":
                    return Value(external=node)
        if node is not None and self.language == "go":
            if node.type == "unary_expression" and any(child.type == "&" for child in node.children):
                return self.value(first_field(node, "operand"), env)
            if node.type == "composite_literal" and self.is_go_tls_config(node, env):
                items = self.go_tls_items(node)
                return Value(module="crypto/tls.Config",
                             custom_verifier=bool({"VerifyConnection", "VerifyPeerCertificate"} & items.keys()))
        return super().value(node, env)

    def format_sql(self, node: Node, env: dict[str, Value]) -> Value:
        arguments = first_field(node, "arguments")
        args = [child for child in arguments.named_children if child.type != "comment"] if arguments else []
        if not args:
            return Value()
        template = self.value(args[0], env)
        if template.text is None or not SQL.match(template.text):
            return Value()
        if len(args) < 2 or "%" not in template.text:
            return template
        variables = [self.value(arg, env) for arg in args[1:]]
        origin = next((value.external for value in variables if value.external is not None), None)
        return Value(text=template.text, external=origin, dynamic=node)

    def visit(self, node: Node, env: dict[str, Value]) -> None:
        if self.language == "java" and node.type == "import_declaration":
            imported = source(node).removeprefix("import").strip().rstrip(";").strip()
            self.bind_java_import(imported, env)
            return
        if self.language == "go" and node.type == "import_spec":
            path = self.value(first_field(node, "path"), env).text
            if path in GO_PACKAGES:
                alias = source(first_field(node, "name")) or path.rsplit("/", 1)[-1]
                if alias not in {"_", "."}:
                    env[alias] = Value(module=path)
            return
        if node.type in {"method_declaration", "constructor_declaration", "function_declaration"}:
            body = first_field(node, "body")
            if body is not None:
                self.visit(body, self.function_scope(node, env))
            return
        if self.language == "java" and node.type in {
            "class_declaration", "interface_declaration", "enum_declaration", "record_declaration",
        }:
            body = first_field(node, "body")
            if body is not None:
                self.visit(body, env.copy())
            return
        if self.language == "java" and node.type in {"local_variable_declaration", "field_declaration"}:
            declared = self.type_module(first_field(node, "type"), env)
            for binding in node.children_by_field_name("declarator"):
                name = first_field(binding, "name")
                expression = first_field(binding, "value")
                if expression is not None:
                    self.visit(expression, env)
                result = self.value(expression, env)
                if declared:
                    result = Value(module=declared)
                if name is not None:
                    env[source(name)] = result
            return
        if self.language == "go" and node.type in {"short_var_declaration", "var_spec", "assignment_statement"}:
            self.bind_go(node, env)
            return
        if self.language == "go" and node.type == "composite_literal":
            self.inspect_go_tls(node, env)
        if node.type in {"method_invocation", "call_expression"}:
            for child in node.named_children:
                self.visit(child, env)
            self.inspect_typed_call(node, env)
            return
        super().visit(node, env)

    @staticmethod
    def bind_java_import(imported: str, env: dict[str, Value]) -> None:
        short = imported.rsplit(".", 1)[-1]
        if imported == "java.sql.*":
            env["@type:java.sql.*"] = Value()
        elif imported.startswith("java.sql.") and short in JDBC_TYPES or imported in SERVLET_TYPES:
            env[f"@type:{short}"] = Value()
        elif imported.startswith("org.springframework.web.bind.annotation.") and short in SPRING_INPUTS:
            env[f"@annotation:{short}"] = Value()

    def function_scope(self, node: Node, env: dict[str, Value]) -> dict[str, Value]:
        scope = env.copy()
        for group_name in ("parameters", "receiver"):
            parameters = first_field(node, group_name)
            if parameters is None:
                continue
            for param in parameters.named_children:
                module = self.type_module(first_field(param, "type"), env)
                modifiers = next((child for child in param.named_children if child.type == "modifiers"), None)
                annotations = set(re.findall(r"@(\w+)", source(modifiers)))
                external = any(f"@annotation:{annotation}" in env for annotation in annotations)
                for name in param.children_by_field_name("name"):
                    scope[source(name)] = Value(module=module, external=name if external else None)
        return scope

    def bind_go(self, node: Node, env: dict[str, Value]) -> None:
        if node.type == "var_spec":
            names = node.children_by_field_name("name")
            declared = self.type_module(first_field(node, "type"), env)
            value = first_field(node, "value")
        else:
            left = first_field(node, "left")
            names = left.named_children if left is not None else []
            value = first_field(node, "right")
            declared = ""
        expressions = value.named_children if value is not None else []
        for expression in expressions:
            self.visit(expression, env)
        values = [self.value(expression, env) for expression in expressions]
        single_db = len(values) == 1 and values[0].module == "database/sql.DB"
        aligned = len(values) == len(names)
        augmented = any(child.type == "+=" for child in node.children)
        other_augmented = node.type == "assignment_statement" and not any(
            child.type in {"=", "+="} for child in node.children
        )
        for index, name in enumerate(names):
            if name.type != "identifier":
                receiver = first_field(name, "operand")
                config = self.value(receiver, env)
                field = source(first_field(name, "field"))
                if config.module == "crypto/tls.Config" and not augmented and not other_augmented:
                    if field in {"VerifyConnection", "VerifyPeerCertificate"}:
                        config.custom_verifier = True
                    if aligned and field == "InsecureSkipVerify" and values[index].boolean is not None:
                        self.record_tls(node, name, disabled=values[index].boolean,
                                        custom_verifier=config.custom_verifier)
                else:
                    self.invalidate_aliases(receiver, env)
                continue
            result = (values[index] if aligned else values[0] if single_db and index == 0 else Value())
            if augmented:
                result = self.concat([self.value(name, env), result], node)
            if other_augmented:
                result = Value()
            env[source(name)] = Value(module=declared) if declared else result

    def inspect_typed_call(self, node: Node, env: dict[str, Value]) -> None:
        arguments = first_field(node, "arguments")
        args = [arg for arg in arguments.named_children if arg.type != "comment"] if arguments else []
        if self.language == "java":
            receiver = first_field(node, "object")
            method = source(first_field(node, "name"))
            module = self.value(receiver, env).module
            if args and method in JAVA_QUERIES and module.startswith("java.sql."):
                if (method == "prepareStatement") == (module == "java.sql.Connection"):
                    self.inspect_sql(node, receiver, args, env, known_receiver=True, separate_values=False)
            return
        function = first_field(node, "function")
        if function is None or function.type != "selector_expression":
            return
        receiver = first_field(function, "operand")
        method = source(first_field(function, "field"))
        module = self.value(receiver, env).module
        has_context = method.endswith("Context")
        base = method.removesuffix("Context")
        if module.startswith("database/sql.") and base in GO_QUERIES:
            sql_args = args[1:] if has_context else args
            if sql_args:
                self.inspect_sql(node, receiver, sql_args, env, known_receiver=True,
                                 separate_values=base != "Prepare" and len(sql_args) > 1)

    @staticmethod
    def is_go_tls_config(node: Node, env: dict[str, Value]) -> bool:
        package, _, symbol = source(first_field(node, "type")).partition(".")
        return symbol == "Config" and env.get(package, Value()).module == "crypto/tls"

    @staticmethod
    def go_tls_items(node: Node) -> dict[str, Node]:
        body = first_field(node, "body")
        if body is None:
            return {}
        return {source(first_field(child, "key")): child for child in body.named_children}

    def inspect_go_tls(self, node: Node, env: dict[str, Value]) -> None:
        if not self.is_go_tls_config(node, env):
            return
        items = self.go_tls_items(node)
        setting = items.get("InsecureSkipVerify")
        if setting is None:
            return
        value = first_field(setting, "value")
        if value is not None and value.named_child_count == 1:
            disabled = self.value(value.named_children[0], env).boolean
            if disabled is not None:
                custom = bool({"VerifyConnection", "VerifyPeerCertificate"} & items.keys())
                self.record_tls(node, setting, disabled=disabled, custom_verifier=custom)
