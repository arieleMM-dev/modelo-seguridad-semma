"""Extrae evidencia estática sin importar ni ejecutar el código analizado."""

from __future__ import annotations

import re
from hashlib import sha256
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import lru_cache
from typing import TYPE_CHECKING

from tree_sitter import Language, Node, Parser

if TYPE_CHECKING:
    from .modules import ModuleContext


EXTENSIONS = {
    ".py": "python", ".js": "javascript", ".mjs": "javascript",
    ".cjs": "javascript", ".jsx": "javascript", ".ts": "typescript",
    ".mts": "typescript", ".cts": "typescript", ".tsx": "tsx",
    ".java": "java", ".go": "go",
    ".php": "php", ".phtml": "php", ".html": "html", ".htm": "html", ".css": "css",
}
RULES = {
    "sql": ("CWE-89", "A05:2025", ["python", "javascript", "typescript", "tsx", "java", "go", "php"]),
    "jwt_firma": ("CWE-347", "A07:2025", ["python (PyJWT)"]),
    "jwt_expiracion": ("CWE-613", "A07:2025", ["python (PyJWT)", "javascript/typescript/tsx (jsonwebtoken)"]),
    "tls_certificado": ("CWE-295", "A04:2025", ["python (Requests/HTTPX)", "go (crypto/tls)"]),
    "deserializacion": ("CWE-502", "A08:2025", ["python (pickle.loads)"]),
    "xss_dom": ("CWE-79", "A05:2025", ["javascript", "typescript", "tsx"]),
    "recurso_sin_tls": ("CWE-319", "A04:2025", ["html", "css"]),
}
WEAKNESSES = {
    "CWE-89": (
        "Inyección SQL",
        "La estructura de una instrucción SQL puede cambiar cuando el programa mezcla datos externos "
        "con el texto que interpreta la base de datos.",
    ),
    "CWE-347": (
        "Verificación insuficiente de la firma",
        "La aplicación puede aceptar un token sin comprobar que su firma sea válida.",
    ),
    "CWE-613": (
        "Expiración insuficiente de sesión",
        "El acceso puede seguir aceptándose después de que expiren las credenciales de sesión.",
    ),
    "CWE-295": (
        "Validación incorrecta de certificados",
        "La conexión puede aceptar un certificado sin comprobar correctamente la identidad del servidor.",
    ),
    "CWE-502": (
        "Deserialización de datos no confiables",
        "Interpretar datos externos mediante un formato capaz de reconstruir objetos puede activar "
        "comportamientos al procesarlos.",
    ),
    "CWE-79": (
        "Secuencias de comandos en sitios cruzados (XSS)",
        "El navegador puede interpretar como marcado activo el dato que la página inserta como HTML.",
    ),
    "CWE-319": (
        "Transmisión de información mediante un canal sin cifrar",
        "Una conexión HTTP permite observar o alterar los datos intercambiados durante el transporte.",
    ),
}


def controls_for_language(language: str) -> list[str]:
    return [control for control, (_, _, profiles) in RULES.items()
            if any(language in profile.split(" ", 1)[0].split("/") for profile in profiles)]


SQL = re.compile(r"^\s*(?:select|insert|update|delete|with|alter|create|drop)\s", re.I)
REQUEST = re.compile(
    r"^(?:req|request|flask\.request)\."
    r"(?:args|form|query|query_params|path_params|params|body|headers|cookies|json|get_json|get_data)"
    r"(?:[.\[(]|$)"
)
LOCATION_INPUT = re.compile(r"^(?:(?:window|document)\.)?location\.(?:hash|search|href)$")
SQL_RECEIVERS = {"db", "pool", "client", "cursor", "conn", "connection", "repository", "repo"}
SQL_METHODS = {"query", "execute", "executemany", "executescript", "raw"}
JWT_MODULES = {"jwt", "jsonwebtoken"}
PYTHON_MODULES = JWT_MODULES | {"requests", "httpx", "pickle", "json"}
PRISMA_MODULE = "@prisma/client"
PRISMA_RAW_SQL = {"$queryRawUnsafe", "$executeRawUnsafe"}
JS_MODULES = JWT_MODULES | {PRISMA_MODULE}
JS_LANGUAGES = {"javascript", "typescript", "tsx"}
NEXT_HTTP_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
REQUEST_FIELDS = {"url", "nextUrl", "headers", "cookies"}
REQUEST_READERS = {"json", "text", "formData", "arrayBuffer", "blob"}
HTTP_OPERATIONS = {"get", "post", "put", "patch", "delete", "head", "options", "request"}
TLS_CALLS = {
    *(f"requests.{method}" for method in HTTP_OPERATIONS),
    *(f"httpx.{method}" for method in HTTP_OPERATIONS),
    "httpx.Client", "httpx.AsyncClient",
}
JWT_OPTION_KEYS = frozenset({"verify_signature", "verify_exp", "ignoreExpiration"})
FUNCTIONS = {
    "function_definition", "function_declaration", "function_expression",
    "arrow_function", "method_definition", "lambda", "generator_function_declaration",
}
STRINGS = {"string", "template_string", "concatenated_string", "string_literal",
           "interpreted_string_literal", "raw_string_literal"}
ASSIGNMENTS = {"assignment", "assignment_expression", "variable_declarator"}
AUGMENTED_ASSIGNMENTS = {"augmented_assignment", "augmented_assignment_expression"}
CALLS = {"call", "call_expression"}


@lru_cache
def language_for(language: str) -> Language:
    if language == "python":
        import tree_sitter_python
        return Language(tree_sitter_python.language())
    if language == "javascript":
        import tree_sitter_javascript
        return Language(tree_sitter_javascript.language())
    if language == "java":
        import tree_sitter_java
        return Language(tree_sitter_java.language())
    if language == "go":
        import tree_sitter_go
        return Language(tree_sitter_go.language())
    if language == "php":
        import tree_sitter_php
        return Language(tree_sitter_php.language_php())
    if language == "html":
        import tree_sitter_html
        return Language(tree_sitter_html.language())
    if language == "css":
        import tree_sitter_css
        return Language(tree_sitter_css.language())
    if language not in {"typescript", "tsx"}:
        raise ValueError(f"Lenguaje sin gramática: {language}")
    import tree_sitter_typescript
    grammar = (tree_sitter_typescript.language_tsx if language == "tsx"
               else tree_sitter_typescript.language_typescript)
    return Language(grammar())


def source(node: Node | None) -> str:
    return node.text.decode("utf-8") if node is not None else ""


def first_field(node: Node, *names: str) -> Node | None:
    for name in names:
        child = node.child_by_field_name(name)
        if child is not None:
            return child
    return None


def location(node: Node) -> dict:
    return {
        "linea": node.start_point.row + 1,
        "columna_byte_utf8": node.start_point.column + 1,
        "linea_fin": node.end_point.row + 1,
        "columna_fin_byte_utf8": node.end_point.column + 1,
    }


def evidence_tokens(node: Node, limit: int = 32) -> list[dict]:
    """Lista tokens sintácticos con rangos del fragmento presentado."""
    tokens = []
    pending = [node]
    while pending and len(tokens) < limit:
        current = pending.pop()
        if current.type == "comment" or current.start_byte - node.start_byte >= 500:
            continue
        if current.child_count:
            pending.extend(reversed(current.children))
        else:
            tokens.append({**location(current), "tipo": current.type, "texto": source(current)[:80]})
    return tokens


@dataclass
class Value:
    text: str | None = None
    boolean: bool | None = None
    external: Node | None = None
    dynamic: Node | None = None
    options: dict[str, tuple[bool, Node]] | None = None
    uncertain_options: frozenset[str] = frozenset()
    module: str = ""
    helper: Helper | None = None
    methods: dict[str, Method] = field(default_factory=dict)
    custom_verifier: bool = False


@dataclass(eq=False)
class Helper:
    parameters: tuple[str, ...]
    assignments: tuple[tuple[str, Node], ...]
    expression: Node
    bindings: dict[str, Value] = field(default_factory=dict)


@dataclass(eq=False)
class Method:
    declaration: Node
    body: Node
    parameters: tuple[Node, ...]
    bindings: dict[str, Value]


@dataclass
class Candidate:
    rule: str
    operation: Node
    evidence: Node
    features: dict[str, bool]
    reason: str
    remediation: str
    impact: str
    external: Node | None = None
    strong_evidence: bool = False
    review: bool = False
    calls: tuple[Node, ...] = ()
    parameter_input: Node | None = None

    def status(self, score: float, threshold: float) -> str | None:
        if self.strong_evidence and score >= threshold:
            return "hallazgo_potencial"
        if self.review or any(self.features.get(name) for name in (
            "sql_dinamico", "verificacion_jwt_desactivada",
            "validacion_tls_desactivada", "deserializador_riesgoso",
            "html_interpretado", "recurso_http",
        )):
            return "requiere_revision"
        return None

    def details(self, locate: Callable[[Node], dict] = location) -> dict:
        cwe, owasp, _ = RULES[self.rule]
        title, description = WEAKNESSES[cwe]
        statement, evidence = source(self.operation), source(self.evidence)
        fingerprint = sha256(statement.encode("utf-8") + b"\0" + evidence.encode("utf-8")).hexdigest()
        return {
            "control": self.rule,
            "cwe": cwe,
            "nombre_debilidad": title,
            "que_significa_cwe": description,
            "referencia_cwe": f"https://cwe.mitre.org/data/definitions/{cwe[4:]}.html",
            "owasp": owasp,
            "ubicacion": locate(self.operation),
            "sentencia": statement[:1000],
            "sentencia_recortada": len(statement) > 1000,
            "huella_evidencia": fingerprint,
            "evidencia": {**locate(self.evidence), "fragmento": evidence[:500],
                          "tokens": evidence_tokens(self.evidence)},
            "origen_externo": locate(self.external) if self.external is not None else None,
            "motivo": self.reason,
            "impacto_potencial": self.impact,
            "correccion": self.remediation,
        }

    def signal_node(self, name: str) -> Node:
        node = self.evidence
        if name == "dato_externo" and self.external is not None:
            node = self.external
        elif name == "receptor_sql_conocido":
            node = first_field(self.operation, "function", "object", "scope") or self.operation
        elif name == "parametros_separados":
            node = first_field(self.operation, "arguments") or self.operation
        return node

    def assessment(self, score: float, threshold: float) -> str:
        if self.strong_evidence:
            if score >= threshold:
                return "La evidencia satisface las condiciones del control y alcanza el umbral del modelo."
            return "Se observó evidencia para el control y el puntaje quedó por debajo del umbral."
        if self.rule == "sql":
            missing = []
            if not self.features["dato_externo"]:
                missing.append("si la expresión depende de una entrada externa")
            if not self.features["receptor_sql_conocido"]:
                missing.append("qué componente ejecuta la consulta")
            if missing:
                return "Verificar " + " y ".join(missing) + "."
        return "Revisar la configuración efectiva o el origen del dato para confirmar el impacto."

    def signal_location(self, name: str, locate: Callable[[Node], dict] = location) -> dict:
        return locate(self.signal_node(name))

    def flow(self, locate: Callable[[Node], dict]) -> list[dict]:
        steps = []
        if self.external is not None:
            steps.append({"etapa": "entrada", **locate(self.external)})
        steps.extend({"etapa": "llamada", **locate(call)} for call in self.calls)
        if self.evidence != self.operation:
            steps.append({"etapa": "evidencia", **locate(self.evidence)})
        steps.append({"etapa": "operacion", **locate(self.operation)})
        return steps


class Analyzer:
    def __init__(self, language: str):
        self.language = language
        self.parser = Parser(language_for(language))
        self.candidates: list[Candidate] = []
        self.active_helpers: set[Node] = set()
        self.active_methods: list[Node] = []
        self.method_visits = 0
        self.module_context: ModuleContext | None = None

    def analyze(self, data: bytes, *, module_context: ModuleContext | None = None) -> list[Candidate]:
        self.candidates = []
        self.method_visits = 0
        self.module_context = module_context
        try:
            root = self.parser.parse(data).root_node
            if root.has_error:
                raise ValueError("Sintaxis no reconocida por la gramática.")
            if module_context is not None:
                module_context.register(root, module_context.entry)
            self.visit(root, {})
        finally:
            self.module_context = None
        return self.candidates

    def value(self, node: Node | None, env: dict[str, Value]) -> Value:
        if node is None:
            return Value()
        kind = node.type
        text = source(node)
        if kind == "identifier":
            return env.get(text, Value())
        if kind in {"true", "false"}:
            return Value(boolean=kind == "true")
        if kind in {"parenthesized_expression", "await_expression"} and node.named_child_count == 1:
            return self.value(node.named_children[0], env)
        if kind in STRINGS:
            if kind == "concatenated_string":
                return self.concat([self.value(c, env) for c in node.named_children], node)
            pieces = []
            for child in node.named_children:
                if child.type in {"interpolation", "template_substitution"}:
                    expression = first_field(child, "expression")
                    if expression is None and child.named_child_count:
                        expression = child.named_children[0]
                    part = self.value(expression, env)
                    # Un literal incrustado es constante. El resto requiere análisis.
                    pieces.append(Value(
                        text=part.text, external=part.external,
                        dynamic=(part.dynamic or child) if part.text is None or part.dynamic else None,
                    ))
                elif child.type in {"string_fragment", "string_content", "escape_sequence",
                                     "interpreted_string_literal_content", "raw_string_literal_content"}:
                    pieces.append(Value(text=source(child)))
            if kind == "raw_string_literal" and not pieces:
                return Value(text=text[1:-1])
            return self.concat(pieces, node)
        if kind in {"dictionary", "object"}:
            options = {}
            uncertain = set()
            for pair in node.named_children:
                if pair.type == "comment":
                    continue
                if pair.type != "pair":
                    expanded = self.value(
                        pair.named_children[0] if pair.named_child_count == 1 else None, env
                    )
                    # Una expansión desconocida puede sustituir opciones anteriores.
                    affected = (JWT_OPTION_KEYS if expanded.options is None
                                else expanded.uncertain_options)
                    uncertain.update(affected)
                    for key in affected:
                        options.pop(key, None)
                    for key, setting in (expanded.options or {}).items():
                        options[key] = setting
                        uncertain.discard(key)
                    continue
                key_node = first_field(pair, "key")
                if key_node is not None and key_node.type not in {"property_identifier", "string"}:
                    uncertain.update(JWT_OPTION_KEYS)
                    options.clear()
                    continue
                key = source(key_node).strip("'\042")
                if key not in JWT_OPTION_KEYS:
                    continue
                raw = first_field(pair, "value")
                value = self.value(raw, env)
                if value.boolean is not None and raw is not None:
                    options[key] = (value.boolean, pair)
                    uncertain.discard(key)
                else:
                    options.pop(key, None)
                    uncertain.add(key)
            return Value(options=options, uncertain_options=frozenset(uncertain))
        if kind in {"binary_operator", "binary_expression"}:
            left = first_field(node, "left")
            right = first_field(node, "right")
            operator = source(first_field(node, "operator"))
            lhs, rhs = self.value(left, env), self.value(right, env)
            if operator == "+":
                return self.concat([lhs, rhs], node)
            if self.language == "python" and operator == "%" and lhs.text is not None:
                return Value(text=lhs.text, external=rhs.external, dynamic=node)
        if kind in {"tuple", "list", "array"}:
            return Value(external=next(
                (value.external for child in node.named_children
                 if (value := self.value(child, env)).external is not None), None
            ))
        if kind in CALLS | {"member_expression", "attribute", "subscript", "subscript_expression"}:
            if REQUEST.match(text) or (
                self.language in JS_LANGUAGES and LOCATION_INPUT.fullmatch(text)
                and text.split(".", 1)[0] not in env
            ):
                return Value(external=node)
        if self.language in JS_LANGUAGES:
            if kind in {"member_expression", "subscript_expression"}:
                owner = self.value(first_field(node, "object"), env)
                prop = source(first_field(node, "property"))
                if owner.module == "next.request" and prop in REQUEST_FIELDS:
                    return Value(external=node)
                if owner.module == "next.context" and prop == "params":
                    return Value(external=node)
                if owner.module == PRISMA_MODULE and prop == "PrismaClient":
                    return Value(module=f"{PRISMA_MODULE}.PrismaClient")
                if owner.external is not None:
                    return Value(external=owner.external)
            if kind == "new_expression":
                constructor = first_field(node, "constructor")
                if self.value(constructor, env).module == f"{PRISMA_MODULE}.PrismaClient":
                    return Value(module="prisma.client")
                if source(constructor) == "URL" and "URL" not in env:
                    args = first_field(node, "arguments")
                    if args is not None and args.named_child_count:
                        return Value(external=self.value(args.named_children[0], env).external)
        if kind in CALLS:
            function = first_field(node, "function")
            if (self.language in JS_LANGUAGES and "document" not in env
                    and source(function) in {"document.querySelector", "document.getElementById",
                                             "document.createElement"}):
                return Value(module="dom.element")
            arguments = first_field(node, "arguments")
            receiver = first_field(function, "object") if function is not None else None
            name = source(first_field(function, "attribute", "property")) if function is not None else ""
            args = ([arg for arg in arguments.named_children if arg.type != "comment"]
                    if arguments is not None else [])
            if self.language in JS_LANGUAGES and receiver is not None and name in REQUEST_READERS | {"get", "getAll"}:
                owner = self.value(receiver, env)
                if owner.module == "next.request" and name in REQUEST_READERS:
                    return Value(external=node)
                if owner.external is not None and name in {"get", "getAll"}:
                    return Value(external=owner.external)
            if name == "format" and receiver is not None and args:
                base = self.value(receiver, env)
                if base.text is not None and SQL.match(base.text):
                    params = [self.value(a, env) for a in args]
                    return Value(text=base.text, dynamic=node, external=next(
                        (value.external for value in params if value.external is not None), None
                    ))
            if source(function) == "require" and len(args) == 1:
                module = self.value(args[0], env).text
                if module in JWT_MODULES:
                    return Value(module=module)
            if function is not None and function.type == "identifier":
                helper = env.get(source(function), Value()).helper
                if helper is not None:
                    return self.resolve_helper(helper, args, env)
        return Value()

    def resolve_helper(self, helper: Helper, arguments: list[Node],
                       env: dict[str, Value]) -> Value:
        expression = helper.expression
        if (len(arguments) != len(helper.parameters) or len(self.active_helpers) >= 4
                or expression in self.active_helpers):
            return Value()
        values = [self.value(argument, env) for argument in arguments]
        scope = helper.bindings.copy()
        scope.update(zip(helper.parameters, values))
        self.active_helpers.add(expression)
        try:
            for name, value in helper.assignments:
                scope[name] = self.value(value, scope)
            return self.value(expression, scope)
        finally:
            self.active_helpers.remove(expression)

    @staticmethod
    def summarize_helper(parameters: list[str], body: Node | None,
                         known_helpers: set[str]) -> Helper | None:
        if body is None:
            return None
        statements = [child for child in body.named_children if child.type != "comment"]
        if not statements or len(statements) > 9:
            return None
        final = statements[-1]
        if final.type != "return_statement" or final.named_child_count != 1:
            return None
        assignments = []
        available_helpers = known_helpers.difference(parameters)
        for item in statements[:-1]:
            if item.type == "expression_statement" and item.named_child_count == 1:
                bindings = item.named_children
                if bindings[0].type != "assignment":
                    return None
            elif item.type == "lexical_declaration":
                bindings = item.named_children
                if not bindings or any(binding.type != "variable_declarator" for binding in bindings):
                    return None
            else:
                return None
            for binding in bindings:
                name = first_field(binding, "name", "left")
                value = first_field(binding, "value", "right")
                if name is None or name.type != "identifier" or value is None:
                    return None
                pending = [value]
                while pending:
                    expression = pending.pop()
                    if expression.type in CALLS and not REQUEST.match(source(expression)):
                        target = first_field(expression, "function")
                        if target is None or target.type != "identifier" or source(target) not in available_helpers:
                            return None
                    pending.extend(expression.named_children)
                local = source(name)
                assignments.append((local, value))
                available_helpers.discard(local)
        return Helper(tuple(parameters), tuple(assignments), final.named_children[0])

    def summarize_declaration(self, node: Node, env: dict[str, Value]) -> Helper | None:
        if any(child.type == "async" for child in node.children):
            return None
        declared = first_field(node, "parameters", "parameter")
        parameters = []
        if declared is not None:
            items = (declared.named_children
                     if declared.type in {"parameters", "formal_parameters"} else [declared])
            for item in items:
                name = first_field(item, "name", "pattern")
                if name is None and item.type == "typed_parameter" and item.named_child_count:
                    name = item.named_children[0]
                name = name or item
                if (name.type != "identifier" or item.type not in {
                    "identifier", "required_parameter", "typed_parameter",
                } or first_field(item, "value") is not None):
                    return None
                parameters.append(source(name))
        body = first_field(node, "body")
        if node.type == "arrow_function" and body is not None and body.type != "statement_block":
            helper = Helper(tuple(parameters), (), body)
        else:
            known_helpers = {name for name, value in env.items() if value.helper is not None}
            helper = self.summarize_helper(parameters, body, known_helpers)
        if helper is not None:
            expressions = [helper.expression, *(value for _, value in helper.assignments)]
            while expressions:
                current = expressions.pop()
                if current.type == "identifier":
                    name = source(current)
                    value = env.get(name)
                    if value is not None and value.helper is not None:
                        helper.bindings[name] = value
                expressions.extend(current.named_children)
        return helper

    @staticmethod
    def concat(parts: list[Value], node: Node) -> Value:
        if not parts:
            return Value(text="")
        has_text = any(part.text is not None for part in parts)
        return Value(
            text="".join(part.text if part.text is not None else "?" for part in parts)
            if has_text else None,
            external=next((part.external for part in parts if part.external is not None), None),
            dynamic=next((part.dynamic for part in parts if part.dynamic is not None),
                         node if has_text and any(part.text is None for part in parts) else None),
        )

    def bind_import(self, node: Node, env: dict[str, Value]) -> None:
        if self.module_context is not None and self.module_context.bind(self, node, env):
            return
        if self.language == "python":
            if node.type == "import_from_statement":
                module = source(first_field(node, "module_name"))
                if module not in PYTHON_MODULES:
                    return
                for child in node.children_by_field_name("name"):
                    original = source(first_field(child, "name")) or source(child)
                    alias = source(first_field(child, "alias")) or original
                    env[alias] = Value(module=f"{module}.{original}")
            else:
                for child in node.children_by_field_name("name"):
                    module = source(first_field(child, "name")) or source(child)
                    if module in PYTHON_MODULES:
                        env[source(first_field(child, "alias")) or module] = Value(module=module)
            return

        module = self.value(first_field(node, "source"), env).text
        if module not in JS_MODULES or any(token.type == "type" for token in node.children):
            return
        for clause in (child for child in node.named_children if child.type == "import_clause"):
            for child in clause.named_children:
                if child.type in {"identifier", "namespace_import"}:
                    alias = source(child.named_children[-1] if child.named_child_count else child)
                    env[alias] = Value(module=module)
                elif child.type == "named_imports":
                    for specifier in child.named_children:
                        if any(token.type == "type" for token in specifier.children):
                            continue
                        original = source(first_field(specifier, "name"))
                        alias = source(first_field(specifier, "alias")) or original
                        env[alias] = Value(module=f"{module}.{original}")

    def inspect_call(self, node: Node, env: dict[str, Value]) -> None:
        function = first_field(node, "function")
        arguments = first_field(node, "arguments")
        if function is None or arguments is None or arguments.type == "template_string":
            return
        args = [arg for arg in arguments.named_children if arg.type != "comment"]
        if not args:
            return
        receiver = first_field(function, "object")
        method = source(first_field(function, "attribute", "property"))
        if method in SQL_METHODS:
            self.inspect_sql(node, receiver, args, env)
        module = self.value(receiver, env).module
        if self.language in JS_LANGUAGES and method in PRISMA_RAW_SQL:
            self.inspect_sql(node, receiver, args, env, known_receiver=module == "prisma.client",
                             separate_values=len(args) > 1, raw_sql=True)
        call = f"{module}.{method}" if module and method else self.value(function, env).module
        if call in {"jwt.decode", "jsonwebtoken.verify"}:
            self.inspect_jwt(node, call, args, env)
        elif self.language == "python" and call in TLS_CALLS:
            setting = next((keyword for keyword in args
                            if keyword.type == "keyword_argument"
                            and source(first_field(keyword, "name")) == "verify"), None)
            if setting is not None:
                value = self.value(first_field(setting, "value"), env)
                if value.boolean is not None:
                    self.record_tls(node, setting, disabled=not value.boolean)
        elif self.language == "python" and call in {"pickle.loads", "json.loads"}:
            argument = args[0]
            if argument.type == "keyword_argument":
                return
            origin = self.value(argument, env).external
            unsafe = call == "pickle.loads"
            self.candidates.append(Candidate(
                "deserializacion", node, function,
                {"deserializador_riesgoso": unsafe, "dato_externo": origin is not None,
                 "deserializacion_json": not unsafe},
                "pickle.loads reconstruye objetos desde datos que pueden venir de una entrada externa."
                if origin is not None else "pickle.loads requiere que se compruebe la procedencia de sus datos.",
                "Para datos externos, usar JSON y validar el esquema antes de procesar el contenido.",
                "Deserializar objetos de una fuente no confiable puede ejecutar código en el proceso.",
                origin, strong_evidence=unsafe and origin is not None,
                review=unsafe and origin is None,
            ))

    def record_tls(self, operation: Node, setting: Node, *, disabled: bool,
                   custom_verifier: bool = False) -> None:
        reason = "La configuración desactiva la validación estándar del certificado del servidor."
        if custom_verifier:
            reason += " La configuración también declara un verificador personalizado que requiere revisión."
        self.candidates.append(Candidate(
            "tls_certificado", operation, setting,
            {"validacion_tls_desactivada": disabled, "validacion_tls_activa": not disabled},
            reason, "Mantener la validación estándar y configurar las autoridades de confianza necesarias.",
            "El cliente puede aceptar una identidad de servidor sin verificar.",
            strong_evidence=disabled and not custom_verifier, review=disabled and custom_verifier,
        ))

    def inspect_sql(self, node: Node, receiver: Node | None, args: list[Node],
                    env: dict[str, Value], *, known_receiver: bool | None = None,
                    separate_values: bool | None = None, raw_sql: bool = False) -> None:
        query = self.value(args[0], env)
        if not raw_sql and (query.text is None or not SQL.match(query.text)):
            return
        receiver_name = source(receiver).rsplit(".", 1)[-1].lower()
        known = (receiver_name in SQL_RECEIVERS or receiver_name == "cursor()"
                 if known_receiver is None else known_receiver)
        external = query.external is not None
        dynamic = query.dynamic is not None or (raw_sql and external and query.text is None)
        separated = (len(args) > 1 and args[1].type in {"tuple", "list", "array", "dictionary", "object"}
                     if separate_values is None else separate_values)
        parameter_input = None
        if known and separated and not dynamic and query.text:
            parameter_input = next((value.external for arg in args[1:]
                                    if (value := self.value(arg, env)).external is not None), None)
        reason = "La consulta se construye insertando una expresión en el texto SQL."
        if external:
            reason += " Se observó que la expresión depende de una entrada externa."
        elif dynamic:
            reason += " El origen de la expresión requiere revisión."
        else:
            reason = "El texto SQL observado es constante."
        self.candidates.append(Candidate(
            "sql", node, query.dynamic or args[0],
            {"sql_dinamico": dynamic, "dato_externo": external, "receptor_sql_conocido": known,
             "sql_fijo": not dynamic, "parametros_separados": separated},
            reason, "Mantener fijo el texto de la consulta y enlazar valores con los parámetros del controlador.",
            "La entrada puede alterar la consulta que recibe el motor de base de datos.",
            query.external, strong_evidence=dynamic and external and known,
            parameter_input=parameter_input,
        ))

    def inspect_jwt(self, node: Node, call: str, args: list[Node],
                    env: dict[str, Value]) -> None:
        expression = None
        if call == "jwt.decode":
            for arg in args:
                if arg.type == "keyword_argument" and source(first_field(arg, "name")) == "options":
                    expression = first_field(arg, "value")
            if expression is None and len(args) > 3 and args[3].type != "keyword_argument":
                expression = args[3]
            controls = (("verify_signature", False, "jwt_firma"), ("verify_exp", False, "jwt_expiracion"))
        else:
            if len(args) > 2:
                expression = args[2]
            controls = (("ignoreExpiration", True, "jwt_expiracion"),)
        policy = self.value(expression, env)
        options = policy.options
        if (expression is not None and (options is None or any(
                    key in policy.uncertain_options for key, _, _ in controls
                ))
                and expression.type not in {"null", "none", "undefined", "arrow_function", "function_expression"}):
            unresolved = next(
                (rule for key, _, rule in controls if key in policy.uncertain_options),
                controls[0][2],
            )
            self.candidates.append(Candidate(
                unresolved, node, expression, {},
                "La llamada recibe opciones de verificación que no se pudieron resolver estáticamente.",
                "Comprobar las opciones efectivas en la llamada y mantener las comprobaciones habilitadas.",
                "La autenticación depende de la política efectiva de verificación del token.",
                review=True,
            ))
        options = options or {}
        found = False
        for key, disabled_value, rule in controls:
            option = options.get(key)
            if option is None or option[0] != disabled_value:
                continue
            found = True
            check = "la comprobación de firma" if rule == "jwt_firma" else "la comprobación de expiración"
            self.candidates.append(Candidate(
                rule, node, option[1],
                {"verificacion_jwt_desactivada": True},
                f"La opción explícita {key} desactiva {check} del JWT.",
                f"Activar {check} y validar emisor, audiencia y algoritmo según la política.",
                "Si el resultado participa en autenticación, se debilita la confianza en el token.",
                strong_evidence=True,
            ))
        if not found:
            self.candidates.append(Candidate(
                "jwt_firma", node, node, {"sin_desactivacion_jwt_observada": True}, "", "", "",
            ))

    @staticmethod
    def invalidate_aliases(target: Node | None, env: dict[str, Value]) -> None:
        if target is None or target.type != "identifier":
            return
        original = env.get(source(target))
        if original is not None:
            for name in [name for name, value in env.items() if value is original]:
                del env[name]

    def invalidate_mutation(self, node: Node, env: dict[str, Value]) -> None:
        function = first_field(node, "function")
        if function is None:
            return
        receiver = first_field(function, "object")
        method = source(first_field(function, "attribute", "property"))
        if self.language == "python" and method in {"update", "setdefault", "clear", "pop", "popitem"}:
            if self.value(receiver, env).options is not None:
                self.invalidate_aliases(receiver, env)
        elif self.language != "python" and source(receiver) == "Object" and method == "assign":
            arguments = first_field(node, "arguments")
            if arguments is not None and arguments.named_child_count:
                self.invalidate_aliases(arguments.named_children[0], env)

    def inspect_dom_assignment(self, node: Node, target: Node | None, expression: Node | None,
                               env: dict[str, Value]) -> None:
        if self.language not in {"javascript", "typescript", "tsx"} or target is None:
            return
        if target.type != "member_expression":
            return
        if self.value(first_field(target, "object"), env).module != "dom.element":
            return
        property_node = first_field(target, "property")
        prop = source(property_node)
        if prop not in {"innerHTML", "outerHTML", "innerText", "textContent"}:
            return
        origin = self.value(expression, env).external
        if origin is None:
            return
        unsafe = prop in {"innerHTML", "outerHTML"}
        self.candidates.append(Candidate(
            "xss_dom", node, property_node,
            {"html_interpretado": unsafe, "texto_literal_dom": not unsafe, "dato_externo": True},
            "Una entrada externa llega a una propiedad que interpreta HTML.",
            "Si necesitas mostrar texto, asignarlo con textContent. Para HTML, usar una política de sanitización apropiada.",
            "El navegador puede interpretar el contenido externo como marcado activo.",
            origin, strong_evidence=unsafe,
        ))

    def bind_pattern(self, node: Node, value: Value, env: dict[str, Value]) -> None:
        if node.type in {"identifier", "shorthand_property_identifier_pattern"}:
            env[source(node)] = value
        elif node.type in {"pair_pattern", "assignment_pattern", "object_assignment_pattern"}:
            target = first_field(node, "value", "left")
            if target is not None:
                self.bind_pattern(target, value, env)
        elif node.type in {"object_pattern", "array_pattern", "rest_pattern"}:
            field = Value(external=value.external)
            for child in node.named_children:
                self.bind_pattern(child, field, env)

    def bind_next_handler(self, node: Node, parameters: list[Node], env: dict[str, Value]) -> None:
        if (self.language not in JS_LANGUAGES or self.module_context is None
                or node.type != "function_declaration" or node.parent is None
                or node.parent.type != "export_statement"
                or source(first_field(node, "name")) not in NEXT_HTTP_METHODS):
            return
        path = self.module_context.path_of(node).relative_to(self.module_context.root)
        if path.stem != "route" or not (path.parts[:1] == ("app",) or path.parts[:2] == ("src", "app")):
            return
        if parameters and parameters[0].type == "identifier":
            env[source(parameters[0])] = Value(module="next.request")
        if len(parameters) < 2:
            return
        context = parameters[1]
        if context.type == "identifier":
            env[source(context)] = Value(module="next.context")
        elif context.type == "object_pattern":
            for prop in context.named_children:
                key = first_field(prop, "key") or prop
                if source(key) == "params":
                    self.bind_pattern(prop, Value(external=key), env)

    @staticmethod
    def describe_methods(node: Node, bindings: dict[str, Value]) -> dict[str, Method]:
        is_class = node.type == "class_declaration"
        container = first_field(node, "body") if is_class else node
        methods = {}
        names = set()
        if container is None or any(child.type == "decorator" for child in node.named_children):
            return methods
        for member in container.named_children:
            if member.type == "comment":
                continue
            if (member.type in {"spread_element", "class_static_block"}
                    or any(child.type == "decorator" for child in member.named_children)):
                return {}
            name = first_field(member, "name", "key", "property")
            if name is None:
                continue
            if name.type == "computed_property_name":
                return {}
            label = source(name).strip("'\042")
            if label in names:
                return {}
            names.add(label)
            if member.type != "method_definition":
                continue
            modifiers = {child.type for child in member.children if not child.is_named}
            if modifiers & {"get", "set", "*"} or (is_class and "static" not in modifiers):
                continue
            body = first_field(member, "body")
            params = first_field(member, "parameters")
            if body is None or params is None or body.end_byte - body.start_byte > 12000:
                continue
            parameters = tuple(first_field(param, "pattern", "name") or param
                               for param in params.named_children if param.type != "comment")
            if all(param.type == "identifier" for param in parameters):
                methods[label] = Method(member, body, parameters, bindings)
        return methods

    def follow_method(self, node: Node, env: dict[str, Value]) -> None:
        if (self.module_context is None or self.language not in JS_LANGUAGES
                or len(self.active_methods) >= 4 or self.method_visits >= 64):
            return
        function = first_field(node, "function")
        args = first_field(node, "arguments")
        if function is None or function.type != "member_expression" or args is None or args.type != "arguments":
            return
        owner = first_field(function, "object")
        if owner is None or owner.type != "identifier":
            return
        method = self.value(owner, env).methods.get(source(first_field(function, "property")))
        if method is None or method.declaration in self.active_methods:
            return
        arguments = [item for item in args.named_children if item.type != "comment"]
        if len(arguments) > len(method.parameters) or any(item.type == "spread_element" for item in arguments):
            return
        values = [self.value(item, env) for item in arguments]
        origin = next((value.external for value in values if value.external is not None), None)
        if origin is None:
            origin = next((argument for argument, value in zip(arguments, values)
                           if value.module in {"next.request", "next.context"}), None)
        if origin is None:
            return
        scope = method.bindings.copy()
        scope.update({source(param): values[index] if index < len(values) else Value()
                      for index, param in enumerate(method.parameters)})
        self.module_context.record_method_call(node, method.declaration, origin)
        self.method_visits += 1
        self.active_methods.append(method.declaration)
        start = len(self.candidates)
        try:
            self.visit(method.body, scope)
        finally:
            self.active_methods.pop()
        for candidate in self.candidates[start:]:
            candidate.calls = (node, *candidate.calls)

    def visit(self, node: Node, env: dict[str, Value]) -> None:
        kind = node.type
        if kind in {"import_statement", "import_from_statement"}:
            self.bind_import(node, env)
            return
        if kind == "class_declaration" and self.language in JS_LANGUAGES:
            name = first_field(node, "name")
            if name is not None:
                bindings = env.copy()
                methods = self.describe_methods(node, bindings)
                value = Value(methods=methods)
                env[source(name)] = value
                bindings[source(name)] = value
            for child in node.named_children:
                self.visit(child, env)
            return
        if kind in FUNCTIONS:
            scope = env.copy()
            params = first_field(node, "parameters", "parameter")
            parameters = []
            if params is not None:
                items = params.named_children if params.type in {"parameters", "formal_parameters"} else [params]
                for param in items:
                    if param.type == "comment":
                        continue
                    name = first_field(param, "name", "pattern") or param
                    parameters.append(name)
                    if name.type == "identifier":
                        scope.pop(source(name), None)
                        decorator = first_field(param, "decorator")
                        if re.match(r"^@(?:Query|Param|Body|Headers)\b", source(decorator)):
                            scope[source(name)] = Value(external=name)
                    elif self.language in JS_LANGUAGES:
                        self.bind_pattern(name, Value(), scope)
            self.bind_next_handler(node, parameters, scope)
            body = first_field(node, "body")
            name = first_field(node, "name")
            if name is not None and kind in {"function_definition", "function_declaration"}:
                env.pop(source(name), None)
                helper = self.summarize_declaration(node, env)
                if helper is not None:
                    env[source(name)] = Value(helper=helper)
            if body is not None:
                self.visit(body, scope)
            return
        if kind in ASSIGNMENTS | AUGMENTED_ASSIGNMENTS:
            name = first_field(node, "name", "left")
            value = first_field(node, "value", "right")
            if value is not None:
                self.visit(value, env)
            self.inspect_dom_assignment(node, name, value, env)
            if name is not None and name.type == "identifier":
                updated = self.value(value, env)
                if self.language in JS_LANGUAGES and value is not None and value.type == "object":
                    bindings = env.copy()
                    updated.methods = self.describe_methods(value, bindings)
                    bindings[source(name)] = updated
                if kind in AUGMENTED_ASSIGNMENTS:
                    updated = (self.concat([self.value(name, env), updated], node)
                               if any(child.type == "+=" for child in node.children) else Value())
                env[source(name)] = updated
            elif name is not None and self.language in JS_LANGUAGES and name.type in {"object_pattern", "array_pattern"}:
                self.bind_pattern(name, self.value(value, env), env)
            elif name is not None and name.type in {"member_expression", "attribute", "subscript", "subscript_expression"}:
                self.invalidate_aliases(first_field(name, "object", "value"), env)
            return
        if kind == "if_statement":
            condition = first_field(node, "condition")
            if condition is not None:
                self.visit(condition, env)
            before = env.copy()
            branches = []
            for field_name in ("consequence", "alternative"):
                branch = before.copy()
                child = first_field(node, field_name)
                if child is not None:
                    self.visit(child, branch)
                branches.append(branch)
            env.clear()
            env.update({key: value for key, value in branches[0].items()
                        if branches[1].get(key) == value})
            return
        if kind in CALLS:
            self.inspect_call(node, env)
            self.follow_method(node, env)
        for child in node.named_children:
            self.visit(child, env)
        if kind in CALLS:
            self.invalidate_mutation(node, env)


def analyzer_for(language: str) -> Analyzer:
    if language in {"java", "go"}:
        from .typed_languages import TypedAnalyzer
        return TypedAnalyzer(language)
    if language in {"php", "html", "css"}:
        from .web_languages import MarkupAnalyzer, PHPAnalyzer
        return PHPAnalyzer(language) if language == "php" else MarkupAnalyzer(language)
    return Analyzer(language)
