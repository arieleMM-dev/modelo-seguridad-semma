import json
import tempfile
import unittest
from xml.etree import ElementTree
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from modelo_seguridad.analysis import Analyzer, analyzer_for
from modelo_seguridad.cli import main, scan
from modelo_seguridad.model import Model


class SemmaDeliveryTest(unittest.TestCase):
    def test_reserved_project_has_two_languages_and_required_categories(self):
        from modelo_seguridad.semma.catalog import STANDARDS
        from modelo_seguridad.semma.model import load_model
        from modelo_seguridad.semma.scanner import scan as scan_semma
        root = Path(__file__).resolve().parent / "demostracion" / "proyecto-reservado"
        report = scan_semma(root, load_model(), tuple(STANDARDS), root / "unused")
        self.assertEqual(report["resumen"]["microservicios"], 3)
        self.assertTrue({"Python", "JavaScript"} <= set(report["resumen"]["lenguajes_y_formatos"]))
        self.assertEqual(len(report["catalogo"]), 20)
        self.assertTrue(any(item["estado"] == "no_evaluada" for item in report["catalogo"]))
        findings = report["hallazgos"]
        self.assertEqual(len({item["id"] for item in findings}), len(findings))
        self.assertGreaterEqual(len({tag for item in findings for tag in item["owasp_2025"]}), 5)
        self.assertGreaterEqual(len({tag for item in findings for tag in item["owasp_api_2023"]}), 4)
        self.assertTrue(all(item["estado"] == "requiere_verificacion" and item["microservicio"] != "raíz"
                            for item in findings))

    def test_cli_saves_both_formats_and_keeps_existing_reports(self):
        root = Path(__file__).resolve().parent / "demostracion" / "proyecto-reservado"
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(main(["scan", str(root), "--output", str(output)]), 0)
                self.assertEqual(main(["scan", str(root), "--output", str(output)]), 2)
            data = json.loads((output / "analisis.json").read_text(encoding="utf-8"))
            self.assertIn("inventario", data)
            page = (output / "analisis.html").read_text(encoding="utf-8")
            self.assertIn("Inventario de archivos", page)
            self.assertIn("Señales y variación del puntaje", page)


class ReportTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name) / "proyecto"
        self.root.mkdir()
        self.output = Path(directory.name) / "reportes"

    def analyze(self, *args):
        stdout, stderr = StringIO(), StringIO()
        with (patch("modelo_seguridad.reports.report_directory", return_value=self.output),
              redirect_stdout(stdout), redirect_stderr(stderr)):
            code = main(["analizar", str(self.root), *args])
        return code, stdout.getvalue(), stderr.getvalue()

    def test_saves_detailed_markdown_and_announces_its_path(self):
        (self.root / "ruta.py").write_text(
            "from consulta import build\n"
            "db.execute(build(request.args['name']))\n",
            encoding="utf-8",
        )
        (self.root / "consulta.py").write_text(
            "def build(value):\n"
            "    return f'SELECT id FROM rooms WHERE name = {value}'\n",
            encoding="utf-8",
        )
        code, stdout, stderr = self.analyze()
        self.assertEqual((code, stderr), (0, ""))
        path, = self.output.glob("reporte-proyecto-*.md")
        self.assertIn(str(path), stdout)
        report = path.read_text(encoding="utf-8")
        chart = path.with_suffix(".svg")
        self.assertIn(f"./{chart.name}", report)
        self.assertEqual(ElementTree.parse(chart).getroot().tag, "{http://www.w3.org/2000/svg}svg")
        for detail in ("CWE-89 · Hallazgo potencial", "consulta.py:2:", "ruta.py:2:",
                       "{value}", "Corrección sugerida", "Flujo identificado",
                       "Inyección SQL", "Por qué tiene este estado", "Aporte al puntaje",
                       "Tokens", "Señales que influyen en el puntaje", "Cobertura del análisis"):
            self.assertIn(detail, report)
        self.assertEqual(self.analyze()[0], 0)
        self.assertEqual(len(list(self.output.glob("*.md"))), 2)

    def test_saves_complete_json_without_overwrite_and_keeps_stdout_parseable(self):
        (self.root / "app.py").write_text("print('listo')\n", encoding="utf-8")
        code, stdout, stderr = self.analyze("--json")
        self.assertEqual((code, stderr), (0, ""))
        expected = json.loads(stdout)
        self.assertFalse(self.output.exists())

        code, stdout, stderr = self.analyze("--json", "--guardar", "resultado.json")
        self.assertEqual(code, 0)
        path = self.output / "resultado.json"
        self.assertIn(str(path), stderr)
        self.assertEqual(json.loads(stdout), expected)
        self.assertEqual(json.loads(path.read_text(encoding="utf-8")), expected)
        original = path.read_bytes()
        code, _, stderr = self.analyze("--guardar", path.name)
        self.assertEqual(code, 2)
        self.assertIn("El reporte ya existe", stderr)
        self.assertEqual(path.read_bytes(), original)

    def test_reports_zero_coverage(self):
        code, _, _ = self.analyze()
        self.assertEqual(code, 2)
        path, = self.output.glob("*.md")
        self.assertIn("No se analizó ningún archivo", path.read_text(encoding="utf-8"))

    def test_html_contains_safe_highlighting_charts_and_per_file_coverage(self):
        (self.root / "consulta.py").write_text(
            "name = request.args['name']\n"
            "db.execute(f'SELECT {name} AS ítem, \"<sample>&\"')\n",
            encoding="utf-8",
        )
        (self.root / "tabla.sql").write_text("CREATE TABLE rooms (id INTEGER);", encoding="utf-8")
        (self.root / "error.ts").write_text("function broken(:\n", encoding="utf-8")
        (self.root / "limpio.py").write_text("print('listo')\n", encoding="utf-8")
        (self.root / ".local").write_text("PRIVATE_MARKER", encoding="utf-8")
        code, stdout, stderr = self.analyze("--guardar", "informe.html")
        self.assertEqual((code, stderr), (0, ""))
        path = self.output / "informe.html"
        self.assertIn(str(path), stdout)
        page = path.read_text(encoding="utf-8")
        for marker in ("<mark>{name}</mark>", "&lt;sample&gt;&amp;", "Puntaje de la sentencia",
                       "Aporte de las señales", "Cobertura por archivo y control", "tabla.sql",
                       "Extensión sin soporte", "Omitido por error", "Excluido del recorrido",
                       "Inyección SQL · Sin avisos", 'id="file-search"'):
            self.assertIn(marker, page)
        self.assertNotIn("<sample>", page)
        self.assertNotIn("PRIVATE_MARKER", page)

    def test_comparison_distinguishes_shifted_fixed_omitted_and_new_code(self):
        dynamic = "name = request.args['name']\ndb.execute(f'SELECT id FROM rooms WHERE name = {name}')\n"
        for name in ("persiste.py", "revisado.py", "omitido.py"):
            (self.root / name).write_text(dynamic, encoding="utf-8")
        code, _, _ = self.analyze("--guardar", "base.json")
        self.assertEqual(code, 0)
        (self.root / "persiste.py").write_text("\n" + dynamic, encoding="utf-8")
        (self.root / "revisado.py").write_text(
            "name = request.args['name']\n"
            "db.execute('SELECT id FROM rooms WHERE name = ?', (name,))\n", encoding="utf-8",
        )
        (self.root / "omitido.py").write_text("def broken(:\n", encoding="utf-8")
        (self.root / "nuevo.py").write_text(dynamic, encoding="utf-8")
        base = str(self.output / "base.json")
        code, stdout, stderr = self.analyze("--comparar", base, "--guardar", "diff.html", "--json")
        self.assertEqual(code, 0, stderr)
        report = json.loads(stdout)
        self.assertEqual(report["comparacion"]["conteos"], {
            "persiste": 1, "nuevo": 1, "sin_evidencia": 1, "no_verificable": 1,
        })
        prior = next(item for item in report["comparacion"]["casos"] if item["resultado"] == "persiste")
        self.assertEqual((prior["anterior"]["ubicacion"]["linea"], prior["actual"]["ubicacion"]["linea"]), (2, 3))
        control, = report["controles_observados"]
        self.assertEqual(control["ubicacion"]["archivo"], "revisado.py")
        self.assertEqual(report["cobertura"]["archivos"]["omitido.py"]["controles"], [])
        page = (self.output / "diff.html").read_text(encoding="utf-8")
        for marker in ("Comparación con la ejecución anterior", "Sin la evidencia anterior",
                       "Reevaluación incompleta", "Inyección SQL · Protección observada"):
            self.assertIn(marker, page)

    def test_rejects_comparison_without_per_file_coverage(self):
        old = self.root.parent / "anterior.json"
        old.write_text('{"version_modelo":"0.8.0"}', encoding="utf-8")
        code, _, stderr = self.analyze("--comparar", str(old), "--guardar", "diff.html")
        self.assertEqual(code, 2)
        self.assertIn("cobertura por archivo", stderr)
        self.assertFalse(self.output.exists())

    def test_counts_scopes_and_distinguishes_shared_evidence_from_operations(self):
        sources = {
            "app/route.ts": "pool.query(`SELECT id FROM rooms WHERE name = ${req.query.name}`);\n",
            "app/route.test.cjs": "db.execute(`SELECT id FROM rooms WHERE name = ${name}`);\n",
            "app/invalid.ts": "function broken(:\n",
            "prisma/migrations/001/migration.sql": "CREATE TABLE rooms (id INTEGER);\n",
            "scripts/check.cjs": (
                "const query = `SELECT id FROM rooms WHERE name = ${name}`;\n"
                "before.execute(query);\n"
                "after.execute(query);\n"
            ),
        }
        for name, content in sources.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")

        code, stdout, _ = self.analyze("--json")
        self.assertEqual(code, 0)
        report = json.loads(stdout)
        coverage = report["cobertura"]["por_contexto"]
        self.assertEqual(coverage["fuente"], {"analizados": 1, "error_analisis": 1})
        self.assertEqual(coverage["migracion"], {"codigo_sin_soporte": 1})
        stats = report["estadisticas"]
        self.assertEqual(stats["por_contexto"]["fuente"]["hallazgo_potencial"], 1)
        self.assertEqual(stats["por_contexto"]["prueba"]["requiere_revision"], 1)
        self.assertEqual(stats["por_contexto"]["script"], {"requiere_revision": 2, "evidencias_distintas": 1})
        self.assertEqual(stats["por_cwe"], {"CWE-89": 4})
        self.assertEqual(stats["evidencias_distintas"], 3)


class CrossModuleTest(unittest.TestCase):
    def scan_sources(self, sources):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, code in sources.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(code, encoding="utf-8")
            return scan(root, Model.load())

    def test_python_traces_input_through_two_imported_helpers(self):
        report = self.scan_sources({
            "web.py": (
                "from pkg.queries import build as query\n"
                "name = request.args['name']\n"
                "db.execute(query(name))\n"
            ),
            "pkg/queries.py": (
                "from .parts import statement\n"
                "def build(value: str):\n"
                "    query = statement(value)\n"
                "    return query\n"
            ),
            "pkg/parts.py": (
                "def statement(value):\n"
                "    return f'SELECT id FROM rooms WHERE name = {value}'\n"
            ),
        })
        finding, = report["hallazgos"]
        self.assertEqual(finding["estado"], "hallazgo_potencial")
        self.assertEqual(finding["evidencia"]["fragmento"], "{value}")
        self.assertEqual([(step["etapa"], step["archivo"], step["linea"])
                          for step in finding["flujo"]], [
            ("entrada", "web.py", 2),
            ("evidencia", "pkg/parts.py", 2),
            ("operacion", "web.py", 3),
        ])
        self.assertEqual(report["cobertura"]["modulos_locales_leidos"], 2)

    def test_typescript_uses_named_import_and_parameterized_variant(self):
        controller = (
            "import { namedQuery as build } from './queries.js';\n"
            "const input = req.query.name;\n"
        )
        report = self.scan_sources({
            "controller.ts": controller + "pool.query(build(input));\n",
            "safe.ts": (
                "import { boundQuery } from './queries.js';\n"
                "pool.query(boundQuery(), [req.query.name]);\n"
            ),
            "queries.ts": (
                "export const namedQuery = (term: string) => "
                "`SELECT id FROM rooms WHERE name = ${term}`;\n"
                "export const boundQuery = () => 'SELECT id FROM rooms WHERE name = $1';\n"
            ),
        })
        finding, = report["hallazgos"]
        self.assertEqual(finding["archivo"], "controller.ts")
        self.assertEqual(finding["evidencia"]["archivo"], "queries.ts")
        self.assertEqual(finding["estado"], "hallazgo_potencial")

    def test_javascript_resolves_relative_named_function(self):
        report = self.scan_sources({
            "controller.js": (
                "import { build } from './lib/query.mjs';\n"
                "pool.query(build(req.query.name));\n"
            ),
            "lib/query.mjs": (
                "export function build(term) { "
                "return `SELECT id FROM rooms WHERE name = ${term}`; }\n"
            ),
        })
        finding, = report["hallazgos"]
        self.assertEqual(finding["estado"], "hallazgo_potencial")
        self.assertEqual(finding["evidencia"]["archivo"], "lib/query.mjs")

    def test_next_url_through_tsconfig_alias_into_prisma(self):
        mappings = (
            '{ /* directorio de módulos */ "compilerOptions": {'
            '"baseUrl": "./src", "paths": {"@/*": ["./*"],},},'
            '"note": "https://example.invalid/settings"}'
        )
        imports = "import { db } from '@/db';\nimport { build } from '@/query';\n"
        request = (
            "export async function GET(incoming: Request) {\n"
            "  const { searchParams } = new URL(incoming.url);\n"
            "  const term = searchParams.get('term');\n"
        )
        report = self.scan_sources({
            "tsconfig.json": mappings,
            "src/app/rooms/route.ts": imports + request
            + "  return db.$queryRawUnsafe(build(term));\n}\n",
            "src/app/safe/route.ts": imports + request
            + "  return db.$queryRawUnsafe('SELECT id FROM rooms WHERE name = $1', term);\n}\n",
            "src/app/tagged/route.ts": imports + request
            + "  return db.$queryRaw`SELECT id FROM rooms WHERE name = ${term}`;\n}\n",
            "src/query.ts": (
                "export const build = (term: string | null) => "
                "`SELECT id FROM rooms WHERE name = '${term}'`;"
            ),
            "src/db.ts": (
                "import { PrismaClient as DbClient } from '@prisma/client';"
                "export const db = new DbClient();"
            ),
        })
        finding, = report["hallazgos"]
        self.assertEqual(finding["archivo"], "src/app/rooms/route.ts")
        self.assertEqual(finding["estado"], "hallazgo_potencial")
        self.assertEqual(finding["evidencia"]["archivo"], "src/query.ts")
        self.assertEqual(finding["origen_externo"]["archivo"], finding["archivo"])
        self.assertEqual(finding["origen_externo"]["linea"], 4)
        self.assertEqual(report["cobertura"]["modulos_locales_leidos"], 2)

    def test_next_route_params_and_json_payload(self):
        common = (
            "import { PrismaClient } from '@prisma/client';\n"
            "const db = new PrismaClient();\n"
        )
        query = (
            "return db.$executeRawUnsafe(`UPDATE rooms SET active = true WHERE id = '${id}'`);"
        )
        report = self.scan_sources({
            "app/a/route.ts": common
            + "export async function PATCH(incoming: Request) {\n"
            + "const { room: id } = await incoming.json();\n"
            + query + "\n}",
            "app/b/[id]/route.ts": common
            + "export async function PATCH(incoming: Request, ctx: { params: Promise<{id: string}> }) {\n"
            + "const { id } = await ctx.params;\n"
            + query + "\n}",
            "app/c/[id]/route.ts": common
            + "export async function PATCH(incoming: Request, { params }: { params: Promise<{id: string}> }) {\n"
            + "const { id } = await params;\n"
            + query + "\n}",
            "app/internal/util.ts": common
            + "export async function PATCH(incoming: Request) {\n"
            + "const { room: id } = await incoming.json();\n"
            + query + "\n}",
        })
        results = {item["archivo"]: item["estado"] for item in report["hallazgos"]}
        self.assertEqual(results, {
            "app/a/route.ts": "hallazgo_potencial",
            "app/b/[id]/route.ts": "hallazgo_potencial",
            "app/c/[id]/route.ts": "hallazgo_potencial",
            "app/internal/util.ts": "requiere_revision",
        })

    def test_typescript_alias_rejects_escaping_and_ambiguous_targets(self):
        report = self.scan_sources({
            "tsconfig.json": (
                '{"compilerOptions": {"paths": {'
                '"@outside": ["../outside"], "@conflict": ["./a", "./b"]'
                '}}}'
            ),
            "index.ts": (
                "import { build } from '@outside';\n"
                "import { build as other } from '@conflict';\n"
                "pool.query(build(req.query.term));\n"
                "pool.query(other(req.query.term));"
            ),
            "a.ts": "export const build = (x: string) => `SELECT id FROM rooms WHERE name = ${x}`;",
            "b.ts": "export const build = (x: string) => x;",
        })
        self.assertEqual(report["hallazgos"], [])
        self.assertEqual(report["cobertura"]["modulos_locales_leidos"], 0)
        self.assertEqual(report["cobertura"]["importaciones_locales_no_resueltas"], 2)

    def test_next_traces_exported_object_and_static_methods_to_repository(self):
        route = (
            "import { Controller } from '@/lib/controller';\n"
            "export async function GET(incoming: Request, context: { params: Promise<{id: string}> }) {\n"
            "  const { id } = await context.params;\n"
        )
        report = self.scan_sources({
            "tsconfig.json": '{"compilerOptions":{"paths":{"@/*":["./*"]}}}',
            "app/rooms/[id]/route.ts": route + "  return Controller.get(id);\n}\n",
            "app/safe/[id]/route.ts": route + "  return Controller.getSafe(id);\n}\n",
            "lib/controller.ts": (
                "import { Repository } from './rooms.repository';\n"
                "export const Controller = {\n"
                "  async get(id: string) { return Repository.get(id); },\n"
                "  async getSafe(id: string) { return Repository.getSafe(id); },\n"
                "};\n"
            ),
            "lib/rooms.repository.ts": (
                "import { PrismaClient } from '@prisma/client';\n"
                "const db = new PrismaClient();\n"
                "export class Repository {\n"
                "  static get(id: string) {\n"
                "    return db.$queryRawUnsafe(`SELECT id FROM rooms WHERE id = '${id}'`);\n"
                "  }\n"
                "  static getSafe(id: string) {\n"
                "    return db.$queryRawUnsafe('SELECT id FROM rooms WHERE id = $1', id);\n"
                "  }\n"
                "}\n"
            ),
        })
        finding, = report["hallazgos"]
        self.assertEqual(finding["archivo"], "lib/rooms.repository.ts")
        self.assertEqual(finding["estado"], "hallazgo_potencial")
        self.assertEqual(finding["nombre_debilidad"], "Inyección SQL")
        self.assertEqual([(step["etapa"], step["archivo"]) for step in finding["flujo"]], [
            ("entrada", "app/rooms/[id]/route.ts"),
            ("llamada", "app/rooms/[id]/route.ts"),
            ("llamada", "lib/controller.ts"),
            ("evidencia", "lib/rooms.repository.ts"),
            ("operacion", "lib/rooms.repository.ts"),
        ])
        dynamic = next(signal for signal in finding["senales_modelo"] if signal["nombre"] == "sql_dinamico")
        self.assertIn("id", {token["texto"] for token in dynamic["tokens_asociados"]})
        self.assertEqual(len(report["llamadas_rastreadas"]), 4)
        fix, = report["controles_observados"]
        self.assertEqual(fix["ubicacion"]["archivo"], "lib/rooms.repository.ts")
        self.assertEqual(fix["origen"]["archivo"], "app/safe/[id]/route.ts")

    def test_imported_jwt_policy_uses_actual_call_argument(self):
        report = self.scan_sources({
            "auth.py": (
                "import jwt\n"
                "from policy import checks\n"
                "jwt.decode(token, options=checks(False))\n"
                "jwt.decode(token, key=key, algorithms=['HS256'], options=checks(True))\n"
            ),
            "policy.py": (
                "def checks(verify: bool):\n"
                "    return {'verify_signature': verify, 'verify_exp': True}\n"
            ),
        })
        finding, = report["hallazgos"]
        self.assertEqual(finding["cwe"], "CWE-347")
        self.assertEqual(finding["estado"], "hallazgo_potencial")
        self.assertEqual(finding["ubicacion"]["linea"], 3)
        self.assertEqual(finding["evidencia"]["archivo"], "policy.py")

    def test_limits_cycles_and_ambiguous_or_excluded_modules(self):
        report = self.scan_sources({
            "controller.js": (
                "import { build } from './ambiguous';\n"
                "import { build as other } from './node_modules/excluded.js';\n"
                "import { build as missing } from '../outside.js';\n"
                "import { first } from './first.js';\n"
                "pool.query(build(req.query.name));\n"
                "pool.query(other(req.query.name));\n"
                "pool.query(missing(req.query.name));\n"
                "pool.query(first(req.query.name));\n"
            ),
            "ambiguous.js": "export const build = (x) => `SELECT id FROM rooms WHERE name = ${x}`;\n",
            "ambiguous.ts": "export const build = (x: string) => x;\n",
            "node_modules/excluded.js": "export const build = (x) => x;\n",
            "first.js": (
                "import { second } from './second.js';\n"
                "export const first = (x) => second(x);\n"
            ),
            "second.js": (
                "import { first } from './first.js';\n"
                "export const second = (x) => first(x);\n"
            ),
        })
        self.assertFalse(report["hallazgos"])
        self.assertEqual(report["cobertura"]["modulos_locales_leidos"], 2)
        self.assertGreaterEqual(report["cobertura"]["importaciones_locales_no_resueltas"], 3)


class LocalRepositoryTest(unittest.TestCase):
    def test_expansion_profiles_and_safe_controls(self):
        model = Model.load()
        path = Path(__file__).resolve().parent / "data" / "ampliacion.json"
        for row in json.loads(path.read_text(encoding="utf-8")):
            if row["particion"] != "expansion":
                continue
            with self.subTest(id=row["id"], language=row["lenguaje"]):
                candidates = analyzer_for(row["lenguaje"]).analyze(row["codigo"].encode())
                findings = {candidate.rule for candidate in candidates
                            if candidate.status(model.score(candidate.features), model.threshold)
                            == "hallazgo_potencial"}
                expected = {row["control"]} if row["vulnerable"] else set()
                self.assertEqual(findings, expected)

    def test_local_helpers_and_explicit_overrides(self):
        analyzer = Analyzer("python")
        model = Model.load()
        code = (
            "import jwt\n"
            "def policy(disabled):\n"
            "    original = {'verify_signature': disabled}\n"
            "    options = {**original, 'verify_exp': True}\n"
            "    return options\n"
            "jwt.decode(token, options=policy(False))\n"
            "jwt.decode(token, options=policy(True))\n"
            "jwt.decode(token, options={'verify_signature': False, **external})\n"
        )
        candidates = analyzer.analyze(code.encode())
        results = {
            (candidate.operation.start_point.row + 1, candidate.status(
                model.score(candidate.features), model.threshold
            ))
            for candidate in candidates
            if candidate.status(model.score(candidate.features), model.threshold)
        }
        self.assertEqual(results, {(6, "hallazgo_potencial"), (8, "requiere_revision")})

    def test_known_mutation_invalidates_alias(self):
        code = (
            "import jwt from 'jsonwebtoken';\n"
            "const options = {ignoreExpiration: true};\n"
            "const alias = options;\n"
            "Object.assign(options, runtimePolicy);\n"
            "jwt.verify(token, key, alias);\n"
        )
        candidates = Analyzer("javascript").analyze(code.encode())
        self.assertTrue(any(candidate.review for candidate in candidates))
        self.assertFalse(any(candidate.strong_evidence for candidate in candidates))

    def test_sql_augmented_assignment_tracks_origin(self):
        code = (
            "let sql = 'SELECT id FROM profiles WHERE owner = ';\n"
            "sql += req.query.owner;\n"
            "pool.query(sql);\n"
        )
        candidate, = Analyzer("javascript").analyze(code.encode())
        self.assertTrue(candidate.strong_evidence)
        self.assertEqual(candidate.evidence.start_point.row + 1, 2)
        self.assertEqual(candidate.external.start_point.row + 1, 2)

    def test_findings_and_coverage(self):
        cases = {
            "consulta.ts": (
                "const name = req.query.name;\n"
                "const statement = `SELECT name FROM rooms WHERE name = ${name}`;\n"
                "pool.query(statement);\n"
            ),
            "parametrizada.js": (
                "const name = req.query.name;\n"
                "pool.query('SELECT name FROM rooms WHERE name = $1', [name]);\n"
            ),
            "politica.py": (
                "from jwt import decode as jwt_decode\n"
                "checks = {'verify_signature': False}\n"
                "claims = jwt_decode(token, options=checks)\n"
            ),
            "externa.py": "import jwt\nclaims = jwt.decode(token, options=get_options())\n",
            "local.js": (
                "const local = {verify(value) { return value; }};\n"
                "local.verify(token, key, {ignoreExpiration: true});\n"
            ),
            "sintaxis.py": "def invalid(:\n",
            "pendiente.rb": "puts 'archivo fuera de cobertura'\n",
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, code in cases.items():
                (root / name).write_text(code, encoding="utf-8")
            dependencies = root / "node_modules"
            dependencies.mkdir()
            (dependencies / "ignored.ts").write_text(cases["consulta.ts"], encoding="utf-8")
            report = scan(root, Model.load())

        findings = {item["archivo"]: item for item in report["hallazgos"]}
        self.assertEqual(set(findings), {"consulta.ts", "politica.py", "externa.py"})
        self.assertEqual(findings["consulta.ts"]["ubicacion"]["linea"], 3)
        self.assertEqual(findings["consulta.ts"]["evidencia"]["fragmento"], "${name}")
        self.assertEqual(findings["consulta.ts"]["origen_externo"]["linea"], 1)
        token_texts = {token["texto"] for token in findings["consulta.ts"]["evidencia"]["tokens"]}
        self.assertIn("name", token_texts)
        source_signal = next(signal for signal in findings["consulta.ts"]["senales_modelo"]
                             if signal["nombre"] == "dato_externo")
        self.assertEqual(source_signal["ubicacion"]["linea"], 1)
        self.assertGreater(source_signal["aporte_puntos"], 0)
        self.assertEqual(findings["politica.py"]["cwe"], "CWE-347")
        self.assertEqual(findings["politica.py"]["evidencia"]["linea"], 2)
        self.assertEqual(findings["externa.py"]["estado"], "requiere_revision")
        self.assertIsNone(findings["externa.py"]["puntaje_modelo"])
        self.assertEqual(report["cobertura"]["fuera_de_cobertura_por_extension"], {".rb": 1})
        self.assertEqual(report["cobertura"]["archivos_no_analizados"][0]["archivo"], "sintaxis.py")
        self.assertEqual(json.loads(json.dumps(report)), report)


if __name__ == "__main__":
    unittest.main()
