import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from modelo_seguridad.semma.cli import main
from modelo_seguridad.semma.comparison import compare
from modelo_seguridad.semma.hve import HVEReview, ReviewError, review_batch
from modelo_seguridad.semma.model import load_model
from modelo_seguridad.semma.scanner import scan


DEMO = Path(__file__).resolve().parent / "demostracion"

class SemmaDeliveryTest(unittest.TestCase):
    def test_reserved_project_has_two_languages_and_required_categories(self):
        from modelo_seguridad.semma.catalog import STANDARDS
        root = DEMO / "proyecto-reservado"
        report = scan(root, load_model(), tuple(STANDARDS), root / "unused")
        self.assertEqual(report["resumen"]["microservicios"], 3)
        self.assertTrue({"Python", "JavaScript"} <= set(report["resumen"]["lenguajes_y_formatos"]))
        self.assertEqual(len(report["catalogo"]), 20)
        self.assertTrue(all(item["patrones"] for item in report["catalogo"]))
        self.assertEqual(sum(item["consigna"] for item in report["catalogo"]), 9)
        findings = report["hallazgos"]
        self.assertEqual(len({item["id"] for item in findings}), len(findings))
        self.assertGreaterEqual(len({tag for item in findings for tag in item["owasp_2025"]}), 5)
        self.assertGreaterEqual(len({tag for item in findings for tag in item["owasp_api_2023"]}), 4)
        categorized = [item for item in findings if item["estado"] == "requiere_verificacion"]
        self.assertEqual(len(categorized), 5)
        self.assertTrue(all(item["alcance"] == "consigna" and item["microservicio"] != "raíz"
                            for item in categorized))

    def test_cli_saves_both_formats_and_keeps_existing_reports(self):
        root = DEMO / "proyecto-reservado"
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(main(["scan", str(root), "--output", str(output),
                                       "--comparar-skill", str(DEMO / "revision_hve.json")]), 0)
                self.assertEqual(main(["scan", str(root), "--output", str(output)]), 2)
            data = json.loads((output / "analisis.json").read_text(encoding="utf-8"))
            self.assertIn("inventario", data)
            self.assertEqual(data["comparacion_skill"]["resumen"]["ambos"], 5)
            page = (output / "analisis.html").read_text(encoding="utf-8")
            self.assertIn("Inventario de archivos", page)
            self.assertIn("Señales y variación del puntaje", page)
            self.assertIn('<span class="lab-badge">Consigna</span>', page)
            self.assertIn("Comparación con la skill OWASP", page)

    def test_skill_compares_only_reviewed_web_scope_and_validates_snapshot(self):
        root = DEMO / "proyecto-reservado"
        report = scan(root, load_model(), ("owasp2025", "api2023"), root / "unused")
        example = json.loads((DEMO / "revision_hve.json").read_text(encoding="utf-8"))
        example["archivos_revisados"] = ["documents-api/document-policy.js"]
        first = example["hallazgos"][0]
        example["hallazgos"] = [{**first, "linea": 2}]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "revision.json"
            path.write_text(json.dumps(example), encoding="utf-8")
            result = compare(report, path)
            self.assertEqual(result["resumen"], {"ambos": 0, "solo_modelo": 1, "solo_skill": 1})
            example["huella_analisis"] = "0" * 64
            path.write_text(json.dumps(example), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "huella"):
                compare(report, path)


    def test_hve_uses_live_provider_contract_and_renders_comparison(self):
        root = DEMO / "proyecto-reservado"
        path = "documents-api/document-policy.js"
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            def simulate(executable, prompt, cwd, timeout):
                self.assertIn('"A10:2025"', prompt)
                self.assertIn("requireDocumentOwnerCheck = false", prompt)
                self.assertNotEqual(Path(cwd), root)
                return json.dumps({
                    "archivos_revisados": [path],
                    "hallazgos": [
                        {"archivo": path, "linea": 1, "categoria": "A01:2025",
                         "titulo": "Control de propiedad", "motivo": "Comprobación desactivada",
                         "remediacion": "Exigir autorización por objeto."},
                        {"archivo": path, "linea": 2, "categoria": "A02:2025",
                         "titulo": "Segundo resultado de contrato", "motivo": "Prueba de discrepancia",
                         "remediacion": "Confirmar la configuración efectiva."},
                    ],
                })
            with (patch("modelo_seguridad.semma.hve.copilot_executable", return_value="copilot"),
                  patch("modelo_seguridad.semma.hve.ask_copilot", side_effect=simulate) as run,
                  redirect_stdout(StringIO()), redirect_stderr(StringIO())):
                self.assertEqual(main(["scan", str(root), "--hve", "--output", str(output)]), 0)
                self.assertEqual(main(["scan", str(root), "--hve", "--output", str(output)]), 2)
                self.assertEqual(run.call_count, 1)
            result = json.loads((output / "analisis.json").read_text(encoding="utf-8"))
            self.assertEqual(result["revision_hve"]["estado"], "parcial")
            comparison = result["comparacion_skill"]
            self.assertEqual(comparison["metodo"], "copilot_hve")
            self.assertEqual(comparison["resumen"], {"ambos": 1, "solo_modelo": 0, "solo_skill": 1})
            html = (output / "analisis.html").read_text(encoding="utf-8")
            self.assertIn("Evidencia y remediación de la revisión HVE", html)
            self.assertIn("Comprobación desactivada", html)

    def test_hve_failure_keeps_local_report_without_fabricated_comparison(self):
        root = DEMO / "proyecto-reservado"
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            with (patch("modelo_seguridad.semma.hve.copilot_executable", side_effect=ReviewError("Inicia sesión")),
                  redirect_stdout(StringIO()), redirect_stderr(StringIO())):
                self.assertEqual(main(["scan", str(root), "--hve", "--output", str(output)]), 3)
            result = json.loads((output / "analisis.json").read_text(encoding="utf-8"))
            self.assertTrue(result["hallazgos"])
            self.assertNotIn("comparacion_skill", result)
            self.assertEqual(result["revision_hve"]["estado"], "no_disponible")
            self.assertIn("Revisión no disponible", (output / "analisis.html").read_text(encoding="utf-8"))

    def test_hve_omits_credential_files_and_validates_provider_locations(self):
        collector = HVEReview()
        collector.collect("config/secrets.json", "JSON", '{"value": "sample"}')
        collector.collect("main.py", "Python", 'api_key = "sensitive"\ndebug = False\n')
        self.assertEqual(len(collector.excluded), 1)
        batch = collector.batches[0]
        self.assertEqual(batch[0]["contenido"], "[VALOR RESERVADO]\ndebug = False\n")
        with self.assertRaisesRegex(ReviewError, "fuera del lote"):
            review_batch(json.dumps({
                "archivos_revisados": ["main.py"],
                "hallazgos": [{"archivo": "main.py", "linea": 100, "categoria": "A01:2025"}],
            }), batch)

    def test_v2_polyglot_realistic_microservices_benchmark_high_recall_and_zero_safe_fp(self):
        from modelo_seguridad.semma.catalog import STANDARDS
        root = DEMO / "proyecto-realista-vuln"
        report = scan(root, load_model(), tuple(STANDARDS), root / "unused")
        self.assertTrue(
            {"Python", "TypeScript", "JavaScript", "Java", "Go", "Dockerfile", "YAML"}
            <= set(report["resumen"]["lenguajes_y_formatos"])
        )
        by_file_pat = {(h["archivo"], h["patron"]) for h in report["hallazgos"] if h["estado"] == "requiere_verificacion"}
        expected_pairs = {
            ("docker-compose.yml", "container_privilege"),
            ("auth-service/Dockerfile", "supply_chain"),
            ("auth-service/Dockerfile", "container_privilege"),
            ("auth-service/main.py", "hardcoded_secret"),
            ("auth-service/main.py", "debug"),
            ("auth-service/main.py", "cors_misconfig"),
            ("auth-service/main.py", "weak_crypto"),
            ("auth-service/main.py", "jwt_signature"),
            ("auth-service/main.py", "unsafe_deserialization"),
            ("auth-service/main.py", "audit_logging"),
            ("auth-service/main.py", "error_exposure"),
            ("orders-service/orders.controller.ts", "debug"),
            ("orders-service/orders.controller.ts", "expiration"),
            ("orders-service/orders.controller.ts", "missing_auth"),
            ("orders-service/orders.controller.ts", "ownership"),
            ("orders-service/orders.controller.ts", "rate_limit"),
            ("orders-service/orders.controller.ts", "function_access"),
            ("files-service/routes.js", "tls_peer"),
            ("files-service/routes.js", "sql_binding"),
            ("files-service/routes.js", "path_traversal"),
            ("files-service/routes.js", "command_injection"),
            ("files-service/routes.js", "code_injection"),
            ("files-service/routes.js", "property_access"),
            ("files-service/routes.js", "session_cookie"),
            ("files-service/routes.js", "outbound_destination"),
            ("files-service/routes.js", "fail_open"),
            ("billing-service/BillingController.java", "cors_misconfig"),
            ("billing-service/BillingController.java", "sql_binding"),
            ("billing-service/BillingController.java", "command_injection"),
            ("billing-service/BillingController.java", "unsafe_deserialization"),
            ("billing-service/BillingController.java", "weak_crypto"),
            ("proxy-service/main.go", "tls_peer"),
            ("proxy-service/main.go", "sql_binding"),
            ("proxy-service/main.go", "command_injection"),
            ("proxy-service/main.go", "outbound_destination"),
        }
        self.assertEqual(by_file_pat, expected_pairs)
        # Ensure ZERO findings on hardened orders-service Dockerfile and safe controls
        self.assertFalse(any(h["archivo"] == "orders-service/Dockerfile" for h in report["hallazgos"]))
        self.assertFalse(any(h["archivo"] == "orders-service/orders.controller.ts" and h["linea"] in {5, 15, 52, 58}
                             for h in report["hallazgos"]))

    def test_known_provider_secrets_detected_without_committing_literals(self):
        from modelo_seguridad.semma.model import predict
        model = load_model()
        samples = [
            'aws_key = "' + "AK" + "IA0100EXAMPLEKEY0100" + '"',
            'const stripeKey = "' + "sk_" + "live_" + "orders9482aBcDeFgH0100" + '";',
            'github_token = "' + "gh" + "p_" + "orders1234567890AbCdEfGhIjKl0100" + '"',
            'const key = "' + "-----BEGIN " + "RSA PRIVATE KEY-----\\nMIIEpAIBAAKCAQEA0100" + '";',
            'const provider = "' + "sk_" + "live_" + "99887766554433221100aabb" + '";',
        ]
        for snippet in samples:
            preds = predict(model, snippet, include_pending=True, kind="line", language="Python")
            labels = [label for label, _, categorized, _ in preds if categorized]
            self.assertIn("hardcoded_secret", labels, f"No detectó secreto conocido en: {snippet}")


if __name__ == "__main__":
    unittest.main()
