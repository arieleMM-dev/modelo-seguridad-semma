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
                # proyecto-reservado contiene vulnerabilidades bloqueantes -> código de salida 1 (Tabla 1)
                self.assertEqual(main(["scan", str(root), "--output", str(output),
                                       "--comparar-skill", str(DEMO / "revision_hve.json")]), 1)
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
                self.assertEqual(main(["scan", str(root), "--hve", "--fail-on", "ninguna", "--output", str(output)]), 0)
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
                self.assertEqual(main(["scan", str(root), "--hve", "--fail-on", "ninguna", "--output", str(output)]), 3)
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

    def test_devsecops_exit_codes_and_json_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            clean_repo = base / "clean-repo"
            (clean_repo / "ms-catalog").mkdir(parents=True)
            (clean_repo / "ms-catalog" / "package.json").write_text(
                '{"name": "ms-catalog", "dependencies": {"express": "4.19.2"}}\n', encoding="utf-8"
            )
            (clean_repo / "ms-catalog" / "app.js").write_text(
                "const debug = false;\nexport const port = Number(process.env.PORT || 3000);\n",
                encoding="utf-8",
            )
            out_clean = base / "out-clean"
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                code_clean = main(["scan", str(clean_repo), "--commit", "abc1234567", "--output", str(out_clean)])
            self.assertEqual(code_clean, 0)
            clean_report = json.loads((out_clean / "analisis.json").read_text(encoding="utf-8"))
            self.assertEqual(clean_report["commit"], "abc1234567")
            self.assertEqual(clean_report["resultado_general"], "aprobado")
            self.assertEqual(clean_report["politica_bloqueo"]["codigo_salida"], 0)
            self.assertFalse(clean_report["politica_bloqueo"]["bloquear_merge"])

            # Error de ejecución (Escenario E08): modelo corrupto -> código de salida 2
            bad_model = base / "corrupto.json"
            bad_model.write_text("{corrupto", encoding="utf-8")
            out_err = base / "out-err"
            err_buf = StringIO()
            with redirect_stdout(StringIO()), redirect_stderr(err_buf):
                code_err = main(["scan", str(clean_repo), "--model-path", str(bad_model), "--output", str(out_err)])
            self.assertEqual(code_err, 2)
            self.assertIn("código 2", err_buf.getvalue())

    def test_git_diff_mode_preserves_microservice_context_and_remediation_cycle(self):
        import subprocess
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            repo = base / "ms-repo"
            (repo / "ms-auth" / "src").mkdir(parents=True)
            (repo / "ms-auth" / "package.json").write_text(
                '{"name": "ms-auth", "dependencies": {"@nestjs/core": "10.3.0"}}\n', encoding="utf-8"
            )
            (repo / "ms-auth" / "src" / "app.ts").write_text(
                "export const health = () => ({ ok: true });\n", encoding="utf-8"
            )
            def git(*args):
                subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)
            git("init")
            git("config", "user.email", "dev@example.com")
            git("config", "user.name", "Dev Test")
            git("add", ".")
            git("commit", "-m", "base limpio")
            base_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

            # 1) Cambio solo de documentación en diff -> código 0 (aprobado)
            (repo / "README.md").write_text("# Docs\n", encoding="utf-8")
            git("add", "README.md")
            git("commit", "-m", "docs")
            out_docs = base / "out-docs"
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(main(["scan", str(repo), "--base", base_sha, "--output", str(out_docs)]), 0)
            docs_report = json.loads((out_docs / "analisis.json").read_text(encoding="utf-8"))
            self.assertEqual(docs_report["alcance_analisis"]["modo"], "diff")
            self.assertEqual(docs_report["resultado_general"], "aprobado")

            # 2) Commit vulnerable en ms-auth -> código 1, preserva contexto de microservicio ms-auth y en_diff=True
            (repo / "ms-auth" / "src" / "query.ts").write_text(
                'export function findUser(db, id) {\n  return db.query("SELECT * FROM users WHERE id = " + id);\n}\n',
                encoding="utf-8",
            )
            git("add", "ms-auth/src/query.ts")
            git("commit", "-m", "vuln sql")
            vuln_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
            out_vuln = base / "out-vuln"
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(main(["scan", str(repo), "--base", base_sha, "--output", str(out_vuln)]), 1)
            vuln_report = json.loads((out_vuln / "analisis.json").read_text(encoding="utf-8"))
            self.assertEqual(vuln_report["commit"], vuln_sha)
            self.assertEqual(vuln_report["resultado_general"], "rechazado")
            self.assertTrue(vuln_report["politica_bloqueo"]["bloquear_merge"])
            self.assertTrue(any(
                h["microservicio"] == "ms-auth" and h["patron"] == "sql_binding" and h.get("en_diff")
                for h in vuln_report["hallazgos"]
            ))

            # 3) Corrección en nuevo commit (Escenario E10) -> código 0
            (repo / "ms-auth" / "src" / "query.ts").write_text(
                'export function findUser(db, id) {\n  return db.query("SELECT * FROM users WHERE id = $1", [id]);\n}\n',
                encoding="utf-8",
            )
            git("add", "ms-auth/src/query.ts")
            git("commit", "-m", "fix sql")
            out_fix = base / "out-fix"
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(main(["scan", str(repo), "--base", base_sha, "--output", str(out_fix)]), 0)

            # 4) Referencia git inválida -> código 2 (bloqueo preventivo)
            out_badref = base / "out-badref"
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(main(["scan", str(repo), "--base", "ref_inexistente_xyz", "--output", str(out_badref)]), 2)

    def test_telegram_alert_format_security_and_failure_resilience(self):
        import os
        import urllib.error
        from modelo_seguridad.semma.telegram import format_alert, send_telegram_message

        root = DEMO / "proyecto-reservado"
        report = scan(root, load_model(), ("owasp2025", "api2023"), root / "unused", commit_sha="a8c42f199900")
        msg = format_alert(
            report,
            repo="equipo/proyecto-microservicios",
            actor="developer01",
            pr_number="25",
            source_branch="feature/login",
            target_branch="dev",
            run_url="https://github.com/equipo/proyecto-microservicios/actions/runs/999",
        )
        for expected in (
            "equipo/proyecto-microservicios",
            "developer01",
            "#25",
            "a8c42f1999",
            "feature/login",
            "dev",
            "Total de vulnerabilidades detectadas",
            "Integración rechazada",
            "https://github.com/equipo/proyecto-microservicios/actions/runs/999",
        ):
            self.assertIn(expected, msg)
        # Verificar que NO filtra fragmentos de código fuente en el mensaje de Telegram
        self.assertNotIn("requireDocumentOwnerCheck = false", msg)

        # Rechazar protocolo inseguro (HTTP sin TLS)
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            send_telegram_message(msg, token="123:secret", chat_id="-1001", api_base="http://api.telegram.org")

        # Escenario E12: fallo de red en Telegram -> error sanitizado sin token y --soft-fail mantiene ejecución controlada
        with tempfile.TemporaryDirectory() as directory:
            rep_path = Path(directory) / "analisis.json"
            rep_path.write_text(json.dumps(report), encoding="utf-8")
            fake_token = "999999:SUPER_SECRET_BOT_TOKEN_XYZ"
            err_buf = StringIO()
            with (
                patch.dict(os.environ, {"TELEGRAM_BOT_TOKEN": fake_token, "TELEGRAM_CHAT_ID": "-100123"}),
                patch("urllib.request.urlopen", side_effect=urllib.error.URLError(f"boom {fake_token}")),
                redirect_stdout(StringIO()),
                redirect_stderr(err_buf),
            ):
                rc_hard = main(["notify-telegram", "--report", str(rep_path), "--repo", "org/repo", "--pr", "10"])
                rc_soft = main(["notify-telegram", "--report", str(rep_path), "--repo", "org/repo", "--pr", "10", "--soft-fail"])
            self.assertEqual(rc_hard, 1)
            self.assertEqual(rc_soft, 0)
            self.assertNotIn(fake_token, err_buf.getvalue())
            self.assertIn("TOKEN_REDACTADO", err_buf.getvalue())

            # Lectura desde --meta JSON en modo --dry-run
            meta_path = Path(directory) / "meta.json"
            meta_path.write_text(json.dumps({
                "repository": "equipo/app-ms",
                "actor": "dev_meta",
                "pr_number": "42",
                "commit": "deadbeef1234",
                "source_branch": "feature/pagos",
                "target_branch": "dev",
                "run_url": "https://github.com/equipo/app-ms/actions/runs/777",
            }), encoding="utf-8")
            out_buf = StringIO()
            with redirect_stdout(out_buf), redirect_stderr(StringIO()):
                rc_dry = main(["notify-telegram", "--report", str(rep_path), "--meta", str(meta_path), "--dry-run"])
            self.assertEqual(rc_dry, 0)
            for token in ("equipo/app-ms", "dev_meta", "#42", "deadbeef12", "feature/pagos", "dev"):
                self.assertIn(token, out_buf.getvalue())

    def test_branch_policy_enforces_mandatory_flow_and_blocks_skips(self):
        # Flujos permitidos (E01, E06, E07)
        for src, dst in (("feature/login", "dev"), ("feature/ms-users/jwt", "dev"), ("dev", "test"), ("test", "main")):
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(main(["check-branch", "--source", src, "--target", dst]), 0, f"Debió permitir {src}->{dst}")
        # Flujos bloqueados (E03, E04, E05 y otros saltos)
        for src, dst in (
            ("feature/login", "test"),
            ("feature/login", "main"),
            ("dev", "main"),
            ("main", "dev"),
            ("hotfix/urgente", "dev"),
            ("test", "dev"),
        ):
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(main(["check-branch", "--source", src, "--target", dst]), 1, f"Debió bloquear {src}->{dst}")

    def test_init_pipeline_generates_isolated_workflow_and_protection_scripts(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(main(["init-pipeline", str(target), "--codeowners", "@dev1 @dev2"]), 0)
                # Sin --force debe fallar para evitar sobrescritura accidental
                self.assertEqual(main(["init-pipeline", str(target)]), 2)
                self.assertEqual(main(["init-pipeline", str(target), "--force"]), 0)

            wf_path = target / ".github" / "workflows" / "devsecops-pipeline.yml"
            co_path = target / ".github" / "CODEOWNERS"
            self.assertTrue(wf_path.is_file())
            self.assertTrue(co_path.is_file())
            self.assertTrue((target / ".github" / "devsecops" / "stages.json").is_file())
            self.assertTrue((target / ".github" / "devsecops" / "setup_branch_protection.ps1").is_file())
            self.assertTrue((target / ".github" / "devsecops" / "setup_branch_protection.sh").is_file())

            wf_text = wf_path.read_text(encoding="utf-8")
            self.assertIn("permissions:\n  contents: read", wf_text)
            self.assertIn("TELEGRAM_BOT_TOKEN", wf_text)
            self.assertIn("TELEGRAM_CHAT_ID", wf_text)
            self.assertIn("Veredicto DevSecOps (Check obligatorio)", wf_text)
            # Confirmar que el job de Telegram NO usa actions/checkout del código de la PR
            tg_section = wf_text.split("notificar-telegram:", 1)[1].split("controles-dev:", 1)[0]
            self.assertNotIn("uses: actions/checkout", tg_section)
            # Confirmar que la sección de análisis SEMMA NO recibe secretos de Telegram
            semma_section = wf_text.split("analisis-seguridad-semma:", 1)[1].split("notificar-telegram:", 1)[0]
            self.assertNotIn("TELEGRAM_BOT_TOKEN", semma_section)

    def test_stage_runner_executes_dev_test_main_and_blocks_on_test_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            (repo / "ms-demo" / "tests").mkdir(parents=True)
            (repo / "ms-demo" / "requirements.txt").write_text("fastapi==0.115.0\n", encoding="utf-8")
            (repo / "ms-demo" / "main.py").write_text(
                "def add(a, b):\n    return a + b\n", encoding="utf-8"
            )
            (repo / "ms-demo" / "tests" / "test_unit.py").write_text(
                "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self):\n        self.assertEqual(2 + 2, 4)\n",
                encoding="utf-8",
            )
            (repo / "ms-demo" / "openapi.json").write_text(
                '{"openapi": "3.0.3", "paths": {"/health": {"get": {}}}}', encoding="utf-8"
            )
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(main(["init-pipeline", str(repo)]), 0)
                self.assertEqual(main(["run-stage", "--stage", "dev", str(repo)]), 0)
                self.assertEqual(main(["run-stage", "--stage", "test", str(repo)]), 0)

            # Validar etapa MAIN con reporte aprobado
            rep_ok = repo / ".devsecops-report" / "analisis.json"
            rep_ok.parent.mkdir(parents=True, exist_ok=True)
            rep_ok.write_text(json.dumps({
                "commit": "abc1234",
                "resultado_general": "aprobado",
                "politica_bloqueo": {"bloquear_merge": False, "hallazgos_bloqueantes": 0},
            }), encoding="utf-8")
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(main(["run-stage", "--stage", "main", str(repo), "--report", str(rep_ok)]), 0)

            # Escenario E09: fallo en prueba automatizada bloquea la etapa DEV (código 1)
            (repo / "ms-demo" / "tests" / "test_unit.py").write_text(
                "import unittest\nclass T(unittest.TestCase):\n    def test_fail(self):\n        self.assertEqual(1, 2)\n",
                encoding="utf-8",
            )
            with redirect_stdout(StringIO()), redirect_stderr(StringIO()):
                self.assertEqual(main(["run-stage", "--stage", "dev", str(repo)]), 1)


if __name__ == "__main__":
    unittest.main()
