import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from modelo_seguridad.semma.cli import main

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


if __name__ == "__main__":
    unittest.main()
