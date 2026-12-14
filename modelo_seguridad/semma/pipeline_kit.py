"""Generador portable del kit DevSecOps (GitHub Actions, CODEOWNERS y protección de ramas)."""

from __future__ import annotations

import json
from pathlib import Path

DEFAULT_MODEL_REPO = "https://github.com/arieleMM-dev/modelo-seguridad-semma.git"
DEFAULT_MODEL_REF = "main"


def render_workflow_yaml(
    *,
    model_repo: str = DEFAULT_MODEL_REPO,
    model_ref: str = DEFAULT_MODEL_REF,
    fail_on: str = "critica,alta",
) -> str:
    """Genera un workflow YAML de GitHub Actions políglota y listo para cualquier repo de microservicios."""
    install_spec = f"git+{model_repo.rstrip('/')}" + (f"@{model_ref}" if model_ref else "")
    return f"""name: DevSecOps Pipeline — Microservicios (SEMMA + OWASP)

on:
  pull_request:
    branches: [dev, test, main]
    types: [opened, synchronize, reopened]
  push:
    branches: [dev, test, main]

permissions:
  contents: read

concurrency:
  group: devsecops-${{{{ github.workflow }}}}-${{{{ github.event.pull_request.number || github.ref }}}}
  cancel-in-progress: true

env:
  MODEL_INSTALL_SPEC: "{install_spec}"
  FAIL_ON_SEVERITIES: "{fail_on}"

jobs:
  validar-ramas:
    name: "1. Validar flujo de ramas y políticas"
    runs-on: ubuntu-latest
    outputs:
      stage: ${{{{ steps.branch.outputs.stage }}}}
      source_branch: ${{{{ steps.branch.outputs.source_branch }}}}
      target_branch: ${{{{ steps.branch.outputs.target_branch }}}}
    steps:
      - name: Configurar Python 3.12
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Instalar CLI modelo-seguridad (SEMMA)
        run: python -m pip install --no-cache-dir "$MODEL_INSTALL_SPEC"

      - name: Validar combinación de ramas permitida (feature/* -> dev -> test -> main)
        id: branch
        env:
          EVENT_NAME: ${{{{ github.event_name }}}}
          HEAD_REF: ${{{{ github.head_ref }}}}
          BASE_REF: ${{{{ github.base_ref }}}}
          REF_NAME: ${{{{ github.ref_name }}}}
        run: |
          if [ "$EVENT_NAME" = "pull_request" ]; then
            echo "source_branch=$HEAD_REF" >> "$GITHUB_OUTPUT"
            echo "target_branch=$BASE_REF" >> "$GITHUB_OUTPUT"
            echo "stage=$BASE_REF" >> "$GITHUB_OUTPUT"
            modelo-seguridad check-branch --source "$HEAD_REF" --target "$BASE_REF"
          else
            echo "source_branch=$REF_NAME" >> "$GITHUB_OUTPUT"
            echo "target_branch=$REF_NAME" >> "$GITHUB_OUTPUT"
            echo "stage=$REF_NAME" >> "$GITHUB_OUTPUT"
            echo "Ejecución post-merge en rama protegida: $REF_NAME"
          fi

  analisis-seguridad-semma:
    name: "2. Análisis de vulnerabilidades (Modelo SEMMA)"
    needs: validar-ramas
    runs-on: ubuntu-latest
    outputs:
      exit_code: ${{{{ steps.semma.outputs.exit_code }}}}
    steps:
      - name: Descargar código fuente con historial completo para git diff
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Configurar Python 3.12
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Instalar modelo SEMMA (local embebido o repositorio confiable)
        run: |
          if [ -f "modeloSeguridad/pyproject.toml" ]; then
            python -m pip install --no-cache-dir ./modeloSeguridad
          elif [ -f "pyproject.toml" ] && [ -d "modelo_seguridad/semma" ]; then
            python -m pip install --no-cache-dir .
          else
            python -m pip install --no-cache-dir "$MODEL_INSTALL_SPEC"
          fi

      - name: Ejecutar modelo SEMMA sobre cambios (git diff) y evaluar códigos 0/1/2
        id: semma
        env:
          EVENT_NAME: ${{{{ github.event_name }}}}
          BASE_REF: ${{{{ github.base_ref }}}}
          HEAD_SHA: ${{{{ github.event.pull_request.head.sha || github.sha }}}}
          PR_NUMBER: ${{{{ github.event.pull_request.number || '' }}}}
          SIMULATE_MODEL_FAILURE: ${{{{ vars.SIMULATE_MODEL_FAILURE || 'false' }}}}
        run: |
          mkdir -p devsecops-report
          EXTRA_ARGS=""
          if [ "$SIMULATE_MODEL_FAILURE" = "true" ]; then
            EXTRA_ARGS="--model-path devsecops-report/modelo-inexistente-e08.json"
          fi

          set +e
          if [ "$EVENT_NAME" = "pull_request" ]; then
            git fetch origin "$BASE_REF" --depth=50 || true
            modelo-seguridad scan . \\
              --base "origin/$BASE_REF" \\
              --head HEAD \\
              --commit "$HEAD_SHA" \\
              --fail-on "$FAIL_ON_SEVERITIES" \\
              --format json,html \\
              --output devsecops-report \\
              --replace $EXTRA_ARGS
            RC=$?
          else
            modelo-seguridad scan . \\
              --commit "$HEAD_SHA" \\
              --fail-on "$FAIL_ON_SEVERITIES" \\
              --format json,html \\
              --output devsecops-report \\
              --replace $EXTRA_ARGS
            RC=$?
          fi
          set -e

          echo "exit_code=$RC" >> "$GITHUB_OUTPUT"
          META_RC="$RC" \
          META_REPO="${{{{ github.repository }}}}" \
          META_ACTOR="${{{{ github.actor }}}}" \
          META_PR="$PR_NUMBER" \
          META_COMMIT="$HEAD_SHA" \
          META_SRC="${{{{ needs.validar-ramas.outputs.source_branch }}}}" \
          META_DST="${{{{ needs.validar-ramas.outputs.target_branch }}}}" \
          META_URL="${{{{ github.server_url }}}}/${{{{ github.repository }}}}/actions/runs/${{{{ github.run_id }}}}" \
          python -c "import json, os; open('devsecops-report/meta.json', 'w', encoding='utf-8').write(json.dumps({{'repository': os.environ['META_REPO'], 'actor': os.environ['META_ACTOR'], 'pr_number': os.environ['META_PR'], 'commit': os.environ['META_COMMIT'], 'source_branch': os.environ['META_SRC'], 'target_branch': os.environ['META_DST'], 'run_url': os.environ['META_URL'], 'exit_code': int(os.environ['META_RC'])}}, ensure_ascii=False, indent=2))"

          echo "Código de salida del modelo SEMMA: $RC"

      - name: Guardar reportes JSON y HTML como artefactos de seguridad
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: reporte-seguridad-semma-${{{{ github.run_id }}}}
          path: devsecops-report/
          include-hidden-files: true
          retention-days: 14
          if-no-files-found: warn

      - name: Aplicar veredicto del modelo (Tabla 1 — 0 OK / 1 Bloqueo / 2 Error preventivo)
        run: |
          RC="${{{{ steps.semma.outputs.exit_code }}}}"
          if [ "$RC" = "0" ]; then
            echo "✅ Análisis SEMMA aprobado (código 0): sin vulnerabilidades bloqueantes."
            exit 0
          elif [ "$RC" = "1" ]; then
            echo "🚫 Vulnerabilidades bloqueantes detectadas (código 1). Merge bloqueado."
            exit 1
          else
            echo "⚠️ Error durante la ejecución del modelo (código $RC). Merge bloqueado preventivamente."
            exit 2
          fi

  notificar-telegram:
    name: "2b. Notificar vulnerabilidades por Telegram (aislado)"
    needs: [validar-ramas, analisis-seguridad-semma]
    if: always() && needs.validar-ramas.result == 'success' && needs.analisis-seguridad-semma.result == 'failure'
    runs-on: ubuntu-latest
    # Sin actions/checkout del PR: el código no confiable de la PR nunca tiene acceso a los GitHub Secrets.
    steps:
      - name: Descargar reporte generado por el modelo SEMMA
        uses: actions/download-artifact@v4
        with:
          name: reporte-seguridad-semma-${{{{ github.run_id }}}}
          path: devsecops-artifact
        continue-on-error: true

      - name: Configurar Python 3.12
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Instalar módulo confiable de notificaciones Telegram
        run: python -m pip install --no-cache-dir "$MODEL_INSTALL_SPEC"

      - name: Enviar notificación estructurada por Telegram (tolerante a fallos E12)
        env:
          TELEGRAM_BOT_TOKEN: ${{{{ secrets.TELEGRAM_BOT_TOKEN }}}}
          TELEGRAM_CHAT_ID: ${{{{ secrets.TELEGRAM_CHAT_ID }}}}
        run: |
          if [ ! -f "devsecops-artifact/analisis.json" ]; then
            echo "No se generó analisis.json (fallo preventivo código 2). El merge permanece bloqueado."
            exit 0
          fi
          modelo-seguridad notify-telegram \\
            --report devsecops-artifact/analisis.json \\
            --meta devsecops-artifact/meta.json \\
            --soft-fail

  controles-dev:
    name: "3. Controles Etapa DEV (compilación, unitarias e integración)"
    needs: [validar-ramas, analisis-seguridad-semma]
    runs-on: ubuntu-latest
    steps:
      - name: Descargar código fuente
        uses: actions/checkout@v4

      - name: Configurar Python 3.12 y Node.js 22
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Configurar Node.js 22
        uses: actions/setup-node@v4
        with:
          node-version: "22"

      - name: Instalar CLI DevSecOps
        run: python -m pip install --no-cache-dir "$MODEL_INSTALL_SPEC"

      - name: Ejecutar compilación, pruebas unitarias y de integración
        run: modelo-seguridad run-stage --stage dev .

  controles-test:
    name: "4. Controles Etapa TEST (funcionales, API y auth/authz)"
    needs: [validar-ramas, analisis-seguridad-semma, controles-dev]
    if: needs.validar-ramas.outputs.stage == 'test' || needs.validar-ramas.outputs.stage == 'main'
    runs-on: ubuntu-latest
    steps:
      - name: Descargar código fuente
        uses: actions/checkout@v4

      - name: Configurar Python 3.12
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Configurar Node.js 22
        uses: actions/setup-node@v4
        with:
          node-version: "22"

      - name: Instalar CLI DevSecOps
        run: python -m pip install --no-cache-dir "$MODEL_INSTALL_SPEC"

      - name: Ejecutar pruebas funcionales, de API y autenticación/autorización
        run: modelo-seguridad run-stage --stage test .

  validacion-final-main:
    name: "5. Validación final Etapa MAIN (escaneo total y versión estable)"
    needs: [validar-ramas, analisis-seguridad-semma, controles-dev, controles-test]
    if: needs.validar-ramas.outputs.stage == 'main'
    runs-on: ubuntu-latest
    steps:
      - name: Descargar código fuente
        uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Configurar Python 3.12
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Instalar CLI DevSecOps
        run: python -m pip install --no-cache-dir "$MODEL_INSTALL_SPEC"

      - name: Verificar procedencia exclusiva desde test y ejecutar escaneo total de seguridad
        env:
          EVENT_NAME: ${{{{ github.event_name }}}}
          SRC: ${{{{ needs.validar-ramas.outputs.source_branch }}}}
          HEAD_SHA: ${{{{ github.event.pull_request.head.sha || github.sha }}}}
        run: |
          if [ "$EVENT_NAME" = "pull_request" ] && [ "$SRC" != "test" ]; then
            echo "🚫 Hacia main únicamente se permite integración desde test (recibido: $SRC)."
            exit 1
          fi
          mkdir -p devsecops-report-final
          modelo-seguridad scan . \\
            --commit "$HEAD_SHA" \\
            --fail-on "$FAIL_ON_SEVERITIES" \\
            --format json,html \\
            --output devsecops-report-final \\
            --replace
          modelo-seguridad run-stage --stage main . --report devsecops-report-final/analisis.json

      - name: Guardar reporte final de liberación (MAIN)
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: reporte-final-main-${{{{ github.run_id }}}}
          path: devsecops-report-final/
          include-hidden-files: true
          retention-days: 30
          if-no-files-found: warn

  veredicto-devsecops:
    name: "Veredicto DevSecOps (Check obligatorio)"
    needs: [validar-ramas, analisis-seguridad-semma, controles-dev, controles-test, validacion-final-main]
    if: always()
    runs-on: ubuntu-latest
    steps:
      - name: Evaluar cumplimiento obligatorio de la etapa
        env:
          STAGE: ${{{{ needs.validar-ramas.outputs.stage }}}}
          R_BRANCH: ${{{{ needs.validar-ramas.result }}}}
          R_SEMMA: ${{{{ needs.analisis-seguridad-semma.result }}}}
          R_DEV: ${{{{ needs.controles-dev.result }}}}
          R_TEST: ${{{{ needs.controles-test.result }}}}
          R_MAIN: ${{{{ needs.validacion-final-main.result }}}}
        run: |
          echo "### Veredicto DevSecOps — Etapa: ${{STAGE:-desconocida}}" >> "$GITHUB_STEP_SUMMARY"
          echo "- Validación de ramas: **$R_BRANCH**" >> "$GITHUB_STEP_SUMMARY"
          echo "- Modelo SEMMA: **$R_SEMMA**" >> "$GITHUB_STEP_SUMMARY"
          echo "- Controles DEV: **$R_DEV**" >> "$GITHUB_STEP_SUMMARY"
          echo "- Controles TEST: **$R_TEST**" >> "$GITHUB_STEP_SUMMARY"
          echo "- Validación final MAIN: **$R_MAIN**" >> "$GITHUB_STEP_SUMMARY"

          if [ "$R_BRANCH" != "success" ] || [ "$R_SEMMA" != "success" ] || [ "$R_DEV" != "success" ]; then
            echo "🚫 Merge bloqueado: falló un control obligatorio base."
            exit 1
          fi
          if [ "$STAGE" = "test" ] || [ "$STAGE" = "main" ]; then
            if [ "$R_TEST" != "success" ]; then
              echo "🚫 Merge bloqueado: fallaron los controles obligatorios de la etapa TEST."
              exit 1
            fi
          fi
          if [ "$STAGE" = "main" ] && [ "$R_MAIN" != "success" ]; then
            echo "🚫 Merge bloqueado: falló la validación final de la etapa MAIN."
            exit 1
          fi
          echo "✅ Todos los controles obligatorios superados. Merge habilitado."
"""


def render_codeowners(owners: str = "@arieleMM-dev") -> str:
    clean_owners = " ".join(part for part in owners.split() if part) or "@arieleMM-dev"
    return (
        "# Protección de archivos críticos del pipeline DevSecOps y modelo SEMMA (Sección 4.2 #9)\n"
        f"/.github/workflows/ {clean_owners}\n"
        f"/.github/devsecops/ {clean_owners}\n"
        f"/.github/CODEOWNERS {clean_owners}\n"
        f"/modeloSeguridad/ {clean_owners}\n"
        f"/modelo_seguridad/ {clean_owners}\n"
    )


def render_stages_json() -> str:
    payload = {
        "_nota": (
            "auto_discover=true detecta automáticamente microservicios Python, Node/NestJS/Express, "
            "Go, Java y Docker Compose. Puedes agregar comandos personalizados por etapa si tu proyecto los requiere."
        ),
        "auto_discover": True,
        "stages": {
            "dev": {
                "compilacion_extra": [],
                "pruebas_unitarias_extra": [],
                "pruebas_integracion_extra": [],
            },
            "test": {
                "pruebas_funcionales": [],
                "pruebas_api": [],
                "pruebas_autenticacion_autorizacion": [],
            },
            "main": {
                "verificacion_final_extra": [],
            },
        },
    }
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"


def render_branch_protection_ps1() -> str:
    return r"""<#
.SYNOPSIS
  Aplica las políticas de protección de ramas (dev, test, main) vía GitHub CLI (`gh api`).
  Cumple Sección 4.2 (sin push directo, solo PR, checks obligatorios, sin bypass de admins, CODEOWNERS).
.EXAMPLE
  .\.github\devsecops\setup_branch_protection.ps1 -Repo "owner/mi-repo-microservicios"
#>
param(
  [Parameter(Mandatory = $true)]
  [string]$Repo
)

$ErrorActionPreference = "Stop"
$branches = @("dev", "test", "main")
$contexts = @(
  "1. Validar flujo de ramas y políticas",
  "2. Análisis de vulnerabilidades (Modelo SEMMA)",
  "Veredicto DevSecOps (Check obligatorio)"
)

foreach ($branch in $branches) {
  Write-Host "Configurando protección de rama '$branch' en $Repo..."
  $body = @{
    required_status_checks = @{
      strict   = $true
      contexts = $contexts
    }
    enforce_admins = $true
    required_pull_request_reviews = @{
      dismiss_stale_reviews           = $true
      require_code_owner_reviews      = $true
      required_approving_review_count = 0
    }
    restrictions        = $null
    allow_force_pushes  = $false
    allow_deletions     = $false
  } | ConvertTo-Json -Depth 6

  $body | gh api -X PUT "repos/$Repo/branches/$branch/protection" --input - | Out-Null
  Write-Host "  OK -> $branch protegida."
}
"""


def render_branch_protection_sh() -> str:
    return """#!/usr/bin/env bash
# Aplica las políticas de protección de ramas (dev, test, main) vía GitHub CLI (gh api).
# Uso: ./.github/devsecops/setup_branch_protection.sh owner/mi-repo-microservicios
set -euo pipefail

REPO="${1:?Indica el repositorio en formato owner/repo}"

for BRANCH in dev test main; do
  echo "Configurando protección de rama '$BRANCH' en $REPO..."
  gh api -X PUT "repos/${REPO}/branches/${BRANCH}/protection" --input - <<'JSON' >/dev/null
{
  "required_status_checks": {
    "strict": true,
    "contexts": [
      "1. Validar flujo de ramas y políticas",
      "2. Análisis de vulnerabilidades (Modelo SEMMA)",
      "Veredicto DevSecOps (Check obligatorio)"
    ]
  },
  "enforce_admins": true,
  "required_pull_request_reviews": {
    "dismiss_stale_reviews": true,
    "require_code_owner_reviews": true,
    "required_approving_review_count": 0
  },
  "restrictions": null,
  "allow_force_pushes": false,
  "allow_deletions": false
}
JSON
  echo "  OK -> $BRANCH protegida."
done
"""


def init_pipeline(
    target_root: Path,
    *,
    model_repo: str = DEFAULT_MODEL_REPO,
    model_ref: str = DEFAULT_MODEL_REF,
    codeowners: str = "@arieleMM-dev",
    fail_on: str = "critica,alta",
    force: bool = False,
) -> list[Path]:
    """Instala el kit DevSecOps completo en cualquier repositorio de microservicios."""
    root = target_root.resolve()
    if not root.is_dir():
        raise ValueError(f"El directorio destino no existe: {root}")

    files_to_write = {
        root / ".github" / "workflows" / "devsecops-pipeline.yml": render_workflow_yaml(
            model_repo=model_repo, model_ref=model_ref, fail_on=fail_on
        ),
        root / ".github" / "CODEOWNERS": render_codeowners(codeowners),
        root / ".github" / "devsecops" / "stages.json": render_stages_json(),
        root / ".github" / "devsecops" / "setup_branch_protection.ps1": render_branch_protection_ps1(),
        root / ".github" / "devsecops" / "setup_branch_protection.sh": render_branch_protection_sh(),
    }

    if not force:
        existing = [p for p in files_to_write if p.exists()]
        if existing:
            joined = ", ".join(p.relative_to(root).as_posix() for p in existing)
            raise FileExistsError(
                f"Ya existen archivos del pipeline ({joined}). Usa --force para sobrescribir."
            )

    written: list[Path] = []
    for path, content in files_to_write.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")
        written.append(path)
    return written
