# Guía de Despliegue y Validación del Pipeline DevSecOps (`E01`–`E12`)

Esta guía permite instalar, proteger y validar el pipeline DevSecOps en **cualquier repositorio de microservicios** (Node.js/NestJS/Express, Python/FastAPI/Flask/Django, Go, Java, Docker Compose) en pocos minutos.

---

## 1. Instalar el Kit DevSecOps en cualquier repositorio de microservicios

Desde la carpeta `modeloSeguridad` (o con `modelo-seguridad` instalado en tu entorno):

```powershell
# Instala .github/workflows/devsecops-pipeline.yml, .github/CODEOWNERS,
# .github/devsecops/stages.json y los scripts de protección de ramas
.\.venv\Scripts\modelo-seguridad init-pipeline "<RUTA_DE_TU_REPO_MICROSERVICIOS>" --codeowners "@tu_usuario @companero1 @companero2"
```

Archivos creados automáticamente en el repositorio destino:
- `.github/workflows/devsecops-pipeline.yml` — Pipeline completo (7 jobs: validación de ramas, análisis SEMMA sobre `git diff`, notificación Telegram aislada, controles `DEV`, `TEST`, `MAIN` y `Veredicto DevSecOps`).
- `.github/CODEOWNERS` — Protege `.github/workflows/`, `.github/devsecops/`, `.github/CODEOWNERS` y archivos del modelo.
- `.github/devsecops/stages.json` — Configuración opcional para comandos personalizados por etapa (con `auto_discover: true` activo por defecto).
- `.github/devsecops/setup_branch_protection.ps1` y `.sh` — Scripts para aplicar Branch Protection automáticamente en `dev`, `test` y `main`.

> **Importante:** Sube primero los cambios de `modeloSeguridad` v2.2.0 a `origin/main` en `https://github.com/arieleMM-dev/modelo-seguridad-semma.git` para que GitHub Actions descargue la versión `2.2.0` con todos los subcomandos (`scan --base`, `check-branch`, `run-stage`, `notify-telegram`).

---

## 2. Crear la estructura de ramas obligatoria (`main`, `test`, `dev`)

En tu repositorio objetivo de microservicios:

```powershell
# 1. Confirmar el kit DevSecOps en main (antes de activar protección)
git add .github
git commit -m "chore: configurar pipeline DevSecOps SEMMA y políticas de ramas"
git push origin main

# 2. Crear y publicar las ramas protegidas test y dev alineadas con main
git checkout -b test
git push -u origin test

git checkout -b dev
git push -u origin dev
```

---

## 3. Configurar el Bot de Telegram y los GitHub Secrets (Sección 4.5)

### Paso A — Crear el Bot y obtener `TELEGRAM_BOT_TOKEN`
1. En Telegram, abre **@BotFather** y envía `/newbot`.
2. Asigna un nombre (ej. `DevSecOps Security Bot`) y un username terminado en `bot` (ej. `espe_devsecops_sec_bot`).
3. Copia el token generado (`123456789:ABCdef...`). **Nunca lo pegues en el código fuente.**

### Paso B — Crear el grupo y obtener `TELEGRAM_CHAT_ID`
1. Crea un grupo de Telegram con todos los integrantes del equipo y agrega tu bot al grupo.
2. En los permisos del bot dentro del grupo, limita sus privilegios únicamente a **enviar mensajes** (Sección 4.5.2).
3. Envía un mensaje de prueba en el grupo (ej. `hola bot`).
4. Consulta el `chat.id` (será un número negativo, ej. `-1001234567890` o `-4567890123`) abriendo en tu navegador:
   `https://api.telegram.org/bot<TU_TOKEN>/getUpdates`

### Paso C — Registrar los GitHub Secrets
En tu repositorio de GitHub: **Settings → Secrets and variables → Actions → New repository secret**:
- `TELEGRAM_BOT_TOKEN` = `<token de @BotFather>`
- `TELEGRAM_CHAT_ID` = `<id numérico del grupo>`

### Prueba local rápida (opcional, sin exponer el token en historial)
```powershell
$env:TELEGRAM_BOT_TOKEN = "<TU_TOKEN>"
$env:TELEGRAM_CHAT_ID   = "<TU_CHAT_ID>"
.\.venv\Scripts\modelo-seguridad scan .\demostracion\proyecto-reservado --output reportes\prueba-tg --replace
.\.venv\Scripts\modelo-seguridad notify-telegram --report reportes\prueba-tg\analisis.json --repo "equipo/demo" --actor "tu_usuario" --pr "1" --source-branch "feature/prueba" --target-branch "dev" --run-url "https://github.com/equipo/demo/actions"
```

---

## 4. Activar Políticas de Protección de Ramas (Sección 4.2)

### Opción rápida (GitHub CLI `gh`)
Ejecuta primero al menos un PR para que GitHub registre los nombres de los checks, o corre el script directamente desde el repositorio de microservicios:

```powershell
.\.github\devsecops\setup_branch_protection.ps1 -Repo "owner/tu-repo-microservicios"
```

### Opción manual (Interfaz Web de GitHub)
En **Settings → Branches → Add classic branch protection rule** (o **Rulesets**), repetir para **`dev`**, **`test`** y **`main`**:
- [x] **Require a pull request before merging** + **Dismiss stale pull request approvals when new commits are pushed** + **Require review from Code Owners**.
- [x] **Require status checks to pass before merging** + **Require branches to be up to date before merging**.
  - Checks obligatorios:
    - `1. Validar flujo de ramas y políticas`
    - `2. Análisis de vulnerabilidades (Modelo SEMMA)`
    - `Veredicto DevSecOps (Check obligatorio)`
- [x] **Do not allow bypassing the above settings** (*Include administrators*).
- [ ] Desactivar **Allow force pushes** y **Allow deletions**.

---

## 5. Receta para Ejecutar y Evidenciar los 12 Escenarios (`E01`–`E12`)

| ID | Cómo ejecutarlo en GitHub | Evidencia a guardar |
| :---: | :--- | :--- |
| **E01** | Crear `feature/cambio-limpio` desde `dev`, agregar código seguro + prueba que pasa, abrir PR `feature/cambio-limpio -> dev`. | PR con checks en verde + artefacto `analisis.json` (`resultado_general: "aprobado"`, código `0`) + merge realizado. |
| **E02** | Crear `feature/prueba-vuln` desde `dev`, introducir SQLi o `verify=False` o `secret_key = "..."`, abrir PR `feature/prueba-vuln -> dev`. | PR bloqueado (`analisis-seguridad-semma` código `1`) + captura de alerta en Telegram con los 10 campos + `analisis.json`/`analisis.html`. |
| **E03** | Abrir PR desde `feature/prueba-vuln` hacia **`test`**. | Job `1. Validar flujo de ramas` fallido + merge bloqueado. |
| **E04** | Abrir PR desde `feature/prueba-vuln` hacia **`main`**. | Job `1. Validar flujo de ramas` fallido + merge bloqueado. |
| **E05** | Abrir PR desde **`dev`** hacia **`main`**. | Job `1. Validar flujo de ramas` fallido + merge bloqueado. |
| **E06** | Abrir PR `dev -> test` con cambios ya validados en `dev`. | Controles `DEV` + `TEST` en verde (`funcionales`, `API`, `auth/authz`) + promoción habilitada y fusionada. |
| **E07** | Abrir PR `test -> main` tras superar `test`. | Controles `DEV` + `TEST` + `5. Validación final Etapa MAIN` (escaneo completo) en verde + merge final + tag `v1.0.0`. |
| **E08** | En **Settings → Secrets and variables → Actions → Variables**, crear temporalmente `SIMULATE_MODEL_FAILURE = true` y re-ejecutar un PR (luego volver a `false`). | Job `2. Análisis de vulnerabilidades` falla con **código `2`** y `Veredicto DevSecOps` bloquea el merge preventivamente. |
| **E09** | En una rama `feature/test-roto`, romper una aserción de prueba unitaria (sin vulnerabilidades), abrir PR hacia `dev`. | SEMMA aprueba (`0`), pero `3. Controles Etapa DEV` falla y `Veredicto DevSecOps` bloquea el merge. |
| **E10** | Sobre la misma PR bloqueada de **`E02`**, corregir la vulnerabilidad en un nuevo commit y hacer `git push`. | El pipeline se re-ejecuta automáticamente (`synchronize`), pasa a verde y habilita el merge. |
| **E11** | En consola local, intentar `git checkout dev; git commit --allow-empty -m "test"; git push origin dev`. | Captura de consola mostrando rechazo de GitHub (`GH006: Protected branch update failed`). |
| **E12** | Cambiar temporalmente `TELEGRAM_CHAT_ID` a un valor inválido (ej. `000`) en una PR vulnerable (como `E02`). | Log de `2b. Notificar Telegram` registra el error sanitizado (sin token), pero `2. Análisis SEMMA` y `Veredicto DevSecOps` mantienen el merge **bloqueado**. |
