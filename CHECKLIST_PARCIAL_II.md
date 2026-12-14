# Checklist de Cumplimiento — Proyecto Integrador Parcial II (DevSecOps)

> **Fuente oficial analizada:** `modeloSeguridad/proyecto_integrador_segundo_parciall (1).pdf` (páginas 1–17)  
> **Institución:** Universidad de las Fuerzas Armadas ESPE — Ingeniería en Software — Desarrollo de Software Seguro  
> **Docente:** Prof. Geovanny Cudco  
> **Tema:** *Implementación de un pipeline DevSecOps para la detección automatizada de vulnerabilidades mediante minería de datos y GitHub Actions en arquitecturas de microservicios.*  
> **Fecha de entrega:** `15/12/2026` (durante el horario de clases)  
> **Calificación:** `20 puntos` (`10 pts` entrega grupal + `10 pts` defensa técnica individual)

---

## 1. Estado Actual Verificado del Proyecto

### A. Modelo de Minería de Datos (`modeloSeguridad/`)
- **Repositorio Git:** `https://github.com/arieleMM-dev/modelo-seguridad-semma.git` (`main` actualizado — **v2.2.0 DevSecOps**, commit `6c3df1b` + actualización de checklist).
- **Versión del paquete:** `2.2.0` (`pyproject.toml`, sin dependencias externas en tiempo de ejecución).
- **Artefacto entrenado (`modelo_seguridad/semma/modelo.json`):**
  - Versión interna: `4` (`feature_version: 4`), algoritmo seleccionado: `regresion_logistica`.
  - `31` clasificadores/patrones entrenados y `4,570` características (`50,547` registros sin literales bloqueados por GitHub Push Protection).
  - Cobertura verificada: **OWASP Top 10:2025** (`A01`–`A10`) y **OWASP API Security Top 10:2023** (`API1`–`API10`).
  - CLI DevSecOps (`modelo_seguridad/semma/cli.py`):
    - `modelo-seguridad scan` (`--base`/`--head` `git diff`, `--files`/`--files-from`, `--commit`, `--fail-on critica,alta`, `--model-path`, `--replace`, reportes JSON v4 / HTML y códigos de salida `0 / 1 / 2`).
    - `modelo-seguridad check-branch` (`feature/* -> dev -> test -> main`).
    - `modelo-seguridad run-stage` (controles progresivos políglotas `dev`, `test`, `main`).
    - `modelo-seguridad notify-telegram` (10 campos Figura 9, solo HTTPS, token redactado, `--meta`, `--soft-fail` para `E12`).
    - `modelo-seguridad init-pipeline` (kit portable para cualquier repositorio de microservicios).
  - Suite unitaria verificada: `python -m unittest -v test_modelo.py` → **14/14 pruebas OK**.

### B. Repositorio Oficial de Microservicios (`ProyectoPruebaModelo/`)
- **Repositorio GitHub:** `https://github.com/arieleMM-dev/proyecto-devsecops-microservicios`
- **Versión estable liberada en `main`:** commit `798fb59`, tag **`v1.0.0`** (promovida secuencialmente `feature/* -> dev -> test -> main`).
- **Ramas protegidas activas en GitHub:** `dev`, `test` y `main` (Branch Protection aplicado con PR obligatorio, 3 checks obligatorios, actualización estricta y `Do not allow bypassing`).
- **Arquitectura políglota de 3 microservicios:**
  - `auth-service/` (Python 3.12): JWT `HS256`, PBKDF2-SHA256, `/auth/login`, `/auth/verify`.
  - `catalog-service/` (Node.js 22): `/products`, paginación acotada (`<= 50`), control de rol `admin` (BFLA).
  - `orders-service/` (Python 3.12 + SQLite): `/orders`, `/orders/:id`, SQL parametrizado `?`, control de propiedad por usuario (BOLA/IDOR), comunicación interna con `auth-service` y `catalog-service`.
  - Infraestructura y pruebas: `docker-compose.yml`, Dockerfiles no-root, `docs/openapi.json` y **10 pruebas automatizadas** (`DEV`: unitarias + integración; `TEST`: funcionales + API + auth/authz).

---

## 2. Resumen Ejecutivo de Progreso

| Bloque de la Consigna | Peso Entrega | Estado Actual | Resumen |
| :--- | :---: | :---: | :--- |
| **4.1** Arquitectura y organización del repositorio | 5 % (1.00 pt) | ✅ Completado | 3 microservicios en GitHub + modelo SEMMA v2.2.0 + Actions + Telegram + diagramas verificados en vivo. |
| **4.2** Gestión, protección y validación de ramas | 10 % (2.00 pts) | 🟢 95 % (falta colaboradores + Code Owners) | `dev`, `test`, `main` protegidas en GitHub (`GH006` probado en `E11`), saltos bloqueados (`E03`/`E04`/`E05`). Falta agregar compañeros al repo y activar *Require review from Code Owners*. |
| **4.3** Integración del modelo ML y clasificación | 10 % (2.00 pts) | ✅ Completado | `git diff`, OWASP Web 2025 + API 2023, JSON v4, códigos `0/1/2` (`E01`/`E02`/`E08`/`E10`) y artefactos verificados en vivo. |
| **4.4** Pipeline automatizado en GitHub Actions | 10 % (2.00 pts) | ✅ Completado | Workflow de 7 jobs ejecutado en vivo en las 3 etapas (`DEV`, `TEST`, `MAIN`) con todos los controles progresivos de la Tabla 2. |
| **4.5** Sistema de notificaciones Telegram | 5 % (1.00 pt) | ✅ Completado (falta captura móvil + rotar token) | Bot real + Secrets configurados, alerta enviada en vivo (`E02`), fallo controlado sin desbloquear merge (`E12`) y aislamiento sin checkout de PR. |
| **4.6** Validación integral (Escenarios `E01`–`E12`) | 5 % (1.00 pt) | ✅ 12 / 12 verificados en vivo | Todos los escenarios `E01`–`E12` ejecutados y verificados con PRs, Runs, artefactos y logs reales en GitHub. |
| **6** Entregables y documentación técnica | 5 % (1.00 pt) | 🟢 90 % (faltan capturas + PRs del equipo) | Repos, YAML, diagramas, `README.md`, guía y artefactos en GitHub listos; falta adjuntar capturas de Telegram y commits/PRs de cada integrante del equipo para la defensa individual. |

> **Leyenda:** ✅ Implementado y verificado en vivo · 🟢 Casi completo (solo acción humana/grupal) · 🟡 Parcial · ❌ Pendiente

---

## 3. Checklist Detallado: Qué Tenemos vs. Qué Falta

### Sección 4.1 — Arquitectura del Proyecto (7 requerimientos)

| Estado | # | Requerimiento de la consigna | Evidencia verificada |
| :---: | :---: | :--- | :--- |
| ✅ | 1 | Proyecto basado en arquitectura de microservicios | `ProyectoPruebaModelo` (`auth-service`, `catalog-service`, `orders-service`, `docker-compose.yml`, OpenAPI) |
| ✅ | 2 | GitHub como plataforma de gestión y almacenamiento | `arieleMM-dev/proyecto-devsecops-microservicios` + `arieleMM-dev/modelo-seguridad-semma` |
| ✅ | 3 | Integración del modelo de minería de datos SEMMA | `modelo-seguridad` v2.2.0 ejecutado en vivo en PRs #1–#9 y Runs #9–#19 |
| ✅ | 4 | GitHub Actions como herramienta de automatización | `.github/workflows/devsecops-pipeline.yml` (7 jobs, etapas `DEV`/`TEST`/`MAIN`) |
| ✅ | 5 | Telegram Bot API como mecanismo de notificación | Job `2b. Notificar vulnerabilidades por Telegram (aislado)` verificado en vivo en PR #4 (Run #11) |
| ✅ | 6 | Comunicación e integración entre componentes | Flujo completo PR → Actions → `git diff` → SEMMA → Artefactos → Pruebas → Telegram → Merge/Bloqueo |
| ✅ | 7 | Trazabilidad de cambios, resultados y decisiones | Cada PR registra commit SHA, `analisis.json`/`analisis.html` en Artifacts y resumen en `$GITHUB_STEP_SUMMARY` |

---

### Sección 4.2 — Gestión y Protección de Ramas

#### Ramas obligatorias
- [x] `main` — Rama estable protegida en GitHub (`v1.0.0`, commit `798fb59`).
- [x] `dev` — Rama de integración protegida en GitHub (commit `5356acd`).
- [x] `test` — Rama de validación protegida en GitHub (commit `4d1ef29`).
- [x] `feature/*` — Ramas temporales usadas en `E01`, `E02`, `E03`, `E04`, `E09`, `E10`. *(Pendiente grupal: agregar PRs propios desde ramas `feature/*` de los demás integrantes del equipo).*

#### Políticas de protección (9 puntos obligatorios)
- [x] **4.2.1** Prohibir `push` directo a `dev`, `test` y `main` — **Verificado en vivo (`E11`: `GH006: Protected branch update failed`)**.
- [x] **4.2.2** Exigir Pull Request para toda integración hacia `dev`, `test` y `main` — **Activo en Branch Protection**.
- [x] **4.2.3** Exigir ejecución exitosa de controles automatizados de seguridad — **Activo (`Merge pull request` deshabilitado cuando fallan)**.
- [x] **4.2.4** Validar automáticamente rama origen y destino — **Verificado en vivo (`1. Validar flujo de ramas y políticas`)**.
- [x] **4.2.5** Impedir salto de etapas (`feature/* -> dev -> test -> main`) — **Verificado en vivo (`E03`, `E04`, `E05` bloqueados)**.
- [x] **4.2.6** Impedir bypass de usuarios/administradores — **`Do not allow bypassing the above settings` activo en las 3 ramas**.
- [x] **4.2.7** Configurar checks de GitHub Actions como *Required Status Checks* — **3 checks obligatorios + `Require branches to be up to date` activos en `dev`, `test` y `main`**.
- [x] **4.2.8** Re-ejecutar controles ante nuevos commits — **Verificado en vivo (`E10` en PR #4 al subir `d84531f`) + `Dismiss stale pull request approvals` activo**.
- [ ] **4.2.9** Activar *Require review from Code Owners* — `.github/CODEOWNERS` ya incluye a `@arieleMM-dev`, `@afvillacres` y `@mt-arl` en `dev`, `test` y `main` (promovido por PR #10 → #11 → #12). `mt-arl` ya es colaborador activo y `afvillacres` tiene invitación pendiente; solo falta que `afvillacres` acepte y marcar **Require review from Code Owners** en Branch Protection de `dev`, `test` y `main`.

---

### Sección 4.3 y Tabla 1 — Integración del Modelo de Minería de Datos
- [x] **4.3.1–4.3.6** Identificación de cambios vía `git diff`, ejecución por CLI con contexto completo de microservicios, reutilización de SEMMA v4 y clasificación **OWASP Top 10:2025** + **OWASP API Security 2023**.
- [x] **4.3.7** Reporte JSON v4 con los 9 campos obligatorios (`commit`, `microservicio`, `archivo`/`linea`, `categorias_owasp`, `severidad`, `descripcion`, `confianza`, `remediacion`, `resultado_general`/`politica_bloqueo`).
- [x] **4.3.8** Códigos de salida exactos de la Tabla 1 verificados en vivo:
  - [x] `0` (**Exitoso**): PR #1, PR #4 (`d84531f`), PR #5 (SEMMA), PR #8, PR #9.
  - [x] `1` (**Vulnerabilidades bloqueantes `critica,alta`**): PR #4 (`2789b26`, Run #11 intento 1).
  - [x] `2` (**Error de ejecución — bloqueo preventivo**): PR #4 (Run #11 intento 3, `E08`).
- [x] **4.3.9** Bloqueo preventivo (*fail-closed*) ante fallo del modelo verificado en vivo (`E08`).
- [x] **4.3.10** Artefactos JSON/HTML guardados en GitHub Actions (`reporte-seguridad-semma-*` y `reporte-final-main-*` verificados en Runs #9, #11, #12, #15, #17, #19).

---

### Sección 4.4 y Tabla 2 — Automatización mediante GitHub Actions
- [x] Todas las **13 actividades** de la Sección 4.4 implementadas y verificadas en vivo en `.github/workflows/devsecops-pipeline.yml`.
- [x] Matriz de controles progresivos (**Tabla 2**) verificada en vivo en las 3 etapas:
  - [x] **`DEV`** (`feature/* -> dev`, PR #1 y PR #4): validación de ramas, compilación, SEMMA, unitarias, integración, reportes, Telegram.
  - [x] **`TEST`** (`dev -> test`, PR #8 / Run #17): todos los de `DEV` + pruebas funcionales, API (OpenAPI + endpoints) y autenticación/autorización (JWT/`alg:none`/BFLA/BOLA).
  - [x] **`MAIN`** (`test -> main`, PR #9 / Run #19): todos los de `DEV` + `TEST` + validación final de seguridad (escaneo total del repositorio + procedencia `test` + artefacto `reporte-final-main-49393075652` + tag estable `v1.0.0`).

---

### Sección 4.5, 4.5.1 y 4.5.2 — Sistema de Notificaciones mediante Telegram
- [x] **10 campos obligatorios** del mensaje (Figura 9) implementados en `telegram.py` y enviados en vivo (`E02`).
- [x] `TELEGRAM_BOT_TOKEN` y `TELEGRAM_CHAT_ID` almacenados en **GitHub Secrets** (verificados y restaurados tras `E12`).
- [x] Comunicación exclusiva por **HTTPS**, sin fragmentos de código fuente, sin exposición de tokens en logs (`E12` comprobado).
- [x] **Aislamiento de credenciales:** el job `notificar-telegram` no hace `actions/checkout` del código de la PR y `analisis-seguridad-semma` no recibe secrets.
- [x] **Tolerancia a fallos (`E12`):** error de Telegram registrado sin desbloquear el merge.
- [ ] **Higiene recomendada (manual en Telegram):** rotar el token en `@BotFather` (`/mybots` → **API Token → Revoke current token**) y actualizar `TELEGRAM_BOT_TOKEN` en GitHub Secrets (porque el token inicial se pegó en el chat), y dejar **Group Privacy → Turn on** para mínimo privilegio.

---

### Sección 4.6 y Tabla 3 — Escenarios Mínimos de Validación (`E01`–`E12`) — **12 / 12 VERIFICADOS EN VIVO**

| ID | Escenario | Resultado observado en vivo | Evidencia en GitHub | Estado |
| :---: | :--- | :--- | :--- | :---: |
| **E01** | PR `feature/* -> dev` sin hallazgos bloqueantes | 4 checks `DEV` exitosos; merge habilitado y fusionado (`9a07566`) | PR #1 (`feature/e01-cambio-limpio -> dev`) | ✅ |
| **E02** | PR `feature/* -> dev` con vulnerabilidades bloqueantes | SEMMA falló con **código `1`** (SQLi `A05:2025`), merge bloqueado, artefacto `reporte-seguridad-semma-49389120291` y **alerta enviada a Telegram** | PR #4 · Run #11 intento 1 (`49389120291`) | ✅ |
| **E03** | PR `feature/* -> test` | `1. Validar flujo de ramas` y `Veredicto DevSecOps` fallaron; merge deshabilitado | PR #6 · Run #13 (`49391225624`) | ✅ |
| **E04** | PR `feature/* -> main` | `1. Validar flujo de ramas` y `Veredicto DevSecOps` fallaron; merge bloqueado | PR #2 (`feature/e01-cambio-limpio -> main`) | ✅ |
| **E05** | PR `dev -> main` | `1. Validar flujo de ramas` y `Veredicto DevSecOps` fallaron; merge deshabilitado | PR #7 · Run #14 (`49391476459`) | ✅ |
| **E06** | PR `dev -> test` con controles exitosos | Los 5 controles (`DEV` + `TEST`: funcionales, API, auth/authz) exitosos; fusionado (`4d1ef29`) | PR #8 · Run #17 (`49392615031`) | ✅ |
| **E07** | PR `test -> main` con controles exitosos | Los 6 controles (incl. escaneo total `MAIN` + 2 artefactos) exitosos; fusionado (`798fb59`) + tag `v1.0.0` | PR #9 · Run #19 (`49393075652`) | ✅ |
| **E08** | Fallo durante ejecución del modelo (`código 2`) | SEMMA falló con **exit code `2`** y bloqueó el merge preventivamente | PR #4 · Run #11 intento 3 (`49389120291`) | ✅ |
| **E09** | Fallo durante pruebas automatizadas | SEMMA aprobó (`0`), pero `3. Controles Etapa DEV` falló prueba unitaria; merge deshabilitado | PR #5 · Run #12 (`49390952241`) | ✅ |
| **E10** | Corrección de vulnerabilidades + nuevo commit | Commit `d84531f` (SQL parametrizado `?`) re-disparó PR #4, pasó 4/4 checks y fusionó a `dev` (`5356acd`) | PR #4 · Run #15 (`49392114040`) | ✅ |
| **E11** | Intento de `push` directo a rama protegida (`dev`) | GitHub rechazó la operación (`GH006: Protected branch update failed`) | Consola `git push origin temp-e11-push-test:dev` | ✅ |
| **E12** | Fallo en envío de notificación por Telegram | Error HTTP 400 sanitizado (sin token) en `2b. Notificar Telegram`; merge permaneció **bloqueado** | PR #4 · Run #11 intento 2 (`49389120291`) | ✅ |

---

### Sección 6 y 7.4 — Entregables y Preparación para Defensa Individual (15/12/2026)

#### Ya listos ✅
- [x] **6.1** Repositorio GitHub de microservicios: `https://github.com/arieleMM-dev/proyecto-devsecops-microservicios` (`v1.0.0`)
- [x] **6.2** Repositorio del modelo SEMMA v2.2.0: `https://github.com/arieleMM-dev/modelo-seguridad-semma`
- [x] **6.3** Workflow YAML en `.github/workflows/devsecops-pipeline.yml` (verificado en vivo en 19 ejecuciones)
- [x] **6.4** Branch Protection aplicado en `dev`, `test` y `main` (verificado en vivo)
- [x] **6.5** Diagramas de arquitectura en `docs/arquitectura_devsecops.md`
- [x] **6.6** `README.md` (en ambos repos) + `docs/GUIA_PIPELINE_DEVSECOPS.md`
- [x] **6.7** Reportes JSON y HTML generados y subidos en Artifacts de Actions (Runs #9, #11, #12, #15, #17, #19)
- [x] **6.9** Los 12 escenarios (`E01`–`E12`) ejecutados y trazados con PRs y Runs reales en GitHub

#### Lo único pendiente (acción grupal / manual antes de la clase del 15/12/2026) 🔜
- [ ] **6.8 Captura de Telegram:** tomar captura de pantalla de la alerta real que llegó a tu grupo de Telegram en `E02` (PR #4) para el informe/presentación.
- [ ] **7.4 Participación individual del equipo (MUY IMPORTANTE — 50 % de la nota):**
  1. `mt-arl` ya es colaborador activo; falta que `afvillacres` acepte la invitación pendiente en GitHub.
  2. `.github/CODEOWNERS` ya tiene a `@arieleMM-dev @afvillacres @mt-arl` en `dev`, `test` y `main` (PR #10 → #11 → #12); solo falta marcar **Require review from Code Owners** en *Branch Protection* (cierra al 100 % el punto 4.2 #9).
  3. Que **cada integrante** (`mt-arl` y `afvillacres`) cree al menos 1 rama `feature/<su-cambio>` desde `dev`, haga su commit y abra su Pull Request hacia `dev` (para que sus commits y PRs queden evidenciados en GitHub como exige la Sección 7.4).
- [ ] **Higiene del Bot Telegram:** rotar el token en `@BotFather` y actualizar `TELEGRAM_BOT_TOKEN` en GitHub Secrets + activar **Group Privacy → Turn on**.
- [ ] **Defensa en vivo:** cada integrante debe poder explicar y demostrar en vivo un PR bloqueado por vulnerabilidad, un salto de rama bloqueado y un ajuste al YAML/modelo.
