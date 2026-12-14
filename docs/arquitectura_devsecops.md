# Arquitectura del Pipeline DevSecOps (Proyecto Integrador Parcial II)

> **Solución:** `modelo-seguridad` v2.2.0 + GitHub Actions + Telegram Bot API  
> **Principios aplicados:** *Secure by Design*, *Shift Left Security*, *Fail-Closed* e integración continua segura (*DevSecOps*).

---

## 1. Arquitectura General del Sistema (Sección 4.1)

```mermaid
flowchart LR
    DEV["Desarrolladores<br/>(Ramas feature/*)"] -->|Commit / Push| GH["Repositorio GitHub<br/>(Cualquier proyecto de microservicios)"]
    GH -->|Pull Request| GHA["GitHub Actions<br/>(devsecops-pipeline.yml)"]

    subgraph PIPELINE["Pipeline DevSecOps (Permisos: contents: read)"]
        direction TB
        J1["1. Validar ramas<br/>(check-branch)"] --> J2["2. Análisis SEMMA<br/>(scan --base --fail-on critica,alta)"]
        J2 -->|Código 0: Aprobado| J4["3. Controles DEV<br/>(Compilación, Unitarias, Integración)"]
        J4 -->|Si destino = test o main| J5["4. Controles TEST<br/>(Funcionales, API, Auth/Authz)"]
        J5 -->|Si destino = main| J6["5. Validación Final MAIN<br/>(Escaneo completo + procedencia test)"]
        J2 -->|Artefacto JSON/HTML| ART["Artefactos CI<br/>(analisis.json / analisis.html)"]
        J1 & J2 & J4 & J5 & J6 --> GATE["Veredicto DevSecOps<br/>(Check Obligatorio)"]
    end

    GHA --> J1
    J2 -.->|Código 1 o 2: Bloqueo| J3["2b. Notificar Telegram<br/>(Job aislado sin checkout de PR)"]
    ART -.->|Descarga solo JSON| J3
    SEC["GitHub Secrets<br/>(TELEGRAM_BOT_TOKEN,<br/>TELEGRAM_CHAT_ID)"] -.->|Acceso exclusivo| J3
    J3 -->|HTTPS POST| TG["Telegram Bot API"]
    TG -->|Alerta 10 campos<br/>sin código fuente| TEAM["Grupo Telegram<br/>del Equipo"]

    GATE -->|Exitoso| MERGE["Merge Habilitado"]
    GATE -->|Fallido / Error| BLOCK["Merge Bloqueado"]
```

---

## 2. Flujo Obligatorio de Ramas y Políticas de Protección (Sección 4.2)

```mermaid
flowchart LR
    F["feature/*<br/>(Ramas temporales)"] -->|PR Permitido| D["dev<br/>(Protegida)"]
    D -->|PR Permitido| T["test<br/>(Protegida)"]
    T -->|PR Permitido| M["main<br/>(Protegida - Versión estable)"]

    F -.->|BLOQUEADO E03| T
    F -.->|BLOQUEADO E04| M
    D -.->|BLOQUEADO E05| M
```

**Reglas técnicas aplicadas:**
1. Sin `push` directo a `dev`, `test` ni `main` (`enforce_admins: true`, `allow_force_pushes: false`, `allow_deletions: false`).
2. Toda promoción exige Pull Request y aprobación de los *Required Status Checks* (`1. Validar flujo de ramas y políticas`, `2. Análisis de vulnerabilidades (Modelo SEMMA)`, `Veredicto DevSecOps (Check obligatorio)`).
3. Protección de `.github/workflows/`, `.github/devsecops/`, `.github/CODEOWNERS` y del modelo SEMMA mediante `CODEOWNERS` (`require_code_owner_reviews: true`).

---

## 3. Contratos del Modelo SEMMA y Códigos de Salida (Sección 4.3 y Tabla 1)

```mermaid
flowchart TD
    DIFF["git diff (--base origin/destino --head HEAD)"] --> CTX["Descubrimiento de microservicios<br/>y frameworks en todo el repo"]
    CTX --> PARSE["Parser políglota AST + Bloques<br/>(12 lenguajes/formatos)"]
    PARSE --> FEAT["Extracción híbrida v4<br/>(TF-IDF + 65+ señales estructurales)"]
    FEAT --> ML["Modelo SEMMA Supervisado<br/>(Regresión Logística · 31 patrones · 4,570 features)"]
    ML --> OWASP["Clasificación OWASP Web 2025 (A01-A10)<br/>+ OWASP API 2023 (API1-API10)"]
    OWASP --> REP["Reporte JSON v4 + HTML<br/>(commit, microservicio, severidad, confianza, remediación)"]
    REP --> DEC{"¿Hallazgos bloqueantes<br/>(critica / alta)?"}
    DEC -->|No| C0["Código 0 — Exitoso<br/>(Continúa a pruebas)"]
    DEC -->|Sí| C1["Código 1 — Vulnerabilidades<br/>(Bloquea merge + alerta Telegram)"]
    ML -.->|Error / modelo corrupto / diff inválido| C2["Código 2 — Error de ejecución<br/>(Bloqueo preventivo Fail-Closed)"]
```

---

## 4. Aislamiento de Credenciales y Resiliencia en Telegram (Sección 4.5.2 y Escenario `E12`)

```mermaid
sequenceDiagram
    participant PR as Pull Request (Código no confiable)
    participant SEMMA as Job 2: analisis-seguridad-semma
    participant ART as GitHub Actions Artifacts
    participant TGJOB as Job 2b: notificar-telegram (Sin checkout PR)
    participant TG as Telegram Bot API (HTTPS)
    participant GATE as Veredicto DevSecOps

    PR->>SEMMA: Ejecuta git diff y escaneo SEMMA (sin Secrets)
    SEMMA->>ART: Sube analisis.json, analisis.html y meta.json
    SEMMA-->>GATE: Falla con código 1 (o 2) -> Merge BLOQUEADO
    SEMMA-->>TGJOB: Dispara notificación (if: always() && failure)
    TGJOB->>ART: Descarga solo JSON y metadatos
    TGJOB->>TG: POST HTTPS /sendMessage (con Secrets exclusivos, sin fragmentos de código)
    alt Telegram responde 200 OK
        TG-->>TGJOB: Mensaje enviado al grupo
    else Error de red o credenciales (Escenario E12)
        TG-->>TGJOB: Error sanitizado (token redactado) + --soft-fail
        Note over TGJOB,GATE: El fallo de Telegram se registra en logs<br/>pero NUNCA desbloquea el merge.
    end
```
