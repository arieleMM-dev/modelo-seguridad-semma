# Modelo de seguridad

**Laboratorio de minería de datos en microservicios · Versión 1.3.0**

La CLI descubre servicios, lee código, definiciones de API y configuración, y aplica un clasificador multietiqueta entrenado con SEMMA. El escaneo funciona localmente con el modelo serializado. El modo del laboratorio es `scan`.

## Ejecutar la entrega

Desde la carpeta `modeloSeguridad`, instala el programa con Python 3.14 en Windows.

```powershell
py -3.14 -m venv .venv --without-pip
py -3.14 -m pip --python .venv install .
$modelo = (Resolve-Path .\.venv\Scripts\modelo-seguridad.exe).Path
Set-Location .\demostracion\proyecto-reservado
& $modelo scan . --standards owasp2025,api2023 --format json,html --output reportes
```

Puedes sustituir `Set-Location` por la ruta de cualquier repositorio local. Los reportes quedan en la ruta indicada por `--output`; usa otro nombre de carpeta para repetir la ejecución sin sobreescribir uno anterior. El mismo escaneo funciona con `python -m modelo_seguridad scan .` desde un entorno que tenga instalado el paquete.

## Entregables del laboratorio

| Propósito | Entregable |
| --- | --- |
| Datos | [Dataset etiquetado](data/semma/dataset.csv), [fuentes y diccionario](data/semma/README.md), [correspondencias CWE–OWASP](data/semma/cwe_owasp.csv) |
| Metodología | [Cinco notebooks SEMMA con salidas](notebooks/) |
| Código reproducible | [Muestreo y experimento](investigacion/) |
| Inferencia | [Paquete SEMMA y modelo serializado](modelo_seguridad/semma/) |
| Evaluación | [Resultados y errores](evidencias/evaluacion.json), [matriz de características](evidencias/matriz-caracteristicas.csv) |
| Demostración | [Proyectos reservados y anotaciones](demostracion/), [informes de evaluación](evidencias/) |
| Informe | [Informe técnico y trazabilidad de la consigna](docs/Informe_tecnico.md) |

Para reproducir el entrenamiento, usa un entorno de investigación con las dependencias declaradas. Ejecuta desde la raíz de este repositorio.

```powershell
py -3.14 -m pip install -r investigacion/requirements.txt
py -3.14 -m investigacion.experimento
py -3.14 -m investigacion.notebooks
.\.venv\Scripts\python.exe -B -m unittest -v
```

El entrenamiento lee el CSV entregado. `investigacion.muestreo` reproduce también su ensamblado cuando se dispone de las fuentes locales originales. Para actualizar el artefacto de una CLI ya instalada después de reentrenar, vuelve a instalar el paquete.

## Alcance del análisis

El catálogo incluye las 20 categorías de OWASP Web 2025 y API 2023. Los avisos de los cinco patrones de la demostración llevan la marca roja **Consigna** y también se pueden filtrar. El resto de patrones amplía la detección. Cada patrón cubre formulaciones concretas y requiere verificación. Las métricas por categoría y por proyecto están en `evidencias/evaluacion.json`.
La instalación de la CLI usa la biblioteca estándar de Python. Las dependencias de entrenamiento están en `investigacion/requirements.txt`.


## Comparación automática con Microsoft HVE Core

Añade `--hve` al escaneo para ejecutar la revisión estática con GitHub Copilot y las referencias defensivas de [OWASP Web 2025 de HVE Core](https://github.com/microsoft/hve-core/tree/5e9d0dbb195cdbf4390c1d2d879756145f547d64/.github/skills/security/owasp-top-10). La CLI usa los archivos de la misma instantánea que analizó el modelo supervisado. La revisión usa una cuenta de GitHub Copilot autenticada. Para configurar el equipo por primera vez, [instala Copilot CLI](https://docs.github.com/en/copilot/how-tos/copilot-cli/set-up-copilot-cli/install-copilot-cli) y ejecuta `copilot login`.

Desde este repositorio en CMD, sustituye la ruta por la del proyecto.

```cmd
py -3.14 -m modelo_seguridad scan "C:\ruta\de\tu-proyecto" --hve --output "reportes\mi-proyecto"
```

Abre `analisis.html` y entra a **Comparación con HVE Core**. El informe muestra coincidencias y discrepancias por archivo, línea y categoría web dentro del alcance compartido. En el JSON, `revision_hve` registra el estado, la revisión de la skill y el alcance. `comparacion_skill` contiene los resultados comparados cuando Copilot entregó una respuesta válida.

`--hve` envía a Copilot texto de los archivos elegibles. Úsalo con repositorios cuyo código puedas compartir con ese servicio. La revisión excluye nombres comunes de archivos de credenciales y oculta líneas con patrones evidentes de secretos. El reporte registra exclusiones por tamaño, alcance o errores. Un fallo de Copilot conserva los resultados del modelo y marca la segunda revisión como no disponible. Para el flujo académico local, ejecuta `scan` sin `--hve`.

El modo `--comparar-skill REVISION.json` permite abrir revisiones previas, como la revisión documental entregada en la maqueta. El flujo `--hve` obtiene una respuesta nueva en cada ejecución.
