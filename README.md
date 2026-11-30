# Modelo de seguridad

**Laboratorio de minería de datos en microservicios · Versión 1.1.0**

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

El comando de la CLI es `scan`. El informe muestra avisos de los patrones aprendidos y las categorías no evaluadas.
La instalación de la CLI usa la biblioteca estándar de Python. Las dependencias de entrenamiento están en `investigacion/requirements.txt`.
