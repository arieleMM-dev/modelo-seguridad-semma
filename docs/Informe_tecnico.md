# Minería de datos para clasificar posibles vulnerabilidades en microservicios

**Laboratorio 1 · Desarrollo de Software Seguro · ESPE**  
**Herramienta** Modelo Seguridad 1.3.0

## Resumen

La herramienta implementa un clasificador supervisado para observar patrones en código fuente, definiciones de API y configuraciones de microservicios. El corpus ampliado contiene **2.329 registros etiquetados**, 1.162 vulnerables y 1.167 no vulnerables dentro de cada escenario. El modelo entrena **21 patrones asociados a las 20 categorías** de OWASP Web 2025 y API Security 2023. Random Forest obtuvo un F1 macro OWASP de **0,7938 en validación** y **0,8552 en prueba**. La maqueta de la consigna conservó las cinco categorías web y cuatro de API demostradas.

**Pregunta orientadora.** ¿En qué medida un modelo SEMMA permite identificar y clasificar posibles vulnerabilidades de microservicios según ambos catálogos OWASP? La evaluación mostró detecciones en las veinte categorías en fragmentos de prueba y diferencias al trasladar los patrones a repositorios reservados. El detalle está en las matrices, anotaciones y reportes entregados.

## Metodología

| Fase | Procedimiento y evidencia |
| --- | --- |
| Sample | Se añadieron **1.584 registros** mediante pares de controles personalizados y adaptaciones a bibliotecas actuales. El corpus completo incluye 1.586 contratos, 678 adaptaciones de documentación, 60 observaciones de VulnMiner y 5 de código real del equipo. Se conservan fuente, familia y criterio. [Dataset y fuentes](../data/semma/README.md) |
| Explore | Las visualizaciones examinan categoría, clase, lenguaje, señal, balance y longitud. El corpus incluye Python, TypeScript, JavaScript, YAML y Properties. Tiene 180 familias declaradas y no se identificaron duplicados textuales ni faltantes requeridos. [Notebook](../notebooks/02_Explore.ipynb) |
| Modify | Se limpiaron comentarios, normalizaron alias y extrajeron unigramas, bigramas, relaciones clave–estado y señales de construcción SQL. La matriz dispersa aplica TF binaria, IDF suavizado y normalización L2 con vocabulario aprendido en entrenamiento. Se conservaron grupos y familias separados entre los 1.625 registros de entrenamiento, 352 de validación y 352 de prueba. Cada variante de un contrato puede compartir semántica con otras familias. [Notebook](../notebooks/03_Modify.ipynb) · [Matriz](../evidencias/matriz-caracteristicas.csv) |
| Model | Cada algoritmo entrena un clasificador binario por patrón. Regresión logística exploró C de 0,5, 2 y 8. Random Forest exploró profundidad 4, 8 y 12 con 48 árboles y dos registros mínimos por hoja. Ambos usan pesos balanceados y semilla 42. Se probaron umbrales 0,45, 0,55, 0,65 y 0,75. Se eligió por F1 macro OWASP en validación, luego por falsos positivos y cercanía a 0,55. La salida se serializó junto al vocabulario e IDF en JSON, con equivalencia comprobada frente a scikit-learn en muestras del entrenamiento. [Notebook](../notebooks/04_Model.ipynb) · [Artefacto](../modelo_seguridad/semma/modelo.json) |
| Assess | Se calcularon precisión, recall, F1 binario y por etiqueta, F1 macro y matrices uno contra el resto. La prueba independiente se utilizó para informar resultados. Las tres maquetas se evaluaron con anotaciones por ruta, línea y categoría. [Notebook](../notebooks/05_Assess.ipynb) · [Resultados](../evidencias/evaluacion.json) |

## Arquitectura

```text
Raíz del repositorio → inventario y descubrimiento de servicios
    → unidades de código, API y configuración → extracción léxica y TF-IDF
    → clasificadores supervisados → etiquetado contextual CWE / OWASP
    → consola, JSON y HTML
```

El descubrimiento usa contextos locales de Compose, manifiestos y estructura de carpetas. Registra la raíz y el servicio más específico para cada archivo. Python y JavaScript se ejercitan en la demostración y TypeScript se incluye en el corpus. Los manifiestos y formatos de configuración se leen como texto con un subconjunto de contexto YAML. Las dependencias se inspeccionan como declaraciones de texto. No hay consulta de vulnerabilidades de paquetes ni validación completa de OpenAPI. Cada archivo informa cuántas unidades entraron al análisis. Los artefactos suministrados por el repositorio analizado se leen localmente como datos.

En la revisión final, el escáner reutiliza los tokens de cada fragmento elegible y normaliza una sola vez el texto del manifiesto para identificar frameworks. La CLI y el generador de reportes comparten la validación de archivos de salida. Las predicciones, sus explicaciones y los reportes JSON comparados conservaron sus resultados.

La asignación multietiqueta parte de los patrones predichos y aplica el mapeo documentado. Una etiqueta de API requiere contexto estimado de API. El catálogo indica qué patrones han sido entrenados en cada categoría. El HTML distingue con una insignia los cinco patrones escogidos para la consigna y facilita filtrar la ampliación. La confianza es el puntaje sin calibrar de la predicción. La severidad describe impacto condicionado al contexto de despliegue y tiene justificación propia. El HTML y el JSON incluyen identificador, microservicio, archivo, línea, problema, evidencia, categorías, CWE cuando se establece, confianza, severidad, remediación y estado.

## Resultados

| Algoritmo | F1 macro OWASP entrenamiento | Validación | Prueba | Precisión binaria prueba | Recall binario prueba | F1 binario prueba |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Regresión logística | 0,9120 | 0,7649 | 0,8904 | 0,8374 | 0,9659 | 0,8971 |
| Random Forest, seleccionado | 0,8949 | 0,7938 | 0,8552 | 0,8058 | 0,9432 | 0,8691 |

Random Forest lideró la validación y se seleccionó con profundidad máxima 4 y umbral de 0,45. La regresión logística rindió mejor en la prueba. El resultado binario del bosque fue **166 TP, 136 TN, 40 FP y 10 FN**. El F1 de versiones con diferentes conjuntos de prueba tiene un alcance distinto. Los errores y el soporte de cada categoría están en `evaluacion.json`.

| Repositorio reservado | Servicios | Archivos | TP etiqueta–ubicación | FP | FN | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Reservado | 3 | 8 | 9 | 0 | 0 | 1,0000 |
| Contraste | 2 | 4 | 6 | 2 | 3 | 0,7059 |
| Ampliado | 2 | 6 | 16 | 2 | 2 | 0,8889 |

El proyecto reservado demuestra **A01, A02, A04, A06 y A07** y **API1, API2, API4 y API8**. En la maqueta ampliada se detectaron seis categorías de API adicionales. Sus declaraciones genéricas de SQL y HTML quedaron sin clasificar en A05, aunque la prueba por fragmentos sí registró verdaderos positivos en esa categoría. Las tres maquetas se mantuvieron fuera del CSV. La revisión del repositorio proporcionado por el docente se realiza durante la sustentación.

## Comparación con HVE Core

La [skill OWASP de Microsoft HVE Core](https://github.com/microsoft/hve-core/blob/main/.github/skills/security/owasp-top-10/SKILL.md) aporta referencias de OWASP Web 2025. El reporte de demostración contrasta el modelo con una revisión documental guiada de tres archivos. Encontró **cinco coincidencias** por archivo, línea y categoría en ese alcance. La información importada conserva procedencia, alcance y huella de la instantánea. [Revisión importada](../demostracion/revision_hve.json) · [Reporte HTML](../evidencias/proyecto-reservado/analisis.html#comparacion)

La CLI ofrece una revisión automática independiente mediante `scan --hve`. Usa un GitHub Copilot CLI autenticado y referencias defensivas de una revisión fija de HVE Core. Agrupa los archivos de la misma instantánea del escaneo y valida la estructura, ubicación y categoría de cada resultado. El HTML muestra el alcance comparado y los casos exclusivos de cada método. La revisión automática exige autorización para enviar el código elegible a Copilot. Los resultados de HVE quedan fuera del entrenamiento y la evaluación SEMMA. Las diferencias requieren anotaciones independientes para estimar precisión o recall.

La revisión con HVE Core admite hasta 12 lotes de 60.000 bytes, con un máximo de 115 segundos por lote y 360 segundos en total.

## Trazabilidad de la consigna

| Requisito | Evidencia |
| --- | --- |
| RF01 · Datos | [CSV](../data/semma/dataset.csv), [diccionario y fuentes](../data/semma/README.md), [mapeo](../data/semma/cwe_owasp.csv) |
| RF02 · SEMMA | [Sample](../notebooks/01_Sample.ipynb), [Explore](../notebooks/02_Explore.ipynb), [Modify](../notebooks/03_Modify.ipynb), [Model](../notebooks/04_Model.ipynb), [Assess](../notebooks/05_Assess.ipynb) |
| RF03 · Dos algoritmos | [Entrenamiento](../investigacion/experimento.py) y [comparación](../evidencias/evaluacion.json) |
| RF04 · Código, API y configuración | [Scanner](../modelo_seguridad/semma/scanner.py) y [demostración](../demostracion/) |
| RF05 · Estándares y multietiqueta | [Catálogo](../modelo_seguridad/semma/catalog.py) y [evidencia de categorías](../evidencias/evaluacion.json) |
| RF06 · Descubrimiento | [Resultado de Compose](../evidencias/proyecto-reservado/analisis.json) y [resultado por manifiestos](../evidencias/proyecto-contraste/analisis.json) |
| RF07 · CLI | [Instalación y ejecución](../README.md) |
| RF08 · Atribución y ubicación | [Reportes HTML del proyecto reservado](../evidencias/proyecto-reservado/analisis.html) |
| RF09 · JSON y HTML | [Proyecto reservado](../evidencias/proyecto-reservado/) y [proyecto contraste](../evidencias/proyecto-contraste/) |
| RF10 · Evaluación independiente | [Anotaciones](../demostracion/anotaciones.json), [métricas y errores](../evidencias/evaluacion.json) |

La demostración se ejecuta desde la raíz del repositorio a verificar con `modelo-seguridad scan . --standards owasp2025,api2023 --format json,html --output reportes`. En la defensa conviene mostrar la atribución por servicio, un caso con doble etiqueta, el estado de verificación, la diferencia entre una categoría con patrones entrenados y un hallazgo y un error observado en los proyectos de contraste.

## Conclusiones y límites

El pipeline preparado permite reproducir el entrenamiento y aplicar el modelo sin entrenar durante la CLI. Los resultados registran detecciones en las veinte categorías de la prueba controlada y conservan la demostración mínima de la consigna. La cobertura semántica depende de la unidad de análisis y del vocabulario aprendido. La verificación de políticas entre servicios, la lógica de negocio, el monitoreo, la cadena de suministro y los controles efectivos en ejecución requieren evidencia adicional. Un resultado sin avisos debe interpretarse junto al alcance y al inventario de unidades. La mejora de mayor valor es ampliar la cantidad de repositorios independientes anotados y medir la generalización por proyecto.

## Referencias

- [OWASP Top 10:2025](https://top10.owasp.org/2025/)
- [OWASP API Security Top 10:2023](https://api-security.owasp.org/editions/2023/en/0x11-t10/)
- [OWASP Benchmark](https://owasp.org/projects/benchmark)
- [NIST Software Assurance Reference Dataset](https://samate.nist.gov/SARD/)
- Implementación local previa de VulnMiner, revisión `fb45137eb9300919e8a88759b8ea5d33b5441f67`. Se atribuyen 60 registros, el mapeo, las maquetas y el componente léxico/de descubrimiento adaptado. El corpus moderno, el experimento con Random Forest, la serialización y la integración se desarrollaron para esta entrega.
