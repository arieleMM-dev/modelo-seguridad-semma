# Minería de datos para clasificar posibles vulnerabilidades en microservicios

**Laboratorio 1 · Desarrollo de Software Seguro · ESPE**  
**Herramienta** Modelo Seguridad 1.1.0

## Resumen

La herramienta implementa un clasificador supervisado para observar patrones en código fuente, definiciones de API y configuraciones de microservicios. El corpus final contiene **745 registros etiquetados**: **370 vulnerables y 375 no vulnerables** en el escenario de cada registro. Se compararon regresión logística y Random Forest con el mismo pipeline. La regresión logística obtuvo un **F1 macro OWASP de 0,7737 en validación y 0,8307 en prueba**. En una maqueta reservada se identificaron cinco categorías web y cuatro de API. En la segunda maqueta, la exhaustividad por ubicación y etiqueta fue 0,4444.

**Pregunta orientadora.** ¿En qué medida un modelo SEMMA permite identificar y clasificar posibles vulnerabilidades de microservicios según ambos catálogos OWASP? Los resultados indican cobertura reproducible para los controles entrenados y una sensibilidad marcada a formulaciones distintas. El detalle está en las matrices, anotaciones y reportes entregados.

## Metodología

| Fase | Procedimiento y evidencia |
| --- | --- |
| Sample | Se construyeron pares de estados de controles usando documentación de FastAPI, Flask, Django, Spring Boot, NestJS y bibliotecas JWT, junto con contratos de autorización y límites de aplicación. Hay **680 adaptaciones y contratos controlados**, **60 registros seleccionados de VulnMiner** y **5 observaciones defensivas reales de AUTH + STEGO** con ruta, línea y SHA-256. Las fuentes públicas sugeridas se consideraron como referencias de evaluación. El corpus entregado conserva la procedencia textual y el criterio de cada unidad. [Dataset y fuentes](../data/semma/README.md) |
| Explore | Las visualizaciones examinan categoría, clases, lenguaje y formato, frecuencia de señales, balance por partición y longitud. Se comprobaron valores faltantes, etiquetas y duplicados. Los registros se distribuyen en 387 Python, 160 TypeScript, 72 JavaScript, 92 YAML y 34 Properties. [Notebook](../notebooks/02_Explore.ipynb) |
| Modify | Se limpiaron comentarios, se normalizaron tokens y alias, se extrajeron unigramas, bigramas y relaciones clave–estado. Los valores por defecto de plantillas de configuración se extraen como información condicional. Se usó frecuencia binaria, IDF suavizado y normalización L2. Vocabulario e IDF se ajustaron solo con entrenamiento. Las particiones contienen **545 / 100 / 100** registros y los dominios y familias declarados se mantienen separados. Las variaciones de plantillas comparten semántica y pueden favorecer la generalización aparente. [Notebook](../notebooks/03_Modify.ipynb) · [Matriz](../evidencias/matriz-caracteristicas.csv) |
| Model | Cada algoritmo entrena un clasificador binario por patrón. Regresión logística exploró C de 0,5, 2 y 8. Random Forest exploró profundidad 4, 8 y 12 con 48 árboles y dos registros mínimos por hoja. Ambos usan pesos balanceados y semilla 42. Se probaron umbrales 0,45, 0,55, 0,65 y 0,75. Se eligió por F1 macro OWASP en validación, luego por falsos positivos y cercanía a 0,55. La salida se serializó junto al vocabulario e IDF en JSON, con equivalencia comprobada frente a scikit-learn en muestras del entrenamiento. [Notebook](../notebooks/04_Model.ipynb) · [Artefacto](../modelo_seguridad/semma/modelo.json) |
| Assess | Se calcularon precisión, recall, F1 binario y por etiqueta, F1 macro y matrices uno contra el resto. La prueba independiente se utilizó para informar resultados. Las dos maquetas se evaluaron con anotaciones por ruta, línea y categoría. [Notebook](../notebooks/05_Assess.ipynb) · [Resultados](../evidencias/evaluacion.json) |

## Arquitectura

```text
Raíz del repositorio → inventario y descubrimiento de servicios
    → unidades de código, API y configuración → extracción léxica y TF-IDF
    → clasificadores supervisados → etiquetado contextual CWE / OWASP
    → consola, JSON y HTML
```

El descubrimiento usa contextos locales de Compose, manifiestos y estructura de carpetas. Registra la raíz y el servicio más específico para cada archivo. Python y JavaScript se ejercitan en la demostración y TypeScript se incluye en el corpus. Los manifiestos y formatos de configuración se leen como texto con un subconjunto de contexto YAML. Las dependencias se inspeccionan como declaraciones de texto. No hay consulta de vulnerabilidades de paquetes ni validación completa de OpenAPI. Cada archivo informa cuántas unidades entraron al análisis. Los artefactos suministrados por el repositorio analizado se leen localmente como datos.

La asignación multietiqueta parte de los patrones predichos y aplica el mapeo documentado. Una etiqueta de API requiere contexto estimado de API. El catálogo contiene las 20 categorías y declara las categorías sin evaluación. La confianza es el puntaje sin calibrar de la predicción. La severidad describe impacto condicionado al contexto de despliegue y tiene justificación propia. El HTML y el JSON incluyen identificador, microservicio, archivo, línea, problema, evidencia, categorías, CWE cuando se establece, confianza, severidad, remediación y estado.

## Resultados

| Algoritmo | F1 macro OWASP entrenamiento | Validación | Prueba | Precisión binaria prueba | Recall binario prueba | F1 binario prueba |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Regresión logística, seleccionada | 0,9088 | 0,7737 | 0,8307 | 0,7541 | 0,9200 | 0,8288 |
| Random Forest | 0,9702 | 0,7071 | 0,9048 | 0,9020 | 0,9200 | 0,9109 |

La regresión obtuvo mayor F1 macro en validación. El bosque rindió mejor en la prueba y su diferencia entre entrenamiento y validación fue mayor. Estos datos reflejan variación entre familias y no justifican cambiar la selección usando el conjunto de prueba. Para la regresión se obtuvieron **46 TP, 35 TN, 15 FP y 4 FN binarios**. Los estados benignos mal clasificados y las etiquetas omitidas están enumerados en `evaluacion.json`. Entre los factores de error están las distintas convenciones para representar límites, expiración o transporte y el uso de vocabulario genérico común entre controles.

| Repositorio reservado | Servicios | Archivos | TP etiqueta–ubicación | FP | FN | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Proyecto reservado | 3 | 8 | 9 | 0 | 0 | 1,0000 |
| Proyecto contraste | 2 | 4 | 4 | 0 | 5 | 0,6154 |

El primer proyecto aporta evidencia de **A01, A02, A04, A06 y A07** de OWASP 2025 y **API1, API2, API4 y API8** de OWASP API 2023. En el segundo se omitieron patrones de expiración, límites y transporte en `settings.js`. Son maquetas revisadas como código estático y reservadas fuera del CSV; sus métricas no certifican el comportamiento de proyectos empresariales. Los resultados sobre el repositorio que proporcione el docente deben obtenerse en la sustentación.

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

La demostración se ejecuta desde la raíz del repositorio a verificar con `modelo-seguridad scan . --standards owasp2025,api2023 --format json,html --output reportes`. En la defensa conviene mostrar la atribución por servicio, un caso con doble etiqueta, el estado de verificación, una categoría no evaluada y un error observado en la segunda maqueta.

## Conclusiones y límites

El pipeline preparado permite reproducir el entrenamiento y aplicar el modelo sin entrenar durante la CLI. Los resultados demuestran detección para patrones concretos en cinco categorías web y cuatro de API. La cobertura semántica depende de la unidad de análisis y del vocabulario aprendido. La verificación de políticas entre servicios, la lógica de negocio, el monitoreo, la cadena de suministro y los controles efectivos en ejecución requieren evidencia adicional. Un resultado sin avisos debe interpretarse junto al alcance y al inventario de unidades. La mejora de mayor valor es ampliar la cantidad de repositorios independientes anotados y medir la generalización por proyecto.

## Referencias

- [OWASP Top 10:2025](https://top10.owasp.org/2025/)
- [OWASP API Security Top 10:2023](https://api-security.owasp.org/editions/2023/en/0x11-t10/)
- [OWASP Benchmark](https://owasp.org/projects/benchmark)
- [NIST Software Assurance Reference Dataset](https://samate.nist.gov/SARD/)
- Implementación local previa de VulnMiner, revisión `fb45137eb9300919e8a88759b8ea5d33b5441f67`. Se atribuyen 60 registros, el mapeo, las maquetas y el componente léxico/de descubrimiento adaptado. El corpus moderno, el experimento con Random Forest, la serialización y la integración se desarrollaron para esta entrega.
