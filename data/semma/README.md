# Corpus SEMMA y diccionario de datos

El CSV canónico integra los registros ya entregados y los de la ampliación. Los nuevos registros usan el prefijo `expanded-`. [El generador de ampliación](../../investigacion/ampliacion.py) conserva la definición explícita de los pares y las referencias o contratos de donde se derivan. El [resultado de Explore](../../notebooks/02_Explore.ipynb) resume los recuentos finales.

| Procedencia | Criterio |
| --- | --- |
| Adaptaciones de documentación | Estados contrastados de bibliotecas de Python, TypeScript y JavaScript y de formatos de configuración. La fuente primaria figura por registro. |
| Contratos de ejemplo | Cada par cambia el control conservando su contexto. Los nombres de opciones propias de una aplicación se interpretan con las precondiciones anotadas. |
| Selección previa | 60 pares/observaciones de Python y JavaScript seleccionados de `fb45137eb9300919e8a88759b8ea5d33b5441f67` de VulnMiner, solo en entrenamiento. |
| Código real del equipo | 5 observaciones defensivas de AUTH + STEGO, con archivo, línea y huella SHA-256 del archivo origen. |

La ampliación toma ejemplos semánticos de fuentes primarias y crea fragmentos nuevos. [OWASP Benchmark](https://owasp.org/projects/benchmark) y [NIST SARD](https://samate.nist.gov/SARD/) se consideraron como fuentes de contraste. El CSV identifica las adaptaciones de documentación, los contratos y las observaciones de código real.

## Interpretación de las etiquetas

- **Propiedad** · La operación se refiere a objetos privados y el contrato del escenario aplica la validación indicada. Las filas siguen el criterio de [autorización a nivel de objeto de OWASP](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/).
- **Diagnóstico** · El escenario supone un despliegue expuesto donde el diagnóstico detallado puede llegar a clientes.
- **Transporte** · El canal del escenario requiere TLS. Una opción de redirección, disponibilidad de TLS o versión mínima se interpreta únicamente en su ámbito. Para variables con valor por defecto, la anotación supone ausencia de una anulación en el despliegue.
- **Límites** · El escenario supone una operación sujeta a límites y un mecanismo de límite integrado. Los estados de NestJS usan perfiles de throttling configurados.
- **Expiración** · La validación se refiere a sesiones o tokens de autenticación que deben expirar. En PyJWT se declara la presencia de la claim cuando corresponde.

- **Ampliación** · Cada patrón tiene una descripción, remediación y mapeo en el [catálogo](../../modelo_seguridad/semma/catalog.py). Por ejemplo, una consulta interpolada implica riesgo cuando el dato es externo. Un destino saliente exige evidencia sobre el origen de la URL y la política real de red. Los campos ficticios de inventario, procedencia de dependencias y auditoría representan un contrato explícito del escenario.

El muestreo conserva los pares en la misma partición. Los nuevos grupos de dominios y familias se reparten entre entrenamiento, validación y prueba. Se comprobó la separación de los grupos de procedencia y de las familias declaradas, así como los duplicados normalizados. Varias plantillas documentan el mismo control con formulaciones relacionadas (por ejemplo, en un diccionario o en una llamada), por lo que el corpus sigue siendo principalmente controlado. Las métricas deben interpretarse con esa dependencia.

## Campos del CSV

| Campo | Tipo y significado |
| --- | --- |
| `id` | Identificador único de la unidad. |
| `project` | Grupo de procedencia para separar particiones. |
| `source` | Referencia documental, revisión previa o archivo de origen local con línea. |
| `path` | Ruta representativa para adaptaciones o ruta real para capturas del equipo. |
| `family` | Familia de plantilla o de control local. |
| `language` | Lenguaje o formato de la unidad. |
| `partition` | `train`, `validation` o `test`. |
| `api_context` | 1 indica que el escenario anotado corresponde a una API. |
| `is_vulnerable` | 1 para riesgo dentro del escenario y 0 para la observación benigna del control. |
| `patterns` | Patrón de riesgo, con etiquetas separadas por barra vertical. Vacío para estados benignos. |
| `owasp` | Categorías aplicables, separadas por barra vertical. |
| `content` | Fragmento de código o configuración del registro. |
| `tipo_fuente` | `adaptado_documentacion`, `contrato_aplicativo`, `reutilizado` o `real_local`. |
| `criterio` | Contexto de interpretación de la anotación. |
| `huella_archivo` | SHA-256 del archivo fuente real cuando está disponible. |

El mapeo [CWE–OWASP](cwe_owasp.csv) establece las correspondencias principales por patrón. El CWE se interpreta como referencia orientativa del patrón y puede requerir revisión según la API y la configuración efectiva. El modelo transforma únicamente `content`. En evaluación, `api_context` permite verificar las etiquetas de API; al escanear se estima el contexto con información del archivo.
