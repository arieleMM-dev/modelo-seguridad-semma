# Modelo de seguridad

**Laboratorio de minería de datos en microservicios · Versión 1.0.0**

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

## Analizador exploratorio conservado

El comando `analizar` conserva el rastreo estático, los informes anteriores y la comparación entre revisiones. Los fragmentos de 0.x y sus métricas se encuentran en los JSON de `data/`. La evaluación SEMMA de la entrega usa exclusivamente el CSV en `data/semma/`.

Analizador estático local de repositorios con un modelo supervisado propio. Recorre el código de una carpeta y reporta posibles problemas con archivo, línea, expresión, origen del dato cuando se conoce, motivo y corrección sugerida. El repositorio analizado se lee como texto.

### Instalar y analizar con el modo exploratorio

Se verificó en Windows con Python 3.14. Desde la carpeta `modeloSeguridad` en PowerShell:

```powershell
py -3.14 -m venv .venv --without-pip
py -3.14 -m pip --python .venv install .
.\.venv\Scripts\modelo-seguridad.exe analizar "C:\ruta\a\tu\proyecto"
```

El instalador usa el pip de Python para preparar el entorno incluso cuando `ensurepip` falla. La instalación requiere acceso al índice de paquetes. El análisis se ejecuta localmente.

## Consultar los reportes

Al finalizar un análisis, el comando guarda un Markdown en `modeloSeguridad/reportes/` y muestra la ruta completa. Con el entorno local `.venv`, la carpeta de reportes sigue dentro de `modeloSeguridad` aunque ejecutes el programa desde otra ubicación. El nombre automático incluye el proyecto y la fecha y hora del análisis.

Abre el `.md` en VS Code y presiona `Ctrl+Shift+V` para ver la vista previa. El reporte incluye gráficas de archivos analizados y operaciones señaladas por contexto, con una tabla de los valores. Conserva el `.svg` junto al `.md` para visualizar las gráficas.

Las tablas y los detalles distinguen código de aplicación, pruebas, scripts, migraciones y otros contextos según la ruta. El reporte separa el conteo de operaciones del de evidencias distintas. Cada operación incluye archivo, línea, evidencia, motivo, impacto, corrección sugerida, flujo y señales del modelo. Las estadísticas describen esa ejecución y su cobertura.

Desde la versión 0.8, cada hallazgo incluye el nombre y una explicación del CWE, la razón del estado y un gráfico de barras con el cambio del puntaje al retirar cada señal. Cada señal enlaza con la ubicación de sus tokens en la evidencia. El modelo asigna pesos a características del contexto, como el origen HTTP de un dato o su interpolación en SQL. Los tokens permiten localizar esa evidencia.

Para guardar un JSON con todos los datos del análisis, usa `--guardar` con un nombre terminado en `.json`. También puedes usar un nombre propio para un Markdown. Los nombres se guardan en la misma carpeta y los reportes existentes se conservan.

```powershell
.\.venv\Scripts\modelo-seguridad.exe analizar "C:\ruta\a\tu\proyecto" --guardar revision.json
.\.venv\Scripts\modelo-seguridad.exe analizar "C:\ruta\a\tu\proyecto" --guardar revision.md
```

### Informe HTML y comparación

Guarda un `.html` para abrir el informe en el navegador sin conexión. Las fichas incluyen la sentencia, la evidencia resaltada cuando está dentro de la sentencia, el flujo, gráficas de puntaje y aportes, y una comprobación sugerida. La tabla de cobertura permite buscar por ruta, lenguaje o control y muestra resultados como aviso, protección observada, sin avisos, excluido u omitido.

```powershell
.\.venv\Scripts\modelo-seguridad.exe analizar "C:\ruta\a\tu\proyecto" --guardar informe.html
```

Para revisar una corrección, guarda un JSON antes del cambio y pásalo como línea base al volver a analizar el mismo proyecto. Usa la misma versión del modelo en ambas ejecuciones.

```powershell
.\.venv\Scripts\modelo-seguridad.exe analizar "C:\ruta\a\tu\proyecto" --guardar antes.json
.\.venv\Scripts\modelo-seguridad.exe analizar "C:\ruta\a\tu\proyecto" --comparar .\reportes\antes.json --guardar despues.html
```

La comparación identifica avisos persistentes aunque cambien las líneas, avisos nuevos y evidencias anteriores ausentes. Una ruta sin el mismo control, un archivo del flujo omitido o una pérdida de rastreo pueden dejar la reevaluación incompleta. El estado «sin la evidencia anterior» indica el resultado de la repetición del análisis estático. Las fichas indican cómo verificar el control mediante pruebas.

Usa `--json` para emitir JSON en la terminal o en una automatización. Para mostrar el resumen de texto en la terminal sin guardar un archivo, usa `--sin-guardar`.

```powershell
.\.venv\Scripts\modelo-seguridad.exe analizar "C:\ruta\a\tu\proyecto" --json
```

La carpeta `reportes/` está excluida de Git porque los archivos pueden contener fragmentos del código analizado.

## Cobertura y ejecución

Cada análisis carga los pesos de `modelo_seguridad/modelo.json`. El comando `entrenar.py` actualiza ese archivo y se ejecuta por separado. Si utilizas la CLI instalada tras entrenar, reinstala el paquete para que el comando cargue el artefacto actualizado. Desde el código del proyecto puedes usar `python -m modelo_seguridad analizar RUTA`.

Por defecto se leen hasta 1 MiB por archivo. Usa `--max-file-mib 8`, por ejemplo, para aumentar el límite. El rango admitido es de 1 a 64 MiB. Los archivos omitidos y la cobertura por lenguaje se registran en el JSON.

Quien utilice otro sistema puede crear un entorno con `python3 -m venv .venv`, instalar con `.venv/bin/python -m pip install .` e invocar `.venv/bin/modelo-seguridad analizar /ruta/proyecto`.

## Decisiones de diseño

| Tecnología | Motivo |
|---|---|
| **Python y CLI local** | Permiten incorporar la herramienta sin cambiar el lenguaje, las dependencias ni la construcción del repositorio analizado. |
| **Tree-sitter** | Sus gramáticas reconocen sintaxis y rangos de código. El análisis puede distinguir, por ejemplo, una expresión interpolada de un comentario que contiene palabras similares. |
| **Análisis de flujo acotado** | Sigue asignaciones, argumentos y retornos sencillos. Puede conectar el origen del dato, la construcción de la consulta y la llamada que la recibe a través de funciones auxiliares importadas. |
| **Regresión logística L2 implementada en Python** | Con un corpus pequeño, permite comparar señales verificables y mostrar sus contribuciones. Los pesos se aprenden sobre datos anotados. Un LLM requeriría evaluar además la fidelidad de sus explicaciones y añadir un servicio o modelo al entorno. |
| **Artefacto JSON** | Guarda pesos, umbral, versión del esquema y huella del corpus. La inferencia carga esos datos sin volver a entrenar. |
| **OWASP Top 10:2025 y CWE** | Dan nombres comparables a los riesgos y permiten enlazar una corrección al tipo de problema. La skill HVE Core se consultó como referencia para diseñar evidencia y remediación. La aplicación funciona con su propio analizador y modelo. |

### Cobertura de esta versión

| Control | Qué busca | Lenguajes |
|---|---|---|
| CWE-89, OWASP A05:2025 | Texto SQL construido con datos de entrada. Incluye operaciones conocidas en JDBC, `database/sql`, PDO y la fachada DB de Laravel. | Python, JavaScript, JSX, TypeScript, TSX, Java, Go y PHP |
| CWE-347, OWASP A07:2025 | Opción explícita que desactiva la verificación de firma en una llamada importada de PyJWT. | Python |
| CWE-613, OWASP A07:2025 | Opción explícita que desactiva la verificación de expiración en PyJWT o jsonwebtoken. | Python, JavaScript y TypeScript |
| CWE-295, OWASP A04:2025 | Validación del certificado desactivada en Requests, HTTPX o `crypto/tls.Config`. Un verificador personalizado de Go lleva el caso a revisión. | Python y Go |
| CWE-502, OWASP A08:2025 | Uso de `pickle.loads` con datos rastreados hasta una petición. Cuando el origen es incierto, el caso queda para revisión. | Python |
| CWE-79, OWASP A05:2025 | Una entrada reconocida llega a `innerHTML` u `outerHTML` de un elemento obtenido del DOM. | JavaScript, TypeScript y TSX |
| CWE-319, OWASP A04:2025 | Scripts u hojas de estilo remotas con URL explícita HTTP. En CSS revisa `@import`. El impacto depende de cómo se sirva la página. | HTML y CSS |

El detector de SQL reconoce asignaciones locales, concatenaciones (incluido `+=` sobre una variable), plantillas, algunas operaciones de formato y entradas comunes de petición. Desde la versión 0.2, las funciones auxiliares lineales pueden incluir hasta ocho sentencias de asignación antes de devolver un valor. El analizador conserva las opciones de JWT explícitas al combinar diccionarios u objetos y deriva a revisión las opciones con sobrescrituras indeterminadas. También invalida el valor anterior cuando observa mutaciones conocidas, como `dict.update()` u `Object.assign()`. El reporte contabiliza extensiones fuera de cobertura, sintaxis no procesada y exclusiones de archivos ocultos, dependencias, compilaciones y enlaces.

En la versión 0.4, el analizador sigue funciones auxiliares entre módulos del mismo repositorio para Python y JavaScript/TypeScript, incluidos JSX y TSX. En Python reconoce `from modulo import funcion` y sus variantes con alias o ruta relativa. En JavaScript/TypeScript reconoce importaciones relativas con nombre de funciones exportadas directamente, incluidas funciones flecha declaradas con `export const`. El análisis usa los argumentos de la llamada y el retorno de la función para reconstruir el dato en su contexto. También puede seguir una cadena corta de funciones auxiliares.

La versión 0.7 lee los mapeos locales de `compilerOptions.paths` del `tsconfig.json` de la raíz. Admite `baseUrl` relativo y los patrones con un comodín final, como `@/*`. En las funciones HTTP exportadas desde `app/**/route` o `src/app/**/route` reconoce datos de la URL, el cuerpo, las cabeceras, las cookies y los parámetros de ruta. Puede seguir valores a través de `await`, desestructuración básica y funciones auxiliares reconocidas.

En Prisma puede señalar SQL construido a partir de esas entradas y pasado a `$queryRawUnsafe` o `$executeRawUnsafe`. La evidencia con mayor respaldo requiere reconocer la instancia de `PrismaClient`, por ejemplo al importarla de un módulo local con una declaración directa. La palabra `Unsafe` por sí sola es insuficiente. Se distingue el texto dinámico del SQL fijo con valores enlazados por separado. Los usos indirectos de `Prisma.raw` y los modelos de autorización quedan fuera de este control.

La versión 0.8 propaga los argumentos de una solicitud a métodos de objetos exportados y métodos estáticos de clases de JavaScript o TypeScript. El reporte muestra las llamadas que pudo seguir y los casos reconocidos de SQL fijo con datos de entrada enviados por separado. Cada archivo analizado admite cuatro niveles de métodos y hasta 64 visitas acotadas. Los usos de `this`, el despacho dinámico, los efectos complejos entre métodos y la política de acceso a un recurso requieren revisión adicional.

### Interpretar el reporte

- **Hallazgo potencial:** evidencia suficiente para el control y puntaje de al menos 65. Verificar el impacto con el contexto de la aplicación.
- **Requiere revisión:** falta contexto, la evidencia es parcial o el puntaje cae por debajo del umbral.
- **Puntaje 0–100:** salida de la regresión. Su calibración en proyectos externos está pendiente. Las contribuciones del JSON están en escala logit y representan los pesos de las señales presentes.

La evidencia incluye los tokens sintácticos del fragmento y sus rangos. `senales_modelo` vincula cada característica con su ubicación, el peso aprendido y su aporte al puntaje. El aporte compara el puntaje con y sin esa característica, manteniendo las demás fijas. Estos cambios se miden por separado y la sigmoide hace que los puntos no sean aditivos. El modelo se entrena con características de las sentencias, como el origen del dato o una opción de validación, y emite un puntaje por hallazgo.

En el JSON, `flujo` muestra los puntos donde se identificaron la entrada, la evidencia y la operación. Cada punto incluye su propio archivo y línea. La consola muestra esta secuencia cuando interviene más de un archivo. Los contadores de módulos leídos e importaciones locales sin resolver permiten ver el alcance en cada ejecución.

El seguimiento usa módulos con declaraciones sencillas y funciones con retornos que el analizador reconoce. Los alias heredados, las configuraciones anidadas de monorepos, las exportaciones indirectas, las importaciones dinámicas, CommonJS y las rutas ambiguas quedan fuera de este rastreo. Se limitan a cuatro niveles de importación y 24 módulos por archivo analizado. Los scripts embebidos en HTML, las plantillas Blade y las mutaciones arbitrarias requieren un análisis adicional. El recorrido excluye carpetas ocultas, dependencias, compilaciones, copias en `backups` y cobertura. Los hallazgos conservan su contexto de fuente o prueba por ruta. La clasificación de contexto es heurística.

## Entrenar y evaluar

Desde la raíz de este proyecto, con las dependencias instaladas:

```powershell
.\.venv\Scripts\python.exe entrenar.py
.\.venv\Scripts\python.exe -m unittest -v test_modelo
```

`data/casos.json` conserva los fragmentos originales. `data/ampliacion.json` agrega casos para los lenguajes y controles nuevos. El entrenamiento usa 34 ejemplos. La evaluación contiene 52 fragmentos controlados de grupos separados, incluidos 22 para la ampliación. Se comprueba la separación de grupos y textos idénticos. Entre los 25 casos positivos, hubo 24 detecciones y un caso enviado a revisión. Entre los 27 negativos hubo cero clasificados como hallazgo. Los casos son de desarrollo controlado y algunos orientaron correcciones.

El ejecutor escribe `modelo_seguridad/modelo.json` y `data/evaluacion.json`. En la evaluación, solo un hallazgo con evidencia suficiente cuenta como detección. Un caso vulnerable que queda para revisión cuenta como falso negativo. Un caso seguro pendiente de revisión se puede identificar también en el detalle por caso.

| Evaluación | Hallazgos correctos | Falsos positivos | Omitidos como hallazgo |
|---|---:|---:|---:|
| 22 casos originales, versión 0.1 | 9 | 0 | 1 |
| 22 casos originales, versión 0.2 | 10 | 0 | 0 |
| 8 variantes nuevas, versión 0.1 | 0 | 0 | 4 |
| 8 variantes nuevas, versión 0.2 | 3 | 0 | 1 |

La variante nueva omitida queda marcada para revisión. Su política de JWT depende de un retorno dentro de una rama.

## Comparación en proyectos locales

Se compararon las versiones 0.2 y 0.3 con las mismas exclusiones de directorios y un límite de 1 MiB por archivo.

| Proyecto | Archivos analizados en 0.2 | Archivos analizados en 0.3 | Cobertura añadida |
|---|---:|---:|---|
| AUTH + STEGO | 75 | 75 | Nuevos controles en Python y JavaScript/TypeScript |
| Subastas | 2 | 97 | 95 PHP en el proyecto Laravel |
| FincaJIRAH | 176 | 178 | 2 CSS |
| Navegación Android | 0 | 7 | 7 Java |

En la versión 0.3 se omitieron tres archivos por límites de lectura o sintaxis. El único hallazgo potencial de AUTH + STEGO correspondió a una operación de JWT en un archivo de pruebas. Estas ejecuciones miden cobertura operativa. La precisión en aplicaciones reales requiere un inventario anotado de hallazgos y casos negativos.

La versión 0.4 volvió a analizar los 75 archivos de AUTH + STEGO con los mismos resultados. En ejemplos controlados entre módulos, la versión 0.3 omitió la consulta SQL dinámica y dejó pendiente la configuración de JWT. La versión 0.4 identificó ambas como hallazgos potenciales y ubicó la evidencia en los módulos importados. La consulta parametrizada quedó sin alerta en las dos versiones. Los pesos del modelo se conservaron.

Para verificar un cambio concreto con código fuente real, el siguiente comando analiza el archivo TLS de STEGO en dos versiones. Compara la opción desactivada en una copia en memoria con el contexto TLS de la implementación real.

```powershell
.\.venv\Scripts\python.exe validar_codigo_real.py ..\App\ms-stego\app\security.py
```

Resultado observado: la variante controlada generó un hallazgo en la línea 26. La versión real con contexto TLS no generó ese hallazgo.

- [Tree-sitter para Python](https://github.com/tree-sitter/py-tree-sitter)
- [OWASP A04:2025](https://top10.owasp.org/2025/A04_2025-Cryptographic_Failures/)
- [OWASP A05:2025](https://top10.owasp.org/2025/A05_2025-Injection/)
- [OWASP A07:2025](https://top10.owasp.org/2025/A07_2025-Authentication_Failures/)
- [OWASP A08:2025](https://top10.owasp.org/2025/A08_2025-Software_or_Data_Integrity_Failures/)
- [Referencia OWASP de HVE Core](https://github.com/microsoft/hve-core/blob/main/.github/skills/security/owasp-top-10/SKILL.md)
