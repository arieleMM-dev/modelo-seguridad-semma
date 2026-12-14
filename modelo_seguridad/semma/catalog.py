"""Taxonomías versionadas y correspondencias para los patrones supervisados."""

from dataclasses import dataclass

WEB = {
    "A01:2025": "Control de acceso roto",
    "A02:2025": "Configuración de seguridad incorrecta",
    "A03:2025": "Fallas en la cadena de suministro de software",
    "A04:2025": "Fallas criptográficas",
    "A05:2025": "Inyección",
    "A06:2025": "Diseño inseguro",
    "A07:2025": "Fallas de autenticación",
    "A08:2025": "Fallas de integridad del software o los datos",
    "A09:2025": "Fallas en el registro y las alertas de seguridad",
    "A10:2025": "Manejo inadecuado de condiciones excepcionales",
}
API = {
    "API1:2023": "Autorización rota a nivel de objeto",
    "API2:2023": "Autenticación rota",
    "API3:2023": "Autorización rota a nivel de propiedades del objeto",
    "API4:2023": "Consumo de recursos sin restricciones",
    "API5:2023": "Autorización rota a nivel de función",
    "API6:2023": "Acceso sin restricciones a flujos de negocio sensibles",
    "API7:2023": "Falsificación de solicitudes del lado del servidor",
    "API8:2023": "Configuración de seguridad incorrecta",
    "API9:2023": "Inventario inadecuado de API",
    "API10:2023": "Consumo inseguro de API",
}
STANDARDS = {"owasp2025": WEB, "api2023": API}


@dataclass(frozen=True)
class Control:
    web: str
    api: str
    cwe: str
    description: str
    severity: str
    impact: str
    remediation: str


CONTROLS = {
    "ownership": Control(
        "A01:2025", "API1:2023", "CWE-283",
        "Posible desactivación de la comprobación de propiedad de objetos.",
        "alta", "Si se aplica a objetos privados, podría permitir acceso entre cuentas.",
        "Exigir autorización del lado del servidor para cada objeto y operación; "
        "revisar cómo se vincula el acceso a la identidad autenticada.",
    ),
    "debug": Control(
        "A02:2025", "API8:2023", "CWE-489",
        "Posible modo de depuración o diagnóstico detallado habilitado.",
        "media", "En un entorno expuesto, el diagnóstico puede revelar detalles internos.",
        "Desactivar la depuración en despliegues y enviar diagnósticos detallados "
        "a registros internos con control de acceso.",
    ),
    "transport": Control(
        "A04:2025", "", "CWE-319",
        "Posible política de transporte sin cifrado obligatorio.",
        "media", "Si el canal transporta información sensible, su confidencialidad puede verse afectada.",
        "Exigir HTTPS/TLS en la comunicación y comprobar la configuración efectiva "
        "en el proxy y en los servicios internos.",
    ),
    "rate_limit": Control(
        "A06:2025", "API4:2023", "CWE-799",
        "Posible desactivación o ausencia de un límite declarado de frecuencia.",
        "media", "Las operaciones costosas podrían afectar la disponibilidad del servicio.",
        "Definir límites por identidad y operación, aplicarlos de forma centralizada "
        "y revisar los límites efectivos del gateway.",
    ),
    "expiration": Control(
        "A07:2025", "API2:2023", "CWE-613",
        "Posible política que omite la expiración de sesión o token.",
        "alta", "Si controla sesiones activas, puede prolongar el uso de una sesión comprometida.",
        "Exigir expiración explícita, verificarla del lado del servidor y definir "
        "invalidación y renovación según el flujo de autenticación.",
    ),
    "supply_chain": Control(
        "A03:2025", "", "",
        "Dependencias sin verificación de procedencia.",
        "alta", "Un artefacto no aprobado puede llegar a la compilación o al despliegue.",
        "Exigir procedencia verificable, fijar dependencias y comprobar firma o digest en el pipeline.",
    ),
    "sql_binding": Control(
        "A05:2025", "", "CWE-89",
        "Consultas SQL sin enlace de parámetros.",
        "alta", "Si la entrada externa se incorpora a la consulta, puede alterar su estructura.",
        "Pasar valores como parámetros del controlador y controlar identificadores dinámicos mediante listas permitidas.",
    ),
    "html_escape": Control(
        "A05:2025", "", "CWE-79",
        "Salida HTML sin escape contextual.",
        "alta", "Un dato no confiable renderizado como HTML puede ejecutar contenido en el navegador.",
        "Escapar según el contexto de salida y reservar HTML sin escape para contenido revisado y sanitizado.",
    ),
    "data_integrity": Control(
        "A08:2025", "", "CWE-345",
        "Artefactos o eventos sin verificación de integridad.",
        "alta", "El receptor podría aceptar datos alterados o de procedencia no verificada.",
        "Comprobar firmas con claves de confianza antes de usar artefactos o procesar eventos.",
    ),
    "audit_logging": Control(
        "A09:2025", "", "CWE-778",
        "Registro de sucesos de seguridad deshabilitado.",
        "media", "Las acciones sensibles pueden quedar sin trazabilidad ni señal para alertas.",
        "Registrar acciones sensibles y rechazos de autorización. Proteger los registros y vincularlos a alertas.",
    ),
    "fail_open": Control(
        "A10:2025", "", "CWE-636",
        "Permiso concedido al fallar una comprobación.",
        "alta", "Una excepción en el control puede terminar concediendo acceso.",
        "Denegar la operación protegida cuando la política falle y registrar el incidente sin revelar detalles al cliente.",
    ),
    "property_access": Control(
        "A01:2025", "API3:2023", "CWE-915",
        "Campos sensibles sin autorización por propiedad.",
        "alta", "La entrada o salida podría incluir propiedades fuera de los permisos del usuario.",
        "Usar listas de campos permitidos y autorizar propiedades sensibles del lado del servidor.",
    ),
    "function_access": Control(
        "A01:2025", "API5:2023", "CWE-862",
        "Operación sensible sin requisito de privilegios.",
        "alta", "Una cuenta con permisos ordinarios podría ejecutar funciones administrativas.",
        "Aplicar controles de rol y permisos específicos en el servidor para cada operación sensible.",
    ),
    "business_flow": Control(
        "A06:2025", "API6:2023", "",
        "Flujo sensible sin controles contra abuso automatizado.",
        "media", "La automatización puede afectar reservas, cupones o disponibilidad del flujo.",
        "Aplicar límites y controles de abuso específicos de la operación y de la identidad.",
    ),
    "outbound_destination": Control(
        "A01:2025", "API7:2023", "CWE-918",
        "Destino de solicitud saliente sin restricciones.",
        "alta", "Si un cliente controla el destino, el servicio podría iniciar solicitudes fuera de su ámbito autorizado.",
        "Validar esquemas y destinos permitidos, volver a validar redirecciones y restringir la red saliente.",
    ),
    "api_inventory": Control(
        "A02:2025", "API9:2023", "",
        "Rutas o versiones fuera del inventario de API.",
        "media", "Una versión sin inventario puede seguir expuesta y quedar fuera de la gestión de seguridad.",
        "Registrar rutas y versiones desplegadas, identificar su propietario y retirar las obsoletas.",
    ),
    "upstream_validation": Control(
        "A08:2025", "API10:2023", "CWE-20",
        "Respuesta de API externa aceptada sin validar.",
        "alta", "El microservicio puede usar datos externos con tipos, campos o valores inesperados.",
        "Validar esquema, límites y estado de la respuesta antes de incorporarla al flujo del servicio.",
    ),
    "jwt_signature": Control(
        "A07:2025", "API2:2023", "CWE-347",
        "Firma JWT posiblemente omitida.",
        "alta", "Un token sin firma verificada carece de garantía de autenticidad.",
        "Verificar firma, algoritmo esperado, emisor y audiencia antes de aceptar un JWT.",
    ),
    "tls_peer": Control(
        "A04:2025", "API10:2023", "CWE-295",
        "Validación del certificado del servidor deshabilitada.",
        "alta", "La conexión puede aceptar un interlocutor sin identidad comprobada.",
        "Mantener la verificación TLS y configurar la autoridad certificadora autorizada.",
    ),
    "session_cookie": Control(
        "A04:2025", "", "CWE-614",
        "Cookie de sesión sin atributo Secure.",
        "media", "El navegador podría enviar la cookie a través de un canal sin TLS.",
        "Marcar la cookie de sesión como Secure y exigir HTTPS en el servicio.",
    ),
    "request_size": Control(
        "A06:2025", "API4:2023", "CWE-770",
        "Límite de tamaño de solicitudes deshabilitado o excesivo.",
        "media", "Los cuerpos o archivos grandes pueden consumir memoria o almacenamiento.",
        "Limitar tamaño y frecuencia en gateway y aplicación, y rechazar temprano entradas excesivas.",
    ),
    "hardcoded_secret": Control(
        "A04:2025", "API2:2023", "CWE-798",
        "Credencial, clave secreta o token codificado directamente en el código fuente.",
        "critica", "Cualquier persona con acceso al repositorio puede comprometer autenticación, firmas o servicios externos.",
        "Mover secretos a variables de entorno o un gestor de secretos (Vault, KMS, GitHub Secrets) y rotar las claves expuestas.",
    ),
    "weak_crypto": Control(
        "A04:2025", "", "CWE-327",
        "Uso de algoritmo criptográfico débil, obsoleto o generador pseudoaleatorio inseguro.",
        "alta", "Permite colisiones, descifrado por fuerza bruta o predicción de tokens y contraseñas.",
        "Usar Argon2id/bcrypt/scrypt para contraseñas, SHA-256/SHA-3, AES-GCM y CSPRNG (secrets, crypto.randomBytes, SecureRandom).",
    ),
    "command_injection": Control(
        "A05:2025", "", "CWE-78",
        "Posible inyección de comandos del sistema operativo mediante entrada dinámica o shell.",
        "critica", "Un atacante podría ejecutar comandos arbitrarios en el servidor o contenedor.",
        "Evitar shell=True o invocación de intérpretes; pasar argumentos en arreglos fijos y validar entradas contra listas permitidas.",
    ),
    "code_injection": Control(
        "A05:2025", "", "CWE-94",
        "Evaluación o ejecución dinámica de código potencialmente controlado por entrada externa.",
        "critica", "Permite ejecución remota de código (RCE) dentro del proceso del microservicio.",
        "Eliminar eval/exec/new Function sobre datos externos y reemplazarlos por parsers seguros o lógica declarativa.",
    ),
    "path_traversal": Control(
        "A01:2025", "", "CWE-22",
        "Acceso a archivos con ruta derivada de entrada externa sin normalización ni confinamiento.",
        "alta", "Un atacante podría leer o sobrescribir archivos arbitrarios fuera del directorio permitido.",
        "Resolver la ruta canónica, verificar que pertenezca al directorio base permitido y rechazar secuencias '..' o rutas absolutas.",
    ),
    "unsafe_deserialization": Control(
        "A08:2025", "", "CWE-502",
        "Deserialización insegura de datos potencialmente no confiables.",
        "critica", "Puede conducir a ejecución remota de código o alteración crítica del estado interno.",
        "Usar formatos seguros como JSON o yaml.safe_load; evitar pickle, marshal, ObjectInputStream o unserialize sobre datos externos.",
    ),
    "cors_misconfig": Control(
        "A02:2025", "API8:2023", "CWE-942",
        "Configuración CORS excesivamente permisiva (comodín '*' o reflexión sin lista blanca).",
        "media", "Sitios externos podrían realizar solicitudes no autorizadas hacia la API del microservicio.",
        "Restringir Access-Control-Allow-Origin a dominios explícitos de confianza y nunca combinar '*' con credenciales.",
    ),
    "missing_auth": Control(
        "A07:2025", "API2:2023", "CWE-306",
        "Endpoint o manejador sensible expuesto sin verificación de autenticación.",
        "alta", "Usuarios anónimos podrían invocar operaciones de escritura o acceder a datos privados.",
        "Aplicar middleware, guard o dependencia de autenticación por defecto en todas las rutas no públicas.",
    ),
    "error_exposure": Control(
        "A10:2025", "API8:2023", "CWE-209",
        "Exposición de trazas de error, excepciones internas o detalles de BD en respuestas HTTP.",
        "media", "Revela estructura interna, rutas, consultas SQL o versiones que facilitan ataques dirigidos.",
        "Devolver mensajes genéricos y códigos HTTP controlados al cliente; registrar la traza completa solo en logs internos seguros.",
    ),
    "container_privilege": Control(
        "A02:2025", "", "CWE-250",
        "Contenedor o despliegue configurado con privilegios excesivos o usuario root.",
        "alta", "Si el servicio resulta comprometido, el atacante obtiene privilegios elevados o facilita el escape del contenedor.",
        "Ejecutar con usuario no privilegiado (USER appuser), desactivar privileged y limitar capacidades del kernel.",
    ),
}
LABELS = tuple(CONTROLS)
LAB_PATTERNS = frozenset({"ownership", "debug", "transport", "rate_limit", "expiration"})
LAB_CODES = frozenset(code for label in LAB_PATTERNS
                      for code in (CONTROLS[label].web, CONTROLS[label].api) if code)



def categories(label, api_context):
    control = CONTROLS[label]
    codes = (control.web,)
    return codes + (control.api,) if api_context and control.api else codes
