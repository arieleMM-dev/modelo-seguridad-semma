"""Representación híbrida léxica + estructural/AST compartida entre entrenamiento e inferencia (v4)."""

from __future__ import annotations

import math
import re

FEATURE_VERSION = 4

CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
LEXEME = re.compile(r"[a-z]+|\d+(?:\.\d+)?")
ASSIGN = re.compile(
    r"""(?P<key>[\w.-]+)["']?\s*[:=](?![=>])\s*"""
    r"""(?P<value>["'`][^"'`\n]{0,200}["'`]|[\w./:*-]+)"""
)
INLINE_COMMENT = re.compile(
    r"""(?:"[^"\\]*(?:\\.[^"\\]*)*"|'[^'\\]*(?:\\.[^'\\]*)*')|(?P<comment>\s*(?:\#|(?<!:)//).*)"""
)
DEFAULT_ENV = re.compile(r"\$\{[A-Z_][A-Z_0-9]*:([^}\s]+)\}")

# Alias conservadores: nunca colapsar palabras con semántica distinta (ej. max != limit, exp != expire)
ALIASES = {
    "ownership": "owner", "owned": "owner",
    "authorization": "authorize", "authz": "authorize",
    "verification": "verify", "validate": "verify", "validated": "verify",
    "validation": "verify", "check": "verify", "checking": "verify",
    "debugging": "debug", "diagnostics": "debug", "diagnostic": "debug",
    "tracebacks": "traceback", "stacktrace": "traceback",
    "encryption": "encrypt", "encrypted": "encrypt",
    "expiry": "expire", "expiration": "expire", "expires": "expire", "ttl": "expire", "lifetime": "expire",
    "requests": "request", "limits": "limit", "limiter": "limit", "limiting": "limit",
    "throttle": "ratelimit", "throttling": "ratelimit", "quota": "ratelimit",
    "enabled": "enable", "required": "require", "enforce": "require", "enforced": "require",
    "on": "true", "off": "false", "yes": "true", "no": "false",
    "true": "true", "false": "false", "null": "unset", "none": "unset",
    "undefined": "unset", "unlimited": "unset", "never": "unset", "infinity": "unset",
    "ssl": "tls", "always": "true",
    "privileges": "privilege", "privileged": "privilege", "permissions": "permission",
    "logs": "log", "logging": "log", "failures": "failure", "external": "upstream",
    "registry": "inventory", "trusted": "trust", "dependencies": "dependency", "consume": "use",
    "properties": "property", "fields": "field", "versions": "version", "routes": "route",
    "violations": "violation", "coupons": "coupon", "reservations": "reservation",
    "redirects": "redirect", "automation": "automated", "exceptional": "exception",
    "reject": "deny", "block": "deny", "errors": "error",
    "paths": "route", "endpoints": "endpoint",
    "placeholders": "placeholder", "parameterized": "parameter", "parameters": "parameter",
}

NEGATIVE_KEY_MODIFIERS = frozenset({
    "ignore", "skip", "disable", "disabled", "bypass", "unsafe", "insecure",
    "unverified", "without", "permit", "allow", "unrestricted",
})

SECURITY_TERMS = frozenset({
    "auth", "authenticate", "authorize", "api", "certificate", "cors", "debug",
    "encrypt", "expire", "jwt", "limit", "ratelimit", "owner", "rate",
    "request", "session", "tls", "token", "transport", "error", "admin", "allowlist",
    "assignment", "audit", "autoescape", "automated", "checkout", "unregistered",
    "cookie", "coupon", "dependency", "destination", "egress", "exception", "fail",
    "field", "hostname", "html", "integrity", "inventory", "outbound", "permission",
    "privilege", "property", "provenance", "reservation", "response", "role", "schema",
    "signature", "sql", "upload", "upstream", "webhook", "secret", "password", "passwd",
    "apikey", "credential", "private", "key", "md5", "sha1", "des", "rc4", "ecb",
    "random", "shell", "exec", "system", "spawn", "popen", "eval", "pickle", "yaml",
    "marshal", "unserialize", "serialize", "origin", "swagger", "openapi", "graphiql",
    "synchronize", "stack", "traceback", "catch", "except", "root", "latest",
    "httponly", "samesite", "secure", "select", "insert", "update", "delete", "query",
    "execute", "raw", "readfile", "sendfile", "fetch", "axios", "urllib",
    "httpx", "resttemplate", "webclient", "innerhtml", "dangerouslysetinnerhtml",
    "findall", "guard", "useguards", "depends",
    "preauthorize", "roles", "verify", "require", "enable", "rejectunauthorized",
    "insecureskipverify", "cert", "trust", "maxage", "contentsize", "filesize",
})

STATE_TERMS = frozenset({"true", "false", "unset", "zero", "number", "https", "http"})

# --- Compiled structural detectors ---
_IMPORT_LINE_RE = re.compile(
    r"""^\s*(?:import\s+|from\s+[\w.]+\s+import\s+|const\s+\w+\s*=\s*require\s*\(|let\s+\w+\s*=\s*require\s*\(|var\s+\w+\s*=\s*require\s*\(|using\s+[\w.]+;)"""
)
_DTO_VALIDATOR_RE = re.compile(
    r"""^\s*@(?:MaxLength|MinLength|Length|Max|Min|IsString|IsInt|IsNumber|IsEmail|IsBoolean|IsUUID|IsOptional|IsNotEmpty|Matches|ArrayMaxSize|ArrayMinSize)\s*\(""",
)
_SQL_VERB_RE = re.compile(r"""(?i)\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b""")
_SQL_SINK_RE = re.compile(r"""(?i)\b(?:execute|executemany|query|raw|queryRawUnsafe|executeRawUnsafe|createQuery|createNativeQuery|executeQuery|executeUpdate|QueryRow|Exec|prepare|rawQuery)\b""")
_SQL_INTERP_RE = re.compile(r"""(?i)\$queryRawUnsafe|\$executeRawUnsafe|f["'][^"']*\{|%s["']?\s*%|\.format\s*\(|\$\{[^}]+\}|["']\s*\+\s*(?:[a-zA-Z_][\w.]*|req\b|request\b)|["']\s*\.\s*\$_(?:GET|POST|REQUEST)|fmt\.Sprintf\s*\(""")
_SQL_PARAM_RE = re.compile(r"""(?i)(?:\$queryRaw`|\$executeRaw`|PreparedStatement|setString\s*\(|setInt\s*\(|\?\s*[,\)\]]|\$[1-9]\b|:[a-z_]\w*\b|%\([a-z_]\w*\)s|\b(?:execute|query)\s*\([^,\n]+,\s*(?:\(|\[|\{|values\b|params\b|args\b))""")
_NOSQL_RAW_RE = re.compile(r"""(?i)(?:\$where\b|\.(?:find|findOne|deleteOne|updateOne)\s*\(\s*(?:req\.body|req\.query|request\.json|request\.args)\s*\))""")

_CMD_SINK_RE = re.compile(
    r"""(?i)(?:\bos\.(?:system|popen)\s*\(|\bsubprocess\.(?:run|Popen|call|check_call|check_output)\s*\([^)]*(?:shell\s*=\s*True|f["']|\+|\b(?:req\.|request\.))|\bchild_process\b|\bexecSync\s*\(|(?:child_process\.|cp\.|(?<!\.))\bexec\s*\([^)]*(?:req\.|request\.|\+|f["']|\$\{)|\bRuntime\.getRuntime\(\)\.exec\s*\(|\bProcessBuilder\s*\([^)]*(?:sh|bash|cmd)|\bexec\.Command\s*\(\s*["'](?:sh|bash|cmd|powershell)["']|\b(?:shell_exec|passthru|proc_open)\s*\(|\bsystem\s*\(\s*\$_(?:GET|POST|REQUEST))"""
)
_CMD_SHELL_TRUE_RE = re.compile(r"""(?i)shell\s*=\s*True""")
_CMD_SAFE_RE = re.compile(r"""(?i)(?:shell\s*=\s*False|\bexecFile(?:Sync)?\s*\(|\bshlex\.quote\b|\bshlex\.split\b)""")

_CODE_EVAL_RE = re.compile(
    r"""(?i)(?:(?<!\.)\b(?:eval|exec)\s*\(|\bnew\s+Function\s*\(|\bvm\.runIn(?:New|This)Context\s*\(|\bScriptEngine\b.*\beval\s*\()"""
)
_CODE_SAFE_RE = re.compile(r"""(?i)(?:\bast\.literal_eval\b|\bJSON\.parse\b|\bjson\.loads\b)""")

_XSS_SINK_RE = re.compile(
    r"""(?i)(?:\.(?:innerHTML|outerHTML)\s*(?:\+?=)|\bdocument\.write(?:ln)?\s*\(|\bdangerouslySetInnerHTML\b|\bv-html\b|\brender_template_string\s*\(|\bMarkup\s*\(|\|\s*safe\b|\bautoescape\s*[:=]\s*(?:False|false)\b|\b(?:html_?escape|escape_?html)\s*[:=]\s*(?:False|false)\b|\bres\.send\s*\(\s*(?:["'`]<[^"'`]*\$\{|["']<[^"']*["']\s*\+))"""
)
_XSS_SAFE_RE = re.compile(
    r"""(?i)(?:\.(?:textContent|innerText)\s*=|\bDOMPurify\.sanitize\b|\bbleach\.clean\b|\bhtml\.escape\b|\bautoescape\s*[:=]\s*(?:True|true)\b|\b(?:html_?escape|escape_?html)\s*[:=]\s*(?:True|true)\b)"""
)

_FS_CALL_RE = re.compile(
    r"""(?i)(?:\bfs\.(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|unlink|unlinkSync)\s*\(|\bres\.(?:sendFile|download)\s*\(|\bsend_file\s*\(|\bopen\s*\(|\bFiles\.(?:readAllBytes|readString|newInputStream|write)\s*\(|\b(?:os|ioutil)\.ReadFile\s*\(|\b(?:file_get_contents|include|require)\s*\()"""
)
_USER_INPUT_RE = re.compile(
    r"""(?i)(?:\breq\.(?:params|query|body|headers|cookies)\b|\brequest\.(?:args|form|json|values|files|GET|POST|data|query_params)\b|\b\$_(?:GET|POST|REQUEST|COOKIE)\b|\b@PathVariable\b|\b@RequestParam\b|\b@RequestBody\b|\br\.URL\.Query\b|\bc\.Param\b|\bc\.Query\b|\bfile_?name\b|\bfile_?path\b|\btarget_?url\b|\bcallback_?url\b|\bwebhook_?url\b)"""
)
_PATH_CONFINED_RE = re.compile(
    r"""(?i)(?:\b(?:realpath|abspath|canonicalPath|getCanonicalPath|commonpath|secure_filename|basename)\b.*\b(?:startswith|startsWith|commonpath)\b|\bsecure_filename\s*\(|\bpath\.basename\s*\(|\bos\.path\.basename\s*\(|\bfilepath\.Base\s*\()"""
)

_DESER_UNSAFE_RE = re.compile(
    r"""(?i)(?:\b(?:c?pickle|marshal|shelve)\.(?:loads?|Unpickler)\s*\(|\byaml\.(?:unsafe_load|full_load)\s*\(|\byaml\.load\s*\((?![^)]*(?:SafeLoader|BaseLoader|CSafeLoader))|\bnew\s+ObjectInputStream\s*\(|\breadObject\s*\(|\bBinaryFormatter\b|\bunserialize\s*\(|\bnode-serialize\b|\bserialize\.unserialize\s*\(|\bjsonpickle\.decode\s*\()"""
)
_DESER_SAFE_RE = re.compile(r"""(?i)(?:\byaml\.safe_load\s*\(|\bSafeLoader\b|\bCSafeLoader\b|\bBaseLoader\b)""")

_KNOWN_SECRET_RE = re.compile(
    r"""(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/]+:[^@\s$\{]{5,}@[^\s/"']+)"""
)
_SECRET_ASSIGN_RE = re.compile(
    r"""(?i)\b(?:jwt_?secret|api_?key|secret_?key|private_?key|client_?secret|access_?token|auth_?token|db_?pass(?:word)?|database_?password|signing_?key|encryption_?key|master_?key|aws_secret_access_key|telegram_bot_token|password|passwd|pwd|secret)\b["']?\s*[:=]\s*["']([^"'\n]{6,160})["']"""
)
_SECRET_PLACEHOLDER_RE = re.compile(
    r"""(?i)^(?:changeme|change[_-]?me|example|sample|test|dummy|fake|placeholder|todo|xxx+|your[_-]|replace[_-]|<[^>]+>|\$\{[^}]+\}|%\([^)]+\)s|\*+|none|null|empty|secret|password|dev|local|localhost|redactado|omitido)$"""
)
_SECRET_ENV_RE = re.compile(
    r"""(?i)(?:\bos\.(?:environ|getenv)\b|\bprocess\.env\b|\bconfigService\.get\b|\bSystem\.getenv\b|\bos\.Getenv\b|\benv\s*\(|\bsecretsmanager\b|\bvault\b|\$\{[A-Z0-9_]+\})"""
)
_HASH_DIGEST_FIELD_RE = re.compile(
    r"""(?i)["']?(?:sha256|sha512|sha1|md5|checksum|digest|fingerprint|etag|commit_?sha)["']?\s*[:=]\s*["'][a-f0-9]{16,128}["']"""
)

_WEAK_HASH_RE = re.compile(
    r"""(?i)(?:\bhashlib\.(?:md5|sha1)\b|\bcreateHash\s*\(\s*["'](?:md5|sha1)["']|\bMessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["']|\b(?:md5|sha1)\.(?:New|Sum)\s*\(|\b(?:md5|sha1)\s*\(\s*\$|\bMD5\.Create\b|\bSHA1\.Create\b)"""
)
_WEAK_CIPHER_RE = re.compile(
    r"""(?i)(?:\b(?:DES|3DES|TripleDES|RC4|ARC4|Blowfish)\b|AES/ECB|MODE_ECB|des-ede|bf-cbc)"""
)
_INSECURE_PRNG_RE = re.compile(r"""(?i)(?:\bMath\.random\s*\(|\brandom\.(?:random|randint|choice|choices)\s*\(|\bnew\s+Random\s*\(|\brand\.(?:Intn|Float64)\s*\()""")
_CRYPTO_CONTEXT_RE = re.compile(r"""(?i)\b(?:token|secret|key|password|passwd|session|nonce|salt|otp|csrf|reset|verify|auth|hash|cipher|encrypt)\b""")
_STRONG_CRYPTO_RE = re.compile(r"""(?i)(?:\bargon2\b|\bbcrypt\b|\bscrypt\b|\bpbkdf2\b|\bsha256\b|\bsha384\b|\bsha512\b|AES[-_/]?GCM|MODE_GCM|\bsecrets\.token_|\bcrypto\.randomBytes\b|\bSecureRandom\b|\bcrypto/rand\b|\brandomUUID\b)""")

_JWT_NO_VERIFY_RE = re.compile(
    r"""(?i)(?:verify_signature["']?\s*[:=]\s*(?:False|false)|algorithms?\s*[:=]\s*[\[\s"']*none\b|alg["']?\s*[:=]\s*["']none["']|\bjwt\.decode\s*\([^)]*verify\s*=\s*False|\bjwt\.decode\s*\(\s*(?:token|auth|req\.|bearer|raw_?token|access_?token)\s*\)|\bparseClaimsJwt\s*\(|\bverify_jwt_signature\s*[:=]\s*(?:False|false)|\bjwt_?verify\s*[:=]\s*(?:False|false))"""
)
_JWT_STRATEGY_BLOCK_RE = re.compile(
    r"""(?is)(?:ExtractJwt\.fromAuthHeader|PassportStrategy\s*\(\s*Strategy\s*\)|super\s*\(\s*\{[^}]*secretOrKey)"""
)
_JWT_VERIFIED_RE = re.compile(
    r"""(?i)(?:\bjwt\.verify\s*\(|verify_signature["']?\s*[:=]\s*(?:True|true)|algorithms?\s*[:=]\s*\[[^\]]*(?:RS256|ES256|HS256|PS256)|\bparseClaimsJws\s*\(|\bverify_jwt_signature\s*[:=]\s*(?:True|true))"""
)

_EXP_DISABLED_RE = re.compile(
    r"""(?i)(?:\bignoreExpiration\s*[:=]\s*(?:True|true)|\bverify_exp["']?\s*[:=]\s*(?:False|false)|\b(?:require_?expir\w*|enforce_?expir\w*|session_?expir\w*|token_?expir\w*|check_?expir\w*)\s*[:=]\s*(?:False|false|None|null|0)\b|\b(?:ttl|session_?ttl|token_?ttl|session_?timeout|expires_?in)\s*[:=]\s*(?:0|None|null|false|False|["'](?:never|none|unlimited)["']))"""
)
_EXP_ENFORCED_RE = re.compile(
    r"""(?i)(?:\bignoreExpiration\s*[:=]\s*(?:False|false)|\bverify_exp["']?\s*[:=]\s*(?:True|true)|\b(?:require_?expir\w*|enforce_?expir\w*|check_?expir\w*)\s*[:=]\s*(?:True|true)|\bexpiresIn\s*[:=]\s*["']?\d+[smhd]|\btimedelta\s*\(\s*(?:minutes|seconds|hours)\s*=\s*[1-9])"""
)

_TLS_DISABLED_RE = re.compile(
    r"""(?i)(?:\bverify\s*=\s*False\b|\brejectUnauthorized\s*[:=]\s*(?:False|false)|\bNODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*["']?0["']?|\bInsecureSkipVerify\s*[:=]\s*(?:True|true)|\bCERT_NONE\b|\bcheck_hostname\s*[:=]\s*(?:False|false)|\bCURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)|\b(?:verify_?tls|verify_?ssl|verify_?cert\w*|tls_?verify|ssl_?verify|validate_?cert\w*)\s*[:=]\s*(?:False|false))"""
)
_TLS_ENABLED_RE = re.compile(
    r"""(?i)(?:\bverify\s*=\s*True\b|\brejectUnauthorized\s*[:=]\s*(?:True|true)|\bInsecureSkipVerify\s*[:=]\s*(?:False|false)|\bCERT_REQUIRED\b|\b(?:verify_?tls|verify_?ssl|verify_?cert\w*|tls_?verify|ssl_?verify)\s*[:=]\s*(?:True|true))"""
)

_TRANSPORT_INSECURE_RE = re.compile(
    r"""(?i)(?:[\w.]*(?:require_?https|enforce_?https|enforce_?tls|require_?tls|force_?ssl|ssl_?redirect|encrypt_?transport|transport_?encryption|tls_?required|https_?only|transport_?tls)\s*[:=]\s*(?:False|false)|[\w.]*(?:transport_?protocol|api_?protocol)\s*[:=]\s*["']http["']|["']http://(?!localhost\b|127\.0\.0\.1\b|0\.0\.0\.0\b|example\.com\b|www\.w3\.org\b|schemas\.)[a-z0-9.-]+(?::\d+)?/)"""
)
_TRANSPORT_SECURE_RE = re.compile(
    r"""(?i)(?:[\w.]*(?:require_?https|enforce_?https|enforce_?tls|require_?tls|force_?ssl|ssl_?redirect|encrypt_?transport|transport_?encryption|tls_?required|https_?only|transport_?tls)\s*[:=]\s*(?:True|true)|Strict-Transport-Security)"""
)

_COOKIE_INSECURE_RE = re.compile(
    r"""(?i)(?:\bSESSION_COOKIE_SECURE\s*[:=]\s*(?:False|false)|\bSESSION_COOKIE_HTTPONLY\s*[:=]\s*(?:False|false)|\b(?:cookie|session)[^\n]{0,80}\b(?:secure|http_?only)\s*[:=]\s*(?:False|false)|\b(?:set_cookie|res\.cookie|setSecure)\s*\([^)]*(?:secure\s*[:=]\s*(?:False|false)|http_?only\s*[:=]\s*(?:False|false)|false\s*\)))"""
)
_COOKIE_SECURE_RE = re.compile(
    r"""(?i)(?:\bSESSION_COOKIE_SECURE\s*[:=]\s*(?:True|true)|\b(?:cookie|session)[^\n]{0,80}\bsecure\s*[:=]\s*(?:True|true))"""
)

_CORS_WILDCARD_RE = re.compile(
    r"""(?i)(?:Access-Control-Allow-Origin["']?\s*[:=,]\s*["']\*["']|\b(?:allow_origins|allowed_origins|allowedOrigins|origins?)\s*[:=]\s*(?:\[\s*["']\*["']\s*\]|["']\*["'])|@CrossOrigin\s*\(\s*(?:origins\s*=\s*)?["']\*["']|\bcors\s*\(\s*\{\s*origin\s*:\s*(?:true|["']\*["']))"""
)
_CORS_UNSAFE_ENV_RE = re.compile(
    r"""(?i)\borigin\s*:\s*process\.env\.[A-Z0-9_]+\s*\?\.\s*split\s*\([^)]*\)(?!\s*(?:\?\?|\|\|))"""
)
_CORS_SAFE_RE = re.compile(
    r"""(?i)(?:\b(?:allow_origins|allowed_origins|allowedOrigins|origin)\s*[:=]\s*(?:\[\s*["']https://|ALLOWED_ORIGINS|corsOrigins|config)|\borigin\s*:\s*process\.env\.[A-Z0-9_]+\s*\?\.\s*split\s*\([^)]*\)\s*(?:\?\?|\|\|))"""
)

_DEBUG_ENABLED_RE = re.compile(
    r"""(?i)(?:\bDEBUG\s*[:=]\s*(?:True|true)\b|\bapp\.run\s*\([^)]*debug\s*=\s*True|\bFastAPI\s*\([^)]*debug\s*=\s*True|\bsynchronize\s*[:=]\s*(?:True|true)\b|[\w.]*(?:debug_?output|debug_?mode|debug_?enabled|detailed_?errors|diagnostic_?mode|diagnostics_?enabled|expose_?stacktrace|include_?stacktrace|flask_?debug)\s*[:=]\s*(?:True|true))"""
)
_DEBUG_DISABLED_RE = re.compile(
    r"""(?i)(?:\bDEBUG\s*[:=]\s*(?:False|false)\b|\bsynchronize\s*[:=]\s*(?:False|false)\b|[\w.]*(?:debug_?output|debug_?mode|debug_?enabled|debug_?switch|detailed_?errors|diagnostic_?mode|diagnostics_?enabled)\s*[:=]\s*(?:False|false))"""
)

_DOCKER_PRIV_RE = re.compile(
    r"""(?i)(?:^\s*USER\s+(?:root|0)\b|\bprivileged\s*:\s*true\b|\brunAsUser\s*:\s*0\b|\ballowPrivilegeEscalation\s*:\s*true\b|\bnetwork_mode\s*:\s*["']?host["']?|\b(?:cap_add|add)\s*:\s*\[?[^\n\]]*\b(?:SYS_ADMIN|NET_ADMIN|ALL)\b)"""
)
_DOCKER_NONROOT_RE = re.compile(
    r"""(?i)(?:^\s*USER\s+(?!root\b|0\b)[a-z0-9_.-]+|\bprivileged\s*:\s*false\b|\brunAsNonRoot\s*:\s*true\b|\ballowPrivilegeEscalation\s*:\s*false\b|\bcap_drop\s*:\s*\[?\s*ALL\b)"""
)

_SUPPLY_UNPINNED_RE = re.compile(
    r"""(?i)(?:^\s*FROM\s+[a-z0-9._/-]+:latest\b|\bimage\s*:\s*["']?[a-z0-9._/-]+:latest["']?|\bcurl\b[^|\n]+\|\s*(?:ba)?sh\b|\bwget\b[^|\n]+\|\s*(?:ba)?sh\b|\b(?:require_?provenance|verify_?provenance|verify_?sbom|verify_?dependencies|pin_?dependencies)\s*[:=]\s*(?:False|false)|\ballow_?untrusted_?dependencies\s*[:=]\s*(?:True|true)|["'][a-z0-9@/_-]+["']\s*:\s*["'](?:\*|latest)["'])"""
)
_SUPPLY_SAFE_RE = re.compile(
    r"""(?i)(?:@sha256:[a-f0-9]{16,}|\b(?:require_?provenance|verify_?provenance|verify_?sbom|pin_?dependencies)\s*[:=]\s*(?:True|true))"""
)

# --- Route / Handler & Absence-of-control detectors ---
_ROUTE_MARKER_RE = re.compile(
    r"""(?i)(?:@(?:Get|Post|Put|Patch|Delete|RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping)\s*\(|@(?:app|router|bp|blueprint|api)\.(?:route|get|post|put|patch|delete)\s*\(|\b(?:app|router|server|fastify|r|g|mux|echo|fiber|Route)\s*(?:\.|::)\s*(?:get|post|put|patch|delete|GET|POST|PUT|PATCH|DELETE)\s*\(|\[Http(?:Get|Post|Put|Patch|Delete))"""
)
_PUBLIC_ROUTE_RE = re.compile(
    r"""(?i)(?:/(?:health|healthz|ready|readyz|live|ping|status|metrics|login|signin|sign-in|register|signup|sign-up|logout|refresh|token|forgot-password|reset-password|verify-email|public|jwks|well-known|docs|openapi)\b|@Public\s*\(|@AllowAnonymous\b)"""
)
_MUTATING_OR_PRIVATE_ROUTE_RE = re.compile(
    r"""(?i)(?:@(?:Post|Put|Patch|Delete|PostMapping|PutMapping|DeleteMapping|PatchMapping)\b|\.(?:post|put|patch|delete|POST|PUT|PATCH|DELETE)\s*\(|/(?:users?|orders?|payments?|invoices?|accounts?|profiles?|documents?|files?|secrets?|keys?|settings?|billing|wallet|transfers?|cards?|customers?|patients?|records?)\b)"""
)
_AUTH_GUARD_RE = re.compile(
    r"""(?i)(?:@UseGuards\s*\(|@ApiBearerAuth\s*\(|@Roles\s*\(|@login_required\b|@jwt_required\b|@PreAuthorize\b|@Secured\b|@RolesAllowed\b|\[Authorize\b|Depends\s*\(\s*[\w.]*(?:auth|user|token|session|perm|jwt|principal|identity|oauth|bearer|guard)[\w.]*|Security\s*\(|BearerAuth|\b(?:authMiddleware|requireAuth|authenticate|verifyToken|verifyJwt|ensureAuthenticated|AuthGuard|JwtAuthGuard|CurrentUser|req\.user|request\.user|current_user|SecurityContextHolder|Principal|ctx\.Get\(\s*["']user|middleware\('auth'\)|auth:sanctum))"""
)
_ID_PARAM_RE = re.compile(
    r"""(?i)(?:/:[a-z_]*id\b|/\{[a-z_]*id\}|/<(?:int:|uuid:|str:)?[a-z_]*id>|\breq\.params\.(?:id|[a-z]+Id)\b|\b@Param\s*\(\s*["'][a-z_]*id["']|\b@PathVariable\b|\bc\.Param\s*\(\s*["']id["'])"""
)
_DB_ACCESS_RE = re.compile(
    r"""(?i)(?:\.(?:findById|findUnique|findOne|findFirst|findByPk|findOneBy|get|get_or_404|delete|deleteById|remove|update|save|destroy|query|execute)\s*\(|\b(?:SELECT|UPDATE|DELETE)\b|\bobjects\.get\s*\()"""
)
_OWNER_CHECK_RE = re.compile(
    r"""(?i)(?:\b(?:owner_?id|user_?id|account_?id|tenant_?id|created_?by|author_?id)\b\s*(?:===?|!==?|:|=)|\b(?:check_?owner|verify_?owner|assert_?owner|ensure_?owner|is_?owner|belongs_?to)\b|\b(?:ownerId|userId|tenantId)\s*:\s*(?:req\.user|current_user|user\.|ctx\.|principal))"""
)
_ADMIN_ROUTE_RE = re.compile(
    r"""(?i)(?:/(?:admin|internal|roles?|permissions?|privileges?|impersonate|ban|promote|grant|revoke|system|config|audit|export-all)\b|\bdef\s+(?:admin_|delete_user|promote_|grant_|revoke_|approve_|ban_|export_all)|\b(?:admin|deleteUser|promoteUser|grantRole|revokeRole|exportAllUsers)\s*\()"""
)
_ROLE_CHECK_RE = re.compile(
    r"""(?i)(?:@Roles\s*\(|RolesGuard|@PreAuthorize\b|@Secured\b|@RolesAllowed\b|\b(?:hasRole|has_role|is_admin|isAdmin|require_role|requireRole|check_permission|checkPermission|ROLE_ADMIN|user\.role\s*===?\s*["']admin|current_user\.role|PermissionsGuard|\[Authorize\s*\(\s*Roles))"""
)
_MASS_ASSIGN_RE = re.compile(
    r"""(?i)(?:\bObject\.assign\s*\([^,]+,\s*req\.body\b|\.\.\.\s*req\.body\b|\.(?:create|update|insert|save|findByIdAndUpdate|findOneAndUpdate)\s*\(\s*(?:[^,\n]+,\s*)?req\.body\s*\)|\*\*\s*request\.(?:json|get_json\(\)|data|form)|\b__dict__\.update\s*\(|\bsetattr\s*\([^,]+,\s*\w+,\s*\w+\)|\bModel::create\s*\(\s*\$request->all\(\)\s*\)|\$request->all\(\)|\b(?:allow_?mass_?assignment|unfiltered_?body)\s*[:=]\s*(?:True|true)|\b(?:enforce_?property_?auth\w*|check_?property_?access|filter_?sensitive_?fields)\s*[:=]\s*(?:False|false))"""
)
_IMPLICIT_CONV_RE = re.compile(r"""(?i)\benableImplicitConversion\s*:\s*true\b""")
_UNRESTRICTED_ISURL_RE = re.compile(r"""@IsUrl\s*\(\s*\)""")
_GUARD_FAIL_OPEN_RE = re.compile(
    r"""(?is)\bif\s*\(\s*!\s*(?:requiredRoles|requiredPermissions|roles|permissions|scopes|allowedRoles)\s*\)\s*(?:\{\s*)?return\s+true\b"""
)
_CONSOLE_RAW_ERR_RE = re.compile(
    r"""(?i)\bconsole\.(?:error|log)\s*\([^)]*(?:\bpgError\b|\bexception\b|\berr\.stack\b|\bdetail\b)"""
)
_SENSITIVE_FIELD_EXPOSE_RE = re.compile(
    r"""(?i)(?:return\s+[^\n]*\b(?:password_?hash|passwordHash|mfa_?secret|private_?key)\b|select\s*:\s*\{[^}]*\bpassword(?:_?hash|Hash)?\s*:\s*true|res\.json\s*\(\s*\{[^}]*\b(?:password|password_?hash|passwordHash|secret_?key)\s*:)"""
)
_DTO_ALLOWLIST_RE = re.compile(
    r"""(?i)(?:\bwhitelist\s*:\s*true\b|\bforbidNonWhitelisted\s*:\s*true\b|\bValidationPipe\b|\bBaseModel\b|\bPick<|\bOmit<|\$request->only\s*\(|\$request->validated\s*\(|\b(?:enforce_?property_?auth\w*|filter_?sensitive_?fields)\s*[:=]\s*(?:True|true))"""
)
_UNBOUNDED_LIST_RE = re.compile(
    r"""(?i)(?:\.(?:findAll|findMany|find)\s*\(\s*(?:\{\s*\})?\s*\)|\.objects\.all\s*\(\s*\)|\bSELECT\s+\*\s+FROM\s+\w+\s*["'`]?\s*(?:\)|;|$))"""
)
_PAGINATION_RE = re.compile(
    r"""(?i)(?:\b(?:limit|take|skip|offset|page|per_?page|page_?size|paginate|pagination|Pageable|max_?results|top)\b|@Throttle\b|\bRateLimit)"""
)
_RATELIMIT_DISABLED_RE = re.compile(
    r"""(?i)(?:[\w.]*(?:rate_?limit\w*|throttl\w*)\s*[:=]\s*(?:False|false|0|None|null|["']?(?:none|off|unlimited)["']?)|[\w.]*disable_?rate_?limit\w*\s*[:=]\s*(?:True|true))"""
)
_RATELIMIT_ENABLED_RE = re.compile(
    r"""(?i)(?:@Throttle\s*\(|\bRateLimiter\b|\bSlowApi\b|\bexpress-rate-limit\b|[\w.]*(?:rate_?limit\w*|throttl\w*)\s*[:=]\s*(?:True|true|[1-9]\d*))"""
)
_SIZE_UNBOUNDED_RE = re.compile(
    r"""(?i)(?:\b(?:max_?(?:upload|request|body|file|payload|content)_?(?:size|length)|request_?size_?limit|MAX_CONTENT_LENGTH)\s*[:=]\s*(?:False|false|0|None|null|Infinity|["']?(?:unlimited|none)["']?)|\blimit\s*:\s*["'](?:[2-9]\d{2,}mb|\d+gb|unlimited)["'])"""
)
_SIZE_BOUNDED_RE = re.compile(
    r"""(?i)(?:\b(?:max_?(?:upload|request|body|file|payload|content)_?(?:size|length)|request_?size_?limit|MAX_CONTENT_LENGTH)\s*[:=]\s*(?:True|true|[1-9]\d{2,})|\blimit\s*:\s*["'](?:\d{1,2}mb|\d+kb)["'])"""
)

_SSRF_CLIENT_RE = re.compile(
    r"""(?i)(?:\brequests\.(?:get|post|put|delete|head|request)\s*\(|\bhttpx\.(?:get|post|request|AsyncClient)|\burllib\.request\.urlopen\s*\(|\baxios\.(?:get|post|put|request)\s*\(|\bfetch\s*\(|\bhttp\.(?:Get|Post|Do)\s*\(|\bRestTemplate\b|\bWebClient\b|\bcurl_exec\s*\()"""
)
_SSRF_ALLOWLIST_RE = re.compile(
    r"""(?i)(?:\b(?:allowed_?hosts|allowlist|whitelist_?hosts|is_private|is_loopback|ipaddress|validate_?url|safe_?url|allowedDomains)\b|\b(?:restrict_?outbound|validate_?outbound|allowlist_?egress)\s*[:=]\s*(?:True|true))"""
)
_SSRF_CONFIG_VULN_RE = re.compile(
    r"""(?i)(?:\b(?:restrict_?outbound\w*|validate_?outbound\w*|check_?egress\w*|allowlist_?outbound\w*|outbound_?allowlist)\s*[:=]\s*(?:False|false)|\ballow_?unrestricted_?outbound\w*\s*[:=]\s*(?:True|true))"""
)

_BIZ_FLOW_RE = re.compile(
    r"""(?i)(?:\b(?:prevent_?automated\w*|anti_?abuse\w*|coupon_?limit\w*|checkout_?protection|reservation_?limit\w*)\s*[:=]\s*(?:False|false)|/(?:coupon|voucher|redeem|checkout|transfer|withdraw|reserve|bid|claim)\b)"""
)
_BIZ_PROTECT_RE = re.compile(
    r"""(?i)(?:\b(?:idempotency|captcha|turnstile|recaptcha|rate_?limit|throttle|mutex|lock|distributed_?lock|max_?attempts)\b|\b(?:prevent_?automated\w*|anti_?abuse\w*)\s*[:=]\s*(?:True|true))"""
)

_INVENTORY_VULN_RE = re.compile(
    r"""(?i)(?:[\w.]*(?:expose_?unregistered\w*|allow_?unlisted\w*|expose_?legacy\w*|expose_?swagger\w*|unlisted_?routes?\w*)\s*[:=]\s*(?:True|true)|[\w.]*(?:api_?inventory\w*|register_?routes?\w*|require_?inventory)\s*[:=]\s*(?:False|false)|\bSwaggerModule\.setup\s*\(|\bgraphiql\s*[:=]\s*(?:True|true)|\bplayground\s*[:=]\s*(?:True|true))"""
)
_INVENTORY_SAFE_RE = re.compile(
    r"""(?i)(?:\b(?:NODE_ENV|nodeEnv|env)\s*!==?\s*["']production["']|\b(?:enableSwagger|swaggerEnabled)\b|[\w.]*(?:api_?inventory\w*|require_?inventory)\s*[:=]\s*(?:True|true)|[\w.]*(?:expose_?unregistered\w*|graphiql|playground)\s*[:=]\s*(?:False|false))"""
)

_UPSTREAM_VULN_RE = re.compile(
    r"""(?i)(?:\b(?:validate_?upstream\w*|verify_?upstream\w*|validate_?external_?response\w*)\s*[:=]\s*(?:False|false)|\btrust_?upstream_?response\w*\s*[:=]\s*(?:True|true))"""
)
_UPSTREAM_SAFE_RE = re.compile(
    r"""(?i)(?:\b(?:validate_?upstream\w*|verify_?upstream\w*|validate_?external_?response\w*)\s*[:=]\s*(?:True|true)|\b(?:parse_obj|model_validate|safeParse|validateSync|Joi\.object)\b)"""
)

_INTEGRITY_VULN_RE = re.compile(
    r"""(?i)(?:\b(?:verify_?(?:webhook|artifact|payload|event|data)_?(?:signature|integrity|digest)|require_?(?:artifact|webhook|data)_?signature|check_?integrity)\s*[:=]\s*(?:False|false)|\bskip_?signature_?verification\s*[:=]\s*(?:True|true))"""
)
_INTEGRITY_SAFE_RE = re.compile(
    r"""(?i)(?:\b(?:hmac\.compare_digest|timingSafeEqual|verifyWebhookSignature|verify_?integrity)\b|\b(?:verify_?(?:webhook|artifact|payload|event|data)_?(?:signature|integrity|digest)|require_?(?:artifact|webhook|data)_?signature)\s*[:=]\s*(?:True|true))"""
)

_AUDIT_VULN_RE = re.compile(
    r"""(?i)(?:\b(?:audit_?log\w*|security_?log\w*|log_?auth_?failures?|enable_?audit)\s*[:=]\s*(?:False|false)|\b(?:logger|log|logging|console|print)\b[^\n]{0,70}(?:(?:\{|,|\+|\$\{|=)\s*(?:[\w.]*\.)?(?:password|passwd|secret_?key|jwt_?secret|access_?token|refresh_?token|authorization|private_?key|credit_?card|api_?key)\b|\b(?:password|passwd|secret|token|authorization)\s*=\s*\{))"""
)
_AUDIT_SAFE_RE = re.compile(
    r"""(?i)(?:\b(?:audit_?log\w*|security_?log\w*|log_?auth_?failures?|enable_?audit)\s*[:=]\s*(?:True|true)|\bredact\w*\b|\bmask_?secret)"""
)

_EMPTY_CATCH_RE = re.compile(
    r"""(?is)(?:\bexcept(?:\s+(?!asyncio\.CancelledError\b|CancelledError\b|KeyError\b|StopIteration\b)[\w.,\s()]+)?\s*:\s*(?:pass|\.\.\.)\s*(?:\n|$)|\bcatch\s*(?:\([^)]*\))?\s*\{\s*(?://[^\n]*)?\s*\})"""
)
_FAIL_OPEN_RE = re.compile(
    r"""(?is)(?:\b(?:fail_?open|allow_?on_?error|permit_?on_?exception|bypass_?on_?error)\s*[:=]\s*(?:True|true)|\b(?:deny_?on_?error|fail_?closed)\s*[:=]\s*(?:False|false)|(?:\bexcept\b|\bcatch\b)[\s\S]{0,160}\b(?:return\s+(?:True|true)|next\s*\(\s*\)|allow\s*=\s*(?:True|true)|authorized\s*=\s*(?:True|true)))"""
)
_FAIL_CLOSED_RE = re.compile(
    r"""(?i)(?:\b(?:fail_?open|allow_?on_?error)\s*[:=]\s*(?:False|false)|\b(?:deny_?on_?error|fail_?closed)\s*[:=]\s*(?:True|true))"""
)
_STACK_LEAK_RE = re.compile(
    r"""(?is)(?:\b(?:res|response)\.(?:status\([^)]*\)\.)?(?:json|send)\s*\([^)]*\b(?:err|error|e|ex)\.(?:stack|message)\b|\btraceback\.format_exc\s*\(|\bprintStackTrace\s*\(\s*(?:out|response|writer)|\bJSONResponse\s*\([^)]*str\s*\(\s*(?:e|exc|err)\s*\)|\b(?:expose_?stack|return_?stacktrace|include_?exception_?details)\s*[:=]\s*(?:True|true))"""
)
_OWNER_CONFIG_VULN_RE = re.compile(
    r"""(?i)\b(?:require_?owner\w*|check_?owner\w*|verify_?owner\w*|enforce_?owner\w*|owner_?check)\s*[:=]\s*(?:False|false)"""
)
_OWNER_CONFIG_SAFE_RE = re.compile(
    r"""(?i)\b(?:require_?owner\w*|check_?owner\w*|verify_?owner\w*|enforce_?owner\w*|owner_?check)\s*[:=]\s*(?:True|true)"""
)
_FUNC_CONFIG_VULN_RE = re.compile(
    r"""(?i)\b(?:require_?(?:admin|role|privilege|permission)\w*|check_?(?:admin|role|privilege|permission)\w*|enforce_?(?:role|privilege|function)\w*)\s*[:=]\s*(?:False|false)"""
)
_FUNC_CONFIG_SAFE_RE = re.compile(
    r"""(?i)\b(?:require_?(?:admin|role|privilege|permission)\w*|check_?(?:admin|role|privilege|permission)\w*|enforce_?(?:role|privilege|function)\w*)\s*[:=]\s*(?:True|true)"""
)


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def without_comment(text: str) -> str:
    if "\n" in text:
        return "\n".join(without_comment(part) for part in text.splitlines())
    for match in INLINE_COMMENT.finditer(text):
        if match.group("comment") is not None:
            return text[: match.start()]
    return text


def tokens(text: str) -> list[str]:
    text = DEFAULT_ENV.sub(r"\1", text)
    result = []
    for raw in LEXEME.findall(CAMEL.sub(" ", text).lower()):
        if raw[0].isdigit():
            result.append("zero" if float(raw) == 0 else "number")
        else:
            result.append(ALIASES.get(raw, raw))
    return result


def structural_signals(text: str, kind: str = "line", language: str = "") -> set[str]:
    """Extrae señales estructurales, de flujo y de ausencia de controles (sin LLM)."""
    signals: set[str] = set()
    stripped = text.strip()

    # Context disambiguators
    if kind == "line" and _IMPORT_LINE_RE.match(stripped):
        signals.add("s:ctx/import_only")
        return signals
    if kind == "line" and _DTO_VALIDATOR_RE.match(stripped):
        signals.add("s:ctx/dto_validator")
        return signals
    if kind == "line" and _HASH_DIGEST_FIELD_RE.search(stripped):
        signals.add("s:ctx/hash_digest_field")
        return signals

    # 1. SQL & NoSQL Injection
    if _SQL_VERB_RE.search(text) or _SQL_SINK_RE.search(text):
        has_interp = bool(_SQL_INTERP_RE.search(text))
        has_param = bool(_SQL_PARAM_RE.search(text))
        if has_interp and not re.search(r"(?i)\$queryRaw`", text):
            signals.add("s:sql/interpolacion")
        elif has_param:
            signals.add("s:sql/parametro")
        elif _SQL_VERB_RE.search(text) and not has_interp:
            signals.add("s:sql/static_safe")
    if _NOSQL_RAW_RE.search(text):
        signals.add("s:nosql/raw_user_query")

    # 2. Command Injection
    if _CMD_SINK_RE.search(text):
        if _CMD_SHELL_TRUE_RE.search(text):
            signals.add("s:cmd/shell_true")
        elif not _CMD_SAFE_RE.search(text):
            signals.add("s:cmd/exec_dynamic")
    if _CMD_SAFE_RE.search(text):
        signals.add("s:cmd/safe_arglist")

    # 3. Code Injection
    if _CODE_EVAL_RE.search(text) and not _CODE_SAFE_RE.search(text):
        signals.add("s:code/eval_dynamic")
    if _CODE_SAFE_RE.search(text):
        signals.add("s:code/safe_parse")

    # 4. XSS / HTML
    if _XSS_SINK_RE.search(text):
        signals.add("s:xss/unsafe_html")
    if _XSS_SAFE_RE.search(text):
        signals.add("s:xss/safe_escape")

    # 5. Path Traversal
    if _FS_CALL_RE.search(text):
        if _PATH_CONFINED_RE.search(text):
            signals.add("s:path/confined_safe")
        elif _USER_INPUT_RE.search(text) or re.search(r"""(?i)\.\./|\.\.\\""", text):
            signals.add("s:path/user_fs_access")

    # 6. Unsafe Deserialization
    if _DESER_UNSAFE_RE.search(text):
        signals.add("s:deser/unsafe_loader")
    if _DESER_SAFE_RE.search(text):
        signals.add("s:deser/safe_loader")

    # 7. Hardcoded Secrets
    if _SECRET_ENV_RE.search(text):
        signals.add("s:secret/from_env_safe")
    if _KNOWN_SECRET_RE.search(text):
        signals.add("s:secret/known_token_or_key")
        signals.add("s:secret/hardcoded_literal")
    else:
        for match in _SECRET_ASSIGN_RE.finditer(text):
            val = match.group(1).strip()
            if (
                not _SECRET_PLACEHOLDER_RE.match(val)
                and not val.startswith(("$", "{", "%"))
                and (_shannon_entropy(val) >= 2.6 or len(val) >= 12)
            ):
                signals.add("s:secret/hardcoded_literal")
                break

    # 8. Weak Crypto
    if _WEAK_HASH_RE.search(text):
        signals.add("s:crypto/weak_hash")
    if _WEAK_CIPHER_RE.search(text):
        signals.add("s:crypto/weak_cipher")
    if _INSECURE_PRNG_RE.search(text) and _CRYPTO_CONTEXT_RE.search(text):
        signals.add("s:crypto/insecure_prng")
    if _STRONG_CRYPTO_RE.search(text):
        signals.add("s:crypto/strong_algo")

    # 9. JWT Signature & Expiration
    if _JWT_NO_VERIFY_RE.search(text):
        signals.add("s:jwt/no_verify")
    if kind == "block" and _JWT_STRATEGY_BLOCK_RE.search(text) and not re.search(r"(?i)\balgorithms?\s*[:=]", text):
        signals.add("s:jwt/no_algorithms")
    if _JWT_VERIFIED_RE.search(text):
        signals.add("s:jwt/verified")
    if _EXP_DISABLED_RE.search(text):
        signals.add("s:exp/disabled")
    if _EXP_ENFORCED_RE.search(text):
        signals.add("s:exp/enforced")

    # 10. TLS & Transport
    if _TLS_DISABLED_RE.search(text):
        signals.add("s:tls/verify_disabled")
    if _TLS_ENABLED_RE.search(text):
        signals.add("s:tls/verify_enabled")
    if _TRANSPORT_INSECURE_RE.search(text):
        signals.add("s:net/insecure_transport")
    if _TRANSPORT_SECURE_RE.search(text):
        signals.add("s:net/https_enforced")

    # 11. Cookies & CORS & Debug
    if _COOKIE_INSECURE_RE.search(text):
        signals.add("s:cookie/insecure")
    if _COOKIE_SECURE_RE.search(text):
        signals.add("s:cookie/secure")
    if _CORS_WILDCARD_RE.search(text):
        signals.add("s:cors/wildcard")
    if _CORS_UNSAFE_ENV_RE.search(text):
        signals.add("s:cors/unsafe_env_fallback")
    if _CORS_SAFE_RE.search(text):
        signals.add("s:cors/allowlist_safe")
    if _DEBUG_ENABLED_RE.search(text):
        signals.add("s:debug/enabled")
    if _DEBUG_DISABLED_RE.search(text):
        signals.add("s:debug/disabled")

    # 12. Container & Supply Chain
    if _DOCKER_PRIV_RE.search(text):
        signals.add("s:docker/privileged_or_root")
    if _DOCKER_NONROOT_RE.search(text):
        signals.add("s:docker/non_root_safe")
    if kind == "container" and re.search(r"(?im)^\s*FROM\s+", text):
        if not re.search(r"(?im)^\s*USER\s+", text):
            signals.add("s:docker/missing_non_root_user")
    if _SUPPLY_UNPINNED_RE.search(text):
        signals.add("s:sc/unpinned_or_no_provenance")
    if _SUPPLY_SAFE_RE.search(text):
        signals.add("s:sc/pinned_or_verified")

    # 13. Config-level controls (ownership, function_access, rate_limit, request_size, ssrf, biz, inv, upstream, integrity, audit, fail_open)
    if _OWNER_CONFIG_VULN_RE.search(text):
        signals.add("s:owner/config_disabled")
    if _OWNER_CONFIG_SAFE_RE.search(text):
        signals.add("s:owner/config_enabled")
    if _FUNC_CONFIG_VULN_RE.search(text):
        signals.add("s:func/config_disabled")
    if _FUNC_CONFIG_SAFE_RE.search(text):
        signals.add("s:func/config_enabled")
    if _RATELIMIT_DISABLED_RE.search(text):
        signals.add("s:rate/disabled")
    if _RATELIMIT_ENABLED_RE.search(text):
        signals.add("s:rate/enabled")
    if _SIZE_UNBOUNDED_RE.search(text):
        signals.add("s:size/unbounded")
    if _SIZE_BOUNDED_RE.search(text):
        signals.add("s:size/bounded")
    if _SSRF_CONFIG_VULN_RE.search(text):
        signals.add("s:ssrf/config_unrestricted")
    if _UNRESTRICTED_ISURL_RE.search(text):
        signals.add("s:ssrf/unrestricted_url_validator")
    if _SSRF_ALLOWLIST_RE.search(text):
        signals.add("s:ssrf/allowlist_safe")
    elif _SSRF_CLIENT_RE.search(text) and _USER_INPUT_RE.search(text):
        signals.add("s:ssrf/dynamic_url")
    if _INVENTORY_VULN_RE.search(text) and not _INVENTORY_SAFE_RE.search(text):
        # SwaggerModule.setup on a single line may be guarded by an enclosing `if (nodeEnv !== 'production')`
        if not (kind == "line" and re.search(r"(?i)\bSwaggerModule\.setup\s*\(", text)):
            signals.add("s:inv/unmanaged_exposed")
    if _INVENTORY_SAFE_RE.search(text):
        signals.add("s:inv/managed_safe")
    if _UPSTREAM_VULN_RE.search(text):
        signals.add("s:upstream/unvalidated")
    if _UPSTREAM_SAFE_RE.search(text):
        signals.add("s:upstream/validated")
    if _INTEGRITY_VULN_RE.search(text):
        signals.add("s:integrity/unverified")
    if _INTEGRITY_SAFE_RE.search(text):
        signals.add("s:integrity/verified")
    if _AUDIT_VULN_RE.search(text):
        signals.add("s:log/disabled_or_secret_leak")
    if _CONSOLE_RAW_ERR_RE.search(text):
        signals.add("s:log/raw_error_console")
    if _AUDIT_SAFE_RE.search(text):
        signals.add("s:log/enabled_safe")
    if _BIZ_FLOW_RE.search(text):
        if _BIZ_PROTECT_RE.search(text):
            signals.add("s:biz/protected")
        else:
            signals.add("s:biz/unprotected")
    if _MASS_ASSIGN_RE.search(text) and not _DTO_ALLOWLIST_RE.search(text):
        signals.add("s:prop/mass_assignment")
    if _IMPLICIT_CONV_RE.search(text):
        signals.add("s:prop/implicit_conversion")
    if _SENSITIVE_FIELD_EXPOSE_RE.search(text):
        signals.add("s:prop/sensitive_exposed")
    if _DTO_ALLOWLIST_RE.search(text):
        signals.add("s:prop/dto_allowlist_safe")

    # 14. Exception / Error handling
    if _EMPTY_CATCH_RE.search(text):
        signals.add("s:err/empty_catch")
    if _FAIL_OPEN_RE.search(text):
        signals.add("s:err/fail_open")
    if _GUARD_FAIL_OPEN_RE.search(text):
        signals.add("s:err/guard_fail_open")
    if _FAIL_CLOSED_RE.search(text):
        signals.add("s:err/fail_closed_safe")
    if _STACK_LEAK_RE.search(text):
        signals.add("s:err/stack_leak")

    # 15. Route/Block-level ABSENCE OF CONTROLS (only on multi-line blocks, never isolated decorators)
    is_route = kind == "block" and bool(_ROUTE_MARKER_RE.search(text))
    if is_route:
        signals.add("s:route/handler")
        has_auth = bool(_AUTH_GUARD_RE.search(text))
        is_public = bool(_PUBLIC_ROUTE_RE.search(text))
        if has_auth:
            signals.add("s:route/has_auth")
        elif not is_public and _MUTATING_OR_PRIVATE_ROUTE_RE.search(text):
            signals.add("s:route/missing_auth")

        # BOLA (API1 / A01): route with :id + DB access without ownership check
        if _ID_PARAM_RE.search(text) and _DB_ACCESS_RE.search(text):
            if _OWNER_CHECK_RE.search(text):
                signals.add("s:route/has_owner_check")
            elif not is_public:
                signals.add("s:route/id_no_owner_check")

        # BFLA (API5 / A01): admin/privileged route without role check
        if _ADMIN_ROUTE_RE.search(text):
            if _ROLE_CHECK_RE.search(text):
                signals.add("s:route/has_role_check")
            else:
                signals.add("s:route/admin_no_role_check")

        # API4: Unbounded list query in route handler
        if _UNBOUNDED_LIST_RE.search(text):
            if _PAGINATION_RE.search(text):
                signals.add("s:route/has_pagination")
            else:
                signals.add("s:route/unbounded_list")

        # API10: Upstream call inside route without schema validation
        if _SSRF_CLIENT_RE.search(text) and re.search(r"""(?i)\.(?:json\(\)|data\b)""", text):
            if not _UPSTREAM_SAFE_RE.search(text) and not _USER_INPUT_RE.search(text):
                signals.add("s:upstream/unvalidated")

    return signals


def features(text: str, words=None, *, kind: str = "line", language: str = "") -> set[str]:
    text_norm = DEFAULT_ENV.sub(r"\1", text)
    if words is None:
        words = tokens(text_norm)

    # Cap token sequence for very long blocks while preserving structural signals over full block
    capped_words = words[:120]
    result: set[str] = {f"w:{word}" for word in capped_words}
    result.update(f"b:{left}/{right}" for left, right in zip(capped_words, capped_words[1:]))

    # Polarity-aware key=value extraction
    for match in ASSIGN.finditer(text_norm):
        key_words = tokens(match.group("key"))
        value_words = tokens(match.group("value"))
        if not key_words or not value_words or value_words[0] not in STATE_TERMS:
            continue
        state = value_words[0]
        is_neg_key = bool(set(key_words) & NEGATIVE_KEY_MODIFIERS)
        prefix = "an:" if is_neg_key else "a:"
        for term in set(key_words):
            if term not in NEGATIVE_KEY_MODIFIERS:
                result.add(f"{prefix}{term}={state}")

    # Security anchors co-occurrence (skip negated keys from falsely firing positive anchor pairs)
    word_set = set(capped_words)
    has_neg_mod = bool(word_set & NEGATIVE_KEY_MODIFIERS)
    anchors = word_set & SECURITY_TERMS
    qualifiers = word_set & (STATE_TERMS | {"require", "verify", "enable"})
    if len(anchors) <= 12:
        c_prefix = "cn:" if has_neg_mod else "c:"
        for anchor in anchors:
            for qualifier in qualifiers:
                result.add(f"{c_prefix}{anchor}/{qualifier}")

    # Rich structural / AST / absence-of-control signals
    result.update(structural_signals(text_norm, kind=kind, language=language))
    if kind != "line":
        result.add(f"k:{kind}")
    return result


def eligible(text_or_words, words=None, *, kind: str = "line", language: str = "") -> bool:
    """Determina si una línea o bloque es candidato a inferencia (amplio pero sin ruido puro)."""
    if isinstance(text_or_words, str):
        text = text_or_words
        word_list = tokens(text) if words is None else words
    else:
        # Compatibilidad con llamadas legadas eligible(words)
        text = ""
        word_list = text_or_words
    word_set = set(word_list)
    if text:
        sigs = structural_signals(text, kind=kind, language=language)
        benign_ctx = {"s:ctx/dto_validator", "s:ctx/hash_digest_field", "s:ctx/import_only"}
        if sigs and not (sigs <= benign_ctx):
            return True
        if sigs and sigs <= benign_ctx:
            return False
    return bool(
        (word_set & SECURITY_TERMS and word_set & STATE_TERMS)
        or ("select" in word_set and word_set & {"query", "execute", "raw"})
        or {"inner", "html"} <= word_set
        or {"text", "content"} <= word_set
    )


def api_context(path: str, source: str) -> bool:
    words = set(tokens(f"{path} {source[:4000]}"))
    return bool(
        words
        & {
            "api", "endpoint", "fastapi", "flask", "express", "nestjs", "router",
            "openapi", "swagger", "controller", "restcontroller", "gin", "echo",
            "fiber", "graphql", "route", "handler",
        }
    )


def evidence(line: str) -> str:
    """Expone el patrón y oculta literales sensibles arbitrarios."""
    text = without_comment(line).strip()
    if _KNOWN_SECRET_RE.search(text) or re.search(
        r"(?i)\b(?:password|passwd|api[_-]?key|credential|secret|authorization|private[_-]?key|client[_-]?secret|access[_-]?token)\b",
        text,
    ):
        return "[Evidencia redactada por posible secreto. Consultar el archivo y la línea indicados.]"
    _SAFE_DEP_SPEC_RE = re.compile(r"""^["'](?:@[a-z0-9._-]+/[a-z0-9._-]+|[a-z0-9._-]+|\*|latest|next|[~^><=]*\d+(?:\.\d+){0,2}(?:-[a-z0-9.]+)?)["']$""", re.I)
    text = re.sub(
        r"""(["'`])(?:\\.|(?!\1).)*\1""",
        lambda match: match[0]
        if (
            match[1] != "`"
            and (
                (re.match(r"\s*:", text[match.end() :]) and set(tokens(match[0])) & SECURITY_TERMS)
                or (
                    _SAFE_DEP_SPEC_RE.match(match[0])
                    and (
                        re.match(r"\s*:", text[match.end() :])
                        or re.search(r":\s*$", text[: match.start()])
                    )
                )
            )
        )
        else "<literal omitido>",
        text,
    )
    return text[:320]
