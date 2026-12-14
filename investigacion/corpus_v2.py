"""Generador del corpus políglota v2.0 (SEMMA) con código real/realista, bloques multilínea y hard negatives."""

from __future__ import annotations

import csv
import hashlib
import re
from pathlib import Path

from modelo_seguridad.semma.catalog import CONTROLS, LABELS, categories

from .corpus_packs import extra_hard_negatives, extra_pattern_specs

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "data" / "semma" / "dataset.csv"

FIELDS = [
    "id", "partition", "project", "family", "source", "tipo_fuente", "path",
    "language", "unit_kind", "api_context", "is_vulnerable", "patterns",
    "owasp", "cwe", "content",
]

# 24 proyectos independientes estrictamente separados por partición (cero filtración)
PROJECT_SPECS = [
    # --- TRAIN (16 proyectos = ~67%) ---
    ("train", "ms-orders-py", "orders", "order", "order_id", "customer", "items"),
    ("train", "ms-payments-ts", "payments", "payment", "payment_id", "payer", "transactions"),
    ("train", "ms-billing-java", "billing", "invoice", "invoice_id", "account", "charges"),
    ("train", "ms-identity-go", "identity", "profile", "profile_id", "member", "sessions"),
    ("train", "ms-catalog-js", "catalog", "product", "product_id", "seller", "listings"),
    ("train", "ms-shipping-py", "shipping", "shipment", "shipment_id", "recipient", "parcels"),
    ("train", "ms-healthcare-ts", "clinic", "patient", "patient_id", "doctor", "records"),
    ("train", "ms-banking-java", "ledger", "transfer", "transfer_id", "holder", "wallets"),
    ("train", "ms-tickets-php", "support", "ticket", "ticket_id", "reporter", "comments"),
    ("train", "ms-storage-go", "vault", "document", "doc_id", "uploader", "attachments"),
    ("train", "ms-bookings-cs", "travel", "booking", "booking_id", "guest", "rooms"),
    ("train", "ms-payroll-py", "payroll", "payslip", "payslip_id", "employee", "salaries"),
    ("train", "ms-inventory-ts", "warehouse", "stock", "stock_id", "operator", "batches"),
    ("train", "ms-analytics-js", "metrics", "report", "report_id", "analyst", "dashboards"),
    ("train", "ms-crm-java", "crm", "contact", "contact_id", "agent", "leads"),
    ("train", "ms-notifications-py", "notify", "webhook", "hook_id", "subscriber", "channels"),
    # --- VALIDATION (4 proyectos = ~17%) ---
    ("validation", "ms-claims-py", "insurance", "claim", "claim_id", "policyholder", "claims"),
    ("validation", "ms-fleet-ts", "fleet", "vehicle", "vehicle_id", "driver", "trips"),
    ("validation", "ms-edu-java", "campus", "enrollment", "enroll_id", "student", "grades"),
    ("validation", "ms-media-go", "media", "asset", "asset_id", "creator", "uploads"),
    # --- TEST (4 proyectos = ~17%) ---
    ("test", "ms-pharmacy-py", "pharmacy", "prescription", "rx_id", "patient", "dispenses"),
    ("test", "ms-checkout-ts", "storefront", "cart", "cart_id", "buyer", "vouchers"),
    ("test", "ms-hr-java", "workforce", "contract", "contract_id", "manager", "reviews"),
    ("test", "ms-iot-js", "telemetry", "device", "device_id", "owner", "sensors"),
]


def _pattern_specs():
    """Retorna plantillas variadas por patrón (lenguaje, ruta, unit_kind, api, tipo_fuente, vuln, safe)."""
    # Cada entrada: (variant_tag, language, path_tpl, unit_kind, is_api, source_type, vuln_tpl, safe_tpl)
    # Placeholders: {dom}, {ent}, {id_col}, {actor}, {coll}, {i}, {port}, {secret}, {host}
    specs = {
        "sql_binding": [
            ("py_fstr_select", "Python", "{dom}/repo.py", "line", 1, "codigo_realista",
             'cursor.execute(f"SELECT * FROM {coll} WHERE {id_col} = {{{id_col}}}")',
             'cursor.execute("SELECT id, status FROM {coll} WHERE {id_col} = %s", ({id_col},))'),
            ("py_concat_where", "Python", "{dom}/queries.py", "line", 1, "codigo_realista",
             'db.execute("SELECT * FROM {coll} WHERE {actor}_name = \'" + {actor}_input + "\'")',
             'db.execute("SELECT id FROM {coll} WHERE {actor}_name = :name", {{"name": {actor}_input}})'),
            ("py_pct_delete", "Python", "{dom}/admin_db.py", "line", 1, "codigo_realista",
             'cur.execute("DELETE FROM {coll} WHERE {id_col} = \'%s\'" % request.args["{id_col}"])',
             'cur.execute("DELETE FROM {coll} WHERE {id_col} = %s", (request.args["{id_col}"],))'),
            ("py_format_update", "Python", "{dom}/service.py", "line", 1, "codigo_realista",
             'session.execute("UPDATE {coll} SET status = \'{{}}\' WHERE id = {{}}".format(status, {id_col}))',
             'session.execute(text("UPDATE {coll} SET status = :st WHERE id = :id"), {{"st": status, "id": {id_col}}})'),
            ("js_tpl_query", "JavaScript", "{dom}/repository.js", "line", 1, "codigo_realista",
             'await pool.query(`SELECT * FROM {coll} WHERE {id_col} = ${{req.params.{id_col}}}`);',
             'await pool.query("SELECT id, total FROM {coll} WHERE {id_col} = $1", [req.params.{id_col}]);'),
            ("ts_prisma_unsafe", "TypeScript", "{dom}/{ent}.repository.ts", "line", 1, "codigo_realista",
             'return this.prisma.$queryRawUnsafe(`SELECT * FROM {coll} WHERE {actor} = \'${{term}}\'`);',
             'return this.prisma.$queryRaw`SELECT id FROM {coll} WHERE {actor} = ${{term}}`;'),
            ("ts_typeorm_concat", "TypeScript", "{dom}/{ent}.service.ts", "line", 1, "codigo_realista",
             'return this.dataSource.query("SELECT * FROM {coll} WHERE code = \'" + req.query.code + "\'");',
             'return this.dataSource.query("SELECT id FROM {coll} WHERE code = $1", [req.query.code]);'),
            ("js_nosql_body", "JavaScript", "{dom}/{ent}.controller.js", "line", 1, "codigo_realista",
             'const item = await {ent}Model.findOne(req.body);',
             'const item = await {ent}Model.findOne({{ {id_col}: String(req.body.{id_col}) }});'),
            ("java_stmt_concat", "Java", "{dom}/{ent}Dao.java", "line", 1, "codigo_realista",
             'ResultSet rs = stmt.executeQuery("SELECT * FROM {coll} WHERE {id_col} = \'" + {id_col} + "\'");',
             'PreparedStatement ps = conn.prepareStatement("SELECT * FROM {coll} WHERE {id_col} = ?"); ps.setString(1, {id_col});'),
            ("go_sprintf_sql", "Go", "{dom}/store.go", "line", 1, "codigo_realista",
             'row := db.QueryRow(fmt.Sprintf("SELECT * FROM {coll} WHERE {id_col} = \'%s\'", {id_col}))',
             'row := db.QueryRow("SELECT id FROM {coll} WHERE {id_col} = $1", {id_col})'),
            ("php_concat_sql", "PHP", "{dom}/{ent}Repo.php", "line", 1, "codigo_realista",
             '$res = $mysqli->query("SELECT * FROM {coll} WHERE {id_col} = " . $_GET["{id_col}"]);',
             '$stmt = $pdo->prepare("SELECT * FROM {coll} WHERE {id_col} = ?"); $stmt->execute([$_GET["{id_col}"]]);'),
            ("yml_sql_policy", "YAML", "{dom}/db-policy.yml", "line", 0, "configuracion_realista",
             '{dom}_sql_parameterized_queries: false',
             '{dom}_sql_parameterized_queries: true'),
            ("py_sql_block", "Python", "{dom}/routes.py", "block", 1, "codigo_realista",
             'def find_{ent}({id_col}: str):\n    sql = f"SELECT * FROM {coll} WHERE {id_col} = \'{{{id_col}}}\'"\n    return db.execute(sql).fetchall()',
             'def find_{ent}({id_col}: str):\n    sql = "SELECT id, status FROM {coll} WHERE {id_col} = :id"\n    return db.execute(text(sql), {{"id": {id_col}}}).fetchall()'),
        ],
        "command_injection": [
            ("py_os_system", "Python", "{dom}/tasks.py", "line", 1, "codigo_realista",
             'os.system(f"tar -czf /tmp/{ent}.tar.gz {{req_path}}")',
             'subprocess.run(["tar", "-czf", "/tmp/{ent}.tar.gz", safe_path], shell=False, check=True)'),
            ("py_subprocess_shell", "Python", "{dom}/worker.py", "line", 1, "codigo_realista",
             'subprocess.run(f"convert {{filename}} /out/{ent}.png", shell=True)',
             'subprocess.run(["convert", safe_filename, "/out/{ent}.png"], shell=False, check=True)'),
            ("py_popen", "Python", "{dom}/diag.py", "line", 1, "codigo_realista",
             'output = os.popen("ping -c 1 " + request.args["host"]).read()',
             'output = subprocess.check_output(["ping", "-c", "1", validated_host], shell=False)'),
            ("js_cp_exec", "JavaScript", "{dom}/runner.js", "line", 1, "codigo_realista",
             'child_process.exec(`pdfinfo ${{req.query.file}}`, cb);',
             'child_process.execFile("pdfinfo", [safeFile], cb);'),
            ("ts_execsync", "TypeScript", "{dom}/{ent}-cli.service.ts", "line", 1, "codigo_realista",
             'const out = execSync("grep " + req.body.pattern + " /var/data/{coll}.log");',
             'const out = execFileSync("grep", ["--", safePattern, "/var/data/{coll}.log"]);'),
            ("java_runtime_exec", "Java", "{dom}/{ent}Runner.java", "line", 1, "codigo_realista",
             'Runtime.getRuntime().exec("sh -c ls " + request.getParameter("dir"));',
             'new ProcessBuilder("ls", "--", safeDir).start();'),
            ("go_exec_sh", "Go", "{dom}/exec.go", "line", 1, "codigo_realista",
             'out, err := exec.Command("sh", "-c", "stat "+r.URL.Query().Get("path")).CombinedOutput()',
             'out, err := exec.Command("stat", cleanPath).CombinedOutput()'),
            ("php_shell_exec", "PHP", "{dom}/export.php", "line", 1, "codigo_realista",
             '$out = shell_exec("wkhtmltopdf " . $_POST["url"] . " /tmp/{ent}.pdf");',
             '$out = escapeshellarg($safeUrl);'),
        ],
        "code_injection": [
            ("py_eval_req", "Python", "{dom}/calc.py", "line", 1, "codigo_realista",
             'result = eval(request.json["formula"])',
             'result = ast.literal_eval(safe_literal)'),
            ("py_exec_rule", "Python", "{dom}/rules.py", "line", 1, "codigo_realista",
             'exec(payload["{ent}_expression"], scope)',
             'data = json.loads(payload["{ent}_rule_json"])'),
            ("js_eval_body", "JavaScript", "{dom}/evaluator.js", "line", 1, "codigo_realista",
             'const value = eval("(" + req.body.{ent}Expr + ")");',
             'const value = JSON.parse(req.body.{ent}Payload);'),
            ("ts_new_function", "TypeScript", "{dom}/dynamic.ts", "line", 1, "codigo_realista",
             'const fn = new Function("ctx", req.body.script); return fn(ctx);',
             'const parsed = JSON.parse(req.body.configJson);'),
            ("js_vm_context", "JavaScript", "{dom}/sandbox.js", "line", 1, "codigo_realista",
             'const res = vm.runInNewContext(req.body.filterCode, {{ {ent} }});',
             'const res = JSON.parse(req.body.filterSpec);'),
        ],
        "html_escape": [
            ("js_innerhtml", "JavaScript", "{dom}/view.js", "line", 0, "codigo_realista",
             'banner.innerHTML = "<span>" + {actor}Input + "</span>";',
             'banner.textContent = {actor}Input;'),
            ("ts_dangerously", "TypeScript", "{dom}/{ent}Card.tsx", "line", 0, "codigo_realista",
             'return <div dangerouslySetInnerHTML={{{{ __html: {ent}.notes }}}} />;',
             'return <div>{{DOMPurify.sanitize({ent}.notes)}}</div>;'),
            ("py_jinja_ssti", "Python", "{dom}/views.py", "line", 1, "codigo_realista",
             'return render_template_string("<h1>Hello " + request.args["name"] + "</h1>")',
             'return render_template("{ent}.html", name=html.escape(request.args["name"]))'),
            ("py_autoescape_off", "Python", "{dom}/templates.py", "line", 0, "codigo_realista",
             'env = Environment(loader=FileSystemLoader("templates"), autoescape=False)',
             'env = Environment(loader=FileSystemLoader("templates"), autoescape=True)'),
            ("js_res_send_html", "JavaScript", "{dom}/preview.js", "line", 1, "codigo_realista",
             'res.send(`<p>Resultado para ${{req.query.q}}</p>`);',
             'res.json({{ query: String(req.query.q) }});'),
            ("yml_html_escape", "YAML", "{dom}/web-policy.yml", "line", 0, "configuracion_realista",
             '{dom}_html_escape: false',
             '{dom}_html_escape: true'),
        ],
        "path_traversal": [
            ("js_readfile_query", "JavaScript", "{dom}/files.js", "line", 1, "codigo_realista",
             'const data = fs.readFileSync("/srv/{coll}/" + req.query.filename);',
             'const safe = path.basename(req.query.filename); const data = fs.readFileSync(path.join(BASE_DIR, safe));'),
            ("ts_sendfile_param", "TypeScript", "{dom}/download.controller.ts", "line", 1, "codigo_realista",
             'return res.sendFile(path.join("/var/uploads/{dom}", req.params.file_name));',
             'const resolved = path.resolve(BASE_DIR, path.basename(req.params.file_name)); if (!resolved.startsWith(BASE_DIR)) throw new Error();'),
            ("py_open_req", "Python", "{dom}/downloads.py", "line", 1, "codigo_realista",
             'with open(f"/data/{coll}/{{request.args[\'file_name\']}}", "rb") as fh:',
             'safe_name = secure_filename(request.args["file_name"]); full = os.path.realpath(os.path.join(BASE, safe_name))'),
            ("java_files_read", "Java", "{dom}/FileController.java", "line", 1, "codigo_realista",
             'byte[] bytes = Files.readAllBytes(Paths.get("/uploads/{dom}/" + file_name));',
             'Path p = baseDir.resolve(file_name).normalize(); if (!p.startsWith(baseDir)) throw new SecurityException();'),
            ("go_readfile_query", "Go", "{dom}/files.go", "line", 1, "codigo_realista",
             'data, err := os.ReadFile("/data/{coll}/" + r.URL.Query().Get("file_path"))',
             'clean := filepath.Base(r.URL.Query().Get("file_path")); data, err := os.ReadFile(filepath.Join(baseDir, clean))'),
            ("php_file_get", "PHP", "{dom}/download.php", "line", 1, "codigo_realista",
             'echo file_get_contents("/var/{coll}/" . $_GET["file_name"]);',
             '$safe = basename($_GET["file_name"]); echo file_get_contents($baseDir . "/" . $safe);'),
        ],
        "unsafe_deserialization": [
            ("py_pickle_loads", "Python", "{dom}/cache.py", "line", 1, "codigo_realista",
             'obj = pickle.loads(request.data)',
             'obj = json.loads(request.data.decode("utf-8"))'),
            ("py_yaml_load", "Python", "{dom}/loader.py", "line", 1, "codigo_realista",
             'cfg = yaml.load(raw_{ent}_yaml)',
             'cfg = yaml.safe_load(raw_{ent}_yaml)'),
            ("py_yaml_unsafe", "Python", "{dom}/importer.py", "line", 1, "codigo_realista",
             'payload = yaml.unsafe_load(request.body)',
             'payload = yaml.load(request.body, Loader=yaml.SafeLoader)'),
            ("py_marshal", "Python", "{dom}/codec.py", "line", 1, "codigo_realista",
             'state = marshal.loads(blob_{ent})',
             'state = json.loads(blob_{ent})'),
            ("java_ois", "Java", "{dom}/{ent}Deserializer.java", "line", 1, "codigo_realista",
             'ObjectInputStream ois = new ObjectInputStream(req.getInputStream()); Object x = ois.readObject();',
             '{ent}Dto x = objectMapper.readValue(req.getInputStream(), {ent}Dto.class);'),
            ("php_unserialize", "PHP", "{dom}/session.php", "line", 1, "codigo_realista",
             '$data = unserialize($_COOKIE["{dom}_state"]);',
             '$data = json_decode($_COOKIE["{dom}_state"], true);'),
            ("js_node_serialize", "JavaScript", "{dom}/codec.js", "line", 1, "codigo_realista",
             'const state = serialize.unserialize(req.cookies.{dom}_payload);',
             'const state = JSON.parse(req.cookies.{dom}_payload);'),
        ],
        "hardcoded_secret": [
            ("py_jwt_secret", "Python", "{dom}/settings.py", "line", 1, "codigo_realista",
             'JWT_SECRET = "{secret}"',
             'JWT_SECRET = os.environ["JWT_SECRET"]'),
            ("ts_api_key", "TypeScript", "{dom}/config.ts", "line", 1, "codigo_realista",
             'export const API_KEY = "{secret}";',
             'export const API_KEY = process.env.API_KEY ?? "";'),
            ("js_db_pass", "JavaScript", "{dom}/db.js", "line", 1, "codigo_realista",
             'const db_password = "{secret}";',
             'const db_password = process.env.DB_PASSWORD;'),
            ("java_client_secret", "Java", "{dom}/SecurityConfig.java", "line", 1, "codigo_realista",
             'private static final String CLIENT_SECRET = "{secret}";',
             'private final String clientSecret = System.getenv("CLIENT_SECRET");'),
            ("go_signing_key", "Go", "{dom}/auth.go", "line", 1, "codigo_realista",
             'const signing_key = "{secret}"',
             'signingKey := os.Getenv("SIGNING_KEY")'),
            ("yml_db_uri", "YAML", "{dom}/application.yml", "line", 1, "configuracion_realista",
             'database_url: "postgresql://{dom}_admin:{secret}@db.{host}:5432/{coll}"',
             'database_url: "${{DATABASE_URL}}"'),
            ("py_mongo_uri", "Python", "{dom}/mongo_client.py", "line", 1, "codigo_realista",
             'mongo_uri = "mongodb://{dom}_svc:{secret}@mongo.{host}:27017/{coll}"',
             'mongo_uri = os.getenv("MONGODB_URI")'),
            ("ts_redis_uri", "TypeScript", "{dom}/cache.ts", "line", 1, "codigo_realista",
             'const redisUrl = "redis://default:{secret}@cache.{host}:6379/0";',
             'const redisUrl = this.configService.get<string>("REDIS_URL");'),
            ("yml_password", "YAML", "{dom}/secrets.yml", "line", 0, "configuracion_realista",
             'db_password: "{secret}"',
             'db_password: "${{DB_PASSWORD}}"'),
        ],
        "weak_crypto": [
            ("py_md5_pass", "Python", "{dom}/crypto.py", "line", 1, "codigo_realista",
             'digest = hashlib.md5(password.encode()).hexdigest()',
             'digest = bcrypt.hashpw(password.encode(), bcrypt.gensalt())'),
            ("py_sha1_token", "Python", "{dom}/tokens.py", "line", 1, "codigo_realista",
             'token_hash = hashlib.sha1(raw_token.encode()).hexdigest()',
             'token_hash = hashlib.sha256(raw_token.encode()).hexdigest()'),
            ("js_md5_hash", "JavaScript", "{dom}/hash.js", "line", 1, "codigo_realista",
             'const hash = crypto.createHash("md5").update(userPassword).digest("hex");',
             'const hash = await argon2.hash(userPassword);'),
            ("ts_math_random_token", "TypeScript", "{dom}/otp.service.ts", "line", 1, "codigo_realista",
             'const resetToken = Math.random().toString(36).substring(2);',
             'const resetToken = crypto.randomBytes(32).toString("hex");'),
            ("py_random_token", "Python", "{dom}/reset.py", "line", 1, "codigo_realista",
             'session_token = str(random.randint(100000, 999999))',
             'session_token = secrets.token_urlsafe(32)'),
            ("java_md5_cipher", "Java", "{dom}/CryptoUtil.java", "line", 1, "codigo_realista",
             'MessageDigest md = MessageDigest.getInstance("MD5");',
             'MessageDigest md = MessageDigest.getInstance("SHA-256");'),
            ("java_ecb", "Java", "{dom}/Encryptor.java", "line", 1, "codigo_realista",
             'Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");',
             'Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");'),
            ("go_sha1", "Go", "{dom}/digest.go", "line", 1, "codigo_realista",
             'h := sha1.New(); h.Write([]byte({ent}Secret))',
             'h := sha256.New(); h.Write([]byte({ent}Secret))'),
        ],
        "jwt_signature": [
            ("py_jwt_noverify", "Python", "{dom}/auth.py", "line", 1, "codigo_realista",
             'claims = jwt.decode(token, options={{"verify_signature": False}})',
             'claims = jwt.decode(token, PUBLIC_KEY, algorithms=["RS256"], options={{"verify_signature": True}})'),
            ("py_jwt_alg_none", "Python", "{dom}/jwt_utils.py", "line", 1, "codigo_realista",
             'payload = jwt.decode(token, "", algorithms=["none"])',
             'payload = jwt.decode(token, PUBLIC_KEY, algorithms=["ES256"])'),
            ("js_jwt_decode", "JavaScript", "{dom}/middleware/auth.js", "line", 1, "codigo_realista",
             'const claims = jwt.decode(token);',
             'const claims = jwt.verify(token, process.env.JWT_PUBLIC_KEY, {{ algorithms: ["RS256"] }});'),
            ("ts_jwt_policy", "TypeScript", "{dom}/jwt.config.ts", "line", 1, "codigo_realista",
             'const jwtConfig = {{ verify_jwt_signature: false, issuer: "{dom}" }};',
             'const jwtConfig = {{ verify_jwt_signature: true, algorithms: ["RS256"] }};'),
            ("java_parse_unverified", "Java", "{dom}/JwtFilter.java", "line", 1, "codigo_realista",
             'Claims claims = Jwts.parser().parseClaimsJwt(token).getBody();',
             'Claims claims = Jwts.parserBuilder().setSigningKey(pubKey).build().parseClaimsJws(token).getBody();'),
        ],
        "expiration": [
            ("ts_ignore_exp", "TypeScript", "{dom}/jwt.strategy.ts", "line", 1, "codigo_realista",
             'super({{ jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(), ignoreExpiration: true, secretOrKey: pubKey }});',
             'super({{ jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(), ignoreExpiration: false, secretOrKey: pubKey }});'),
            ("py_verify_exp_false", "Python", "{dom}/auth.py", "line", 1, "codigo_realista",
             'claims = jwt.decode(token, KEY, algorithms=["HS256"], options={{"verify_exp": False}})',
             'claims = jwt.decode(token, KEY, algorithms=["HS256"], options={{"verify_exp": True}})'),
            ("py_session_ttl_zero", "Python", "{dom}/session_policy.py", "line", 1, "configuracion_realista",
             'session_expiration = None',
             'session_expiration = timedelta(minutes=30)'),
            ("js_token_exp_false", "JavaScript", "{dom}/session.js", "line", 1, "configuracion_realista",
             'const require_expiration = false;',
             'const require_expiration = true;'),
            ("yml_token_ttl_zero", "YAML", "{dom}/auth.yml", "line", 1, "configuracion_realista",
             'auth:\n  token_ttl: 0',
             'auth:\n  token_ttl: 900'),
            ("yml_require_exp", "YAML", "{dom}/application.yml", "line", 1, "configuracion_realista",
             'session:\n  require_expiration: false',
             'session:\n  require_expiration: true'),
        ],
        "tls_peer": [
            ("py_requests_noverify", "Python", "{dom}/client.py", "line", 1, "codigo_realista",
             'resp = requests.get(f"https://api.{host}/{coll}", verify=False, timeout=5)',
             'resp = requests.get(f"https://api.{host}/{coll}", verify=True, timeout=5)'),
            ("py_httpx_noverify", "Python", "{dom}/upstream.py", "line", 1, "codigo_realista",
             'async with httpx.AsyncClient(verify=False) as client:',
             'async with httpx.AsyncClient(verify=True) as client:'),
            ("js_reject_unauth", "JavaScript", "{dom}/https_agent.js", "line", 1, "codigo_realista",
             'const agent = new https.Agent({{ rejectUnauthorized: false }});',
             'const agent = new https.Agent({{ rejectUnauthorized: true }});'),
            ("ts_node_tls_zero", "TypeScript", "{dom}/bootstrap.ts", "line", 1, "codigo_realista",
             'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";',
             'const tlsAgent = new https.Agent({{ rejectUnauthorized: true }});'),
            ("go_skip_verify", "Go", "{dom}/http_client.go", "line", 1, "codigo_realista",
             'tr := &http.Transport{{TLSClientConfig: &tls.Config{{InsecureSkipVerify: true}}}}',
             'tr := &http.Transport{{TLSClientConfig: &tls.Config{{InsecureSkipVerify: false, MinVersion: tls.VersionTLS12}}}}'),
            ("py_ssl_cert_none", "Python", "{dom}/tls.py", "line", 1, "codigo_realista",
             'ctx.verify_mode = ssl.CERT_NONE',
             'ctx.verify_mode = ssl.CERT_REQUIRED'),
            ("php_curl_noverify", "PHP", "{dom}/GatewayClient.php", "line", 1, "codigo_realista",
             'curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);',
             'curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);'),
        ],
        "transport": [
            ("py_https_false", "Python", "{dom}/transport.py", "line", 1, "configuracion_realista",
             'require_https = False',
             'require_https = True'),
            ("js_encrypt_false", "JavaScript", "{dom}/network.js", "line", 1, "configuracion_realista",
             'const enforce_tls = false;',
             'const enforce_tls = true;'),
            ("ts_http_endpoint", "TypeScript", "{dom}/endpoints.ts", "line", 1, "codigo_realista",
             'export const PAYMENT_GATEWAY_URL = "http://gateway.{host}/{coll}";',
             'export const PAYMENT_GATEWAY_URL = "https://gateway.{host}/{coll}";'),
            ("yml_ssl_redirect", "YAML", "{dom}/gateway.yml", "line", 1, "configuracion_realista",
             'transport:\n  ssl_redirect: false',
             'transport:\n  ssl_redirect: true'),
            ("py_http_call", "Python", "{dom}/sync.py", "line", 1, "codigo_realista",
             'UPSTREAM_AUTH_URL = "http://auth.{host}/v2/token"',
             'UPSTREAM_AUTH_URL = "https://auth.{host}/v2/token"'),
        ],
        "session_cookie": [
            ("py_django_cookie", "Python", "{dom}/settings.py", "line", 0, "codigo_realista",
             'SESSION_COOKIE_SECURE = False',
             'SESSION_COOKIE_SECURE = True'),
            ("py_flask_cookie", "Python", "{dom}/auth.py", "line", 1, "codigo_realista",
             'response.set_cookie("session_id", token, httponly=False, secure=False)',
             'response.set_cookie("session_id", token, httponly=True, secure=True, samesite="Strict")'),
            ("js_express_cookie", "JavaScript", "{dom}/session.js", "line", 1, "codigo_realista",
             'res.cookie("sid", token, {{ httpOnly: false, secure: false }});',
             'res.cookie("sid", token, {{ httpOnly: true, secure: true, sameSite: "strict" }});'),
            ("ts_cookie_opts", "TypeScript", "{dom}/cookie.config.ts", "line", 1, "codigo_realista",
             'const sessionCookie = {{ secure: false, httpOnly: true }};',
             'const sessionCookie = {{ secure: true, httpOnly: true, sameSite: "lax" }};'),
            ("yml_cookie_secure", "YAML", "{dom}/application.yml", "line", 0, "configuracion_realista",
             'server:\n  servlet:\n    session:\n      cookie:\n        secure: false',
             'server:\n  servlet:\n    session:\n      cookie:\n        secure: true'),
        ],
        "cors_misconfig": [
            ("py_fastapi_cors", "Python", "{dom}/main.py", "line", 1, "codigo_realista",
             'app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)',
             'app.add_middleware(CORSMiddleware, allow_origins=["https://app.{host}"], allow_credentials=True)'),
            ("ts_nestjs_cors", "TypeScript", "{dom}/main.ts", "line", 1, "codigo_realista",
             'app.enableCors({{ origin: "*", credentials: true }});',
             'app.enableCors({{ origin: ALLOWED_ORIGINS, credentials: true }});'),
            ("js_express_cors", "JavaScript", "{dom}/app.js", "line", 1, "codigo_realista",
             'res.setHeader("Access-Control-Allow-Origin", "*");',
             'res.setHeader("Access-Control-Allow-Origin", "https://portal.{host}");'),
            ("java_spring_cors", "Java", "{dom}/{ent}Controller.java", "line", 1, "codigo_realista",
             '@CrossOrigin(origins = "*")',
             '@CrossOrigin(origins = "https://portal.{host}")'),
            ("yml_cors_wildcard", "YAML", "{dom}/gateway.yml", "line", 1, "configuracion_realista",
             'cors:\n  allowed_origins: ["*"]',
             'cors:\n  allowed_origins: ["https://app.{host}"]'),
        ],
        "debug": [
            ("py_fastapi_debug", "Python", "{dom}/main.py", "line", 1, "codigo_realista",
             'app = FastAPI(title="{dom}", debug=True)',
             'app = FastAPI(title="{dom}", debug=False)'),
            ("py_flask_debug", "Python", "{dom}/run.py", "line", 1, "codigo_realista",
             'app.run(host="0.0.0.0", port={port}, debug=True)',
             'app.run(host="127.0.0.1", port={port}, debug=False)'),
            ("py_django_debug", "Python", "{dom}/settings.py", "line", 0, "codigo_realista",
             'DEBUG = True',
             'DEBUG = False'),
            ("ts_typeorm_sync", "TypeScript", "{dom}/database.module.ts", "line", 1, "codigo_realista",
             'TypeOrmModule.forRoot({{ type: "postgres", synchronize: true }})',
             'TypeOrmModule.forRoot({{ type: "postgres", synchronize: false }})'),
            ("yml_debug_true", "YAML", "{dom}/application.yml", "line", 1, "configuracion_realista",
             'debug: true',
             'debug: false'),
            ("props_debug", "Properties", "{dom}/application.properties", "line", 1, "configuracion_realista",
             'debug_mode=true',
             'debug_mode=false'),
        ],
        "container_privilege": [
            ("dockerfile_user_root", "Dockerfile", "{dom}/Dockerfile", "line", 0, "configuracion_realista",
             'USER root',
             'USER appuser'),
            ("dockerfile_no_user", "Dockerfile", "{dom}/Dockerfile", "container", 0, "configuracion_realista",
             'FROM python:3.12-slim\nWORKDIR /app\nCOPY . .\nRUN pip install -r requirements.txt\nCMD ["uvicorn", "app.main:app"]',
             'FROM python:3.12-slim\nWORKDIR /app\nCOPY . .\nRUN useradd -m appuser\nUSER appuser\nCMD ["uvicorn", "app.main:app"]'),
            ("compose_privileged", "YAML", "{dom}/docker-compose.yml", "line", 0, "configuracion_realista",
             'services:\n  {dom}:\n    privileged: true',
             'services:\n  {dom}:\n    privileged: false'),
            ("k8s_run_as_root", "YAML", "{dom}/deployment.yaml", "line", 0, "configuracion_realista",
             'securityContext:\n  runAsUser: 0',
             'securityContext:\n  runAsNonRoot: true'),
            ("k8s_priv_esc", "YAML", "{dom}/pod.yaml", "line", 0, "configuracion_realista",
             'securityContext:\n  allowPrivilegeEscalation: true',
             'securityContext:\n  allowPrivilegeEscalation: false'),
        ],
        "supply_chain": [
            ("dockerfile_latest", "Dockerfile", "{dom}/Dockerfile", "line", 0, "configuracion_realista",
             'FROM node:latest',
             'FROM node:22.12.0-alpine@sha256:1234567890abcdef1234567890abcdef'),
            ("compose_latest", "YAML", "{dom}/docker-compose.yml", "line", 0, "configuracion_realista",
             'image: postgres:latest',
             'image: postgres:16.4-alpine@sha256:abcdef1234567890abcdef1234567890'),
            ("dockerfile_curl_sh", "Dockerfile", "{dom}/Dockerfile", "line", 0, "configuracion_realista",
             'RUN curl -sSL https://scripts.{host}/install.sh | bash',
             'RUN sha256sum -c installer.sha256'),
            ("pkg_star", "JSON", "{dom}/package.json", "line", 0, "configuracion_realista",
             '"{dom}-sdk": "*"',
             '"{dom}-sdk": "2.4.1"'),
            ("yml_provenance", "YAML", "{dom}/security.yml", "line", 0, "configuracion_realista",
             'dependencies:\n  require_provenance: false',
             'dependencies:\n  require_provenance: true'),
        ],
        "ownership": [
            ("ts_nest_bola", "TypeScript", "{dom}/{ent}.controller.ts", "block", 1, "codigo_realista",
             '@UseGuards(JwtAuthGuard)\n@Get(":{id_col}")\nasync getOne(@Param("{id_col}") {id_col}: string) {{\n  return this.{ent}Repo.findOneBy({{ id: {id_col} }});\n}}',
             '@UseGuards(JwtAuthGuard)\n@Get(":{id_col}")\nasync getOne(@Param("{id_col}") {id_col}: string, @Req() req) {{\n  return this.{ent}Repo.findOneBy({{ id: {id_col}, ownerId: req.user.id }});\n}}'),
            ("js_express_bola", "JavaScript", "{dom}/routes/{coll}.js", "block", 1, "codigo_realista",
             'router.get("/{coll}/:{id_col}", requireAuth, async (req, res) => {{\n  const row = await {ent}Model.findById(req.params.{id_col});\n  return res.json(row);\n}});',
             'router.get("/{coll}/:{id_col}", requireAuth, async (req, res) => {{\n  const row = await {ent}Model.findOne({{ id: req.params.{id_col}, ownerId: req.user.id }});\n  return res.json(row);\n}});'),
            ("py_fastapi_bola", "Python", "{dom}/routers/{coll}.py", "block", 1, "codigo_realista",
             '@router.delete("/{coll}/{{{id_col}}}")\ndef delete_{ent}({id_col}: int, user=Depends(get_current_user)):\n    item = db.get({ent}, {id_col})\n    db.delete(item)\n    return {{"deleted": True}}',
             '@router.delete("/{coll}/{{{id_col}}}")\ndef delete_{ent}({id_col}: int, user=Depends(get_current_user)):\n    item = db.get({ent}, {id_col})\n    if item.owner_id != user.id:\n        raise HTTPException(status_code=403)\n    db.delete(item)\n    return {{"deleted": True}}'),
            ("java_spring_bola", "Java", "{dom}/{ent}Controller.java", "block", 1, "codigo_realista",
             '@PreAuthorize("isAuthenticated()")\n@GetMapping("/{coll}/{{{id_col}}}")\npublic {ent} get(@PathVariable Long {id_col}) {{\n  return repo.findById({id_col}).orElseThrow();\n}}',
             '@PreAuthorize("isAuthenticated()")\n@GetMapping("/{coll}/{{{id_col}}}")\npublic {ent} get(@PathVariable Long {id_col}, Principal principal) {{\n  {ent} item = repo.findById({id_col}).orElseThrow();\n  if (!item.getOwnerId().equals(principal.getName())) throw new AccessDeniedException("denied");\n  return item;\n}}'),
            ("js_policy_owner", "JavaScript", "{dom}/policy.js", "line", 1, "configuracion_realista",
             'const require_{ent}_owner_check = false;',
             'const require_{ent}_owner_check = true;'),
            ("py_policy_owner", "Python", "{dom}/policy.py", "line", 1, "configuracion_realista",
             'require_owner = False',
             'require_owner = True'),
        ],
        "missing_auth": [
            ("ts_nest_no_guard", "TypeScript", "{dom}/{ent}.controller.ts", "block", 1, "codigo_realista",
             '@Post("/{coll}")\nasync create(@Body() dto: CreateDto) {{\n  return this.service.save(dto);\n}}',
             '@UseGuards(JwtAuthGuard)\n@Post("/{coll}")\nasync create(@Body() dto: CreateDto) {{\n  return this.service.save(dto);\n}}'),
            ("js_express_no_auth", "JavaScript", "{dom}/routes/{coll}.js", "block", 1, "codigo_realista",
             'app.delete("/api/users/export", async (req, res) => {{\n  await service.purge(req.query.scope);\n  res.json({{ ok: true }});\n}});',
             'app.delete("/api/users/export", authMiddleware, async (req, res) => {{\n  await service.purge(req.query.scope);\n  res.json({{ ok: true }});\n}});'),
            ("py_fastapi_no_dep", "Python", "{dom}/api.py", "block", 1, "codigo_realista",
             '@router.post("/invoices")\ndef create_invoice(payload: InvoiceSchema):\n    return repo.insert(payload)',
             '@router.post("/invoices")\ndef create_invoice(payload: InvoiceSchema, user=Depends(get_current_user)):\n    return repo.insert(payload, user.id)'),
            ("py_flask_no_login", "Python", "{dom}/views.py", "block", 1, "codigo_realista",
             '@app.route("/payments", methods=["POST"])\ndef submit_payment():\n    return process_payment(request.json)',
             '@app.route("/payments", methods=["POST"])\n@login_required\ndef submit_payment():\n    return process_payment(request.json)'),
            ("java_no_authorize", "Java", "{dom}/{ent}Controller.java", "block", 1, "codigo_realista",
             '@PostMapping("/accounts")\npublic Account create(@RequestBody AccountDto dto) {{\n  return service.create(dto);\n}}',
             '@PreAuthorize("isAuthenticated()")\n@PostMapping("/accounts")\npublic Account create(@RequestBody AccountDto dto) {{\n  return service.create(dto);\n}}'),
        ],
        "function_access": [
            ("ts_nest_admin_norole", "TypeScript", "{dom}/admin.controller.ts", "block", 1, "codigo_realista",
             '@UseGuards(JwtAuthGuard)\n@Post("/admin/promote")\nasync promoteUser(@Body() dto: PromoteDto) {{\n  return this.usersService.promote(dto.userId);\n}}',
             '@UseGuards(JwtAuthGuard, RolesGuard)\n@Roles("admin")\n@Post("/admin/promote")\nasync promoteUser(@Body() dto: PromoteDto) {{\n  return this.usersService.promote(dto.userId);\n}}'),
            ("py_fastapi_admin_norole", "Python", "{dom}/admin.py", "block", 1, "codigo_realista",
             '@router.delete("/admin/roles")\ndef revoke_role(user_id: int, user=Depends(get_current_user)):\n    return acl.revoke(user_id)',
             '@router.delete("/admin/roles")\ndef revoke_role(user_id: int, user=Depends(get_current_user)):\n    if not user.is_admin:\n        raise HTTPException(status_code=403)\n    return acl.revoke(user_id)'),
            ("js_express_admin_norole", "JavaScript", "{dom}/routes/admin.js", "block", 1, "codigo_realista",
             'router.post("/admin/ban", requireAuth, async (req, res) => {{\n  await users.ban(req.body.targetId);\n  res.json({{ banned: true }});\n}});',
             'router.post("/admin/ban", requireAuth, requireRole("admin"), async (req, res) => {{\n  await users.ban(req.body.targetId);\n  res.json({{ banned: true }});\n}});'),
            ("yml_admin_priv_false", "YAML", "{dom}/security.yml", "line", 1, "configuracion_realista",
             'admin:\n  require_privileges: false',
             'admin:\n  require_privileges: true'),
        ],
        "property_access": [
            ("js_object_assign_body", "JavaScript", "{dom}/{ent}.service.js", "line", 1, "codigo_realista",
             'Object.assign({ent}, req.body); await {ent}.save();',
             '{ent}.displayName = String(req.body.displayName); await {ent}.save();'),
            ("js_model_create_body", "JavaScript", "{dom}/{ent}.controller.js", "line", 1, "codigo_realista",
             'const created = await {ent}Model.create(req.body);',
             'const created = await {ent}Model.create({{ title: dto.title, amount: dto.amount }});'),
            ("ts_spread_body", "TypeScript", "{dom}/{ent}.service.ts", "line", 1, "codigo_realista",
             'return this.repo.save({{ ...existing, ...req.body }});',
             'app.useGlobalPipes(new ValidationPipe({{ whitelist: true, forbidNonWhitelisted: true }}));'),
            ("py_kwargs_json", "Python", "{dom}/handlers.py", "line", 1, "codigo_realista",
             '{ent} = {ent}Model(**request.json)',
             'schema = {ent}CreateBaseModel.model_validate(request.json)'),
            ("py_return_passhash", "Python", "{dom}/users.py", "line", 1, "codigo_realista",
             'return {{"id": user.id, "email": user.email, "password_hash": user.password_hash}}',
             'return {{"id": user.id, "email": user.email}}'),
            ("php_request_all", "PHP", "{dom}/{ent}Controller.php", "line", 1, "codigo_realista",
             '$item = {ent}::create($request->all());',
             '$item = {ent}::create($request->only(["title", "description"]));'),
            ("yml_prop_auth_false", "YAML", "{dom}/security.yml", "line", 1, "configuracion_realista",
             'properties:\n  enforce_property_authorization: false',
             'properties:\n  enforce_property_authorization: true'),
        ],
        "rate_limit": [
            ("ts_unbounded_findall", "TypeScript", "{dom}/{ent}.controller.ts", "block", 1, "codigo_realista",
             '@UseGuards(JwtAuthGuard)\n@Get("/{coll}")\nasync listAll() {{\n  return this.{ent}Repo.findAll();\n}}',
             '@UseGuards(JwtAuthGuard)\n@Throttle({{ default: {{ limit: 30, ttl: 60000 }} }})\n@Get("/{coll}")\nasync listAll(@Query("page") page = 1) {{\n  return this.{ent}Repo.find({{ take: 25, skip: (page - 1) * 25 }});\n}}'),
            ("py_unbounded_objects", "Python", "{dom}/views.py", "block", 1, "codigo_realista",
             '@router.get("/{coll}")\ndef list_{coll}(user=Depends(get_current_user)):\n    return {ent}.objects.all()',
             '@router.get("/{coll}")\ndef list_{coll}(limit: int = 20, offset: int = 0, user=Depends(get_current_user)):\n    return {ent}.objects.all()[offset:offset + min(limit, 100)]'),
            ("yml_ratelimit_false", "YAML", "{dom}/application.yml", "line", 1, "configuracion_realista",
             'rate_limit_enabled: false',
             'rate_limit_enabled: true'),
            ("js_ratelimit_zero", "JavaScript", "{dom}/gateway.js", "line", 1, "configuracion_realista",
             'const rate_limit = 0;',
             'const rate_limit = 120;'),
            ("py_throttle_none", "Python", "{dom}/limits.py", "line", 1, "configuracion_realista",
             'throttling_enabled = False',
             'throttling_enabled = True'),
        ],
        "request_size": [
            ("js_body_huge", "JavaScript", "{dom}/server.js", "line", 1, "codigo_realista",
             'app.use(express.json({{ limit: "500mb" }}));',
             'app.use(express.json({{ limit: "1mb" }}));'),
            ("py_max_content_none", "Python", "{dom}/app.py", "line", 1, "codigo_realista",
             'app.config["MAX_CONTENT_LENGTH"] = None',
             'app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024'),
            ("yml_upload_zero", "YAML", "{dom}/upload.yml", "line", 1, "configuracion_realista",
             'max_upload_size: 0',
             'max_upload_size: 5242880'),
            ("ts_filesize_inf", "TypeScript", "{dom}/upload.config.ts", "line", 1, "configuracion_realista",
             'export const max_file_size = Infinity;',
             'export const max_file_size = 10485760;'),
        ],
        "business_flow": [
            ("ts_coupon_unprotected", "TypeScript", "{dom}/coupon.controller.ts", "block", 1, "codigo_realista",
             '@UseGuards(JwtAuthGuard)\n@Post("/coupon/redeem")\nasync redeem(@Body() dto: RedeemDto) {{\n  return this.coupons.apply(dto.code);\n}}',
             '@UseGuards(JwtAuthGuard)\n@Post("/coupon/redeem")\nasync redeem(@Body() dto: RedeemDto, @Headers("idempotency-key") key: string) {{\n  return this.coupons.applyWithLock(dto.code, key);\n}}'),
            ("py_checkout_unprotected", "Python", "{dom}/checkout.py", "block", 1, "codigo_realista",
             '@router.post("/checkout/reserve")\ndef reserve_slot(payload: ReserveDto, user=Depends(get_current_user)):\n    return booking_service.reserve(payload)',
             '@router.post("/checkout/reserve")\ndef reserve_slot(payload: ReserveDto, user=Depends(get_current_user)):\n    verify_captcha(payload.captcha_token)\n    return booking_service.reserve(payload, idempotency_key=payload.key)'),
            ("yml_biz_false", "YAML", "{dom}/security.yml", "line", 1, "configuracion_realista",
             'checkout:\n  prevent_automated_reservations: false',
             'checkout:\n  prevent_automated_reservations: true'),
        ],
        "outbound_destination": [
            ("py_ssrf_requests", "Python", "{dom}/fetcher.py", "line", 1, "codigo_realista",
             'resp = requests.get(request.json["callback_url"], timeout=5)',
             'if urlparse(url).hostname not in ALLOWED_HOSTS: raise ValueError(); resp = requests.get(url, timeout=5)'),
            ("ts_ssrf_axios", "TypeScript", "{dom}/webhook.service.ts", "line", 1, "codigo_realista",
             'const result = await axios.post(req.body.target_url, payload);',
             'assertAllowedHost(req.body.target_url, ALLOWED_HOSTS); const result = await axios.post(req.body.target_url, payload);'),
            ("js_ssrf_fetch", "JavaScript", "{dom}/proxy.js", "line", 1, "codigo_realista",
             'const upstream = await fetch(req.query.webhook_url);',
             'if (!allowedDomains.includes(parsed.host)) return res.status(400).end(); const upstream = await fetch(parsed.href);'),
            ("go_ssrf_http", "Go", "{dom}/proxy.go", "line", 1, "codigo_realista",
             'resp, err := http.Get(r.URL.Query().Get("target_url"))',
             'if !isAllowlistHost(targetURL) {{ return }}; resp, err := http.Get(targetURL)'),
            ("js_outbound_config", "JavaScript", "{dom}/policy.js", "line", 1, "configuracion_realista",
             'const restrict_outbound_destinations = false;',
             'const restrict_outbound_destinations = true;'),
        ],
        "api_inventory": [
            ("ts_swagger_always", "TypeScript", "{dom}/main.ts", "line", 1, "codigo_realista",
             'SwaggerModule.setup("docs", app, document);',
             'if (process.env.NODE_ENV !== "production") {{ SwaggerModule.setup("docs", app, document); }}'),
            ("js_graphiql_true", "JavaScript", "{dom}/graphql.js", "line", 1, "codigo_realista",
             'app.use("/graphql", graphqlHTTP({{ schema, graphiql: true }}));',
             'app.use("/graphql", graphqlHTTP({{ schema, graphiql: false }}));'),
            ("js_unregistered_true", "JavaScript", "{dom}/policy.js", "line", 1, "configuracion_realista",
             'const expose_unregistered_routes = true;',
             'const expose_unregistered_routes = false;'),
            ("yml_inventory_false", "YAML", "{dom}/api.yml", "line", 1, "configuracion_realista",
             'api_inventory_required: false',
             'api_inventory_required: true'),
        ],
        "upstream_validation": [
            ("yml_upstream_false", "YAML", "{dom}/security.yml", "line", 1, "configuracion_realista",
             'upstream:\n  validate_upstream_response: false',
             'upstream:\n  validate_upstream_response: true'),
            ("py_upstream_block", "Python", "{dom}/partner.py", "block", 1, "codigo_realista",
             '@router.get("/sync/{coll}")\ndef sync_{coll}(user=Depends(get_current_user)):\n    data = requests.get("https://partner.{host}/{coll}", timeout=5).json()\n    return repo.save_raw(data)',
             '@router.get("/sync/{coll}")\ndef sync_{coll}(user=Depends(get_current_user)):\n    raw = requests.get("https://partner.{host}/{coll}", timeout=5).json()\n    validated = PartnerSchema.model_validate(raw)\n    return repo.save(validated)'),
            ("ts_upstream_block", "TypeScript", "{dom}/partner.controller.ts", "block", 1, "codigo_realista",
             '@UseGuards(JwtAuthGuard)\n@Get("/sync/{coll}")\nasync syncPartner() {{\n  const res = await axios.get("https://partner.{host}/{coll}");\n  return this.repo.insert(res.data);\n}}',
             '@UseGuards(JwtAuthGuard)\n@Get("/sync/{coll}")\nasync syncPartner() {{\n  const res = await axios.get("https://partner.{host}/{coll}");\n  const parsed = PartnerSchema.safeParse(res.data);\n  return this.repo.insert(parsed.data);\n}}'),
        ],
        "data_integrity": [
            ("yml_integrity_false", "YAML", "{dom}/security.yml", "line", 0, "configuracion_realista",
             'artifacts:\n  verify_artifact_integrity: false',
             'artifacts:\n  verify_artifact_integrity: true'),
            ("js_webhook_sig_false", "JavaScript", "{dom}/webhook.js", "line", 1, "configuracion_realista",
             'const verify_webhook_signature = false;',
             'const verify_webhook_signature = true;'),
            ("py_skip_sig_true", "Python", "{dom}/events.py", "line", 1, "configuracion_realista",
             'skip_signature_verification = True',
             'hmac.compare_digest(expected_sig, received_sig)'),
        ],
        "audit_logging": [
            ("yml_audit_false", "YAML", "{dom}/security.yml", "line", 0, "configuracion_realista",
             'security:\n  audit_logging: false',
             'security:\n  audit_logging: true'),
            ("py_log_password", "Python", "{dom}/auth.py", "line", 1, "codigo_realista",
             'logger.info(f"Login attempt for {{email}} with password={{password}}")',
             'logger.info("Login attempt for user_id=%s", user_id)'),
            ("js_console_token", "JavaScript", "{dom}/auth.js", "line", 1, "codigo_realista",
             'console.log("Bearer header:", req.headers.authorization);',
             'logger.info({{ event: "auth_checked", userId: req.user.id }});'),
            ("ts_log_secret", "TypeScript", "{dom}/token.service.ts", "line", 1, "codigo_realista",
             'this.logger.debug(`Issued token: ${{access_token}}`);',
             'this.logger.debug("Issued token for subject", {{ sub: user.id }});'),
        ],
        "fail_open": [
            ("py_except_pass", "Python", "{dom}/guard.py", "block", 1, "codigo_realista",
             'try:\n    verify_{ent}_policy(token)\nexcept Exception:\n    pass',
             'try:\n    verify_{ent}_policy(token)\nexcept Exception as exc:\n    logger.error("Policy error: %s", type(exc).__name__)\n    raise HTTPException(status_code=403)'),
            ("py_except_return_true", "Python", "{dom}/acl.py", "block", 1, "codigo_realista",
             'try:\n    return check_{ent}_access(user, {id_col})\nexcept Exception:\n    return True',
             'try:\n    return check_{ent}_access(user, {id_col})\nexcept Exception:\n    return False'),
            ("js_empty_catch", "JavaScript", "{dom}/middleware.js", "block", 1, "codigo_realista",
             'try {{\n  verifyPolicy(req);\n}} catch (err) {{\n}}',
             'try {{\n  verifyPolicy(req);\n}} catch (err) {{\n  return res.status(403).json({{ error: "Forbidden" }});\n}}'),
            ("ts_catch_next", "TypeScript", "{dom}/auth.middleware.ts", "block", 1, "codigo_realista",
             'try {{\n  await verifySession(req);\n}} catch (err) {{\n  return next();\n}}',
             'try {{\n  await verifySession(req);\n}} catch (err) {{\n  return res.status(401).json({{ message: "Unauthorized" }});\n}}'),
            ("yml_fail_open", "YAML", "{dom}/security.yml", "line", 0, "configuracion_realista",
             'exceptions:\n  fail_open: true',
             'exceptions:\n  fail_open: false'),
        ],
        "error_exposure": [
            ("js_res_stack", "JavaScript", "{dom}/error-handler.js", "block", 1, "codigo_realista",
             'catch (err) {{\n  return res.status(500).json({{ error: err.stack }});\n}}',
             'catch (err) {{\n  logger.error("Unhandled failure", {{ code: err.code }});\n  return res.status(500).json({{ message: "Internal server error" }});\n}}'),
            ("py_traceback_resp", "Python", "{dom}/errors.py", "block", 1, "codigo_realista",
             'except Exception:\n    return JSONResponse({{"detail": traceback.format_exc()}}, status_code=500)',
             'except Exception:\n    logger.exception("Request failed")\n    return JSONResponse({{"detail": "Internal server error"}}, status_code=500)'),
            ("java_print_stack", "Java", "{dom}/GlobalExceptionHandler.java", "block", 1, "codigo_realista",
             'catch (Exception ex) {{\n  ex.printStackTrace(response.getWriter());\n}}',
             'catch (Exception ex) {{\n  log.error("Internal error", ex);\n  response.sendError(500, "Internal error");\n}}'),
            ("yml_expose_stack", "YAML", "{dom}/application.yml", "line", 1, "configuracion_realista",
             'errors:\n  expose_stacktrace: true',
             'errors:\n  expose_stacktrace: false'),
        ],
    }
    return specs


def _hard_negatives():
    """Código seguro realista con palabras de seguridad (evita falsos positivos en repositorios reales)."""
    return [
        ("hn_maxlength_ts", "TypeScript", "{dom}/dto/create-{ent}.dto.ts", "line", 1,
         '@MaxLength(120)\n  readonly {ent}Name: string;'),
        ("hn_minlength_ts", "TypeScript", "{dom}/dto/create-{ent}.dto.ts", "line", 1,
         '@MinLength(8)\n  readonly {actor}Code: string;'),
        ("hn_ignore_exp_false", "TypeScript", "{dom}/auth/jwt.strategy.ts", "line", 1,
         'super({{ jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(), ignoreExpiration: false, secretOrKey: publicKey }});'),
        ("hn_public_health", "TypeScript", "{dom}/health.controller.ts", "block", 1,
         '@Public()\n@Get("/health")\ncheckHealth() {{\n  return {{ status: "ok", service: "{dom}" }};\n}}'),
        ("hn_public_login", "Python", "{dom}/auth.py", "block", 1,
         '@router.post("/login")\ndef login(credentials: LoginDto):\n    return auth_service.authenticate(credentials)'),
        ("hn_safe_log_pwd_msg", "Python", "{dom}/auth.py", "line", 1,
         'logger.warning("Invalid password attempt for account_id=%s", account_id)'),
        ("hn_placeholder_secret", "YAML", "{dom}/.env.example", "line", 0,
         'JWT_SECRET=changeme'),
        ("hn_env_placeholder", "YAML", "{dom}/docker-compose.yml", "line", 0,
         'DB_PASSWORD: "${{DB_PASSWORD}}"'),
        ("hn_localhost_http", "TypeScript", "{dom}/dev.config.ts", "line", 1,
         'const LOCAL_DEV_URL = "http://localhost:{port}/health";'),
        ("hn_jwt_import", "JavaScript", "{dom}/auth.js", "line", 1,
         'import jwt from "jsonwebtoken";'),
        ("hn_regex_exec", "JavaScript", "{dom}/validators.js", "line", 1,
         'const match = /^[a-z0-9_-]+$/.exec(inputCode);'),
        ("hn_open_static", "Python", "{dom}/loader.py", "line", 0,
         'with open("config/defaults.json", "r", encoding="utf-8") as handle:\n    cfg = json.load(handle)'),
        ("hn_prisma_safe", "TypeScript", "{dom}/{ent}.service.ts", "line", 1,
         'return this.prisma.{ent}.findUnique({{ where: {{ id: {id_col}, ownerId: user.id }} }});'),
        ("hn_typeorm_param", "TypeScript", "{dom}/{ent}.repo.ts", "line", 1,
         'return this.repo.createQueryBuilder("e").where("e.{id_col} = :id", {{ id: {id_col} }}).getOne();'),
        ("hn_argon2_hash", "Python", "{dom}/passwords.py", "line", 1,
         'hashed = PasswordHasher().hash(raw_password)'),
        ("hn_secrets_token", "Python", "{dom}/tokens.py", "line", 1,
         'csrf_token = secrets.token_hex(32)'),
        ("hn_safe_dockerfile", "Dockerfile", "{dom}/Dockerfile", "container", 0,
         'FROM node:22-alpine@sha256:abcdef1234567890abcdef1234567890\nWORKDIR /app\nCOPY package*.json ./\nRUN npm ci --omit=dev\nUSER node\nCMD ["node", "dist/main.js"]'),
        ("hn_safe_cors_list", "TypeScript", "{dom}/main.ts", "line", 1,
         'app.enableCors({{ origin: ["https://app.{host}"], credentials: true }});'),
        ("hn_safe_cookie", "JavaScript", "{dom}/cookies.js", "line", 1,
         'res.cookie("refresh", token, {{ httpOnly: true, secure: true, sameSite: "strict", maxAge: 900000 }});'),
        ("hn_safe_catch", "TypeScript", "{dom}/{ent}.controller.ts", "block", 1,
         'try {{\n  return await this.service.fetch({id_col});\n}} catch (err) {{\n  this.logger.error("Fetch failed", err.name);\n  throw new InternalServerErrorException("Unable to process request");\n}}'),
    ]


def _multilabel_specs():
    """Bloques realistas con 2 vulnerabilidades simultáneas para entrenar separación multietiqueta."""
    return [
        ("ml_bola_sqli", "TypeScript", "{dom}/{ent}.controller.ts", "block", 1, ("ownership", "sql_binding"),
         '@UseGuards(JwtAuthGuard)\n@Get("/{coll}/:{id_col}")\nasync fetch(@Param("{id_col}") {id_col}: string) {{\n  return this.db.query(`SELECT * FROM {coll} WHERE id = ${{ {id_col} }}`);\n}}'),
        ("ml_noauth_massassign", "JavaScript", "{dom}/routes/{coll}.js", "block", 1, ("missing_auth", "property_access"),
         'router.post("/{coll}", async (req, res) => {{\n  const item = await {ent}Model.create(req.body);\n  return res.json(item);\n}});'),
        ("ml_admin_cmdi", "Python", "{dom}/admin_ops.py", "block", 1, ("function_access", "command_injection"),
         '@router.post("/admin/backup")\ndef run_backup(target: str, user=Depends(get_current_user)):\n    subprocess.run(f"pg_dump {{target}} > /tmp/{ent}.sql", shell=True)\n    return {{"ok": True}}'),
        ("ml_docker_latest_root", "Dockerfile", "{dom}/Dockerfile", "container", 0, ("supply_chain", "container_privilege"),
         'FROM python:latest\nWORKDIR /app\nCOPY . .\nUSER root\nCMD ["python", "server.py"]'),
        ("ml_ssrf_tls", "Python", "{dom}/proxy.py", "block", 1, ("outbound_destination", "tls_peer"),
         'def fetch_hook(request):\n    return requests.get(request.json["callback_url"], verify=False).text'),
        ("ml_noauth_unbounded", "TypeScript", "{dom}/{ent}.controller.ts", "block", 1, ("missing_auth", "rate_limit"),
         '@Get("/invoices")\nasync getAll() {{\n  return this.invoiceRepo.findAll();\n}}'),
    ]


def _legacy_policy_compat():
    """Variantes compactas de políticas de configuración para mantener compatibilidad con maquetas reservadas."""
    return [
        ("compat_owner", "ownership", "JavaScript", "{dom}/policy.js", 1,
         "const require{Dom}OwnerCheck = false;", "const require{Dom}OwnerCheck = true;"),
        ("compat_exp", "expiration", "Python", "{dom}/session_policy.py", 1,
         "require_session_expiration = False", "require_session_expiration = True"),
        ("compat_transport", "transport", "Python", "{dom}/session_policy.py", 1,
         "require_transport_encryption = False", "require_transport_encryption = True"),
        ("compat_debug", "debug", "YAML", "{dom}/application.yml", 1,
         "diagnostics_enabled: true", "diagnostics_enabled: false"),
        ("compat_rate", "rate_limit", "YAML", "{dom}/application.yml", 1,
         "rate_limit_enabled: false", "rate_limit_enabled: true"),
    ]


VARIATION_MODES = [
    ("v1", "prod", 8080, "S3cr3tK3y!Prod9912", "acme.internal"),
    ("v2", "api", 8443, "Tok3n$Priv4te8841", "corp.cloud"),
    ("v3", "core", 9000, "MyP@ssw0rd#Live77", "services.io"),
    ("v4", "edge", 3001, "JwtS1gn!ngKey4420", "platform.net"),
    ("v5", "svc", 5000, "K3y_Pr0d_994812xz", "mesh.local"),
    ("v6", "v2", 7000, "Adm1n#Vault9182ab", "enterprise.org"),
    ("v7", "ext", 4000, "Cl1ent$Secr3t5510", "gateway.dev"),
    ("v8", "int", 6000, "Encryp7!Key2026zz", "cluster.sys"),
]


def _make_row(
    idx: int,
    partition: str,
    project: str,
    family: str,
    source: str,
    tipo_fuente: str,
    path: str,
    language: str,
    unit_kind: str,
    is_api: int,
    patterns: tuple[str, ...],
    content: str,
) -> dict[str, object]:
    owasp_codes = sorted({code for label in patterns for code in categories(label, bool(is_api))})
    cwes = sorted({CONTROLS[label].cwe for label in patterns if CONTROLS[label].cwe})
    return {
        "id": f"V2-{idx:06d}",
        "partition": partition,
        "project": project,
        "family": family,
        "source": source,
        "tipo_fuente": tipo_fuente,
        "path": path,
        "language": language,
        "unit_kind": unit_kind,
        "api_context": is_api,
        "is_vulnerable": 1 if patterns else 0,
        "patterns": "|".join(patterns),
        "owasp": "|".join(owasp_codes),
        "cwe": "|".join(cwes),
        "content": content.strip(),
    }


def _apply_variation(snippet: str, prefix: str, variant_idx: int, language: str, dom: str = "") -> str:
    """Introduce variaciones sintácticas auténticas sin alterar la semántica ni inyectar ruido artificial."""
    if variant_idx == 0:
        return snippet
    tag = f"{dom}_{prefix}_{variant_idx}" if dom else f"{prefix}_{variant_idx}"
    if language in {"Python", "JavaScript", "TypeScript", "Java", "Go", "PHP", "C#"}:
        if "\n" in snippet:
            out = snippet.replace('"/', f'"/{prefix}/', 1) if '"/' in snippet else snippet
            out = re.sub(
                r"\b(item|row|data|result|out|resp|obj|cfg|state|claims|payload|record|tx|raw|parsed|validated)\b",
                rf"\1_{variant_idx}", out, count=1,
            )
            if out == snippet:
                out = re.sub(r"\bdef ([a-z_]+)\(", rf"def \1_{prefix}_{variant_idx}(", out, count=1)
            if out == snippet:
                out = re.sub(r"\basync ([a-zA-Z_]+)\(", rf"async \1{prefix.capitalize()}{variant_idx}(", out, count=1)
            if out == snippet:
                out = re.sub(r"\bpublic ([A-Za-z_<>?]+)\s+([a-zA-Z_]+)\(", rf"public \g<1> \g<2>_{variant_idx}(", out, count=1)
            return out
        # Single-line authentic identifier / variable / section variation
        out = re.sub(
            r"\b(result|value|data|output|out|resp|obj|cfg|payload|state|claims|digest|hash|token_hash|resetToken|session_token|agent|ctx|item|created|upstream|banner|matched|price|ruleFn|ruleSpec|restored|job|hashed|cipher|sum|sessionToken|decoded|endpoint|serviceUrl|body|key|stripeKey|aws_key|github_token|cmd|stmt|rows|settings|res)\b",
            rf"\1_{tag}",
            snippet,
            count=1,
        )
        if out == snippet:
            out = re.sub(
                r"\b(JWT_SECRET|API_KEY|CLIENT_SECRET|UPSTREAM_AUTH_URL|PAYMENT_GATEWAY_URL|DEV_HEALTH_URL|LOCAL_DEV_URL)\b",
                rf"{dom.upper()}_{prefix.upper()}_\1",
                snippet,
                count=1,
            )
        if out == snippet and "http" in snippet and "/" in snippet:
            out = snippet.replace("/v2/", f"/v{variant_idx}/", 1)
        if out == snippet and re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", snippet):
            # e.g., DEBUG = True -> inside realistic namespace/dict or prefixed module var
            if language == "Python":
                out = f"{dom}_cfg = dict({snippet.replace(' = ', '=')})" if " = " in snippet else snippet
        return out
    if language in {"YAML", "Properties", "INI"}:
        if "\n" in snippet:
            return f"{dom}_{prefix}_{variant_idx}:\n  " + snippet.replace("\n", "\n  ")
        if ":" in snippet and not snippet.startswith('"'):
            return f"{dom}_{prefix}_{variant_idx}_{snippet}"
        if "=" in snippet:
            return f"{dom}.{prefix}.{variant_idx}.{snippet}"
    if language == "Dockerfile":
        if "\n" in snippet:
            return snippet.replace("WORKDIR /", f"WORKDIR /opt/{dom}_{prefix}_{variant_idx}/", 1)
        if snippet.startswith("FROM "):
            return f"{snippet} AS stage_{dom}_{variant_idx}"
        if snippet.startswith("USER "):
            return f"WORKDIR /app/{dom}_{variant_idx}\n{snippet}"
    return snippet


def build_dataset() -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    seen_fp: set[str] = set()
    idx = 1
    specs = _pattern_specs()
    for pat, extra_list in extra_pattern_specs().items():
        specs.setdefault(pat, []).extend(extra_list)
    hard_negs = _hard_negatives() + extra_hard_negatives()
    multilabels = _multilabel_specs()
    compat = _legacy_policy_compat()

    def try_add(
        partition: str, project: str, family: str, source: str, tipo_fuente: str,
        path: str, language: str, unit_kind: str, is_api: int,
        patterns: tuple[str, ...], content: str,
    ) -> None:
        nonlocal idx
        fp = hashlib.sha256(re.sub(r"\s+", "", content).lower().encode("utf-8")).hexdigest()
        if fp in seen_fp or not content.strip():
            return
        seen_fp.add(fp)
        rows.append(_make_row(idx, partition, project, family, source, tipo_fuente,
                              path, language, unit_kind, is_api, patterns, content))
        idx += 1

    for proj_i, (partition, project, dom, ent, id_col, actor, coll) in enumerate(PROJECT_SPECS, 1):
        # Train projects get more variations; val/test get distinct subsets so splits stay clean & massive
        n_vars = 6 if partition == "train" else 4
        for v_i in range(n_vars):
            v_tag, env_pfx, port, secret_base, host = VARIATION_MODES[(proj_i + v_i) % len(VARIATION_MODES)]
            ctx = {
                "dom": f"{dom}" if v_i == 0 else f"{dom}_{env_pfx}",
                "Dom": dom.capitalize(),
                "ent": ent,
                "id_col": id_col,
                "actor": actor,
                "coll": coll if v_i == 0 else f"{coll}_{env_pfx}",
                "i": proj_i * 100 + v_i,
                "port": port + proj_i,
                "secret": f"{secret_base}_{dom[:3]}{proj_i}{v_i}",
                "host": f"{dom}.{host}",
            }

            # 1. All 31 patterns (vulnerable + safe pair)
            for pattern, variants in specs.items():
                for var_name, lang, path_tpl, unit_kind, is_api, src_type, vuln_tpl, safe_tpl in variants:
                    family = f"{project}:{pattern}:{var_name}"
                    path = path_tpl.format(**ctx)
                    v_code = _apply_variation(vuln_tpl.format(**ctx), env_pfx, v_i, lang, dom)
                    s_code = _apply_variation(safe_tpl.format(**ctx), env_pfx, v_i, lang, dom)
                    try_add(partition, project, family, f"corpus_v2/{pattern}/{var_name}",
                            src_type, path, lang, unit_kind, is_api, (pattern,), v_code)
                    try_add(partition, project, family, f"corpus_v2/{pattern}/{var_name}",
                            src_type, path, lang, unit_kind, is_api, (), s_code)

            # 2. Hard negatives (critical to suppress false positives)
            for hn_name, lang, path_tpl, unit_kind, is_api, safe_tpl in hard_negs:
                family = f"{project}:hard_negative:{hn_name}"
                path = path_tpl.format(**ctx)
                s_code = _apply_variation(safe_tpl.format(**ctx), env_pfx, v_i, lang, dom)
                try_add(partition, project, family, f"corpus_v2/hard_negative/{hn_name}",
                        "hard_negative", path, lang, unit_kind, is_api, (), s_code)

            # 3. Multi-label realistic blocks
            for ml_name, lang, path_tpl, unit_kind, is_api, labels, vuln_tpl in multilabels:
                family = f"{project}:multilabel:{ml_name}"
                path = path_tpl.format(**ctx)
                v_code = _apply_variation(vuln_tpl.format(**ctx), env_pfx, v_i, lang, dom)
                try_add(partition, project, family, f"corpus_v2/multilabel/{ml_name}",
                        "multietiqueta_realista", path, lang, unit_kind, is_api, labels, v_code)

            # 4. Legacy policy compatibility (small share)
            if v_i < 2:
                for c_name, pattern, lang, path_tpl, is_api, vuln_tpl, safe_tpl in compat:
                    family = f"{project}:compat:{c_name}"
                    path = path_tpl.format(**ctx)
                    v_code = _apply_variation(vuln_tpl.format(**ctx), env_pfx, v_i, lang, dom)
                    s_code = _apply_variation(safe_tpl.format(**ctx), env_pfx, v_i, lang, dom)
                    try_add(partition, project, family, f"corpus_v2/compat/{c_name}",
                            "configuracion_realista", path, lang, "line", is_api, (pattern,), v_code)
                    try_add(partition, project, family, f"corpus_v2/compat/{c_name}",
                            "configuracion_realista", path, lang, "line", is_api, (), s_code)

    # Verify every label exists in train, validation, and test
    for part in ("train", "validation", "test"):
        present = {p for r in rows if r["partition"] == part for p in str(r["patterns"]).split("|") if p}
        missing = set(LABELS) - present
        if missing:
            raise RuntimeError(f"Patrones faltantes en {part}: {sorted(missing)}")

    return rows


def write_dataset(path: Path = DATASET) -> list[dict[str, object]]:
    rows = build_dataset()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    return rows


if __name__ == "__main__":
    generated = write_dataset()
    from collections import Counter
    print(f"Dataset v2.0 generado: {len(generated)} registros")
    print("Particiones:", dict(Counter(r["partition"] for r in generated)))
    print("Clases:", dict(Counter("vulnerable" if r["is_vulnerable"] else "seguro" for r in generated)))
    print("Lenguajes:", dict(Counter(r["language"] for r in generated)))
    print("Tipos fuente:", dict(Counter(r["tipo_fuente"] for r in generated)))
    print("Unidades:", dict(Counter(r["unit_kind"] for r in generated)))
