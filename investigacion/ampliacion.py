"""Ampliación supervisada con pares contrastados de código y configuración."""

from modelo_seguridad.semma.catalog import CONTROLS, categories


# Cada fila describe una familia. Los pares mantienen el contexto y cambian
# únicamente el control observado. La ausencia de fuente de biblioteca señala
# un contrato de ejemplo, con campos propios de la aplicación.
PATTERNS = {
    "ownership": (
        ("ts", "const $n = { requireOwnedRecord: $v };", "false", "true", ""),
        ("py", "privacy_$n = dict(check_object_proprietor=$v)", "False", "True", ""),
        ("yaml", "permissions.$n.validateOwnership: $v", "false", "true", ""),
        ("js", "const $n = { verifyAccountOwner: $v };", "false", "true", ""),
        ("properties", "records.$n.owner-verification.required=$v", "false", "true", ""),
        ("yaml", "objects.$n.requireOwnerValidation: $v", "false", "true", ""),
    ),
    "debug": (
        ("ts", "const $n = { publicErrorDiagnostics: $v };", "true", "false", ""),
        ("py", "app_$n = dict(expose_debug_details=$v)", "True", "False", ""),
        ("yaml", "api.$n.error.debugDetails: $v", "true", "false", ""),
        ("js", "const $n = { responseDebugDetails: $v };", "true", "false", ""),
        ("properties", "api.$n.show-debug-output=$v", "true", "false", ""),
        ("yaml", "http.$n.includeTraceback: $v", "true", "false", ""),
    ),
    "transport": (
        ("ts", "const $n = { requireServiceTls: $v };", "false", "true", ""),
        ("py", "network_$n = dict(require_encrypted_transport=$v)", "False", "True", ""),
        ("yaml", "network.$n.enforceTransportTls: $v", "false", "true", ""),
        ("js", "const $n = { enforceTlsForConnections: $v };", "false", "true", ""),
        ("properties", "network.$n.tls-required=$v", "false", "true", ""),
        ("yaml", "transport.$n.enforceTls: $v", "false", "true", ""),
    ),
    "rate_limit": (
        ("ts", "const $n = { requestRateLimitEnabled: $v };", "false", "true", ""),
        ("py", "limits_$n = dict(enforce_rate_quota=$v)", "False", "True", ""),
        ("yaml", "api.$n.rate.enforceLimit: $v", "false", "true", ""),
        ("js", "const $n = { permitUnlimitedRequestRate: $v };", "true", "false", ""),
        ("properties", "requests.$n.frequency-limit.enabled=$v", "false", "true", ""),
        ("yaml", "requestRate.$n.enabled: $v", "false", "true", ""),
    ),
    "expiration": (
        ("ts", "const $n = { requireSessionExpiration: $v };", "false", "true", ""),
        ("py", "policy_$n = dict(enforce_token_expiry=$v)", "False", "True", ""),
        ("yaml", "auth.$n.session.validateExpiry: $v", "false", "true", ""),
        ("js", "const $n = { verifyTokenLifetime: $v };", "false", "true", ""),
        ("properties", "session.$n.expiration.required=$v", "false", "true", ""),
        ("yaml", "authentication.$n.token.checkExpiration: $v", "false", "true", ""),
    ),
    "supply_chain": (
        ("yaml", "dependencies.$n.requireProvenance: $v", "false", "true", ""),
        ("ts", "const $n = artifactPolicy({ verifyBuildProvenance: $v });", "false", "true", ""),
        ("py", "release_$n = dict(require_dependency_attestation=$v)", "False", "True", ""),
        ("yaml", "supplyChain.$n.enforceSbom: $v", "false", "true", ""),
        ("js", "const $n = { allowUnverifiedDependencies: $v };", "true", "false", ""),
        ("properties", "dependency.$n.trusted-provenance.required=$v", "false", "true", ""),
    ),
    "sql_binding": (
        ("py", "cursor_$n.execute($v)", "f'SELECT code FROM records WHERE account = {account_value}'", "'SELECT code FROM records WHERE account = ?', (account_value,)", "https://docs.python.org/3/library/sqlite3.html#how-to-use-placeholders-to-bind-values-in-sql-queries"),
        ("js", "await pool_$n.query($v);", "`SELECT code FROM ledger WHERE division = ${division}`", "'SELECT code FROM ledger WHERE division = $1', [division]", "https://node-postgres.com/features/queries"),
        ("ts", "await prisma_$n.$v;", "$queryRawUnsafe(`SELECT id FROM records WHERE department = ${department}`)", "$queryRaw`SELECT id FROM records WHERE department = ${department}`", "https://www.prisma.io/docs/orm/prisma-client/using-raw-sql/raw-queries"),
        ("py", "connection_$n.execute($v)", "text('SELECT id FROM entry WHERE region = ' + region)", "text('SELECT id FROM entry WHERE region = :region'), {'region': region}", "https://docs.sqlalchemy.org/en/20/core/sqlelement.html#sqlalchemy.sql.expression.text"),
        ("yaml", "sql.$n.allowRawStringInterpolation: $v", "true", "false", ""),
        ("ts", "await pg_$n.query($v);", "'SELECT id FROM worker WHERE surname = ' + surname", "'SELECT id FROM worker WHERE surname = $1', [surname]", "https://node-postgres.com/features/queries"),
    ),
    "html_escape": (
        ("js", "panel_$n.$v;", "innerHTML = profile.displayName", "textContent = profile.displayName", "https://developer.mozilla.org/en-US/docs/Web/API/Node/textContent"),
        ("yaml", "template.$n.enableHtmlAutoescape: $v", "false", "true", ""),
        ("ts", "widget_$n.$v;", "innerHTML = view.title", "textContent = view.title", "https://developer.mozilla.org/en-US/docs/Web/API/Node/textContent"),
        ("py", "renderer_$n = Environment(autoescape=$v)", "False", "True", "https://jinja.palletsprojects.com/en/stable/api/#autoescaping"),
        ("properties", "view.$n.html-autoescape.enabled=$v", "false", "true", ""),
        ("js", "heading_$n.$v;", "innerHTML = label", "textContent = label", "https://developer.mozilla.org/en-US/docs/Web/API/Node/textContent"),
    ),
    "data_integrity": (
        ("yaml", "event.$n.requirePayloadSignature: $v", "false", "true", ""),
        ("ts", "const $n = artifactPolicy({ verifySignature: $v });", "false", "true", ""),
        ("py", "snapshot_$n = dict(verify_payload_signature=$v)", "False", "True", ""),
        ("yaml", "webhook.$n.validateSignature: $v", "false", "true", ""),
        ("js", "const $n = { payloadSignatureRequired: $v };", "false", "true", ""),
        ("properties", "artifact.$n.integrity.signature-required=$v", "false", "true", ""),
    ),
    "audit_logging": (
        ("yaml", "security.$n.auditLogging: $v", "false", "true", ""),
        ("ts", "const $n = auditPolicy({ logSecurityEvents: $v });", "false", "true", ""),
        ("py", "security_$n = dict(enable_audit_log=$v)", "False", "True", ""),
        ("yaml", "audit.$n.recordAuthenticationFailures: $v", "false", "true", ""),
        ("js", "const $n = { auditAuthorizationDecisions: $v };", "false", "true", ""),
        ("properties", "service.$n.audit.record-security-events=$v", "false", "true", ""),
    ),
    "fail_open": (
        ("yaml", "gateway.$n.denyOnAuthException: $v", "false", "true", ""),
        ("js", "const $n = { rejectRequestsWhenPolicyErrors: $v };", "false", "true", ""),
        ("py", "$n = dict(default_deny_on_policy_exception=$v)", "False", "True", ""),
        ("yaml", "authorize.$n.allowOnError: $v", "true", "false", ""),
        ("ts", "const $n = authorizePolicy({ failOpen: $v });", "true", "false", ""),
        ("py", "policy_$n = dict(allow_on_authorization_exception=$v)", "True", "False", ""),
        ("yaml", "access.$n.denyOnPolicyFailure: $v", "false", "true", ""),
        ("js", "const $n = { authorizeOnPolicyError: $v };", "true", "false", ""),
        ("properties", "authorization.$n.deny-on-exception=$v", "false", "true", ""),
    ),
    "property_access": (
        ("yaml", "schema.$n.allowMassAssignment: $v", "true", "false", ""),
        ("ts", "const $n = accessPolicy({ enforceFieldAuthorization: $v });", "false", "true", ""),
        ("py", "service_$n = dict(require_property_permission=$v)", "False", "True", ""),
        ("yaml", "api.$n.checkSensitiveFieldAccess: $v", "false", "true", ""),
        ("js", "const $n = { enforcePropertyAuthorization: $v };", "false", "true", ""),
        ("properties", "api.$n.property-access.require-permissions=$v", "false", "true", ""),
    ),
    "function_access": (
        ("yaml", "admin.$n.requireRole: $v", "false", "true", ""),
        ("ts", "const $n = actionPolicy({ requireAdminPermission: $v });", "false", "true", ""),
        ("py", "admin_$n = dict(enforce_privileged_role=$v)", "False", "True", ""),
        ("yaml", "api.$n.verifyFunctionPrivileges: $v", "false", "true", ""),
        ("js", "const $n = { requireAdminRole: $v };", "false", "true", ""),
        ("properties", "management.$n.enforce-role-permission=$v", "false", "true", ""),
    ),
    "business_flow": (
        ("yaml", "checkout.$n.preventAutomatedReservations: $v", "false", "true", ""),
        ("ts", "const $n = reservationPolicy({ enforcePurchaseLimitPerAccount: $v });", "false", "true", ""),
        ("py", "reservation_$n = dict(enable_checkout_abuse_control=$v)", "False", "True", ""),
        ("yaml", "checkout.$n.enforceReservationLimit: $v", "false", "true", ""),
        ("js", "const $n = { preventCouponAutomation: $v };", "false", "true", ""),
        ("properties", "checkout.$n.prevent-reservation-abuse=$v", "false", "true", ""),
    ),
    "outbound_destination": (
        ("yaml", "outbound.$n.requireDestinationAllowlist: $v", "false", "true", ""),
        ("ts", "const $n = egressPolicy({ validateOutboundDestination: $v });", "false", "true", ""),
        ("py", "webhook_$n = dict(require_egress_host_allowlist=$v)", "False", "True", ""),
        ("yaml", "egress.$n.validateRedirectDestination: $v", "false", "true", ""),
        ("js", "const $n = { enforceOutboundHostAllowlist: $v };", "false", "true", ""),
        ("properties", "outbound.$n.verify-destination-allowlist=$v", "false", "true", ""),
    ),
    "api_inventory": (
        ("yaml", "api.$n.blockUnregisteredVersions: $v", "false", "true", ""),
        ("js", "const $n = { denyUnregisteredPaths: $v };", "false", "true", ""),
        ("py", "registry_$n = dict(reject_unlisted_endpoints=$v)", "False", "True", ""),
        ("yaml", "gateway.$n.exposeUnregisteredApiVersions: $v", "true", "false", ""),
        ("ts", "const $n = gatewayPolicy({ requireRouteInventory: $v });", "false", "true", ""),
        ("py", "gateway_$n = dict(require_api_version_inventory=$v)", "False", "True", ""),
        ("yaml", "api.$n.allowUnregisteredRoutes: $v", "true", "false", ""),
        ("js", "const $n = { requireRegisteredApiRoutes: $v };", "false", "true", ""),
        ("properties", "gateway.$n.reject-unregistered-api-versions=$v", "false", "true", ""),
    ),
    "upstream_validation": (
        ("yaml", "upstream.$n.validateResponseSchema: $v", "false", "true", ""),
        ("ts", "const $n = clientPolicy({ verifyUpstreamResponseSchema: $v });", "false", "true", ""),
        ("py", "partner_$n = dict(validate_external_response_schema=$v)", "False", "True", ""),
        ("yaml", "externalApi.$n.enforceResponseSchema: $v", "false", "true", ""),
        ("js", "const $n = { validatePartnerResponseSchema: $v };", "false", "true", ""),
        ("properties", "upstream.$n.response-schema.enabled=$v", "false", "true", ""),
    ),
    "jwt_signature": (
        ("py", "claims_$n = jwt.decode(raw, verify_key, algorithms=['RS256'], options={'verify_signature': $v})", "False", "True", "https://pyjwt.readthedocs.io/en/stable/api.html"),
        ("ts", "const $n = jwtPolicy({ requireJwtSignature: $v });", "false", "true", ""),
        ("js", "const $n = { enforceTokenSignature: $v };", "false", "true", ""),
        ("yaml", "auth.$n.verifyJwtSignature: $v", "false", "true", ""),
        ("properties", "security.$n.jwt.signature.required=$v", "false", "true", ""),
        ("py", "claims_$n = jwt.decode(value, key, options={'verify_signature': $v}, algorithms=['ES256'])", "False", "True", "https://pyjwt.readthedocs.io/en/stable/api.html"),
    ),
    "tls_peer": (
        ("py", "response_$n = requests.get(url, timeout=5, verify=$v)", "False", "True", "https://requests.readthedocs.io/en/latest/user/advanced/#ssl-cert-verification"),
        ("js", "const $n = new https.Agent({ rejectUnauthorized: $v });", "false", "true", "https://nodejs.org/api/tls.html"),
        ("yaml", "client.$n.verifyTlsCertificate: $v", "false", "true", ""),
        ("py", "client_$n = httpx.Client(verify=$v, timeout=5)", "False", "True", "https://www.python-httpx.org/advanced/ssl/"),
        ("properties", "client.$n.tls.verify-peer-certificate=$v", "false", "true", ""),
        ("ts", "const $n = { hostnameVerification: $v, tls: true };", "false", "true", ""),
    ),
    "session_cookie": (
        ("py", "$n.config['SESSION_COOKIE_SECURE'] = $v", "False", "True", "https://flask.palletsprojects.com/en/stable/config/#SESSION_COOKIE_SECURE"),
        ("js", "app_$n.use(session({ cookie: { secure: $v, httpOnly: true } }));", "false", "true", "https://expressjs.com/en/resources/middleware/session.html"),
        ("py", "$n = SessionMiddleware(app, https_only=$v)", "False", "True", "https://www.starlette.io/middleware/#sessionmiddleware"),
        ("yaml", "session.$n.cookie.secure: $v", "false", "true", ""),
        ("properties", "session.$n.servlet.session.cookie.secure=$v", "false", "true", ""),
        ("ts", "response_$n.cookie('sid', sessionId, { secure: $v, httpOnly: true });", "false", "true", "https://expressjs.com/en/4x/api.html#res.cookie"),
    ),
    "request_size": (
        ("yaml", "upload.$n.enforceRequestBodyLimit: $v", "false", "true", ""),
        ("ts", "const $n = uploadPolicy({ requirePayloadSizeLimit: $v });", "false", "true", ""),
        ("py", "upload_$n = dict(check_request_body_size=$v)", "False", "True", ""),
        ("yaml", "api.$n.allowUnlimitedUploadSize: $v", "true", "false", ""),
        ("js", "const $n = { enforceUploadSizeLimit: $v };", "false", "true", ""),
        ("properties", "http.$n.body-size-limit.enabled=$v", "false", "true", ""),
    ),
}

API_PATTERNS = frozenset(["property_access","function_access","business_flow","outbound_destination","api_inventory","upstream_validation","jwt_signature","tls_peer","request_size"])
GROUPS = {
    "train": ("invoice", "identity", "returns", "reconciliation", "shipment", "partner"),
    "validation": ("membership", "procurement", "inventory", "booking", "payment", "warehouse"),
    "test": ("claims", "payroll", "catering", "learning", "benefits", "dispatch"),
}
LANGUAGES = {"py": "Python", "js": "JavaScript", "ts": "TypeScript",
             "yaml": "YAML", "properties": "Properties"}


def expanded_rows():
    for label, families in PATTERNS.items():
        control = CONTROLS[label]
        api = label in API_PATTERNS
        reference = ("https://api-security.owasp.org/editions/2023/en/0x11-t10/" if api
                     else "https://top10.owasp.org/2025/")
        for index, (suffix, template, risky, protective, source) in enumerate(families):
            partition = "train" if index < len(families) - 2 else ("validation" if index == len(families) - 2 else "test")
            for group in GROUPS[partition]:
                for state, value in enumerate((protective, risky)):
                    content = template.replace("$n", group).replace("$v", value)
                    yield {
                        "id": f"expanded-{label}-{index}-{group}-{state}",
                        "project": f"ampliacion/{group}",
                        "source": source or reference,
                        "path": f"{group}-{'api' if api else 'service'}/policy.{suffix}",
                        "family": f"ampliacion/{label}/{index}",
                        "language": LANGUAGES[suffix],
                        "partition": partition,
                        "api_context": int(api),
                        "is_vulnerable": state,
                        "patterns": label if state else "",
                        "owasp": "|".join(categories(label, api)) if state else "",
                        "content": content,
                        "tipo_fuente": "adaptado_documentacion" if source else "contrato_aplicativo",
                        "criterio": (f"{control.description} El fragmento se interpreta en un entorno "
                                     "donde esta opción o llamada controla la operación indicada."),
                        "huella_archivo": "",
                    }

