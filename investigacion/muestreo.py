"""Muestreo reproducible de pares controlados y fragmentos revisados."""

import argparse
import csv
import hashlib
import re
from string import Template
from pathlib import Path

from modelo_seguridad.semma.catalog import categories
from .ampliacion import expanded_rows
from .corpus import DATASET, normalize, read


SOURCES = {
    "drf": "https://www.django-rest-framework.org/api-guide/permissions/#object-level-permissions",
    "fastapi": "https://fastapi.tiangolo.com/reference/fastapi/",
    "flask": "https://flask.palletsprojects.com/en/stable/config/",
    "django": "https://docs.djangoproject.com/en/6.0/ref/settings/",
    "spring": "https://docs.spring.io/spring-boot/appendix/application-properties/",
    "throttle": "https://docs.nestjs.com/security/rate-limiting",
    "limiter": "https://flask-limiter.readthedocs.io/en/stable/configuration.html",
    "pyjwt": "https://pyjwt.readthedocs.io/en/stable/api.html",
    "nodejwt": "https://github.com/auth0/node-jsonwebtoken#jwtverifytoken-secretorpublickey-options-callback",
    "nestauth": "https://docs.nestjs.com/security/authentication",
    "owasp1": "https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/",
    "owasp4": "https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption/",
}

# La unidad es un fragmento aislado. Las políticas de ejemplo solo se etiquetan
# bajo las precondiciones declaradas en el diccionario del dataset.
PATTERNS = {
    "ownership": [
        ("py", "domain", "drf", "$svc = ObjectAccess(require_owner=$v, resource='$resource')", "False", "True"),
        ("ts", "domain", "owasp1", "const $svc = defineObjectPolicy({ checkOwner: $v, entity: '$resource' });", "false", "true"),
        ("py", "domain", "drf", "$svc.access.set_owner_verification(enabled=$v, action='$action')", "False", "True"),
        ("js", "domain", "owasp1", "$svc.configureAccess({ verifyOwnership: $v, action: '$action' });", "false", "true"),
        ("ts", "domain", "owasp1", "const $svc = { requireObjectOwner: $v, operation: '$action' };", "false", "true"),
        ("py", "domain", "drf", "$svc = ObjectPermission(owner_check=$v, model='$resource')", "False", "True"),
        ("ts", "domain", "owasp1", "registerObjectAccess('$resource', { enforceOwnership: $v, action: '$action' });", "false", "true"),
        ("py", "domain", "drf", "$svc.configure(verify_owner=$v, scope='$resource')", "False", "True"),
    ],
    "debug": [
        ("py", "api", "fastapi", "app_$svc = FastAPI(title='$resource', debug=$v)", "True", "False"),
        ("py", "api", "flask", "app_$svc.config.update(DEBUG=$v, APPLICATION_ROOT='/$resource')", "True", "False"),
        ("py", "api", "django", "settings_$svc = dict(DEBUG=$v, ROOT_URLCONF='$resource.urls')", "True", "False"),
        ("yaml", "env", "spring", "SERVER_ERROR_INCLUDE_STACKTRACE: ${${env}_STACKTRACE:$v}", "always", "never"),
        ("py", "api", "flask", "application_$svc.config['DEBUG'] = $v", "True", "False"),
        ("yaml", "env", "spring", "server.error.include-message: ${${env}_ERRORS:$v}", "always", "never"),
        ("py", "api", "fastapi", "$svc = FastAPI(debug=$v, description='$resource registry')", "True", "False"),
        ("py", "api", "flask", "$svc.config['DEBUG'] = $v", "True", "False"),
    ],
    "transport": [
        ("py", "api", "django", "settings_$svc = dict(SECURE_SSL_REDIRECT=$v, ROOT_URLCONF='$resource.urls')", "False", "True"),
        ("properties", "env", "spring", "server.ssl.enabled=${${env}_SSL_ENABLED:$v}", "false", "true"),
        ("ts", "domain", "spring", "const $svc = defineTransport({ requireHttps: $v, service: '$resource' });", "false", "true"),
        ("yaml", "env", "spring", "MANAGEMENT_SERVER_SSL_ENABLED: ${${env}_MGMT_SSL:$v}", "false", "true"),
        ("py", "api", "django", "security_$svc['SECURE_SSL_REDIRECT'] = $v", "False", "True"),
        ("properties", "env", "spring", "management.server.ssl.enabled=${${env}_MGMT_SECURE:$v}", "false", "true"),
        ("yaml", "env", "spring", "server.ssl.enabled: ${${env}_SERVER_TLS:$v}", "false", "true"),
        ("py", "api", "django", "$svc = {'SECURE_SSL_REDIRECT': $v, 'SCOPE': '$resource'}", "False", "True"),
    ],
    "rate_limit": [
        ("ts", "api", "throttle", "@SkipThrottle({ $svc: $v })", "true", "false"),
        ("py", "api", "limiter", "$svc.config['RATELIMIT_ENABLED'] = $v", "False", "True"),
        ("js", "domain", "owasp4", "$svc.setRateLimit({ enabled: $v, policy: '$action' });", "false", "true"),
        ("yaml", "domain", "owasp4", "rateLimit.$svc.enabled: $v", "false", "true"),
        ("py", "api", "limiter", "$svc.config.update(RATELIMIT_ENABLED=$v, APPLICATION_ROOT='/$resource')", "False", "True"),
        ("ts", "domain", "owasp4", "const $svc = { enforceRequestLimit: $v, operation: '$action' };", "false", "true"),
        ("ts", "api", "throttle", "@SkipThrottle({ $svc: $v, default: false })", "true", "false"),
        ("py", "api", "limiter", "settings_$svc = {'RATELIMIT_ENABLED': $v, 'APPLICATION_ROOT': '/$resource'}", "False", "True"),
    ],
    "expiration": [
        ("py", "api", "pyjwt", "$svc = jwt.decode(raw, verify_key, algorithms=['RS256'], options={'verify_exp': $v, 'require': ['exp']}, audience='$resource')", "False", "True"),
        ("js", "api", "nodejwt", "const $svc = jwt.verify(raw, verifyKey, { ignoreExpiration: $v, audience: '$resource' });", "true", "false"),
        ("ts", "api", "nestauth", "const $svc = { ignoreExpiration: $v, issuer: '$resource' };", "true", "false"),
        ("py", "api", "pyjwt", "options_$svc = dict(verify_exp=$v, require=['exp'])", "False", "True"),
        ("ts", "api", "nodejwt", "$svc.verify(token, key, { audience: '$resource', ignoreExpiration: $v });", "true", "false"),
        ("py", "api", "pyjwt", "decode_$svc = {'verify_exp': $v, 'require': ['exp']}", "False", "True"),
        ("ts", "api", "nestauth", "jwtOptions_$svc.ignoreExpiration = $v;", "true", "false"),
        ("py", "api", "pyjwt", "$svc = jwt.decode(value, key, options={'require': ['exp'], 'verify_exp': $v}, algorithms=['ES256'])", "False", "True"),
    ],
}

DOMAINS = {
    "train": ("catalog", "dispatch", "finance", "assets", "logistics", "members",
              "warehouse", "audit", "schedule", "support", "operations", "payroll"),
    "validation": ("library", "claims", "events", "partners", "stock"),
    "test": ("fleet", "clinic", "factors", "housing", "maintenance"),
}
FEATURES = ("item", "record", "service", "account", "request", "profile",
            "invoice", "asset", "resource", "case", "catalogue", "entry")
FORMATS = {"py": "Python", "js": "JavaScript", "ts": "TypeScript",
           "yaml": "YAML", "properties": "Properties"}
FIELDS = ("id", "project", "source", "path", "family", "language", "partition", "api_context",
          "is_vulnerable", "patterns", "owasp", "content", "tipo_fuente", "criterio", "huella_archivo")


def adapted_rows():
    rows = []
    for pattern, variants in PATTERNS.items():
        for index, (suffix, mode, source, template, before, after) in enumerate(variants):
            partition = "train" if index < 4 else "validation" if index < 6 else "test"
            domains = DOMAINS[partition]
            for position, domain in enumerate(domains):
                resource = f"{domain}-{FEATURES[position]}"
                inputs = dict(svc=domain, resource=resource, env=domain.upper(),
                              action=("read", "update", "list")[position % 3])
                for risk, value in enumerate((after, before)):
                    labels = categories(pattern, True) if risk else ()
                    rows.append({
                        "id": f"modern-{pattern}-{index}-{domain}-{risk}",
                        "project": f"adaptado/{domain}", "source": SOURCES[source],
                        "path": f"{domain}-api/policy.{suffix}", "family": f"modern/{pattern}/{index}",
                        "language": FORMATS[suffix], "partition": partition, "api_context": 1,
                        "is_vulnerable": risk, "patterns": pattern if risk else "",
                        "owasp": "|".join(labels),
                        "content": Template(template.replace("${${env}", "$${${env}")).substitute(v=value, **inputs),
                        "tipo_fuente": "contrato_aplicativo" if mode == "domain" else "adaptado_documentacion",
                        "criterio": f"{pattern} · {mode} · escenario de API con el control efectivo indicado",
                        "huella_archivo": "",
                    })
    return rows


def prior_sample(prior):
    """Conserva pares auditables por familia y dominio dentro del entrenamiento."""
    groups = {}
    for row in read(prior):
        if row["partition"] == "train" and row["language"] in {"Python", "JavaScript"}:
            key = (row["family"], row["project"], row["language"])
            groups.setdefault(key, []).append(row)
    selected = []
    for pattern in PATTERNS:
        eligible = (pair for key, pair in sorted(groups.items())
                    if f"/{pattern}/" in key[0] and len(pair) == 2
                    and {row["is_vulnerable"] for row in pair} == {"0", "1"})
        for pair in list(eligible)[:6]:
            for row in pair:
                selected.append({**row, "id": "prev-" + row["id"],
                                 "project": "prev/" + row["project"],
                                 "source": "VulnMiner fb45137eb9300919e8a88759b8ea5d33b5441f67 · data/dataset.csv",
                                 "tipo_fuente": "reutilizado",
                                 "criterio": "Par controlado de entrenamiento con el mismo contexto y estado opuesto.",
                                 "huella_archivo": ""})
    return selected


def verified_local(project):
    paths = [
        ("ms-users/src/auth/strategies/jwt.strategy/jwt.strategy.ts", r"ignoreExpiration:\s*false", "expiration"),
        ("ms-users/src/auth/auth.controller.ts", r"(?s)@Throttle\(\{.{0,160}?limit:\s*5,.{0,100}?\}\)", "rate_limit"),
        ("ms-users/src/users/users.controller.ts", r"(?s)@Throttle\(\{.{0,160}?limit:\s*10,.{0,100}?\}\)", "rate_limit"),
        ("ms-users/src/roles/roles.controller.ts", r"(?s)@Throttle\(\{.{0,160}?limit:\s*20,.{0,100}?\}\)", "rate_limit"),
        ("ms-stego/app/security.py", r"ctx\.minimum_version\s*=\s*ssl\.TLSVersion\.TLSv1_3", "transport"),
    ]
    rows = []
    for file, expected, pattern in paths:
        path = project / file
        raw = path.read_bytes()
        source = raw.decode("utf-8-sig")
        for match in re.finditer(expected, source):
                line = source.count("\n", 0, match.start()) + 1
                fragment = " ".join(match.group().split())
                rows.append({
                    "id": f"local-{path.stem}-{pattern}-{line}", "project": "local/AUTH-STEGO",
                    "source": "Repositorio del equipo · App/" + file + f"#{line}",
                    "path": file, "family": "local/auth-stego/" + pattern,
                    "language": "Python" if path.suffix == ".py" else "TypeScript",
                    "partition": "train", "api_context": 1, "is_vulnerable": 0, "patterns": "",
                    "owasp": "", "content": fragment.strip(), "tipo_fuente": "real_local",
                    "criterio": "Estado protector explícito del control observado en el archivo.",
                    "huella_archivo": hashlib.sha256(raw).hexdigest(),
                })
    return rows


def generate(prior, app, output=DATASET):
    records = adapted_rows() + prior_sample(prior) + verified_local(app) + list(expanded_rows())
    normalize(records)
    with output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, FIELDS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(records)
    return records


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--anterior", required=True, type=Path)
    parser.add_argument("--app", required=True, type=Path)
    arguments = parser.parse_args()
    print(len(generate(arguments.anterior, arguments.app)))
