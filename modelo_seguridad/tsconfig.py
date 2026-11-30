"""Mapeos locales de importación declarados en tsconfig.json."""

import json
import re
from pathlib import Path


JSON_STRING = r'"(?:\\.|[^"\\])*"'
JSON_COMMENTS = re.compile(JSON_STRING + r"|//[^\r\n]*|/\*[\s\S]*?\*/")
JSON_TRAILING_COMMAS = re.compile(JSON_STRING + r"|,(?=\s*[}\]])")


def relative_target(value: str) -> Path | None:
    if (not re.fullmatch(r"[\w.@/ -]+", value) or value.startswith("/")
            or ".." in value.split("/")):
        return None
    return Path(value)


class TypeScriptPaths:
    def __init__(self, root: Path, data: bytes):
        def keep_strings(match: re.Match) -> str:
            value = match.group()
            return value if value.startswith('"') else " "

        clean = JSON_COMMENTS.sub(keep_strings, data.decode("utf-8"))
        config = json.loads(JSON_TRAILING_COMMAS.sub(keep_strings, clean))
        options = config.get("compilerOptions", {}) if isinstance(config, dict) else {}
        if not isinstance(options, dict):
            options = {}
        base_url = options.get("baseUrl", ".")
        base = relative_target(base_url) if isinstance(base_url, str) else None
        self.base = root / base if base is not None else None
        raw_paths = options.get("paths")
        self.paths = {
            pattern: tuple(item for item in values if isinstance(item, str))
            for pattern, values in raw_paths.items()
            if isinstance(values, list) and ("*" not in pattern or
                                            (pattern.count("*") == 1 and pattern.endswith("*")))
        } if self.base is not None and isinstance(raw_paths, dict) else {}

    def targets(self, specifier: str) -> list[Path] | None:
        if specifier in self.paths and "*" not in specifier:
            pattern = specifier
            suffix = ""
        else:
            pattern = max((key for key in self.paths if key.endswith("*")
                           and specifier.startswith(key[:-1])), default="", key=len)
            if not pattern:
                return None
            suffix = specifier[len(pattern) - 1:]
        if self.base is None:
            return []
        return [self.base / target for value in self.paths[pattern]
                if value.count("*") <= 1 and (not value.count("*") or pattern.endswith("*"))
                and (target := relative_target(value.replace("*", suffix))) is not None]
