"""Official JSON Schemas for the formats DockSec writes, fetched and cached.

The schemas are not vendored: they are large, and the point is to check against
what the standards bodies publish today. They are fetched once per cache
directory (DOCKSEC_QA_SCHEMA_DIR, default a folder in the system temp dir). When
a schema cannot be fetched the test is skipped, unless DOCKSEC_QA_REQUIRE_SCHEMAS
is set (the nightly and post-release runs set it), in which case it fails.
"""

import json
import os
import tempfile
import urllib.request
from pathlib import Path

import pytest

CACHE = Path(os.environ.get("DOCKSEC_QA_SCHEMA_DIR",
                            Path(tempfile.gettempdir()) / "docksec-qa-schemas"))
REQUIRE = bool(os.environ.get("DOCKSEC_QA_REQUIRE_SCHEMAS"))

SARIF = ("sarif-2.1.0.json",
         "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/"
         "sarif-schema-2.1.0.json")
OPENVEX = ("openvex.json",
           "https://raw.githubusercontent.com/openvex/spec/main/openvex_json_schema.json")
SPDX_23 = ("spdx-2.3.json",
           "https://raw.githubusercontent.com/spdx/spdx-spec/v2.3/schemas/"
           "spdx-schema.json")
CYCLONEDX_BASE = "https://raw.githubusercontent.com/CycloneDX/specification/master/schema/"
CYCLONEDX_ID = "http://cyclonedx.org/schema/"


def _fetch(name: str, url: str) -> dict:
    CACHE.mkdir(parents=True, exist_ok=True)
    path = CACHE / name
    if not path.exists():
        with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310 - fixed https URLs
            path.write_bytes(response.read())
    return json.loads(path.read_text())


def load(entry) -> dict:
    name, url = entry
    try:
        return _fetch(name, url)
    except OSError as exc:
        message = f"could not fetch the schema {name}: {exc}"
        if REQUIRE:
            pytest.fail(message)
        pytest.skip(message)


def validate(document: dict, schema: dict, base_uri: str = "") -> list:
    """Return the schema violations of `document`, as readable strings."""
    import jsonschema
    from referencing import Registry, Resource

    def retrieve(uri: str):
        if uri.startswith(CYCLONEDX_ID):
            name = uri[len(CYCLONEDX_ID):]
            return Resource.from_contents(_fetch(name, CYCLONEDX_BASE + name))
        raise LookupError(uri)

    registry = Registry(retrieve=retrieve)
    validator = jsonschema.Draft7Validator(schema, registry=registry) \
        if "draft-07" in schema.get("$schema", "") else \
        jsonschema.validators.validator_for(schema)(schema, registry=registry)
    return [f"{'/'.join(str(p) for p in e.absolute_path) or '<root>'}: {e.message[:200]}"
            for e in sorted(validator.iter_errors(document), key=lambda e: list(e.absolute_path))]


def cyclonedx_schema(document: dict) -> dict:
    version = document.get("specVersion", "1.6")
    name = f"bom-{version}.schema.json"
    return load((name, CYCLONEDX_BASE + name))
