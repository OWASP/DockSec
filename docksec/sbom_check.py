"""Check a CycloneDX SBOM against the NTIA 2021 and CISA 2026 minimum elements.

Page numbers refer to the documents at NTIA_URL and CISA_URL. The CISA document
is the final version of the 2025 draft. "unknown" counts as present, because
CISA (p.13-14) asks authors to state unknown information explicitly.
"""

import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Dict, Iterable, List, Set, Union

NTIA_URL = (
    "https://www.ntia.gov/files/ntia/publications/sbom_minimum_elements_report.pdf"
)
CISA_URL = "https://www.ic3.gov/CSA/2026/260729.pdf"


@dataclass
class _Sbom:
    document: Dict[str, Any]
    metadata: Dict[str, Any]
    components: List[Dict[str, Any]]
    # bom-refs with a known place in the dependency graph
    related: Set[str] = field(default_factory=set)


@dataclass(frozen=True)
class _DocumentElement:
    """An element stated once for the whole SBOM."""

    id: str
    name: str
    source: str
    gap: str
    present: Callable[[_Sbom], bool]


@dataclass(frozen=True)
class _ComponentElement:
    """An element every component must carry."""

    id: str
    name: str
    source: str
    gap: str
    present: Callable[[Dict[str, Any], _Sbom], bool]


_Element = Union[_DocumentElement, _ComponentElement]


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _dicts(value: Any) -> List[Dict[str, Any]]:
    return (
        [item for item in value if isinstance(item, dict)]
        if isinstance(value, list)
        else []
    )


def _named(entries: Iterable[Dict[str, Any]]) -> bool:
    return any(_text(entry.get("name")) for entry in entries)


def _tools(sbom: _Sbom) -> List[Dict[str, Any]]:
    tools = sbom.metadata.get("tools")
    # An object since CycloneDX 1.5, a list before that.
    if isinstance(tools, dict):
        return _dicts(tools.get("components")) + _dicts(tools.get("services"))
    return _dicts(tools)


def _load(document: Dict[str, Any]) -> _Sbom:
    metadata = _dict(document.get("metadata"))
    components: List[Dict[str, Any]] = []
    contained: Set[str] = set()

    target = metadata.get("component")
    if isinstance(target, dict):
        # "manufacture" is the spelling before CycloneDX 1.6.
        supplier = metadata.get("supplier") or metadata.get("manufacture")
        components.append({"supplier": supplier, **target} if supplier else target)
        if _text(target.get("bom-ref")):
            contained.add(target["bom-ref"])

    pending = _dicts(document.get("components"))
    nested = _dicts(_dict(target).get("components"))
    while pending or nested:
        for component in nested:
            if _text(component.get("bom-ref")):
                contained.add(component["bom-ref"])
        level = pending + nested
        components.extend(level)
        pending = []
        nested = [
            child for parent in level for child in _dicts(parent.get("components"))
        ]

    declared: Set[str] = set()
    depended_on: Set[str] = set()
    for entry in _dicts(document.get("dependencies")):
        if _text(entry.get("ref")):
            declared.add(entry["ref"])
        depends_on = entry.get("dependsOn")
        if isinstance(depends_on, list):
            depended_on.update(ref for ref in depends_on if _text(ref))

    return _Sbom(
        document=document,
        metadata=metadata,
        components=components,
        related=declared & (depended_on | contained),
    )


def _has_producer(component: Dict[str, Any], _sbom: _Sbom) -> bool:
    # NTIA p.9: "Supplier refers to the originator or manufacturer".
    return (
        _text(_dict(component.get("supplier")).get("name"))
        or _text(_dict(component.get("manufacturer")).get("name"))
        or _named(_dicts(component.get("authors")))
        or _text(component.get("publisher"))
        or _text(component.get("author"))
    )


def _has_name(component: Dict[str, Any], _sbom: _Sbom) -> bool:
    return _text(component.get("name"))


def _has_version(component: Dict[str, Any], _sbom: _Sbom) -> bool:
    return _text(component.get("version"))


def _has_identifier(component: Dict[str, Any], _sbom: _Sbom) -> bool:
    # bom-ref does not count: it is only unique inside this file.
    if _text(component.get("purl")) or _text(component.get("cpe")):
        return True
    if _text(_dict(component.get("swid")).get("tagId")):
        return True
    return any(
        isinstance(component.get(key), list)
        and any(_text(item) for item in component[key])
        for key in ("omniborId", "swhid")
    )


def _has_relationship(component: Dict[str, Any], sbom: _Sbom) -> bool:
    # NTIA p.12: "no dependencies" (an empty entry in the graph) is not the same
    # as "unknown" (no entry at all).
    ref = component.get("bom-ref")
    return _text(ref) and ref in sbom.related


def _has_hash_value(component: Dict[str, Any], _sbom: _Sbom) -> bool:
    return any(_text(item.get("content")) for item in _dicts(component.get("hashes")))


def _has_hash_algorithm(component: Dict[str, Any], _sbom: _Sbom) -> bool:
    return any(_text(item.get("alg")) for item in _dicts(component.get("hashes")))


def _has_license(component: Dict[str, Any], _sbom: _Sbom) -> bool:
    for entry in _dicts(component.get("licenses")):
        license_ = _dict(entry.get("license"))
        if any(
            _text(v)
            for v in (entry.get("expression"), license_.get("id"), license_.get("name"))
        ):
            return True
    return False


def _has_author(sbom: _Sbom) -> bool:
    # CISA p.8: "the entity operating the tool to generate the SBOM, not the
    # tool itself".
    return _named(_dicts(sbom.metadata.get("authors"))) or _named(
        [_dict(sbom.metadata.get("manufacturer"))]
    )


def _has_author_or_tool(sbom: _Sbom) -> bool:
    # NTIA p.10 also accepts "some third party analysis tool".
    return _has_author(sbom) or _has_tool_name(sbom)


def _has_timestamp(sbom: _Sbom) -> bool:
    value = sbom.metadata.get("timestamp")
    if not isinstance(value, str):
        return False
    try:
        # RFC 9557 allows a suffix such as [Europe/Paris] after the offset.
        parsed = datetime.fromisoformat(value.split("[", 1)[0])
    except ValueError:
        return False
    return parsed.tzinfo is not None


def _has_tool_name(sbom: _Sbom) -> bool:
    return _named(_tools(sbom))


def _has_tool_version(sbom: _Sbom) -> bool:
    named = [tool for tool in _tools(sbom) if _text(tool.get("name"))]
    return bool(named) and all(_text(tool.get("version")) for tool in named)


def _has_context(sbom: _Sbom) -> bool:
    return any(
        _text(entry.get("phase")) or _text(entry.get("name"))
        for entry in _dicts(sbom.metadata.get("lifecycles"))
    )


def _has_sbom_version(sbom: _Sbom) -> bool:
    version = sbom.document.get("version")
    return isinstance(version, int) and not isinstance(version, bool) and version >= 1


def _has_signature(sbom: _Sbom) -> bool:
    signature = _dict(sbom.document.get("signature"))
    signers = _dicts(signature.get("signers")) + _dicts(signature.get("chain"))
    return any(_text(entry.get("value")) for entry in [signature, *signers])


_NTIA_ELEMENTS: List[_Element] = [
    _ComponentElement(
        "supplier", "Supplier Name", "NTIA p.9", "no supplier", _has_producer
    ),
    _ComponentElement("name", "Component Name", "NTIA p.9", "no name", _has_name),
    _ComponentElement(
        "version", "Version of the Component", "NTIA p.9-10", "no version", _has_version
    ),
    _ComponentElement(
        "identifiers",
        "Other Unique Identifiers",
        "NTIA p.9-10",
        "no unique identifier",
        _has_identifier,
    ),
    _ComponentElement(
        "dependency",
        "Dependency Relationship",
        "NTIA p.9-10, p.12",
        "no dependency relationship",
        _has_relationship,
    ),
    _DocumentElement(
        "author",
        "Author of SBOM Data",
        "NTIA p.9-10",
        "no author or generating tool",
        _has_author_or_tool,
    ),
    _DocumentElement(
        "timestamp",
        "Timestamp",
        "NTIA p.9-10",
        "no valid date and time",
        _has_timestamp,
    ),
]

_CISA_ELEMENTS: List[_Element] = [
    _DocumentElement(
        "author",
        "SBOM Author",
        "CISA p.8",
        "no person or organization named as author",
        _has_author,
    ),
    _DocumentElement(
        "signature",
        "SBOM Author Signature",
        "CISA p.8-9",
        "no signature inside the file",
        _has_signature,
    ),
    _DocumentElement(
        "format_name",
        "SBOM Data Format Name",
        "CISA p.9",
        "no format name",
        lambda sbom: _text(sbom.document.get("bomFormat")),
    ),
    _DocumentElement(
        "format_version",
        "SBOM Data Format Version",
        "CISA p.9",
        "no format version",
        lambda sbom: _text(sbom.document.get("specVersion")),
    ),
    _DocumentElement(
        "generation_context",
        "SBOM Generation Context",
        "CISA p.9",
        "no lifecycle phase",
        _has_context,
    ),
    _DocumentElement(
        "timestamp",
        "SBOM Timestamp",
        "CISA p.9",
        "no valid date and time",
        _has_timestamp,
    ),
    _DocumentElement(
        "tool_name", "SBOM Tool Name", "CISA p.9", "no tool name", _has_tool_name
    ),
    _DocumentElement(
        "tool_version",
        "SBOM Tool Version",
        "CISA p.10",
        "a tool without a version",
        _has_tool_version,
    ),
    _DocumentElement(
        "sbom_version",
        "SBOM Version",
        "CISA p.10",
        "no SBOM version",
        _has_sbom_version,
    ),
    _ComponentElement(
        "supplier", "Component Producer", "CISA p.10-11", "no producer", _has_producer
    ),
    _ComponentElement(
        "dependency",
        "Component Dependency Relationship",
        "CISA p.11",
        "no dependency relationship",
        _has_relationship,
    ),
    _ComponentElement(
        "hash_value",
        "Component Hash Value",
        "CISA p.11",
        "no hash value",
        _has_hash_value,
    ),
    _ComponentElement(
        "hash_algorithm",
        "Component Hash Algorithm",
        "CISA p.11-12",
        "no hash algorithm",
        _has_hash_algorithm,
    ),
    _ComponentElement(
        "identifiers",
        "Component Identifiers",
        "CISA p.12",
        "no unique identifier",
        _has_identifier,
    ),
    _ComponentElement(
        "license", "Component License", "CISA p.12", "no license", _has_license
    ),
    _ComponentElement("name", "Component Name", "CISA p.12", "no name", _has_name),
    _ComponentElement(
        "version", "Component Version", "CISA p.13", "no version", _has_version
    ),
]


def _label(component: Dict[str, Any]) -> str:
    name = next(
        (component[k] for k in ("name", "purl", "bom-ref") if _text(component.get(k))),
        "(unnamed)",
    )
    version = component.get("version")
    label = f"{name}@{version}" if _text(version) else name
    # Names come from the image, so keep control characters off the terminal.
    return "".join(char if char.isprintable() else "?" for char in label)


def _evaluate(element: _Element, sbom: _Sbom) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "id": element.id,
        "name": element.name,
        "source": element.source,
        "gap": element.gap,
    }
    if isinstance(element, _DocumentElement):
        return {**result, "scope": "sbom", "passed": element.present(sbom)}

    missing = [_label(c) for c in sbom.components if not element.present(c, sbom)]
    total = len(sbom.components)
    return {
        **result,
        "scope": "component",
        "passed": bool(total) and not missing,
        "missing_count": len(missing),
        "missing_percent": round(100 * len(missing) / total, 1) if total else 0.0,
        "missing_components": missing,
    }


def check(document: Any) -> Dict[str, Any]:
    """Check a parsed SBOM against the NTIA and CISA minimum elements.

    Args:
        document: The parsed CycloneDX JSON.

    Returns:
        The number of components checked and the result of every element, per
        standard.

    Raises:
        ValueError: If the document is not CycloneDX.
    """
    if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
        raise ValueError("not a CycloneDX JSON document")

    sbom = _load(document)
    standards = []
    for id_, name, url, elements in (
        ("ntia-2021", "NTIA 2021", NTIA_URL, _NTIA_ELEMENTS),
        ("cisa-2026", "CISA 2026", CISA_URL, _CISA_ELEMENTS),
    ):
        results = [_evaluate(element, sbom) for element in elements]
        standards.append(
            {
                "id": id_,
                "name": name,
                "url": url,
                "passed": all(result["passed"] for result in results),
                "elements": results,
            }
        )
    return {"components_checked": len(sbom.components), "standards": standards}


def check_file(path: str) -> Dict[str, Any]:
    """Check the CycloneDX JSON file at ``path``.

    Raises:
        ValueError: If the file is not CycloneDX JSON.
        OSError: If the file cannot be read.
    """
    with open(path, encoding="utf-8") as handle:
        return check(json.load(handle))
