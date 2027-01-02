"""CISA Known Exploited Vulnerabilities (KEV) priority signal.

EPSS predicts exploitation; KEV confirms it. A CVE in CISA's KEV catalog
has known exploitation in the wild, which is a stronger signal than a
probability, so a KEV-listed finding is always placed in the Fix Now tier
whatever its severity or EPSS score. Ranking follows common practice:
KEV first, then EPSS, then severity.

Privacy note. Only the public KEV feed is downloaded. Nothing about the
user's scan - no CVE IDs, image names, file contents or paths - is sent
anywhere. The feed is cached under the results directory with a TTL.
``--no-kev`` disables the lookup, ``--offline`` restricts it to the cached
feed, and any failure degrades to a completeness note rather than failing
the scan.
"""

import http.client
import json
import os
import time
import urllib.error
import urllib.request
from typing import Dict, List, Optional, Tuple

from docksec.epss import FIX_NOW
from docksec.utils import get_custom_logger

logger = get_custom_logger(__name__)

KEV_FEED_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)

KEV_TIMEOUT_SECONDS = 15

# CISA updates the catalog as new exploitation is confirmed, often daily,
# so a day-old copy is still current.
CACHE_TTL_SECONDS = 24 * 60 * 60

Catalog = Dict[str, Dict]


def _cache_path(cache_dir: str) -> str:
    return os.path.join(cache_dir, ".docksec_kev_cache.json")


def _parse_feed(payload: Dict) -> Catalog:
    """Map a KEV feed payload to CVE ID -> annotation fields."""
    catalog: Catalog = {}
    for record in (payload or {}).get("vulnerabilities") or []:
        if not isinstance(record, dict):
            continue
        cve = str(record.get("cveID") or "").strip().upper()
        if not cve.startswith("CVE-"):
            continue
        catalog[cve] = {
            "date_added": record.get("dateAdded") or None,
            "due_date": record.get("dueDate") or None,
            "ransomware": (
                str(record.get("knownRansomwareCampaignUse") or "")
                .strip()
                .lower()
                == "known"
            ),
        }
    return catalog


def _fetch_feed() -> Optional[Catalog]:
    """Download the public KEV feed. Returns None on any failure.

    The request carries no scan data of any kind.
    """
    try:
        request = urllib.request.Request(
            KEV_FEED_URL,
            headers={
                "User-Agent": "DockSec (https://owasp.github.io/DockSec/)"
            },
        )
        with urllib.request.urlopen(
            request, timeout=KEV_TIMEOUT_SECONDS
        ) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
        logger.debug(f"KEV feed download failed: {exc}")
        return None
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        logger.debug(f"KEV feed was not valid JSON: {exc}")
        return None
    if not isinstance(payload, dict):
        return None
    catalog = _parse_feed(payload)
    # An empty catalog means a malformed or error payload, not a feed
    # with no known-exploited CVEs. Treat it as a failed fetch so a good
    # cache is never overwritten with an empty one.
    return catalog or None


def _load_cache(cache_dir: str) -> Tuple[Catalog, Optional[float]]:
    """Return the cached catalog and when it was fetched, if present."""
    try:
        with open(_cache_path(cache_dir), "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):  # ValueError: not JSON, or not UTF-8
        return {}, None
    if not isinstance(data, dict) or not isinstance(data.get("catalog"), dict):
        return {}, None
    fetched_at = data.get("fetched_at")
    if not isinstance(fetched_at, (int, float)):
        return {}, None
    # Drop corrupt or hand-edited non-dict entries; they must degrade the
    # optional signal, never crash annotation.
    catalog = {
        cve: entry
        for cve, entry in data["catalog"].items()
        if isinstance(entry, dict)
    }
    return catalog, float(fetched_at)


def _save_cache(cache_dir: str, catalog: Catalog) -> None:
    try:
        os.makedirs(cache_dir, exist_ok=True)
        with open(_cache_path(cache_dir), "w", encoding="utf-8") as handle:
            json.dump({"fetched_at": time.time(), "catalog": catalog}, handle)
    except OSError as exc:
        # A cache write failure must never fail a scan.
        logger.debug(f"Could not write KEV cache: {exc}")


def load_catalog(
    cache_dir: Optional[str] = None, offline: bool = False
) -> Tuple[Catalog, bool]:
    """Return the KEV catalog and whether it could be determined.

    A fresh cache is reused without a request. Offline, any cached copy is
    used, however old, and no request is made. Online with a stale or
    missing cache, the feed is downloaded; if that fails, a stale cache is
    still better than nothing, and only a total absence of data reports
    unavailable so the caller can record a completeness note.
    """
    cached: Catalog = {}
    fetched_at: Optional[float] = None
    if cache_dir:
        cached, fetched_at = _load_cache(cache_dir)

    if fetched_at is not None:
        if offline or time.time() - fetched_at < CACHE_TTL_SECONDS:
            return cached, True
    elif offline:
        return {}, False

    fetched = _fetch_feed()
    if not fetched:
        if fetched_at is not None:
            return cached, True
        return {}, False

    if cache_dir:
        _save_cache(cache_dir, fetched)
    return fetched, True


def annotate(
    findings: List[Dict],
    cache_dir: Optional[str] = None,
    enabled: bool = True,
    offline: bool = False,
) -> Tuple[int, bool]:
    """Attach KEV annotations to CVE findings, in place.

    Returns ``(kev_count, available)``. KEV-listed findings are annotated
    with date added, CISA due date and the ransomware flag, and forced to
    Fix Now. Other CVE findings get ``KEV: False``. When the catalog is
    unavailable, findings are left untouched - an unknown KEV status is not
    evidence of absence - and ``available`` is False so the caller can
    record a completeness note.
    """
    if not enabled or not findings:
        return 0, True

    cve_findings = [
        finding
        for finding in findings
        if str(finding.get("VulnerabilityID") or "").upper().startswith("CVE-")
    ]
    if not cve_findings:
        return 0, True

    catalog, available = load_catalog(cache_dir=cache_dir, offline=offline)
    if not available:
        return 0, False

    kev_count = 0
    for finding in cve_findings:
        cve = str(finding.get("VulnerabilityID") or "").strip().upper()
        entry = catalog.get(cve)
        if entry is None:
            finding["KEV"] = False
            finding["KEVDateAdded"] = None
            finding["KEVDueDate"] = None
            finding["KEVRansomware"] = False
            continue
        finding["KEV"] = True
        finding["KEVDateAdded"] = entry.get("date_added")
        finding["KEVDueDate"] = entry.get("due_date")
        finding["KEVRansomware"] = bool(entry.get("ransomware"))
        finding["Priority"] = FIX_NOW
        kev_count += 1

    return kev_count, True


def format_kev(finding: Dict) -> str:
    """Render a finding's KEV marker for display, or '' when not listed."""
    if not finding.get("KEV"):
        return ""
    parts = ["KEV: known exploited"]
    if finding.get("KEVDueDate"):
        parts.append(f"CISA due {finding['KEVDueDate']}")
    if finding.get("KEVRansomware"):
        parts.append("known ransomware use")
    return ", ".join(parts)
