"""Refresh the public homepage snapshot without sending browser requests upstream."""

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen

SNAPSHOT = Path(__file__).resolve().parents[1] / "static" / "project-stats.json"
PUBLISHED = "https://owasp.github.io/DockSec/project-stats.json"
REPOSITORY = "https://api.github.com/repos/OWASP/DockSec"
CLICKPY_QUERY = "SELECT sum(count) FROM pypi.pypi_downloads WHERE project = 'docksec'"


def fetch(url):
    request = Request(url, headers={"User-Agent": "DockSec-website-stats"})
    with urlopen(request, timeout=15) as response:
        return response.read().decode("utf-8"), response.headers


def count(value):
    if isinstance(value, bool) or not re.fullmatch(r"[0-9]+", str(value)):
        raise ValueError("Expected a nonnegative integer count")
    number = int(value)
    if number > 2**53 - 1:
        raise ValueError("Count exceeds JavaScript's safe integer range")
    return number


def read_snapshot(raw):
    snapshot = json.loads(raw)
    return {
        "stars": count(snapshot["stars"]),
        "contributors": count(snapshot["contributors"]),
        "openIssues": count(snapshot["openIssues"]),
        "downloadsAndPulls": count(snapshot["downloadsAndPulls"]),
        "updatedAt": datetime.fromisoformat(snapshot["updatedAt"]).astimezone(timezone.utc).isoformat(),
    }


def collect():
    repository = json.loads(fetch(REPOSITORY)[0])
    contributors, headers = fetch(f"{REPOSITORY}/contributors?per_page=1")
    pagination = headers.get("Link", "")
    last_page = re.search(r'[?&]page=([0-9]+)>; rel="last"', pagination)
    if last_page is None and 'rel="next"' in pagination:
        raise ValueError("GitHub did not report the last contributor page")
    contributor_count = int(last_page[1]) if last_page else len(json.loads(contributors))
    issue_query = urlencode({"q": "repo:OWASP/DockSec is:issue is:open", "per_page": 1})
    issues = json.loads(fetch(f"https://api.github.com/search/issues?{issue_query}")[0])
    if issues["incomplete_results"]:
        raise ValueError("GitHub returned an incomplete issue count")

    clickpy_query = urlencode({"user": "demo", "query": CLICKPY_QUERY})
    pypi = count(fetch(f"https://sql-clickhouse.clickhouse.com/?{clickpy_query}")[0].strip())
    docker_hub = count(json.loads(fetch(
        "https://hub.docker.com/v2/namespaces/owasp/repositories/docksec"
    )[0])["pull_count"])
    # The public package page exposes the exact count in the title attribute.
    # The documented GitHub Packages API does not include this field.
    package = fetch("https://github.com/OWASP/DockSec/pkgs/container/docksec")[0]
    match = re.search(r'Total downloads</span>\s*<h3 title="([0-9]+)"', package)
    ghcr = count(match[1]) if match else 0
    if not all((pypi, docker_hub, ghcr)):
        raise ValueError("A distribution total is missing")

    downloads = count(pypi + docker_hub + ghcr)
    return {
        "stars": count(repository["stargazers_count"]),
        "contributors": count(contributor_count),
        "openIssues": count(issues["total_count"]),
        "downloadsAndPulls": downloads,
        "updatedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


def main():
    try:
        snapshot = collect()
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"Statistics refresh failed ({type(error).__name__}); using the last snapshot.")
        try:
            snapshot = read_snapshot(fetch(PUBLISHED)[0])
        except (OSError, ValueError, KeyError, TypeError):
            snapshot = read_snapshot(SNAPSHOT.read_text(encoding="utf-8"))

    SNAPSHOT.write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
    print(f"Homepage stats snapshot: {snapshot['updatedAt']}")


if __name__ == "__main__":
    main()
