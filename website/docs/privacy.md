---
title: Data flow and privacy
sidebar_position: 4
---

# Data flow and privacy

DockSec is designed so you always know what leaves your machine.

- **Scanning is local.** Trivy, Hadolint, the exploit-chain rules and the
  security score run on your machine. DockSec never uploads image contents.
- **EPSS sends CVE IDs only.** The exploitation-likelihood lookup sends the CVE
  identifiers found, and nothing else, to FIRST's EPSS API. `--no-epss` turns
  it off; `--offline` implies it.
- **The end-of-life check sends product names only.** To check whether a
  Dockerfile's base images are past their end of life, DockSec asks
  endoflife.date for the support dates of each product, such as `python` or
  `debian`. No image names, tags, file contents or paths are sent. Responses
  are cached for 24 hours. `--no-eol` turns it off; `--offline` implies it.
- **Image verification asks the registry and Sigstore.** `--verify-images` is off
  by default. When it is on, cosign requests the signatures of your base images
  from their registries, with your Docker credentials for that registry, and
  downloads Sigstore's public verification keys. `--offline` turns it off.
- **KEV downloads a public feed only.** The known-exploited lookup downloads
  CISA's public KEV catalog and matches it locally; nothing about your scan
  is sent anywhere. The feed is cached for 24 hours. `--no-kev` turns it
  off; `--offline` uses the cached copy only.
- **The AI pass sends the scanned file and the findings.** When it runs, the
  Dockerfile or compose file content and the scanner findings for it are sent to
  the LLM provider you configured.
- **Secrets are redacted before they leave.** Secret-looking values (passwords,
  tokens, API keys, private key blocks) are masked before content is sent to
  the AI provider, also when they are command arguments such as
  `--password value`. Key names stay visible, so exposed credentials are still
  flagged. `--no-redact` opts out.
- **Fully local AI is supported.** `--provider ollama` keeps the AI pass on
  your own hardware. `--scan-only` or `--offline` skips it entirely.
- **Docker Scout sends package metadata.** If Docker Scout is installed, a scan
  with `-i` also runs `docker scout quickview`, which sends package URLs and layer
  digests [to Docker](https://docs.docker.com/scout/deep-dive/data-handling/).
  `--offline`, `--json` and `--ai-only` skip it, and so do Compose scans.
- **No telemetry from DockSec.** DockSec collects no usage data. Trivy, which it
  runs, sends [anonymous usage data](https://trivy.dev/docs/latest/guide/advanced/telemetry/)
  to Aqua by default, including under `--offline`. Set
  `TRIVY_DISABLE_TELEMETRY=true` to stop it.

## Offline mode

With `--offline`, DockSec itself makes no network calls. It uses the Trivy
vulnerability database already on disk (no DB update) and skips the AI pass,
EPSS, the end-of-life check, image verification, image pulls and the Docker Scout
scan. KEV uses its cached feed if one exists and otherwise records a coverage gap.

The Trivy it runs still tries to send its anonymous usage data. The scan does not
need that request to succeed, so it works on a machine with no network. To stop
the request as well, set `TRIVY_DISABLE_TELEMETRY=true`:

```bash
TRIVY_DISABLE_TELEMETRY=true docksec --image-only -i myapp:latest --offline
```

Download the Trivy DB at least once (any online scan does this) before relying
on `--offline`. There is no bundled advisory database; see
[what DockSec does not do](/docs/limitations).

## Scan results cache

Image scan results are cached for 24 hours (override with
`DOCKSEC_CACHE_TTL_HOURS`), keyed by the image's content digest, so a rebuilt
tag such as a reused `:latest` always gets a fresh scan. `--no-cache` (or
`DOCKSEC_USE_CACHE=false`) bypasses the cache for a run.

Online and `--offline` scans are cached separately, so an online scan never
reuses an offline result. If you replace the Trivy database by hand, use
`--no-cache` for the next offline scan.

## Pulling images that are not local

Scanning an image that is not present locally pulls it first. A compose stack
routinely names images the machine has never pulled, and without this every one
of those services would be reported as unscanned.

Set `DOCKSEC_PULL_MISSING_IMAGES=false` to fail instead, which is worth doing
on a metered connection or a shared runner. `--offline` never pulls, regardless
of this setting.
