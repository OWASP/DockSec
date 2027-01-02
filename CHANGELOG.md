# Changelog

All notable changes to DockSec are documented in this file.

## Unreleased

### Added

- **The press page shows outlet-branded square cards.** All press, podcast,
  video, talk and authored entries appear as responsive cards with publisher
  marks or video previews, and jump links lead to each of the four sections.
  Original destinations and section anchors are unchanged. (#780)

- **The homepage shows GitHub stars, contributors, open issues and one combined
  Downloads + pulls count.** The count adds PyPI downloads, Docker Hub pulls and
  the GHCR package total, with source links and a snapshot timestamp. It
  refreshes hourly and keeps the last snapshot if a source fails. (#776)

- **The end-of-life check now covers Docker Official Images pulled from Amazon
  ECR Public.** `public.ecr.aws/docker/library/` is read as Docker Hub, so an
  end-of-life image there gets the same HIGH finding. `--fail-on high` can start
  failing on such Dockerfiles. Other ECR Public repositories are still skipped
  and counted in the coverage note. (#757)

### Fixed

- **The documentation site and README showed outdated release examples and had
  accessibility problems.** README pins now use DockSec 2027.1.1, and current
  website examples and the navbar use the package version. The homepage GitHub
  Actions and GitLab snippets were corrected, the install command is readable in
  light mode, and the homepage and search page now have a main landmark for
  keyboard and screen reader navigation. (#770)

- **Compose fix plans merged Dockerfile edits from different services and named
  the wrong file.** Edits are now grouped per service and keep each service's
  Dockerfile path, and the fix plan shows the service and Dockerfile for Compose
  runs. Single-Dockerfile output is unchanged. (#768)

- **`compose-plaintext-secret-env` now also checks `build.args` in Compose
  files.** Before, a token written literally in `build.args` (map or list form)
  produced no finding. The finding keeps the same rule ID, so waivers and the
  score cap of 20 apply, and its subject is `build.args.NAME` so a baseline can
  tell it from an `environment` entry of the same name. Arguments without a
  value or with a variable such as `${NPM_TOKEN}` are not reported. A stack with
  a literal secret there now gets a HIGH finding, so `--fail-on high` can start
  failing, and the score version is now 18. (#761)

## 2027.1.1

### Security

- **Compose and Dockerfile secrets with `key=val` inside the value are now fully
  masked before the AI pass.** Redaction left part of a secret in the text sent
  to the LLM provider when a quoted value held an escaped quote or a trailing
  backslash, when a YAML value contained an inner `key=val`, or when a
  `KEY=value` secret sat in a trailing YAML comment on a redacted line. The
  whole value is now masked in these cases, and plain comments are left
  unchanged. (#649)

- **Secret values on separate YAML command list items are now masked before the
  AI pass.** A secret option such as `--requirepass` followed by its value on
  the next list item under `command:` was sent to the LLM provider unredacted.
  The value is now masked, and a `#` comment after the option is no longer taken
  as the secret value. Placeholders such as `${DB_PASSWORD}` and options such as
  `--token-file` are left unchanged. (#672)

- **Values of keys named `PASS`, `PASSPHRASE` and `PASSCODE` are now masked
  before the AI pass.** Keys such as `DB_PASS`, `SMTP_PASS` and
  `SSH_KEY_PASSPHRASE` were sent to the LLM provider unmasked, because only
  `password` was recognized. The names are matched as whole words, so `BYPASS`,
  `COMPASS` and `PASSENGER_APP_ENV` are left as they are. (#711)

- **`--audit-log` no longer creates a file through a symlink when an expected
  identity is checked.** If the validated audit log path was replaced with a
  symlink to a nonexistent file, the target file was created before the identity
  check failed. The append is now refused with the existing audit append error
  and nothing is written. (#740)

### Fixed

- **`setup_external_tools` puts its install folder on `PATH` while it runs.** On
  Windows, and wherever `/usr/local/bin` is not writable, the tools went to a
  folder that the running process could not find. The hint for new terminals is
  still printed. (#270)

- **`MAX_TOKENS` and `TOKENIZERS_PARALLELISM` are no longer treated as exposed
  credentials.** Matching looked for the substring `TOKEN` in any env var name,
  so a Dockerfile or Compose file that set those knobs capped the security score
  at 20, the same as `ENV DB_PASSWORD=hunter2`. Scoring and finding detection
  now match credential hints as whole name segments, including concatenated
  and plural forms (`GITHUBTOKEN`, `DBPASSWORD`, `CREDENTIALS`), so
  `API_TOKEN`, `AUTH_TOKEN`, `ACCESS_TOKEN`, `GITHUB_TOKEN` and `SECRET_KEY`
  are still flagged. The quantity-knob exemption is an explicit allowlist of
  exact names (`MAX_TOKENS`, `MAX_NEW_TOKENS`, `TOKEN_BUDGET`,
  `TOKENIZERS_PARALLELISM` and similar knobs) plus a tight vendor prefix set
  (`OPENAI_MAX_TOKENS`). Generic prefixes such as `APP_`, `MODEL_` and `LLM_`
  do not exempt a name, so `APP_TOKENS_PER_MINUTE`, `MODEL_MAX_TOKENS` and
  `LLM_API_TOKEN` still match, as do `SLACK_TOKENS`, `GITHUB_TOKENS`,
  `API_TOKENS`, `TOKENIZER_KEY`, `PROMPT_TOKENS` and `FOO_TOKENS_PER_BAR`.
  Non-secret names such as `AUTHOR`, `TOKENIZER_CACHE`,
  `POSTGRES_HOST_AUTH_METHOD`, `TOKEN_TTL` and `ACCESS_TOKEN_EXPIRE_MINUTES`
  are not flagged. Dockerfile scoring inspects every `key=value` pair on an
  `ENV` instruction, including multi-key and backslash-continued lines, quoted
  keys, and whitespace around `=`, so `ENV A=1 DB_PASSWORD=z` and
  `ENV DB_PASSWORD =x` are detected. Redaction stays fail-closed on the
  original substring regex (no `*_FILE` / `*_PATH` exemption, and `MAX_TOKENS`
  values are still masked before they reach a model). `score_version` is now
  14. (#427)

- **Exploit chains now catch sensitive ports inside a published range.** Chain
  detection missed a sensitive port written as a range, in both short and long
  syntax, because the range could not be parsed. A range bound to loopback is
  still exempt. (#627)

- **`--audit-log` no longer redacts known DockSec identifiers and standard
  filenames.** Rule IDs such as `compose-missing-healthcheck` and
  `dockerfile-ai-baked-credential`, completeness gap codes such as
  `COMPOSE_SERVICE_SCAN_FAILED`, and names such as
  `docker-compose.production.yml` or `Dockerfile.production.linux` were written
  as `[REDACTED-BY-DOCKSEC]`. They now appear as they are, while long or
  passphrase-like strings, including in a filename suffix, are still redacted.
  (#623)

- **SARIF rules now keep the highest severity when a finding ID appears more
  than once.** The rule was built from the first finding with that ID, so a
  later, more severe finding (for example in a multi-stage Dockerfile or a
  multi-target scan) left the rule with the lower `level` and
  `security-severity`. A KEV tag on only a later occurrence was also missed. The
  rule now takes the highest severity and its level, and carries the KEV tag if
  any occurrence is known exploited. Per-result levels and properties are
  unchanged. (#634)

- **The `chain-lateral-to-datastore` exploit chain no longer lists
  `compose-no-network-segmentation` when a service sets `networks`.** The chain
  always included that finding, but the Compose scanner only reports it when no
  service sets a `networks` key, so the chain pointed to a finding that was not
  in the results. The finding is now attached only when no service sets
  `networks`. (#646)

- **Dockerfiles with valid POSIX and BuildKit heredoc forms no longer raise a
  `DockerfileError`.** Backslash-escaped delimiters such as `<<\EOF`, delimiters
  followed by a redirection or operator such as `<<EOF>/tmp/a`, arithmetic
  shifts such as `$(( 1<<8 ))` and `<<EOF` inside an inline `#` comment were
  misread as heredocs. This disrupted EOL detection, `--verify-images`, scoring,
  `--fix` and remediation suggestions for those files. (#637)

- **The Compose scanner now reports mounts of sensitive host subpaths.** A bind
  mount such as `/etc/passwd:/host-passwd:ro` or `/root/.ssh/id_rsa:/key:ro`, in
  short or long syntax, did not trigger `compose-sensitive-host-mount`, although
  `chain-exposed-host-mount` already treated it as sensitive. The rule now uses
  the same path check. A Docker socket mount is still reported only by
  `compose-docker-socket-mount`. (#650)

- **The Compose rule `compose-plaintext-secret-env` now flags `PASSWD`, `APIKEY`
  and `ACCESS_KEY` environment keys.** These keys were treated as credentials by
  exploit chain detection but gave no plaintext secret finding. Keys ending in
  `_FILE` or `_PATH` and `${VAR}` references are still not flagged. (#654)

- **`--fix` no longer breaks `docker build` when the `appuser` user or group
  already exists.** The `RUN` line that `--fix` added to create `appuser` failed
  the build if that name was already taken, although DockSec listed the change
  as applied. If a `RUN` line in the final image (or a stage it builds on)
  already creates `appuser` with `useradd`, `adduser`, `groupadd` or `addgroup`,
  no user is added and the finding is listed for review with its line number.
  Otherwise the added line first checks with `id -u appuser` and creates the
  user only if it is missing. A group named `appuser` without a user, from the
  base image, a heredoc or a build argument, can still break the build. (#657)

- **A Compose scan now reports the Dockerfile findings of a service whose image
  cannot be scanned.** For a service with `build:` and `image:`, an image that
  was not available also skipped the Dockerfile, so its findings, secrets
  included, were missing. The exit code is still `3`. New findings can appear and
  scores can change in both directions, so `score_version` is now 11. (#666)

- **The README and website examples now pin the 2026.12.30 release.** The CI
  pages (Azure Pipelines, GitHub Actions, GitLab, Jenkins, pre-commit) and the
  getting-started guide still showed 2026.12.29. The comparison pages keep
  2026.12.29.1 because they describe the version that was measured. (#665)

- **`--fix` now adds `--no-install-recommends` to every `apt-get install` in a
  `RUN` instruction.** Previously only the first install got the flag, and the
  others were left unchanged when any install in the instruction already had it.
  An install that already has the flag, before or after the `install`
  subcommand, is not given a second one. (#671)

- **Dockerfiles and CSV reports containing non-ASCII characters no longer fail
  on systems whose default encoding is not UTF-8.** DockSec raised
  `UnicodeDecodeError` when reading a Dockerfile and `UnicodeEncodeError` when
  writing the CSV report on platforms such as Windows with `cp1252`. Both files
  are now read and written as UTF-8. (#673)

- **The Compose rule `compose-plaintext-secret-env` no longer flags
  `MYSQL_RANDOM_ROOT_PASSWORD`, `MARIADB_RANDOM_ROOT_PASSWORD` and
  `MYSQL_ONETIME_PASSWORD`.** These variables are switches that ask the official
  image to generate a password, but a value such as `yes` was read as the
  password. This gave a false HIGH finding, a lower score and, with a published
  port, a false CRITICAL exploit chain. `MYSQL_ALLOW_EMPTY_PASSWORD` and real
  passwords are still reported. (#611)

- **A malformed `.docksec_cache.json` no longer breaks scans.** A cache file
  whose top level was not a JSON object, or that held entries that were not
  objects, could cause errors when the scan cache was read or cleaned up. Such
  data is now treated as a cache miss and discarded, and the cache file is read
  and written as UTF-8. (#677)

- **The Compose rule `compose-disabled-security-opt` now reports
  `systempaths=unconfined`.** The rule already flagged `seccomp` and `apparmor`
  set to `unconfined`, but missed this option, which makes hidden paths such as
  `/proc/kcore` visible and makes paths such as `/proc/sys` writable. The rule
  keeps its severity, and its description and documentation now name all three
  options. (#679)

- **The end-of-life check now reads the Alpine version in `eclipse-temurin`
  tags.** Tags such as `21-jre-alpine-3.20` write the Alpine version after a
  dash, so `alpine` and `3.20` were read as separate words and the Alpine
  release was missed. The version is now picked up, and tags without one, such
  as `21-jre-alpine`, give the same result as before. (#567)

- **The end-of-life check now reports old images tagged by release name.**
  Images such as `ubuntu:trusty`, `debian:wheezy` and `centos:centos7` were
  skipped as a tag with no version, while the same releases by number were
  reported as HIGH. They now give the same HIGH finding as their numeric tags.
  `centos:latest` is still skipped. (#607)

- **Trivy output with JSON `null` fields no longer crashes the image scan.** A
  `null` value for `Results`, `Vulnerabilities`, `CVSS` or its `nvd` entry
  raised a `TypeError` or `AttributeError` while filtering scan results. These
  values are now treated as empty lists or a missing CVSS score. (#695)

- **A bare `ARG NAME` redeclaration in a Dockerfile discarded an earlier global
  default.** EOL detection then lost the value used to resolve the base image.
  The earlier default is now kept, while an explicit `ARG NAME=` still resets
  it. (#693)

- **Ignore file entries with a blank `id` are now skipped.** An entry whose `id`
  was only whitespace was stored as an empty string instead of being rejected.
  DockSec now skips it with the existing "Ignore entry N has no 'id'; skipped"
  warning, so it can no longer match findings that have a missing or empty
  `VulnerabilityID`. (#691)

- **HTML, PDF, Markdown and SARIF reports no longer present a failed scan as
  clean.** After a failed scan the terminal and JSON output reported it, but the
  other reports said "No vulnerabilities found" with a score of 100, and the
  SARIF file matched that of a clean image. HTML, PDF and Markdown reports now
  show an "Incomplete scan" note that names each detection gap, and the
  Dockerfile section no longer says "No Dockerfile linting issues found" when a
  Dockerfile scanner failed. A SARIF run with a gap has an `invocations` entry
  with `executionSuccessful: false` and one notification per gap. When nothing
  was checked the score is `N/A` (`null` in JSON), and a score from an
  incomplete scan is rated `INCOMPLETE` instead of EXCELLENT, GOOD or FAIR; POOR
  is kept. The CSV stays header-only after a failed scan. Scores can change, so
  `score_version` is now 12. (#684)

- **DockSec no longer creates a results directory when it starts, so read-only
  environments work with `--output-dir`.** In a container with a read-only home
  and working directory, `docksec ... --output-dir <writable>` and `docksec
  doctor --output-dir <writable>` failed with a `PermissionError` and exit code
  `3` before the option was used. `docksec doctor` also created
  `~/.docksec/results` or `./docksec_results` while checking for it. It now
  leaves the filesystem unchanged, and the results directory is created only
  when a scan writes reports. (#698)

- **`DOCKSEC_CACHE_TTL_HOURS` set to `nan`, `inf` or `-inf` no longer interrupts
  a scan.** These values caused an exception when the cache checked whether an
  entry had expired, in both image-only and full scans. DockSec now falls back
  to the default TTL when the value is not finite. (#704)

- **`compose-no-non-root-user` no longer fires when the final stage inherits a
  non-root `USER` from an earlier stage.** The Compose scanner forgot the user
  at every `FROM`, so teams that set the user once in a shared base stage got a
  finding for an image that does not run as root. The scanner now uses the same
  user detection as `--fix` and the score, and `USER` text inside a heredoc no
  longer hides the finding. A Dockerfile that cannot be split into instructions,
  such as one with an unclosed heredoc, keeps the finding. (#705)

- **`compose-no-non-root-user` now checks the stage selected by
  `build.target`.** The rule always read the last stage of a local Dockerfile,
  although Compose builds the target stage when a service sets `build.target`. A
  service building a root stage was missed if the last stage had a non-root
  `USER`, and the reverse was reported wrongly. The target can be a stage name
  in any case or a stage number. If the target does not exist or is a variable
  without a default, the finding is kept. The score and `--fix` behave as
  before. (#707)

- **A damaged EPSS, KEV or end-of-life cache or response no longer ends the
  scan.** A cache file that was not valid UTF-8 or JSON, a cut-off response such
  as `IncompleteRead`, or an answer of an unexpected shape stopped the scan and
  lost its findings. A damaged cache also broke every later scan until it was
  deleted. These cases now count as a failed lookup, and the scan continues
  without that data. (#709)

- **An online scan no longer reuses the cached result of an earlier `--offline`
  scan of the same image.** The cache key did not include the scan mode, so
  Trivy could be skipped and `--fail-on critical` could exit 0. The cache now
  keeps online and offline results separately, so each image is scanned again
  once after the upgrade. An offline scan can still reuse an earlier offline
  result for 24 hours; use `--no-cache` to avoid this. (#717)

- **SARIF output no longer emits invalid regions and now anchors Compose
  Dockerfile findings to the right file.** A boolean or non-positive `Line`
  could produce `{"startLine": true}`, and image tags such as `postgres:16` or
  `localhost:5000/app:16` were read as line numbers. A Compose per-service
  Dockerfile finding now points to its Dockerfile, for example
  `services/web/Dockerfile`, with that file's `startLine`. If the path leaves
  the workspace or cannot be resolved, the finding falls back to the default
  artifact URI without a region. (#719)

- **End-of-life distributions in tags such as `python:buster`,
  `redis:alpine3.18` and `nginx:alpine3.17-slim` are now reported.** The
  end-of-life check looked for a distribution only after the first word of a
  tag, so these tags were skipped as having no version. The first word is now
  checked too. The version of the product itself is still unknown for these
  tags. (#715)

- **A Compose service with `dockerfile_inline` no longer reports the findings of
  a `Dockerfile` in its build context.** DockSec scanned that file even though
  the service is built from the inline text. An `image:` set on the same service
  is still scanned, and the inline Dockerfile itself is still not scanned.
  (#713)

- **The configuration score no longer deducts points for lines that only look
  like an `ADD` instruction.** A continuation line such as `add app.py` after
  `RUN git \`, or such a line inside a heredoc, cost 5 points in a Dockerfile
  with no `ADD`. The check now reads whole instructions, so a real `ADD`
  directly after a UTF-8 byte order mark or written as `ADD\` is now counted. A
  Dockerfile that cannot be split into instructions, such as one with an
  unclosed heredoc, gets no `ADD` deduction. Scores change for unchanged files,
  so `score_version` is now 13. (#721)

- **SARIF reports now name a scanned file by its path relative to the working
  directory.** The report used the bare file name, so Code Scanning placed the
  findings of `services/api/Dockerfile` on the root `Dockerfile`. This applies
  to Dockerfiles and Compose files; a file outside the working directory keeps
  its plain name. Run DockSec from the repository root. After the update, GitHub
  closes the alerts of files in subfolders and opens them again at the right
  path. (#733)

- **A Compose scan now reports service images without an OS package inventory as
  a detection gap.** A distroless or scratch image was reported as a complete
  scan, and `--incomplete-policy fail` exited 0, unlike the same image scanned
  with `-i`. The completeness record now lists these services under
  `NO_OS_PACKAGE_INVENTORY`. A stack with such an image now exits 3 with
  `--incomplete-policy fail`, and `--update-baseline` refuses it. (#730)

- **Scoring now ignores `EXPOSE` and `ENV` lines inside Dockerfile heredocs.**
  An `EXPOSE 5432` or `ENV PASSWORD=example` in the body of a `RUN <<EOF`
  heredoc was counted as a real instruction and could change the score. A
  leading UTF-8 BOM is also stripped. Scores can change, so `score_version` is
  now 15. (#734)

- **`--fix` no longer rewrites every line of a Dockerfile that uses Windows
  (CRLF) line endings.** The file was opened in text mode, which turned CRLF
  into LF, while the preview showed only the intended edits. Line endings now
  stay as they are, and the comment, `RUN` and `USER` lines that `--fix` adds
  use the ending of the first line. The check for an existing
  `--no-install-recommends` also follows a continuation line that ends in CRLF,
  so the flag is not added twice. (#745)

- **`--ai-only` together with `--scan-only` now exits with code `2`.** The
  combination was accepted and `--scan-only` was silently ignored, so DockSec
  ran the AI path. The two flags are now rejected as mutually exclusive, like
  the existing `--image-only` combinations. (#741)

- **A `<<EOF` on an instruction that does not support heredocs no longer hides
  the instructions after it.** A line such as `LABEL note=<<EOF` was read as the
  start of a heredoc and swallowed the following instructions until a matching
  delimiter, so real findings were missing. Heredocs are now parsed only on
  `RUN`, `COPY` and `ADD`, including behind `ONBUILD`. (#747)

- **`trivy config` now scans only the Dockerfile you give DockSec, not its whole
  folder.** Trivy read every Dockerfile below the folder and results were
  matched by file name, so findings of `services/api/Dockerfile` or
  `node_modules/pkg/Dockerfile` were reported for the Dockerfile in the root.
  File names with regular expression characters, such as `Dockerfile+gpu` or
  `Dockerfile(1)`, also matched nothing, so Trivy checked nothing and DockSec
  did not say so. A Dockerfile that Trivy did not read, for example because it
  cannot be parsed, is now reported as a detection gap instead of looking like a
  clean file. In a Compose scan, such a Dockerfile makes the service fail with
  exit code 3. (#749)

- **DockSec now recognizes the Docker 29 error for an unreachable daemon.**
  Docker 29 reports `failed to connect to the docker API at ...`, which DockSec
  did not know, so it took the image for missing, tried to pull it and told you
  to check the image name. You now get the `Unable to access Docker` message
  with the steps to start Docker. Exit codes are unchanged. (#732)

- **Waived and disabled Dockerfile rules no longer appear in the quick take or
  the `--fix` finding count.** Findings suppressed through `.docksec-ignore.yml`
  or `rules.disabled` were removed from the JSON results but still counted in
  the quick take summary and in the findings total that `--fix` reports before
  applying changes. Suppressed rules are now left out of both. (#746)

- **`compose-plaintext-secret-env` now flags variables named `DB_PASS`,
  `DB_PASS2` or `SSH_KEY_PASSPHRASE`.** The short form `PASS`, and `PASSPHRASE`
  and `PASSCODE`, were not treated as credential words, so a literal password in
  such a variable gave no finding, no exploit chain and no score deduction. The
  words count when they are the last word of a name. `COMPASS`, `BYPASS`,
  `PASS_THROUGH`, `PASS_MAX_DAYS` and nginx directives such as `PROXY_PASS` are
  not flagged. Scores of files with such a variable go down, so `score_version`
  is now 16. (#731)

- **Exploit chains are now reported for Compose files that use `!reset` or
  `!override`.** A file with one of these tags showed no exploit chains and gave
  no warning, because the chain loader failed on the tags and the error was only
  logged at debug level. `!reset` now reads as null and `!override` as the value
  written after it. Chains appear again on screen, in the JSON output and in the
  service list sent to the AI pass. (#737)

- **A Compose service built from `dockerfile_inline` or a remote context is now
  reported as a detection gap.** Such a build has no local Dockerfile, so it is
  not scanned, but the scan still counted as complete and `--incomplete-policy
  fail` passed. The service is now named in the gap `COMPOSE_BUILD_NOT_SCANNED`,
  also when it sets `image:`, and the message does not repeat the URL of a
  remote context. With `--incomplete-policy fail` such a stack now exits `3`;
  the default policy still only warns. Findings and scores do not change, and
  these builds are still not scanned. (#759)

- **A Compose scan now checks the base image of each service's Dockerfile for
  end of life.** A service built on an end-of-life image such as
  `python:3.8-slim` gave no `DOCKSEC-EOL-BASE` finding, so `--fail-on high`
  passed. The finding now names the service and the file, and `build.target`
  decides which stage ships. A Dockerfile that cannot be read is reported as not
  checked, and the other services are still checked. Services that use `image:`
  without `build:` are not covered. `--no-eol`, `--offline`, waivers and
  disabled rules work as before. A stack on an end-of-life base image gets a new
  HIGH finding, so `--fail-on high` can start failing and scores can drop.
  `score_version` is now 17. (#756)

### Added

- **The documentation site has a Gitea case study.** It scans the default and
  rootless Gitea images with DockSec and compares the results, including where
  DockSec's advice does not fit Gitea and what the scan could not assess. The
  sidebar now also lists the FastAPI and Umami case studies, which were missing.
  (#696)

### Changed

- **README and website examples now use the released 2026.12.30 pins.** The
  GitHub Actions, GitLab, Jenkins, Azure Pipelines and pre-commit pages and the
  getting-started guide show the current version. The repository also gained a
  GSoC 2027 proposal, architecture and design-system guides, and an updated
  security policy with links to the privacy guidance. (#664)

- **The README and documentation site examples now pin DockSec 2026.12.30.** The
  install and CI snippets for GitHub Actions, GitLab, Jenkins, Azure Pipelines
  and pre-commit referenced 2026.12.29, so copying them gave an older release
  than the latest. (#668)

- **The documentation site's landing page transcripts were re-captured and now
  show the DockSec version and scan date.** The three transcripts (triage,
  exploit chains and fix) come from new runs of DockSec 2026.12.29.1. The
  `node:18` figures on the landing page, comparison pages and
  `reading-output.md` now read 3,218 CRITICAL and HIGH findings, with 38 in Fix
  Now. The landing page no longer says `--fix` pins a base image. (#577)

## 2026.12.30

### Changed

- **An unfinished AI reply now fails the AI pass.** A reply cut off by a token
  limit, a safety filter or a dropped stream could be read as a complete
  analysis with fewer findings, or none. DockSec now checks the provider's stop
  reason and exits `3`, as it does for any other AI failure.

- **Empty Dockerfiles no longer receive a perfect security score.** Files with
  only whitespace or comments now produce a HIGH `DOCKERFILE_EMPTY` finding,
  included in scoring and `--fail-on`.

### Security

- **A compromised scanner release is refused.** Trivy 0.69.4, 0.69.5 and 0.69.6
  published compromised artifacts (GHSA-69fq-xp46-6x23). The `trivy --version`
  probe DockSec already runs now also judges the release it reads: one of those
  three stops the scan with exit `3`, naming the release and the advisory. A
  Trivy whose version cannot be read is refused the same way, because the check
  exists to keep an unknown binary from running. A release outside 0.69.4-0.69.6
  is unaffected, including a suffix on a clean release such as `0.70.0-rc.1`,
  while a suffixed build of a compromised release, such as `0.69.5+build1`, is
  still refused. There is no flag to skip the check: install a supported release.

- **Compose secrets are now fully masked before the AI pass.** Redaction missed
  some valid ways to write a Compose secret, so all or part of the value could
  be sent to the LLM provider. It now masks the whole value when a comment
  follows it, when it contains a `#`, when its key is quoted, and when it is a
  list item with spaces, quoted or not. A `#` starts a comment only after
  whitespace and outside quotes, as in YAML. References such as `${DB_PASSWORD}`
  are still left alone. (#527)

- **Secrets passed as command arguments no longer reach the AI provider.**
  Redaction matched `--password=value` but not `--password value`,
  `docker login -p`, `curl -u user:value`, a header such as
  `Authorization: Bearer value`, the same options in an exec-form `CMD`, or an
  `ENV KEY` with its value on the next line. References such as `$TOKEN` and
  `$(cat /run/secrets/token)` stay visible. (#568)

### Fixed

- **`MYSQL_RANDOM_ROOT_PASSWORD: "yes"` is no longer reported as a plaintext
  secret.** This switch of the official MySQL and MariaDB images asks for a
  generated root password, but its value was read as the password. That gave a
  HIGH finding, capped the score at 20 and could add a CRITICAL exploit chain. (#610)

- **Exploit chains stay on screen when the AI pass reports none.** A Compose scan
  with AI hid the chains its own rules had found, even when the model returned
  none, so they were only visible in the `--json` output. They are now left out
  only when the AI pass has shown chains of its own. (#640)

- **`--fix` no longer breaks the build when `appuser` already exists.** It added
  a line that creates `appuser` even when a user or group of that name was
  already there, so `docker build` failed although DockSec listed the change as
  applied. When a `RUN` line of the final image is seen to create one, no user
  is added now, and the finding is listed under **Needs review**. Otherwise the
  added line creates the user only if `id -u appuser` finds none. (#655)

- **The Compose scanner now reports `SYS_MODULE`, `SYS_RAWIO` and
  `DAC_READ_SEARCH` in `cap_add`.** These capabilities can break container
  isolation too, but gave no finding. (#570)

- **A scan that stops on an unexpected error now says why.** With an invalid
  setting such as `LLM_PROVIDER=gemini`, DockSec exited with code `3` and printed
  nothing. The reason is now shown on the terminal (on stderr with `--json`). The
  audit log still records only the type of the error. (#628)

- **`DOCKSEC_MAX_RETRIES_LLM` now counts retries for Gemini.** The value was
  used as the total number of attempts, so Gemini retried one time fewer than
  configured, and not at all at `1`. This changes how many requests existing
  configurations send: at the default of `2`, a failing request is now attempted
  3 times instead of 2, so a stalled request takes longer to give up and can use
  more quota. On `google-genai` below 1.68.0, a value of `0` used to send 5
  requests and now sends 1.

- **The fix plan no longer prints `npm install` for Go packages.** Trivy names a
  compiled program by its path, and any path ending in a name with `node`,
  `yarn`, `python` or `requirements` in it was taken for a Node.js or Python
  project. Every fix command for `prom/node-exporter` was wrong, starting with
  `npm install stdlib@1.27.5`. (#598)

- **`DOCKSEC_TIMEOUT_LLM` now applies to Ollama.** The value was silently
  ignored, so a stalled Ollama server could leave a scan waiting with no reports
  written. Ollama requests now have the same 60 second default as the setting
  documents. If a large or slow-loading local model now times out, raise
  `DOCKSEC_TIMEOUT_LLM`. (#594)

- **A Compose scan now reports the Dockerfile findings of services with only
  `build:`.** They were missing from the results, so `--fail-on high` passed a
  Dockerfile that runs as root, and Trivy never checked it. These services now
  get the same Dockerfile scan as `docksec <Dockerfile>`. A finding also no
  longer marks its service as "could not be scanned" with exit code `3`, with or
  without an `image:`; only a scanner that cannot run does. Scores of Compose
  scans with a `build:` service can change, so `score_version` is now 10. (#345)

- **A Compose scan now reads `privileged` and `read_only` in every spelling.**
  Compose accepts `yes`, `on`, `y` and quoted values as booleans. `privileged: yes`
  gave no finding, `read_only: "true"` was reported as a writable root
  filesystem, and `privileged: "false"` counted as privileged in exploit chains
  and in the AI context. Scores can change for these files, so `score_version`
  is now 9. (#608)

- **An explicit root user in a Compose file is now reported.** The
  `compose-no-non-root-user` rule only fired when a service had no `user:`
  directive, so `user: root` and `user: "0:0"` passed while a missing
  directive was flagged. (#579)

- **`--fix` no longer overwrites an earlier backup.** A second run replaced the
  original in `Dockerfile.bak` with the version the first run had edited, and
  also replaced a `Dockerfile.bak` the user had made. When the name is taken,
  the backup is now `Dockerfile.bak.1`, then `.bak.2`. (#651)

- **A Compose scan now finds the Docker socket however its path is written.** A
  mount of `/var/run//docker.sock` or `/var/run/./docker.sock` is the same
  socket, but neither the rule nor the exploit chain reported it. (#562)

- **Every Dockerfile finding now lowers the score.** The Dockerfile part of the
  score lost 5 points once, whether a scan had 1 finding or 30, and also when
  all findings were waived. It now loses 5 points per finding that is not
  waived. Dockerfiles with several findings score lower than before, so
  `score_version` is now 8. (#581)

- **The AI pass now sees known-exploited and Fix Now vulnerabilities first.** It
  is sent at most 40 package vulnerabilities, chosen by severity alone, so a KEV
  or `Fix Now` CVE could be left out. KEV findings now come first, then other
  `Fix Now` findings, then severity. The limit, the scanner findings, the
  security score and exit codes are unchanged. `PROMPT_VERSION` is now 5. (#522)

- **Fix commands no longer name a pre-release when a stable fix exists.** For
  `4.19.2, 5.0.0-beta.3` the fix plan chose the beta, and it also ranked
  `5.0.0-beta.3` above `5.0.0`, so a finding that needs `5.0.0` stayed open but
  was counted as resolved. (#595)

- **The AI pass is now told when a service's ports, environment keys or volumes
  are left out.** The Compose summary lists at most 6 ports, 10 environment keys
  and 4 volumes per service, and cut the rest without a note. (#531)

- **`docksec install-skill` no longer deletes your own text.** Updating the
  `## DockSec` section of `AGENTS.md`, `GEMINI.md` or
  `.github/copilot-instructions.md` also removed a `#` section after it, and
  replaced sections with a similar heading, such as `## DockSec exceptions`.
  (#553)

- **A Dockerfile scanner that stops halfway is no longer reported as a clean
  scan.** When Hadolint or `trivy config` was killed while it wrote its results,
  DockSec could not read them and said "No Dockerfile issues found". The scan
  is now reported as incomplete, as when the scanner is not installed. (#543)

- **The comparison pages match current tool versions.** Each page shows the date and
  version it was checked against. Local edits, fix pull requests and verified
  rebuilds are now separate rows, as are Compose rule checks and exploit chains,
  and network use is described per tool. The privacy page and README now say what
  a scan sends, including through Docker Scout and Trivy. (#312)

- **A port bound to any loopback address is no longer reported as public.** Only
  `127.0.0.1`, `::1` and `localhost` counted as local, so a database published on
  `127.0.0.2` got a CRITICAL exploit chain and a HIGH finding. All of
  `127.0.0.0/8` and every spelling of `::1` are now treated as local. (#597)

- **Compose files that use `${VAR:-default}` or `${VAR-default}` are now scanned
  with the default value filled in.** DockSec read the text as written, so
  values that came from a default were missed, `image:
  postgres:${PG_VERSION:-16}` failed with an invalid image name, and `build:
  ${APP_DIR:-./app}` was reported as a missing Dockerfile. Only defaults written
  in the file are used, never `.env` or the shell environment, so the same file
  gives the same findings on every machine. A bare `${VAR}` and the `:?` and
  `:+` forms are left as written, and so is `$$`, a literal `$`. (#497)

- **The landing page transcripts come from new runs and say when.** All three were
  captured again with DockSec 2026.12.29.1 on 2026-12-29, and each shows that
  version and date. The `node:18` figures quoted across the site match the new
  run. (#313)

- **A Compose secret that comes from the environment is no longer reported as
  written in the file.** `POSTGRES_PASSWORD: $DB_PASSWORD`, without braces, gave a
  plaintext secret finding and capped the score at 20, and a key without a value
  gave a CRITICAL exploit chain. A literal password that starts with an escaped
  dollar sign, such as `postgres://user:$$hunter2@db/app`, is now reported. (#533)

- **Exploit chains now count `SYS_ADMIN` and `ALL` in `cap_add` as a way out of
  the container.** An exposed service with one of them gave no
  `chain-exposed-escape-path`, a service reachable from it gave no
  `chain-lateral-to-escape`, and `chain-shared-volume-escalation` stayed HIGH.
  Services with a non-root `user:` are not affected. A stack can get new CRITICAL
  chains. (#632)

- **The GitHub Action can scan a Compose file or an image in a repository
  without a Dockerfile.** `dockerfile` defaults to `Dockerfile` and was always
  passed on, so `compose` and `image_only` stopped with "Dockerfile not found"
  and exit code 2 when there was none. (#528)

- **The HTML, Markdown and PDF reports now list the most urgent findings first.**
  They show only the first 50 findings (20 in the PDF), in the order of the
  scan, which Trivy sorts by package name. CRITICAL and known-exploited findings
  could be left out while less severe ones were listed. (#555)

- **`--config` no longer crashes on Windows when the file is on another drive.**
  DockSec printed the file as a relative path, and Windows has none between two
  drives. It now shows the full path. (#572)

- **Compose findings in SARIF output no longer carry `security-severity:
  "N/A"`.** Compose rules set `CVSS` to `N/A`, and that string was written into
  the SARIF 2.1.0 report as the score. A `CVSS` value that is not a number
  between 0.0 and 10.0 now falls back to the score for the finding's severity.
  The Compose JSON output still shows `N/A`. (#547)

- **The AI analysis now says when a compose service summary was cut short.** The
  summary lists at most 6 ports, 10 environment keys and 4 volumes per service,
  and a longer list looked complete to the model, so a Docker socket mounted as
  the fifth volume could go unnoticed. Each truncated list now ends with a "not
  listed" note giving the number of omitted items. Complete lists get no extra
  text. (#532)

- **`setup_external_tools` on Windows no longer picks a POSIX install directory
  and prints a safer PATH command.** It could choose `<drive>:\usr\local\bin` if
  that folder existed and was writable. It also printed a `setx PATH
  "%PATH%;..."` hint, which can truncate PATH at 1024 characters and copy system
  entries into the user PATH. The hint is now a
  `[Environment]::SetEnvironmentVariable(...)` command that targets the `User`
  scope. (#530)

- **The autofix for `apt-get install` no longer edits text outside the `RUN`
  instruction.** Comments, `ENV` and `LABEL` values and heredoc bodies were
  previously open to modification, and `--no-install-recommends` on a
  continuation line was added a second time. An unclosed heredoc is now reported
  for review instead of being changed. (#539)

- **Remediation now reads base images and Compose service names correctly.**
  Base image pin suggestions previously mishandled `--platform` flags, build
  arguments, registry ports and digest-pinned images. Compose targets also broke
  when the path held a Windows drive letter or a colon in a directory name.
  (#540)

- **A Compose service that sets `cpus` is no longer reported by
  `compose-no-resource-limits`.** The rule looked for `cpu_limit`, which is not
  a Compose key, so a service with only `cpus` was reported as having no limits.
  The rule now checks `cpus`, and the rule pages name the correct key.
  `cpu_shares` is a weight, not a limit, so a service with only that is still
  reported. (#546)

- **A Compose service running as root with a group was treated as non-root.** A
  `user` value such as `0:1000` or `root:staff` was compared as a whole, so
  `chain-exposed-host-mount` was reported as HIGH instead of CRITICAL and
  `chain-shared-volume-escalation` was missed. DockSec now looks only at the
  part before the colon. `1000:0` is still treated as non-root. (#565)

- **A Compose `security_opt` entry with spaces around its delimiter is now
  recognised.** Values such as `seccomp: unconfined`, `apparmor = unconfined`
  and `seccomp : unconfined` were not parsed like `seccomp:unconfined`, so the
  scanner could miss them. They are now read the same way as the compact forms.
  (#591)

- **A scan whose Hadolint or Trivy config check failed was cached as if it were
  complete.** When one of those scanners failed in a scan with an image, the
  incomplete result was reused for 24 hours, so the Dockerfile findings stayed
  missing and `--fail-on` passed even after the scanner worked again. Such
  results are no longer cached. Incomplete results already in a cache expire
  after 24 hours, or you can skip them with `--no-cache`. (#588)

- **VEX documents now use valid package URLs to identify the scanned image.** A
  reference with a digest produces one `pkg:oci` purl with `repository_url`. A
  tagged or untagged reference produces a `pkg:oci` purl and a `pkg:docker` purl
  that uses `@` before the version. Registry ports such as
  `localhost:5000/team/svc` are handled, and `docker.io` is written as
  `index.docker.io`, with bare Docker Hub images under `library/`. (#506)

- **A Compose scan now treats the whole `127.0.0.0/8` range as loopback.** Port
  bindings to loopback addresses other than `127.0.0.1`, such as `127.0.0.2`,
  were handled as if they were exposed to the network. The rules and exploit
  chains now use the same loopback check as `localhost` and `::1`. (#600)

- **`DOCKSEC_TIMEOUT_LLM` is now honored when using Ollama.** The timeout was
  passed to `ChatOllama` in a way it ignored, so the setting had no effect. It
  is now passed as an HTTP client option. (#601)

- **A Compose service with a disabled healthcheck is now reported as missing
  one.** The `compose-missing-healthcheck` rule only checked that a
  `healthcheck` key existed, so a service with `disable: true` or `test:
  ["NONE"]` was not flagged even though it had no working healthcheck. Services
  with a working healthcheck are still not flagged. (#614)

- **A Compose service built from a local Dockerfile with a non-root `USER` no
  longer gets a `compose-no-non-root-user` finding.** DockSec only read the
  `user:` key in the Compose file, so a `build:` service whose Dockerfile ends
  with a non-root `USER` was still reported. It now reads the final build stage
  of the local Dockerfile, given as a string or as `{context, dockerfile}`. The
  finding stays for `USER root` or `0`, no `USER`, a `USER` only in an earlier
  stage, remote build contexts and `dockerfile_inline`. (#400)

- **Exploit chains no longer treat services with `network_mode` as members of
  the default Compose network.** A service that sets `network_mode` does not
  join the default network, but the chain checks counted it as sharing that
  network with the other services. Chains that depend on a shared network are no
  longer reported for such services. (#492)

- **`compose-port-bound-all-interfaces` now catches sensitive ports inside a
  published range.** The rule fired for a single sensitive published port but
  missed the same port written as a range, in both short and long syntax. A
  range bound to loopback is still exempt. (#618)

### Added

- **A new `chain-lateral-to-escape` exploit chain flags an internet-facing service that
  shares a network with a privileged or Docker-socket-mounting service.** The second
  service is not exposed itself, so `chain-exposed-escape-path` did not cover the pair.
  It is always CRITICAL. (#293)

- **`--audit-log <file>` writes an append-only audit log of each run.** Each
  scan appends one NDJSON record with the UTC timestamp, DockSec version, scan
  mode, targets, severity counts, score and `score_version`, applied waivers and
  disabled rules, completeness status and exit code. With `--fix` it also
  records the files edited and the findings count before and after. Failed scans
  and `--fail-on` gate failures are recorded too. Records hold counts and
  identifiers, not finding titles or file content, and strings are masked with
  the existing redaction. A run that cannot write its audit record exits with
  `3`. (#316)

- **DockSec now flags three AI model serving risks in Dockerfiles.**
  `dockerfile-ai-pickle-model` (MEDIUM) reports `COPY` and `ADD` of pickle-based
  weight files such as `.pt`, `.pth`, `.pkl`, `.pickle`, `.joblib` and model
  `.bin` files, and recommends safetensors.
  `dockerfile-ai-unverified-model-download` (MEDIUM) reports build-time `RUN`
  downloads from Hugging Face or model URLs with no full 40-character commit SHA
  or checksum in the same layer. `dockerfile-ai-baked-credential` (HIGH) reports
  literal `HF_TOKEN`, `HUGGING_FACE_HUB_TOKEN`, `OPENAI_API_KEY` and
  `ANTHROPIC_API_KEY` values in `ENV` or `ARG`, without duplicating Trivy or
  Hadolint secret findings on the same lines. Each rule has a remediation entry
  and a page under `docs/rules/`, and insecure and hardened example Dockerfiles
  were added under `examples/dockerfile/`. (#333)

- **An image scan now warns when the image has no OS package inventory.** For a
  distroless or scratch base, DockSec records a detection gap saying that
  OS-level vulnerabilities could not be assessed, instead of silently reporting
  no OS-level findings. A clean image with a known OS family, such as
  `python:3.13-slim`, does not trigger the warning. (#327)

- **The website environment variable table now documents
  `DOCKSEC_TIMEOUT_LLM`.** It describes the 60 second default for Ollama
  requests and what the limit does not cover. The timeout applies to a stalled
  request, not to total run time, so a server that keeps sending data can take
  longer. (#604)

## 2026.12.29.1

### Fixed

- **The AI pass now knows which Compose service a finding belongs to.** Package
  vulnerabilities and Dockerfile findings were sent to the model without their
  service, and Dockerfile line numbers without their file. Only the file name is
  sent, never its folder. `PROMPT_VERSION` is now 4. (#516)

- **DockSec no longer fails to start from a read-only working directory.** It
  created a `results` folder in the current directory on every run, even with
  `--output-dir`, so a scan in a container with the code mounted read-only
  ended with "Read-only file system: '/work/results'". Reports are written to
  `--output-dir`, `DOCKSEC_RESULTS_DIR` or `~/.docksec/results` as before.

## 2026.12.29

### Fixed

- **Exploit chains no longer treat a port bound to `[::1]` as public.** A
  database published as `[::1]:5432:5432` was reported as reachable from any
  host, although the IPv6 loopback address only accepts connections from the
  host itself. `[::]` is still reported. (#511)

- **The fix plan no longer merges packages of different package managers that
  share a name.** Debian and npm both have a package called `tar`. An image with
  a fixable finding for each got one command with the wrong version, such as
  `apt-get install tar=6.2.1`, and the plan claimed that it fixed both. Each
  package manager now gets its own command. (#503)

- **OpenVEX exports now emit spec-compliant `pkg:oci` and `pkg:docker` product
  identifiers.** Digest-pinned images emit a single percent-encoded `pkg:oci`
  purl with `repository_url`; images without a digest emit both `pkg:oci` (with
  `repository_url` and optional `tag`) and `pkg:docker` (using `@` for tags,
  omitting `library/` for official Docker Hub images). This changes the
  exported product IDs for every image, so consumers matching waivers on the old
  `pkg:docker/<ref>` or `pkg:oci/<ref>@<digest>` strings should update their
  matching rules. (#501)

- **Relative `ignore_file` and `baseline` paths in `.docksec.yml` are now read
  from the folder of the config file.** Before, a scan run from a subfolder did
  not find them, so waivers were skipped and `--update-baseline` wrote a second
  file. With `--config` pointing at another folder, relative paths are now read
  from that folder, not from the working directory. (#495)

- **An image scan no longer passes when Trivy fails to return its findings.**
  DockSec runs Trivy twice per image and only looked at whether the first run
  worked. When the second one timed out, exited with an error or returned
  unreadable output, the image was reported as clean. This is now a detection
  gap, so `--incomplete-policy fail` exits with 3. Failed image scans are no
  longer cached. (#493)

- **A failed Dockerfile scan is no longer cached.** When Hadolint or Trivy's
  config scan failed once in a scan with an image, the incomplete result was
  reused for 24 hours, so `--fail-on` kept passing after the scanner worked
  again. The next run now scans again. (#586)

- **`--baseline` no longer accepts more than what was saved.** After one
  dangerous capability, host mount, published port or plaintext secret of a
  service was in the baseline, every other one in that service passed
  `--fail-on` too. The same happened for a second match of a rule in a
  Dockerfile, and for an accepted finding that later got a higher severity. All
  of these now count as new. Older baseline files work as before; review the
  findings and save the file again with `--update-baseline` to get the stricter
  check. Older DockSec versions cannot read the new file. In `--json`, compose
  findings have a new key, `Subject`, with what the rule matched. (#468)

- **`--fix` no longer converts an `ADD` that `COPY` cannot replace.** `ADD ${APP_URL} /app.jar`
  became `COPY`, which cannot download, so the build failed. `ADD rootfs.txz /` was copied
  instead of unpacked. Sources with a variable, `git://` and `ssh://` sources, more archive
  names, and options that only `ADD` has are now left alone. (#454)

- **The Markdown report now says how many findings were waived when others
  remain.** The note was only written when no findings were left, so a report in
  a pull request comment did not show that the ignore file had removed some. The
  terminal output and the HTML report already did. (#508)

- **`--export-vex FILE` no longer writes an empty OpenVEX document.** When no
  waiver qualified, DockSec wrote a document with `"statements": []`, which the
  OpenVEX schema rejects, and exited 0. It now prints "Nothing to export", does
  not create or replace `FILE`, and exits 2, like the other cases where nothing
  is written. Exit 0 now means `FILE` was written. (#372)

- **The score now checks every port on an `EXPOSE` line.** Only the first port
  was checked, so `EXPOSE 8080 5432` did not lose points for the sensitive port
  after the first. Ports with `/tcp` or `/udp` suffixes, line continuations and
  inline comments are now read correctly. A Dockerfile that exposes a sensitive
  port other than the first loses 10 configuration points, so `score_version` is
  now 6 and such scores are lower than before. (#507)

### Added

- **Images with no OS package inventory are now flagged.** When a successful
  image scan finds no OS package result and no OS family in the Trivy report
  (for example a scratch-based image), the completeness record carries a
  `NO_OS_PACKAGE_INVENTORY` detection gap instead of silently reporting a
  clean scan, so `--incomplete-policy fail` can gate on it. (#275)

- **End-of-life base images are reported.** Each `FROM` in a Dockerfile is
  checked against endoflife.date, including `ARG` defaults and every build
  stage. A base past its end of life is `DOCKSEC-EOL-BASE` at HIGH, and one
  within 90 days of it is MEDIUM, with the date and the nearest supported
  release in the remediation. A stage that does not ship is one level lower.
  Only product names are sent, responses are cached for 24 hours, and
  `--offline` or the new `--no-eol` turns it off. Images that cannot be mapped,
  such as private or digest-only ones, are counted in the coverage notes, and a
  failed lookup is a detection gap. These findings are scored, so
  `score_version` is now 5: a Dockerfile on an end-of-life base scores lower
  than it did for the same scanner output. (#278)

- **`--json` output and the JSON report now carry a top-level `schema_version`,
  starting at `1`.** The shape is published as a JSON Schema in
  `docs/output-schema/v1.json`, so automation built on the output can detect a
  breaking change. The version is bumped only for breaking changes; new keys do
  not change it. The rule is described on the "Reading the output" page of the
  documentation site. (#305)

## 2026.12.28.1

### Fixed

- **Compose checks now read every spelling of capabilities and security
  options.** `CAP_SYS_ADMIN`, `seccomp=unconfined` and `apparmor=unconfined` now
  give findings, and `no-new-privileges=true` or `no-new-privileges` without a
  value is no longer reported as missing. A stack that uses one of the first
  spellings gets a new CRITICAL or HIGH finding, so a `--fail-on` gate can start
  to fail. (#405)

- **Sensitive host mounts are now found in the long volume syntax.** `{type:
  bind, source: /, target: /host}` and a source with a trailing slash gave no
  finding before. `/run/docker.sock` now counts as the Docker socket. A stack
  that uses these spellings gets a new CRITICAL finding, so a `--fail-on` gate
  can start to fail. (#404)

- **Compose scans no longer report DS026 for services that define a
  healthcheck.** The Dockerfile check for a missing HEALTHCHECK was still
  reported when the compose service had an active healthcheck. It is now
  suppressed unless the healthcheck is set to `disable: true`. Standalone
  Dockerfile scans are unchanged. (#399)

- **`--update-baseline` no longer overwrites an existing baseline when the scan
  was incomplete.** Before, the baseline was saved even when Compose services
  failed to scan, images stayed unverified or detection gaps were reported,
  which could erase recorded finding fingerprints. The existing baseline is now
  kept in those cases, and gaps that only concern remediation still allow the
  update. (#426)

### Added

- **The website now has a page for each Docker Compose rule and a rules index.**
  Each page says what the rule checks, why it matters, shows an example and how
  to fix it. The examples page links to the index. (#344)

- **The bug report template and CLI reference now name `gpt-6-luna` as the
  default OpenAI model.** This follows the default model change. (#385)

### Changed

- **The README and documentation examples now pin the 2026.12.28 release.** The
  container image tag, GitHub Action ref and pre-commit `rev` in the examples,
  and the latest version shown on the website, were moved from 2026.12.26.
  Copy-pasted CI snippets now use the latest release. (#457)

- **The supported versions section of SECURITY.md was updated.** It now
  describes security support for the latest release only, using calendar
  versioning. The vulnerability reporting instructions are unchanged. (#376)

## 2026.12.28

### Fixed

- **`compose-plaintext-secret-env` and exploit chains now detect literal passwords in connection URLs** such as `DATABASE_URL: postgres://user:hunter2@db/app` and `REDIS_URL: redis://:hunter2@cache:6379`, reusing the URL credential pattern from `docksec/redact.py`. Variables without a literal default (`${VAR}`, `$VAR`, `${VAR:?error}`) and passwordless URLs remain unflagged, and passwords are never included in findings. (#435, #438)
- **Exploit chains match a password in a connection URL to the service it opens.** With
  `DATABASE_URL: postgres://app:hunter2@db/app` on `worker`, the chain named `worker` instead of
  `db`. When `db` also published its port, the CRITICAL chain was missing. (#441)

- **The exploit chains documentation page was corrected and completed.** The
  page on the documentation site now lists all four chains, uses the two-service
  lateral-movement example with the correct rule severities, and includes real
  output from `examples/compose/docker-compose-insecure.yml`. The duplicate
  `docs/exploit-chains.md` was removed. (#329)

- **An unquoted YAML timestamp as a waiver expiration date crashed the
  ignore-file loader.** The loader raised a TypeError when comparing it with
  today's date. Such an entry is now skipped with the existing invalid-date
  warning, and the other entries in the file are still loaded. (#349)

- **The install hint for a missing Hadolint or Trivy named a script that does
  not exist.** It told you to run `python setup_external_tools.py`, which failed
  with `can't open file`. It now says `python -m docksec.setup_external_tools`.
  The Hadolint hint also names the release asset for each architecture,
  including `hadolint-Linux-arm64`, instead of only the x86_64 one, and asks you
  to check the published `checksums.sha256` before putting the binary on `PATH`.
  (#378)

- **Stale links in the rule documentation now point to the right sections, and
  the image signature rules have website pages.** Links in `docs/rules/` to the
  configuration docs now go to `#disabling-rules` and `#waivers` on the
  documentation site. `image-unexpected-signer` and `image-unsigned` are now
  listed in the rules index and sidebar. (#382)

- **`docksec Dockerfile --scan-only` no longer prints "No image provided for
  scan-only mode".** The message read like a warning about a missing input,
  although a Dockerfile-only scan is a supported mode that exits 0. The banner
  already shows `Mode: Security Scan Only`. With `--verbose`, DockSec prints
  `Scanning the Dockerfile only; pass -i/--image to scan an image too.` (#389)

- **`compose-latest-or-untagged-image` now flags untagged images on a registry
  with a port.** An image such as `registry:5000/app` was treated as tagged
  because of the colon in the registry port, so no finding was reported. The
  rule now looks for the tag only in the last path component, and images pinned
  with a digest (`@​sha256:...`) are still not reported. (#401)

- **Config discovery now stops at the repository root in Git worktrees and
  submodules.** In those checkouts `.git` is a file, not a directory, so the
  search for `.docksec.yml` walked past the root and could pick up an unrelated
  config from a parent directory. Both a `.git` directory and a `.git` file now
  end the upward search after the root itself is checked. (#418)

- **`--fix` no longer adds a `RUN useradd` line to images that have no shell.**
  When the last stage is built on `scratch` or a distroless image, the added
  line made the Dockerfile fail to build. The file is now left unchanged and the
  item is listed under **Needs review**, with a numeric `USER` such as `USER
  65532:65532` as a suggestion. This also applies when the last stage builds on
  an earlier stage, or when the image name comes from a build argument with a
  default. Distroless images are recognised by "distroless" in the image name;
  other images without a shell are not detected. A Dockerfile with a line that
  holds only a backslash no longer crashes the base image lookup. (#420)

- **The case studies, press page and landing-page demo no longer show scan
  commands that DockSec rejects.** They combined `--image-only` and
  `--scan-only`, which are incompatible. The commands now work when copied, and
  the Dockerfile remediation steps are clearer. Historical scan results are
  unchanged. (#374)

- **Connection URLs whose password comes only from a variable are no longer
  reported as plaintext secrets.** A value such as
  `postgres://${DB_USER:-app}:${DB_PASSWORD}@​db/app` was flagged although it
  holds no literal password. DockSec now resolves variables the way Compose does
  when none is set, to their default or to nothing, so `${DB_PASSWORD:-hunter2}`
  is still found. `compose-plaintext-secret-env` and the exploit chains give the
  same result. (#439)

- **The documentation and website no longer misdescribe EPSS scores and priority
  tiers.** Earlier wording described EPSS probability and percentile
  incorrectly. The README, the reading-output, limitations and about pages, the
  case studies, the comparison page and the home page now explain the priority
  thresholds and how a missing EPSS score is handled. The priority logic itself
  is unchanged. (#379)

- **A Compose port published on the IPv6 loopback address `[::1]` was reported
  as exposed on all network interfaces.** The scanner compared the bracketed
  address `[::1]` with `::1` and the two never matched. Such bindings are now
  recognised as loopback and no longer produce a port finding. (#443)

- **The AI analysis is now told when the compose service list or the Dockerfile
  findings list was cut.** The context lists at most 20 compose services and 30
  Dockerfile findings, and nothing said when some were left out, so a cut list
  looked complete. It now adds a line saying how many were not listed, as the
  CVE list already did. Complete lists get no extra line. (#448)

### Added

- **The JSON output is now versioned.** `--json` and the JSON report carry a
  top-level `schema_version`, and the shape is published as a JSON Schema in
  [`docs/output-schema/v1.json`](docs/output-schema/v1.json). The
  version only changes when the output changes in a breaking way. (#253)
- **`--verify-images` checks who signed your base images.** It verifies the cosign
  signature and SLSA provenance of every `FROM` image and of the `-i` image
  against a `trust_policy` in `.docksec.yml`. A signer outside the policy is HIGH
  (`image-unexpected-signer`) and an image with neither is MEDIUM
  (`image-unsigned`). Both count for `--fail-on`, waivers and the score.
  Expected signers for distroless and Chainguard images are built in. Off by
  default, and it needs cosign. (#280)
- **CISA KEV known-exploited CVEs are always Fix Now.** DockSec downloads
  CISA's public Known Exploited Vulnerabilities catalog (cached for 24
  hours, matched locally, nothing about the scan is sent), annotates each
  CVE finding with `KEV`, `KEVDateAdded`, `KEVDueDate` and `KEVRansomware`,
  and forces KEV-listed findings to the Fix Now tier whatever their EPSS
  score. The marker and CISA due date appear in the terminal summary, JSON,
  SARIF (property and tag), and the HTML, PDF and Markdown reports.
  `--no-kev` turns it off; `--offline` uses the cached feed only, and a
  missing catalog is recorded as a completeness gap instead of failing the
  scan. (#272)

- **`docksec doctor` checks the local setup.** It reports OK, WARN or FAIL for
  Trivy, Hadolint, Docker, the AI provider, the results directory and the
  repository config files, with a fix for anything not OK. `--json` is available
  for CI. (#289)
- **`--audit-log FILE` appends one NDJSON audit record per scan run.**
  Utility exits before audit setup (`--help`, `--version`, argument-parse
  errors, `doctor`, `install-skill`, `completion`) write no record. Each record
  carries the timestamp, DockSec version, scan mode, targets, severity
  counts, score and `score_version`, waivers and disabled rules applied,
  completeness status, `--fix` changes, and the exit code - including for
  failed scans. Records are append-only; free-text fields are sanitized
  (userinfo stripped, paths reduced to base names, identifiers
  allowlisted, errors reduced to a fixed category) with secret redaction
  on top (best-effort, not a guarantee - treat audit logs as sensitive).
  An audit path that is unusable up front (unwritable, a FIFO,
  `/dev/null`) exits 2. If the final append writes nothing, a clean run
  exits 3 and attempts one follow-up record documenting the failure,
  while a run that already failed keeps its code; a partial fragment
  is left as-is with a non-zero exit, and a record written in full
  whose sync/close fails makes a clean run exit 3 with a follow-up
  record documenting the durability failure. (#255)

- **Shell completion for bash, zsh and fish.** `docksec completion bash|zsh|fish`
  prints a script generated from the CLI parser. It completes flags, values such
  as `--provider` and the comma-separated `--format`, files and subcommands. See
  the CLI reference for how to install it. (#290)

- **`--sbom-format {cyclonedx,spdx}` chooses the format `--sbom` writes.** `spdx`
  writes an SPDX JSON document (`<image>.spdx.json`), also produced by Trivy. The
  default stays CycloneDX, so existing runs do not change. Passing
  `--sbom-format` without `--sbom` exits 2. (#254)

- **Added Docker Compose security rules to the website.** All 17 rules now
  have their own pages, with details on what they check, why they matter,
  examples of risky configurations, and how to fix them. (#314)

- **The compose port rule now flags exposed AI and notebook services.**
  Publishing Ollama API (11434), Jupyter (8888), TensorBoard (6006), Ray
  dashboard (8265) or Gradio (7860) on all interfaces produces a
  `compose-port-bound-all-interfaces` finding, and `SENSITIVE_SERVICE_PORTS`
  names each service for chain output. These services are unauthenticated by
  default, so a key such as `OPENAI_API_KEY` or `HF_TOKEN` beside them is not
  treated as a credential for them and does not produce
  `chain-exposed-credentialed-datastore`. Stacks that already publish one of
  these ports on all interfaces get a new HIGH finding, so a `--fail-on HIGH`
  gate may start failing; `score_version` is bumped to 3 for the same reason.
  (#283)

- **`--sbom-check` reports which minimum elements the SBOM is missing.** It
  writes the CycloneDX SBOM as `--sbom` does, then checks it against the NTIA
  2021 and CISA 2026 minimum elements: pass or fail per element, the share of
  components missing each field, and which components they are. With `--json` the
  full result is under `sbom_check`. It reads CycloneDX only, and does not
  change the exit code. (#286)

- **A new exploit chain, `chain-shared-volume-escalation`, detects escalation
  through a shared volume.** It fires when an internet-facing service mounts a
  volume writable and a service that is not exposed mounts the same named volume
  or host path. The chain is HIGH when the second service runs as root and
  mounts the volume writable, and CRITICAL when the second service is privileged
  or mounts the Docker socket, even with a read-only mount. See the exploit
  chains page for details and known limitations. (#331)

- **`--export-vex FILE` writes the active ignore-file waivers as an OpenVEX
  document.** Each CVE waiver becomes a `not_affected` statement for the image
  or Dockerfile, with its reason as the impact statement and its expiry in the
  status notes. Expired waivers are left out, and waivers whose id is not a CVE
  are skipped with a warning. DockSec exits after writing the file, so no scan
  runs. (#336)

- **Added a case study of the Full Stack FastAPI Template to the website.** It
  lists the build and scan commands, source commit, image digests and scanner
  versions, so the scan can be reproduced. It reports 426 findings and a
  security score of 35/100, and explains the findings and the limits of the
  scan. (#334)

- **The documentation site has a new case study of Umami, the first one for a
  Compose stack.** It scans Umami v3.5.1 with its PostgreSQL database, the app's
  Dockerfile and the published image. It shows an exploit chain from the public
  app to the database and lists where DockSec got a result wrong, with the
  commit, image digests and tool versions of the run. (#384)

### Removed

- **The deprecated `--skip-ai-scoring` flag and its `skip_ai_scoring` config key
  are gone.** Scoring has been deterministic since the flag was deprecated, so
  the flag did nothing but print a warning. Passing `--skip-ai-scoring` now
  exits 2 like any other unknown flag, and a `.docksec.yml` that still sets
  `skip_ai_scoring` fails validation with `skip_ai_scoring: unknown setting`.
  Remove both from CI configs and committed config files. (#250)

### Added

- **MENTORS.md lists the Google Summer of Code 2027 mentor.** It adds a 2027
  section that links the project ideas issue, and keeps the 2026 section. (#264)

- **A new `chain-exposed-host-mount` exploit chain flags internet-facing Compose
  services that bind-mount a sensitive host path.** It covers `/`, `/etc`,
  `/root`, `/var/run`, `/proc` and `/sys` in both short and long volume syntax,
  and reports `CRITICAL` when a mount is writable and the service runs as root,
  or `HIGH` when the mounts are read-only or the service sets a non-root
  `user:`. Docker socket mounts and services already reported by
  `chain-exposed-escape-path` are skipped to avoid duplicate chains. The rule is
  documented in `docs/exploit-chains.md`. (#307)

### Changed

- **The external scanner installer downloads pinned Trivy and Hadolint
  releases instead of installing them with `apt-get`, so it no longer needs
  root.** Every download is checked against the sha256 published with the
  release, a tool that fails to install now exits non-zero instead of
  reporting success, and on Windows the binary is `hadolint.exe` with a
  `setx` PATH hint rather than a bash one. (#304)

- **`setuptools` is no longer a runtime dependency, and `requirements.txt` is
  removed.** `pyproject.toml` is now the only dependency list. When installing
  from a source checkout, use `pip install .[ai]` instead of `pip install -r
  requirements.txt`. The CI guides now live on the documentation site, which
  also gains a GitHub Actions page with an example workflow. (#318)

- **The README and website examples now pin the 2026.12.26 release.** The
  container image tag, GitHub Action ref and pre-commit `rev` in the README, the
  CI guides and the getting-started page, plus the version shown on the website,
  moved up from 2026.12.25. Copy-pasted examples now use the latest release.
  (#368)

### Fixed

- **The configuration score reads the final `USER` and the real base images.**
  A Dockerfile that used `USER root` to install packages and then `USER app` lost
  25 points as if it ran as root, while `USER 0:0`, or a `USER` only in a build
  stage, lost none. `FROM scratch` and `FROM` an earlier stage no longer count as
  an untagged image, and an untagged image with `AS name` now does. Scores can
  change, so `score_version` is now 4. (#429)

- **The default OpenAI model is now `gpt-6-luna`, replacing `gpt-4o`.** OpenAI
  shuts down `gpt-4o` on 14 January 2027. DockSec keeps any model you chose
  yourself with `--model`, `LLM_MODEL` or `.docksec.yml`, so change it if that is
  `gpt-4o`. A model set directly in `DocksecConfig` is also no longer replaced
  when the provider is not OpenAI. DockSec now sends `LLM_TEMPERATURE` only to
  `gpt-3.5` and `gpt-4` models, because `gpt-6-luna` rejects any value except its
  own default. (#362)

- **AI analysis with OpenAI no longer fails with "messages must contain the word
  'json'".** DockSec used an OpenAI mode that rejects a prompt without that word,
  so the analysis only ran if the scanned file or its results contained it. It now
  sends the answer format with the request instead. (#362)

- **The AI analysis is no longer told that a skipped or failed scan found nothing.**
  Without an image, the prompt said "No package vulnerabilities were found", so
  the model could describe unchecked packages as clean. It now says that no image
  was scanned, and it lists any scan that failed. (#413)

- **A Compose file with a top-level `include:` is no longer reported as a complete
  scan.** Included files are not scanned, and the scan now records a detection gap
  that names them. `--incomplete-policy fail` exits 3; the default policy still
  only warns. (#355)

- **`--fix` no longer adds a `RUN` line to images without a shell.** It creates the
  new user with `RUN useradd`, which cannot work in a last stage built on `scratch`
  or a distroless image. The Dockerfile now stays as it is, and the finding is
  listed under **Needs review** with a numeric `USER` as a suggestion. (#419)
- **`--fix` no longer edits the wrong line.** It looked at single lines, so it
  could insert the new user in the middle of a multi-line `HEALTHCHECK`, add it to
  an earlier build stage while the final image still ran as root, or turn an `ADD`
  that downloads a file into a `COPY` when an option came before the URL. It now
  works on whole instructions and on the last stage. A Dockerfile with a heredoc
  that is never closed is listed under **Needs review**. (#406)

- **The AI analysis now sees package vulnerabilities that have no CVE.** Trivy
  reports these with a `GHSA-` or `GMS-` ID. The prompt only listed `CVE-` IDs,
  so an image with just a critical `GHSA-` finding was described to the model as
  having no package vulnerabilities. The note about findings without a fixed
  version now counts them too. (#408)

- **Fix commands use the package manager of the detected OS.** It was guessed
  from the whole target, so an Alpine image called `payment-adapter` got
  `apt-get` commands, because "adapter" contains "apt". The OS family Trivy
  detected now decides, and the file name does for language packages. (#411)

- **`--fix` no longer changes an explicit `USER root` or `USER 0`.** It used to
  switch the line to `appuser` without creating that user, so the image still
  built but the container could not start. The line now stays as it is, the
  finding is listed under **Needs review**, and the re-scan still counts it. A
  Dockerfile without a `USER` line still gets a new user and a `USER` line. (#356)
- **Compose checks read every spelling of capabilities and security options.**
  `CAP_SYS_ADMIN` and `seccomp=unconfined` gave no finding, although Docker
  treats them like `SYS_ADMIN` and `seccomp:unconfined`, and
  `no-new-privileges=true` was reported as missing. (#403)
- **`--fix` no longer adds a placeholder `HEALTHCHECK`.** The inserted
  `CMD [ -d /proc/1 ] || exit 1` only checked that PID 1 exists, yet the re-scan
  counted DS026 as resolved. DS026 is now listed under **Needs review** in
  `--fix` and `--fix --dry-run`, with a reminder to add a check of the
  application's readiness, and the Dockerfile is left unchanged. (#360)

- **A Compose scan gives each image its own package fix command.** When two
  images carried the same package on different releases, the fix plan printed
  one command with the fixed version from only one of them, which could be a
  version the other image's release does not have. Upgrades are now grouped by
  package and image, and each command in a Compose run names its image. A
  single-image scan prints the same commands as before. (#388)

- **A Compose scan finds sensitive host mounts in every spelling.** `/`, `/etc`
  and the other sensitive directories were only recognised in the short volume
  syntax, so the same mount written with `type: bind` and `source:`, or with a
  trailing slash, gave no finding. Both syntaxes are now read, and
  `/run/docker.sock` counts as the Docker socket like `/var/run/docker.sock`.
  (#402)

- **The fix plan names every service and line a change is for.** When a rule
  fired on several Compose services or Dockerfile lines, its one line in the
  plan named only the first, and the total below counted one finding. A reader
  could fix one service and be told that everything was resolved. The line now
  lists them all, and the total counts every finding. (#391)

- **`--export-vex` no longer writes an empty OpenVEX document.** When no waiver
  qualified, it wrote a file with no statements, which the OpenVEX schema
  rejects, and exited 0. It now prints a message, leaves any existing file alone
  and exits 2. (#361)

- **Findings without a severity rating are no longer dropped without a word.**
  DockSec now always asks Trivy for `UNKNOWN` findings. Those with a high EPSS
  score are listed in the priority tiers, and the completeness notes count all
  of them, also in the HTML, PDF, JSON and Markdown reports. Add `UNKNOWN` to
  `--severity` to list every one. The score and `--fail-on` are unchanged, and
  `--update-baseline` leaves unrated findings out. (#274)

- **A Compose service whose Dockerfile cannot be found is no longer skipped without
  a word.** The scan now records a detection gap that names the service and the
  path, also when the service has an `image:`. `--incomplete-policy fail` exits 3;
  the default policy still only warns. (#357)

- **`--baseline` no longer reports old findings as new when only the image tag or
  a compose line number changed.** The image name, the OS version and the service
  still count, so a finding in another image, OS release or service stays new.
  **This accepts more than before:** a finding saved for one tag is now accepted
  for every tag of that image on the same OS version, and a compose finding on
  any line of its service. This also applies to files saved by older versions,
  and DockSec prints a line when it reads one. New files have a `version` key. (#340)

- **A committed `--baseline` file now works for Dockerfile findings on other
  machines and in CI.** The file held the absolute path of the Dockerfile, so in
  any other folder every old finding counted as new. The path is now stored
  relative to the baseline file. Existing files keep working in the folder where
  they were saved. Save them again with `--update-baseline` to use them elsewhere.
  (#415)

- **A Compose scan reports a mount of `/run`, not only of `/var/run`.** On
  current Linux distributions both are the same directory, and it holds the
  Docker socket. `compose-sensitive-host-mount` and `chain-exposed-host-mount`
  now cover both. (#423)

- **An invalid baseline file now exits 2 before the scan, with a message that
  names the file.** It used to fail after the scan with an internal error and
  exit 3. (#340)

- **`docksec --compose` now honours `--offline` for every service.** Per-service
  scans ignored `--offline`, so Trivy updated its database and images missing
  locally were pulled. Services whose image is not available locally are now
  recorded as failed instead of being pulled. (#263)

- **The default Google Gemini model is now `gemini-3.8-flash`, replacing the
  retired `gemini-1.5-pro`.** Scans with `--provider google` and no `--model`
  used a model Google no longer serves. DockSec also stops sending `temperature`
  to Gemini 3 and later models, where it is deprecated, and still sends it to
  `gemini-1.5`, `gemini-2.0` and `gemini-2.5` models. (#269)

- **Compose findings now link to their rule documentation pages.** Each Compose
  finding carries a `PrimaryURL` pointing to its page under `docs/rules/`, SARIF
  output reports that page as the rule's `helpUri`, and the HTML report links
  each vulnerability ID to it. Previously Compose findings had no link to an
  explanation of the rule. (#302)

- **The documentation site was unreachable and is now served at
  `https://owasp.github.io/DockSec/`.** The site redirected to
  `docksec.owasp.org`, which has no DNS record. Update any bookmarks or links
  that point to `docksec.owasp.org`. (#308)

- **The compose coverage note no longer claims cross-service exposure is
  unmodeled.** The note said "Cross-service exposure is not yet modeled",
  contradicting the cross-service exploit chains the same scan can report. It
  now describes the actual limits: chains are rule-based and cover compose
  topology only, do not span a Dockerfile and a compose file, and do not account
  for firewalls or service-mesh policy. (#298)

- **DockSec pointed at a dead project URL, `https://owasp.org/DockSec/`, which
  returns 404.** The config schema URL (`--print-config-schema`, the schema
  `$id` and `examples/.docksec.yml`) now points at its raw GitHub URL, so editor
  autocomplete for `.docksec.yml` loads. The SARIF `informationUri`, the HTML
  report footer, the `install-skill` output and the EPSS User-Agent now use
  `https://owasp.github.io/DockSec/`. The README is shorter; its detailed
  sections moved to new *Configuration and waivers* and *Data flow and privacy*
  pages on the documentation site. The privacy text now says that the AI pass
  receives the scanner findings and that EPSS lookups send CVE IDs. (#315)

- **The CI guides and website examples now pin DockSec `2026.12.25`.** The
  GitLab, Azure Pipelines, Jenkins and pre-commit guides, the getting-started
  page and the website integration snippets pinned older releases, so copying
  them installed an outdated version. Case-study snapshots deliberately stay at
  the release they were written against. (#299)

- **The secure compose example reported a finding despite being documented as
  clean.** `examples/compose/docker-compose-secure.yml` did not set
  `no-new-privileges` on the `db` service, so DockSec flagged
  `compose-no-new-privileges` (LOW). The `db` service now sets `security_opt:
  [no-new-privileges:true]`, and the example reports 0 config findings. (#317)

- **Links and the demo GIF in the README were broken on the PyPI project page.**
  Relative links resolved against pypi.org, so all 9 now point at GitHub. The
  PyPI page shows the fix starting with the next release. (#326)

- **Fix commands use the highest fixed version for Debian and Alpine packages.**
  Versions such as `deb12u4` and `deb12u15`, or `r9` and `r10`, were compared as
  text, so the command could name the older one and leave some of the findings it
  listed unfixed. The numbers in them are now compared as numbers. (#410)

## 2026.12.26

### Changed

- **DockSec `2026.12.26` is released, and `pyproject.toml`, the examples and
  the website pin it.** The per-pull-request list for this release is in the
  [v2026.12.26 release notes](https://github.com/OWASP/DockSec/releases/tag/v2026.12.26).
  (#328, #368)

## 2026.12.25

### Added

- **DockSec has a documentation site, configured for
  https://docksec.owasp.org.** It covers getting started, CI setup, the CLI
  reference, reading output, exploit chains, `--fix` mode, limitations and case
  studies, plus comparisons with Trivy, Snyk, Docker Scout, Grype, Dependabot
  and Hadolint. It also lists press coverage, conference talks and podcasts, and
  has an About page on how the project is run. The site loads no analytics.
  (#190)

- **The container image is also published to Docker Hub as `owasp/docksec`.** It
  is the same multi-arch build with the same tags as `ghcr.io/owasp/docksec`, so
  you can pull from either registry. (#193)

### Changed

- **The README now describes all data DockSec sends outside the machine.** It
  previously implied only file content for AI analysis could leave the machine;
  it now also covers EPSS lookups and explains what local, scan-only and offline
  modes send. (#186)

### Fixed

- **The README's SARIF upload example pointed at the wrong path.** It passed
  `~/.docksec/results`, a path inside the Action container rather than on the
  runner, so `upload-sarif` found no file and no findings reached the Security
  tab. If you copied that example, update the path from the corrected README.
  (#194)

### Security

- **Secret redaction no longer skips values that only start with a `${VAR}`
  reference.** Values such as `${PW:-hunter2}` or `${USER}:hunter2` were treated
  as placeholders and passed through unredacted, exposing the literal secret.
  Only a value that is exactly a single `${NAME}` reference is now exempt from
  redaction. (#215)

## 2026.9.21

### Added (adoption)

- **Golden-file tests for the three output surfaces.** The terminal summary,
  the `--json` payload and the SARIF report are now compared against stored
  files, so an unintended change to any of them fails CI rather than reaching
  a user. Re-record deliberately with `DOCKSEC_UPDATE_GOLDEN=1 pytest
  tests/test_golden_output.py` and review the diff. This closes the gap that
  let the fix-command ordering and the SARIF severity fallback change without
  a test noticing.

- **Ten examples with documented expected findings**
  (`examples/README.md`). Eight Dockerfiles across Node, Python, Java, Go and
  BuildKit secret mounts, plus the two compose stacks, each insecure file
  paired with a hardened counterpart so the delta is the lesson. Two are
  deliberately instructive: the distroless Go image reports a HEALTHCHECK
  finding that is correct to keep, and the BuildKit example passes a secret to
  a build without tripping the secret rule.

- **Three case studies against official images** (`docs/case-studies/`):
  `node:18` (2,200 findings, 9 worth acting on today), `python:3.12-slim`
  (44 findings, none with an available fix), and `nginx:1.31.6-alpine`
  (clean, and what that does not prove). Official images were chosen so the
  numbers are reproducible and no third party is named unfavourably.

- **Pull-request comment mode**, as a two-stage workflow. `pr-scan.yml` runs
  in the untrusted pull-request context with `contents: read` and no secrets,
  and emits data only; `pr-comment.yml` runs on `workflow_run` in the base
  repository, reads just that artifact, and renders the comment. The renderer
  escapes every value it prints, because a fork controls the text of its own
  findings; the PR number is validated as an integer before use. The comment
  is updated in place rather than reposted, and rows lead with `Fix Now`.


- **`docksec --fix`** applies the mechanical subset of the suggested Dockerfile
  changes, re-scans, and reports the before/after finding counts. It adds a
  non-root `USER` before `CMD`, inserts a placeholder `HEALTHCHECK`, adds
  `--no-install-recommends` to `apt-get install`, and converts `ADD` to `COPY`
  for local paths.

  It is conservative by design. It will not choose a base image version, move a
  secret, convert an `ADD` that fetches a URL or unpacks an archive, or edit a
  compose file - each needs a judgement call, and an auto-fix that breaks a
  build gets switched off. Those are listed under "Needs review" instead.

  Safety: the original is kept as `.bak`, `--dry-run` prints a unified diff
  without writing, and a file with uncommitted changes is refused unless
  `--force` is given, so git is always able to undo the change.

- **Self-scan in CI.** DockSec now scans its own Dockerfile on every push and
  pull request, gated at `--fail-on high`, and asserts the bundled examples
  still behave: the hardened one must produce no CRITICAL/HIGH findings and
  score above 70, the insecure one must produce CRITICAL findings, exploit
  chains, and score below 25. A rule that starts misfiring shows up against a
  real file before a user reports it.

- **Build provenance on PyPI releases.** Wheels and sdists now carry a Sigstore
  attestation, so a consumer can verify the artifact was built by this workflow
  from this repository rather than uploaded by hand:
  `gh attestation verify docksec-X.Y.Z-py3-none-any.whl --repo OWASP/DockSec`.

- **A pre-commit hook** (`.pre-commit-hooks.yaml`), with `docksec` gating on
  CRITICAL and `docksec-strict` on HIGH. No compose hook ships: a compose scan
  needs the service images present, which on a developer machine they usually
  are not, so the hook would fail on clean input and get bypassed.

- **CI integration guides** for [Jenkins](docs/ci/jenkins.md),
  [GitLab](docs/ci/gitlab.md), [Azure Pipelines](docs/ci/azure-pipelines.md),
  and [pre-commit](docs/ci/pre-commit.md), including the mistake common to all
  of them: the step that publishes the report is skipped exactly when the gate
  fires, unless it is marked to always run.

- **An [evaluation guide](docs/evaluation-guide.md)**: a 15-minute assessment
  that starts by running `trivy config` so a reviewer can see what DockSec adds
  over the tool it wraps, and ends with a list of what DockSec does not do.

### Fixed

- Refreshed the hardened compose example's base images (`nginx:1.25.3-alpine` ->
  `1.31.6-alpine`, `postgres:15.5-alpine` -> `15.19-alpine`). The old pins dated
  from June and carried 35 CRITICAL/HIGH CVEs, which nothing surfaced while the
  example's images were silently failing to scan. nginx is now clean; the
  remaining 22 findings are all in the Go `stdlib` compiled into the official
  postgres image, which has no fix available upstream at any tag - `18.6-alpine`
  reports exactly the same 22, so staying on the 15 line costs nothing and keeps
  the example about configuration rather than a major version upgrade.

- CodeQL now scans the workflow files themselves (`language: actions`). It was
  already expecting that configuration and warned on every pull request that it
  could not find one, so workflow changes were going unanalyzed.

- **The container image ignored every command-line argument.** `entrypoint.sh`
  built its argument list only from the Action's `INPUT_*` variables and never
  forwarded `"$@"`, so `docker run ghcr.io/owasp/docksec:latest --version` and
  `--help` - the first two commands anyone runs against an unfamiliar image -
  both failed with "Dockerfile path is required". The Action path was
  unaffected. Command-line arguments are now appended after the `INPUT_*`
  handling, so both forms work and can be combined.

- **Fix commands ignored the EPSS priority DockSec had just computed.** The
  output printed a `Fix Now` / `Fix Soon` breakdown and then ordered the
  commands by severity and package name, so on a Postgres image the three
  genuinely-exploited OpenSSL CVEs sat alphabetically among 160+ lower-priority
  entries with nothing marking them. Commands are now ordered by priority tier
  first, each row is labelled with its tier, and where several CVEs share a
  package the one driving the tier is kept in the displayed IDs.

- **SARIF reported no severity for findings without a CVSS score.** The
  `security-severity` property was set to `str(CVSS or "")`, which is an empty
  string for every Hadolint and `trivy config` rule and for many CVEs - 14 of 25
  rules on an nginx scan. GitHub Code Scanning ranks by that property, so those
  findings did not surface at the severity DockSec assigned. It now falls back
  to the severity band when no CVSS score is available.

- **SARIF carried no EPSS data.** Code Scanning users, the largest integration
  surface, saw none of the exploitation signal driving DockSec's own ordering.
  Results now carry `epss`, `epssPercentile` and `priority` properties.

- **Compose scans never pulled images.** A service whose image was not already
  local failed with "not found locally", so on a clean machine or a fresh CI
  runner the insecure compose example reported both services unscanned and
  scored from static rules alone. Missing images are now pulled on demand. This
  never happens under `--offline`, and can be disabled with
  `DOCKSEC_PULL_MISSING_IMAGES=false`.

- Coverage notes now state the Trivy and Hadolint versions used. The published
  image pins versions a local install does not, so the same Dockerfile could
  yield 9 findings locally and 11 in CI with nothing explaining the difference.

- DockSec's own Dockerfile was missing `--no-install-recommends`, which the new
  self-scan caught. The root-user finding is waived in a committed
  `.docksec-ignore.yml` with the reason recorded: the image backs the GitHub
  Action and must write into a workspace mount whose ownership it cannot
  predict.
- `autofix.rescan` returned `0` rather than `None` when the re-scan could not
  run, which would have rendered as "7 -> 0 (7 resolved)" and claimed a success
  that did not happen. Found by a test written for it.

### Added (correlation and triage)

- **The AI pass now analyses the scan, not just the file.** It previously
  received the Dockerfile text and nothing else - no CVEs, no lint findings, no
  topology - so it could not do the one thing the README claimed. The prompt was
  ten lines and returned five lists of free-text strings.

  The correlation pass now runs after the scan and receives the CVE list with
  fixed versions and EPSS tiers, the Dockerfile misconfigurations with line
  numbers, and the compose service topology. It returns typed findings
  (`finding_id`, `line`, `severity`, `why_it_matters`, `fix`, `confidence`) and
  exploit chains, so AI output can be sorted, anchored to a line, and rendered
  alongside scanner findings rather than as a wall of prose.

- **Cross-service exploit chains.** A credentialed database is one finding; a
  database that also publishes a port, or that an internet-facing service can
  reach over a shared network, is a single exploitable path. DockSec now reports
  those paths: the services involved, the findings that combine, the attack path
  in order, and the one change that breaks it.

  Detection is rule-based - a graph query over the compose topology - so it
  works with `--scan-only`, offline, and with no API key, and returns the same
  answer every run. The AI pass ranks and extends chains; it is not required to
  find them. Three chain types ship: exposed credentialed datastore, exposed
  escape path, and lateral movement to a datastore. Exposed in `--json` under
  `exploit_chains`. See `docs/exploit-chains.md`.

- **Prompt versioning and injection hardening.** The prompt carries a version
  that is recorded on the analysis, so a change in output can be attributed to a
  prompt revision rather than mistaken for model drift. File content is fenced,
  labelled as untrusted data, and kept in a separate message role from the
  instructions, and the system prompt tells the model never to follow
  instructions found inside it - a Dockerfile is attacker-controlled input when
  scanning an untrusted repository.

- **A documentation page for every compose rule** (`docs/rules/`), each with
  what it catches, an example, why it matters, how to fix it, and when keeping
  the pattern is legitimate. Previously the 17 rules existed only as strings in
  a Python file, which gave a reviewer no way to judge whether a finding was
  real. A test asserts no rule lacks a page and no page outlives its rule.

### Changed

- **Scoring is deterministic and no longer calls a model.** It previously asked
  an LLM to "Score Docker security 1-100" from a count summary, so two runs over
  identical inputs could disagree - indefensible for a number a CI gate and a
  compliance report both depend on. The model's budget is spent on correlation
  instead, where non-determinism is acceptable and the output is something rules
  cannot produce.
- `--skip-ai-scoring` is deprecated. It now warns and does nothing, and will be
  removed in a future release. Silently ignoring a flag someone has in a CI
  config is worse than either honouring it or erroring.
- **`--ai-only` now runs the local Dockerfile scan.** Correlation needs
  something to correlate, and the Dockerfile scan is local and fast. The flag
  now means "do not scan an image": no registry pull, no Trivy image scan, no
  Docker Scout.

### Fixed

- A Dockerfile-only run (`docksec Dockerfile`, no `-i`) performed no scan at
  all, because the scan pass required an image. Dockerfile findings have been
  structured since the previous release, so there is now something to scan.
- Removed the separate AI-only report path. It existed because the AI pass ran
  without a scan and so produced no report; the correlation pass now runs inside
  the scan block, which already writes reports containing the AI findings.

### Added (findings, priority, and fixes)

- **Dockerfile findings are now first-class.** Hadolint output was a text blob:
  absent from `json_data`, from `--json`, from SARIF, and from the `--fail-on`
  gate, so CI could pass on a root-user Dockerfile that shipped a plaintext
  credential. Hadolint now emits structured findings, and Trivy's `config`
  scanner - which detects the same class of issue with stable AVD IDs, real
  severities, and remediation text - runs alongside it. Both flow through
  scoring, reports, waivers, `--json`, SARIF, and the gate exactly as image
  vulnerabilities do.

  Both scanners run because neither is a superset: Hadolint alone catches
  unpinned apt versions and uncleaned apt lists, while Trivy alone catches a
  bare `apt-get update`, a missing HEALTHCHECK, and secrets in `ENV` (at
  CRITICAL). Where the two overlap, the Trivy finding is kept - its IDs are
  stable and externally documented, and its severities are real rather than
  lint levels - and the Hadolint line number is carried across if Trivy did not
  supply one.

- **EPSS priority tiers.** Every CVE finding is scored against the FIRST
  Exploit Prediction Scoring System and placed in one of four tiers: `Fix Now`,
  `Fix Soon`, `Monitor`, `Low Priority`. Severity says how bad a finding would
  be; this says whether anyone is actually exploiting it.

  Only CVE IDs are transmitted - no image names, no file contents, no paths.
  Scores are cached for 24 hours, `--offline` and the new `--no-epss` disable
  the lookup, and any failure falls back to severity-only ranking rather than
  failing the scan.

- **Copy-and-run fix commands.** Scans end with commands that can be pasted
  (`apt-get install --only-upgrade -y libgnutls30=3.7.9-2+deb12u7`,
  `npm install tar@7.5.21`) plus concrete Dockerfile and compose changes, and a
  statement of how many findings applying them resolves - including how many
  have no mechanical fix. Commands are grouped per package at the highest
  version any finding requires, so one upgrade covers every CVE against it.

- **Scan completeness reporting.** A `Coverage` block reports what the scan
  could not determine, split into detection gaps (a scanner failed, so findings
  may be missing) and remediation gaps (findings are known but fix data is
  not), alongside standing notes about what DockSec does not examine at all.
  Exposed in `--json` under `scan_info.completeness`. The new
  `--incomplete-policy fail` exits `3` on a detection gap so CI cannot pass on a
  scan that did not finish.

- `--no-epss` and `--incomplete-policy {warn,fail}` flags.

### Fixed

- **Image findings overwrote Dockerfile findings.** `run_full_scan` assigned
  `results['json_data'] = json_data` after the Dockerfile pass had already
  populated it, so on a combined Dockerfile + image scan every Dockerfile
  finding was silently discarded before scoring, reporting, and gating. Found by
  a test written for the new pipeline.
- **SARIF results had no line regions.** Region extraction only parsed a line
  number out of a compose `Target` string, so Dockerfile findings landed on the
  file with no position and GitHub could not annotate the pull request line that
  caused them. Dockerfile findings now carry their line into SARIF; 9 of 10
  findings on the bundled example are anchored (the tenth is a whole-file rule).
- Fix commands built from Trivy's `FixedVersion` could be unrunnable. Trivy
  reports every fixed version across an advisory's affected ranges, so npm
  findings arrive as `"10.2.1, 9.0.6, 8.0.5, ..."` - the whole list was being
  pasted into the command. The highest version is now selected, compared
  numerically so `10.2.1` outranks `9.0.6`.

### Changed

- The README's pipeline description no longer claims the AI pass "correlates
  findings across all scanners". It did not: the AI pass receives only the file
  content. The description now states what the pipeline actually does.

### Changed (breaking: security score)

- **The security score now weights severity over volume, so most scores will
  move - usually downward.** The bundled insecure compose example scored
  `60.5/100 "FAIR"` while mounting the Docker socket, running `privileged: true`
  and host networking, and carrying two plaintext passwords. It now scores
  `0.8/100`. The hardened example scores `89.3`. Four defects caused the old
  number:
  - Findings were deducted additively, so fifty LOW findings outweighed three
    CRITICALs. Deductions are now damped by count and each severity imposes a
    ceiling, so a single CRITICAL always outranks any number of LOW findings.
  - The Dockerfile axis scored 95/100 when there was no Dockerfile at all. Axes
    that were not measured are now excluded from the average rather than
    contributing a near-perfect score.
  - Compose misconfigurations never reached the configuration axis, so a stack
    mounting the Docker socket scored a clean 100 there.
  - The credential cap inspected Dockerfile `ENV` only, so a compose file with a
    plaintext password was never capped.

  Findings that represent an unambiguous compromise - a mounted Docker socket, a
  privileged container, host networking or namespaces, dangerous capabilities, a
  plaintext credential - now cap the overall score directly.

  `score_version` is included in `--json` output and the JSON report (currently
  `2`) so automation can distinguish a scoring-model change from a real change
  in posture. **Baselines and waivers are unaffected**: they match on finding
  fingerprints, not scores, so nothing needs to be re-baselined.

### Fixed

- **A compose scan whose services could not be scanned now exits `3` instead of
  `0`.** Scanning a compose file whose images are not available locally printed
  a full severity table and a security score, then exited successfully - so a CI
  job passed on a scan that never inspected a single image. The failure is now
  reported as an error and the run exits `3` (tool/runtime error), with the
  summary stating that results cover the compose file's static rules only.
- **`formats: [markdown]` in `.docksec.yml` no longer aborts the scan.** The
  CLI accepted `--format markdown`, and the README, the annotated example
  config, and the setting's own description all documented it as valid, but the
  config validator's allow-list omitted it - so a documented value exited `2`. A
  test now asserts the CLI and config-file format lists stay in step.
- **Relative paths that traverse upward are accepted again.** Path validation
  rejected any path containing `..`, which blocked
  `docksec ../service/Dockerfile` - the standard invocation in a monorepo where
  each service has its own directory. The check protected nothing: the path
  comes from the user's own command line and is read with their own
  permissions. Paths are now resolved, and a directory is rejected with a
  message pointing at the Dockerfile instead of failing later inside a scanner.
- Compose environment variables ending in `_FILE`, `_PATH`, or `_FILEPATH` are
  no longer reported as plaintext secrets. `POSTGRES_PASSWORD_FILE=/run/secrets/
  db_password` is the Docker secrets pattern and holds a path, not a credential;
  flagging it penalized the recommended practice. The bundled hardened example
  was itself being flagged for this.

- **The container image and GitHub Action now work.** The image installed Trivy
  from `raw.githubusercontent.com/aquasec/trivy/...`; the organization is
  `aquasecurity`, so the URL returned 404. Because `curl -sfL ... | sh` exits 0
  when the download fails, the build succeeded and produced an image with no
  Trivy in it, and every Action run failed with "Missing required tools: trivy".
  Trivy and Hadolint are now installed from version-pinned release artifacts
  with `curl -f`, and the build asserts both binaries run before the image is
  published. The Hadolint step had the same latent flaw (`curl -sL` without
  `-f`, which would have written an HTTP error page to the binary path).
- The Action failed with a `ValueError` traceback on any run that did not set
  `llm_provider`, including `--scan-only` runs that need no provider at all.
  `entrypoint.sh` exported every LLM variable unconditionally, and an empty
  `LLM_PROVIDER` fails configuration validation. Only variables with a value
  are exported now.
- The image installed DockSec into `/github/workspace`, the directory the
  Action mounts the repository into. This shipped DockSec's own source tree to
  every user and left files that the bind mount then hid. The build now installs
  from `/src` and leaves the workspace empty.

### Added

- A `.dockerignore`, so local-only files are no longer copied into the published
  image, and the build context stays small.
- A container image smoke test workflow: it builds the image, asserts the
  bundled tools run, asserts the workspace mount point is empty, runs a real
  scan through the Action entrypoint, and checks that `--fail-on` still gates
  the build. A build that succeeds while producing a non-functional image now
  fails CI.
- Markdown report format (`--format markdown`): a lightweight `.md` report with
  severity counts and a vulnerability table (including fixed versions) that
  renders natively in pull request comments and CI/CD job summaries. Opt-in, so
  the default report output is unchanged.

### Added (container image)

- **The container image is now published to GitHub Container Registry**, so a
  scan needs nothing installed but Docker:

  ```bash
  docker run --rm -v "$PWD:/github/workspace" \
    -e INPUT_DOCKERFILE=Dockerfile -e INPUT_SCAN_ONLY=true \
    ghcr.io/owasp/docksec:latest
  ```

  Published multi-arch (amd64 and arm64) on every release tag, with pinned Trivy
  and Hadolint baked in. Tags follow the release: `:2026.9.20`, `:2026.9`, and
  `:latest`. The publish workflow builds amd64 first, runs a real scan against
  it, and only pushes if that scan produces a report - an image that builds but
  cannot scan is never published. Each image carries a build provenance
  attestation verifiable with `gh attestation verify`.
- The Hadolint install in the image is now architecture-aware. It previously
  hardcoded the `x86_64` binary, which would have produced an arm64 image
  containing an unrunnable Hadolint rather than failing the build.

### Changed (packaging)

- **`setup.py` is gone; `pyproject.toml` is the single source of packaging
  metadata**, including the version. The two files coexisted with the version
  defined only in `setup.py`, while `CITATION.cff` and the README's Action pins
  were updated by hand at release time - the drift this invites had already
  happened. The release workflow now rewrites the version in both
  `pyproject.toml` and `CITATION.cff`, and verifies each edit landed: a `sed`
  that matches nothing exits 0, so an unverified substitution would publish the
  previous version under a new tag.
- `get_version()`'s source-checkout fallback reads `pyproject.toml` instead of
  `setup.py`.
- The generated wheel is unchanged by this move: same 23 files, same metadata,
  same `docksec` entry point, verified by diffing builds from before and after.

### Repository housekeeping

- `SECURITY.md` moved from `docs/` to the repository root, where GitHub picks it
  up for the Security tab and OpenSSF Scorecard can find it.
- The two changelogs are now one. `docs/CHANGELOG.md` and `CHANGELOG.md` had
  diverged and each held releases the other was missing; the full history lives
  in `CHANGELOG.md` at the root.
- Removed the duplicate CodeQL workflow. `codeql.yml` was the unmodified GitHub
  template running alongside the project's own `codeql-analysis.yml`, so every
  push triggered two near-identical analyses.
- Removed a duplicated "Report formats" section from the README and documented
  the `markdown` format in the table that remains.

### Changed

- The container image now installs the `[ai]` extra. The Action exposes AI
  analysis inputs, but the image installed the scan-only core, so those inputs
  could never work.
- Trivy is pinned to 0.74.0 and Hadolint to 2.15.1 in the image, so scan results
  no longer change because of an upstream release.

## 2026.8.19

Adds a committed configuration file so a team's scan policy lives in the repository
instead of in per-developer flags and environment variables.

### Added

- Repo-level configuration file (`.docksec.yml`): commit scan policy - severity,
  `fail_on`, report formats, output directory, provider/model, waiver and baseline
  paths, and disabled rules - to the repository instead of passing per-developer
  flags. Discovery starts in the working directory and walks up to the repository
  root, so a monorepo subdirectory inherits the policy committed at the top level.
- Precedence is CLI flag > environment variable > `.docksec.yml` > built-in default,
  so committed policy never overrides an explicit flag or an exported variable.
- `--config FILE` to use a specific config file, and `--no-config` to ignore config
  discovery entirely for reproducible CI runs.
- `rules.disabled` in the config file switches individual rules off before scoring,
  reports, `--json`, and the `--fail-on` gate. The waiver file remains the right tool
  for individual findings, since its entries carry a reason and an expiry date.
- `--print-config-schema` emits the JSON Schema for the config file. The schema is
  committed at `docs/docksec-config-schema.json`, and the `# yaml-language-server:`
  comment in the example config enables editor autocomplete and inline validation.
- An annotated example config at `examples/.docksec.yml`.

A config file that exists but is invalid (unknown key, bad severity value) exits `2`
with the offending key named, rather than warning and continuing - a broken policy
file must not silently scan under rules the team did not commit.

### Changed

- `--offline`, `--no-cache`, `--no-redact`, and `--skip-ai-scoring` now default to
  `None` rather than `False` internally, so an absent flag is distinguishable from an
  explicit `false` and no longer overrides a config file value. Behavior is unchanged
  when no config file is present.

### Fixed

- Lint rules are now pinned in `pyproject.toml` (`[tool.ruff.lint] select`) instead of
  inheriting ruff's defaults. Ruff 0.16 enabled several new rule groups by default,
  which failed CI on every pull request without any code change.

## 2026.7.5

### Fixed

- Anthropic models newer than the Claude 4 generation (e.g. claude-sonnet-5)
  failed with a 400 error because the deprecated `temperature` parameter was
  still sent; temperature is now only passed to the old Claude 2/3 generations
  that support it.

## 2026.7.4

Industry-readiness release: privacy hardening, cache correctness, waivers, and a
slimmer install.

### Added

- Secret redaction before AI analysis: secret-looking values (passwords, tokens,
  API keys, private key blocks) in Dockerfiles and compose files are masked before
  any content is sent to the configured LLM provider. Key names remain visible so
  exposed credentials are still flagged. Opt out with `--no-redact`.
- Ignore file support (`--ignore-file`, or an auto-detected `.docksec-ignore.yml`):
  suppress individual triaged findings by vulnerability or rule ID, with a required
  reason and optional expiry date per entry. Suppressions apply to scoring, reports,
  `--json` output, and the `--fail-on` gate.
- `--no-cache` flag to bypass the scan results cache for a run.
- Cache TTL: cached scan results now expire (default 24 hours; configurable with
  `DOCKSEC_CACHE_TTL_HOURS`).
- "Data flow and privacy" documentation describing exactly what leaves the machine.
- Optional dependency extra: `pip install "docksec[ai]"` installs AI analysis
  support; the base `pip install docksec` is now a slim, scan-only core with no
  LLM dependencies.

- HTML report improvements: a rating badge (Excellent/Good/Fair/Poor) next to the
  security score matching the terminal bands, a "Fixed In" column in the
  vulnerability table, a "fix available" summary line, and a note showing how many
  findings were waived via the ignore file. Waiver information also appears in the
  terminal Quick take and in `--json` output (`scan_info.suppressed_count`,
  `scan_info.ignore_file`).

### Changed

- AI analysis input limits raised from 50 lines / 2,000 characters to 400 lines /
  16,000 characters for Dockerfiles (600 lines / 24,000 characters for compose
  files), and a warning is now printed whenever input is truncated.
- Scan cache is keyed by the image content digest instead of the tag, so a rebuilt
  tag (for example a reused `:latest`) never serves stale results. Full-scan cache
  entries also include the Dockerfile content hash, so results are never reused
  across different Dockerfiles that share an image.
- Compose rule severities tuned to reduce noise: `compose-no-non-root-user` is now
  MEDIUM (was HIGH); `compose-no-resource-limits` and `compose-writable-root-fs`
  are now LOW (was MEDIUM).
- `compose-port-bound-all-interfaces` now flags only sensitive ports (remote admin,
  databases, caches, brokers, Docker API) instead of every published port, and now
  correctly flags bare container-port entries (for example `"6379"`), which bind
  0.0.0.0.
- GitHub Action usage examples now reference the pinned release tag instead of
  `@main`.
- Dependency pins relaxed from exact (`==`) to compatible ranges, and unused
  dependencies (pandas, tqdm, tenacity) removed.

### Fixed

- The Quick take in `--image-only` runs suggested removing `--scan-only` (the wrong
  flag for that mode); it now suggests adding a Dockerfile scan.
- The Trivy progress spinner no longer prints a half-drawn progress bar into
  non-terminal output such as CI logs.
- The Dockerfile scan block in the HTML report used a hardcoded light background
  that was unreadable in dark mode; it now follows the report theme.

- A narrower cached scan could previously be reused in situations where the image
  had been rebuilt under the same tag; digest keying fixes this class of stale
  results.

## [2026.7.3] - 2026-07-02

### Fixed

- **AI analysis without an image wrote no report, but claimed it did**: running an AI analysis with a Dockerfile but no image (e.g. `docksec Dockerfile --provider anthropic`, or `--ai-only`) set the tool into a mode where the AI pass ran but the scan pass — the only place reports were generated — did not. No report file was written, yet the tool still printed "For detailed AI analysis, check the generated reports at: ...", pointing at a directory that contained only stale files from previous runs. Since the on-screen findings are truncated to the top few per section, the full AI findings were effectively unreachable. AI-only runs now write the complete findings to a report (JSON/CSV/PDF/HTML, plus SARIF with `--sarif`), honoring `--format` and `--output-dir`, and the "reports written" message is only shown when a report was actually generated.

## [2026.7.2] - 2026-07-02

### Fixed

- **Scan cache ignored `--severity`**: `ScanResultsCache` keyed cached results by image name only, so scanning an image at a narrow severity (e.g. `CRITICAL`) and then re-scanning the same image at a wider severity (e.g. `CRITICAL,HIGH,MEDIUM`) silently served the stale, narrower cached result instead of re-scanning, dropping HIGH/MEDIUM findings from the report. The cache key now includes the normalized severity list.
- **AI analysis failures exited 0**: an exception during the AI analysis pass (bad provider/API key, model error) printed `error AI analysis failed: ...` but still exited `0`, contradicting the documented exit-code contract. AI failures now exit `3` (tool/runtime error), matching scan failures.
- **HTML report crashed on a null vulnerability title**: Trivy can return `"Title": null` for some findings; the HTML report writer called `len()` on that field unconditionally and crashed generation for the whole report, silently dropping HTML off the report list whenever a scan hit one of these findings. Vulnerability ID, package name, installed version, and title are now null-safe in the HTML report.
- **`--compose --scan-only` printed an unrelated Dockerfile message**: "No image provided for scan-only mode. Running Dockerfile analysis only." fired for any `--scan-only` run without `--image`, including pure `--compose` runs where no Dockerfile is involved. Now scoped to non-compose runs.
- **Compose vulnerability findings could be invisible to the security score**: when every per-service image scan in a compose file failed (e.g. images not pulled locally), the score calculator treated the vulnerabilities axis as unmeasured and excluded it from the weighted average, even though compose static-misconfiguration findings (privileged mode, host network, etc.) were present. A compose file with multiple CRITICAL findings could score "GOOD". The vulnerabilities axis is now always included whenever findings exist, regardless of whether the image-scan sub-check ran.
- **Security score understated hardcoded credential exposure**: a Dockerfile with hardcoded secrets, no `USER` directive, and other severe misconfigurations could still land in the mid-40s ("POOR" but not alarming) because the blended dockerfile/vulnerabilities/configuration average diluted the credential-exposure penalty. The overall score is now capped at 20/100 whenever a hardcoded credential-looking `ENV` variable (password/secret/API key/token) is detected in the Dockerfile.

### Added
- Docker Compose security scanning support (`--compose` flag).
- Detection for compose-level misconfigurations (e.g., privileged mode, host network, missing resource limits).
- Automatic scanning of all services defined in a docker-compose file.
- Integration of compose findings into the existing LLM remediation and scoring pipeline.
- `DOCKSEC_LOG_LEVEL` environment variable to override log verbosity (e.g. `DOCKSEC_LOG_LEVEL=DEBUG`) for troubleshooting.
- **Redesigned terminal output**: a consolidated result summary with a box-drawing severity table, the security score with a color-coded rating, a "Quick take" action block highlighting the most important findings, the list of generated reports, and a suggested next command.
- `--quiet` flag to reduce output to warnings, errors, and the result summary.
- `--no-color` flag (also honors the `NO_COLOR` environment variable) to disable colored output.
- `--severity` flag to choose which severity levels the image vulnerability scan reports (default `CRITICAL,HIGH`; also settable via `DOCKSEC_DEFAULT_SEVERITY`). Invalid values are rejected with a clear error.
- `--fail-on <severity>` flag: exit with code 1 when any finding is at or above the chosen severity (`CRITICAL`, `HIGH`, `MEDIUM`, or `LOW`). The scan severity is auto-widened when needed so the gate can observe those findings.
- CI-friendly exit codes: `0` clean, `1` findings at or above `--fail-on`, `2` usage/argument error, `3` tool or runtime error (scan failed, image not found, missing tools).
- `--format` flag to choose which report formats are written (`json`, `csv`, `pdf`, `html`; default: all). Invalid values are rejected with a clear error.
- `--output-dir` flag to write reports to a specific directory for the run (default: `~/.docksec/results` or `DOCKSEC_RESULTS_DIR`).
- `--json` flag: print scan results as a single JSON object to stdout for scripts and CI pipelines. All human-readable output (banner, sections, info/warn/error, the result summary) moves to stderr in `--json` mode, so stdout carries only the JSON payload. `--json` alone does not write report files; combine with `--format` to also write files.
- `--sarif` flag: write a SARIF 2.1.0 report for GitHub Code Scanning and other SARIF-compatible tools. Independent of `--format`; findings map to one SARIF rule per unique vulnerability ID and one result per finding, with severity mapped to SARIF levels (`CRITICAL`/`HIGH` -> `error`, `MEDIUM` -> `warning`, `LOW`/`UNKNOWN` -> `note`).
- GitHub Action inputs for the new CLI flags: `output_dir`, `severity`, `fail_on`, `format`, `sarif`.
- `--baseline <file>` and `--update-baseline` flags for ratchet-mode adoption: `--update-baseline` snapshots the current scan's findings to the baseline file; subsequent runs with `--baseline` and `--fail-on` only gate on findings not already present in the baseline, so `--fail-on` can be adopted on existing projects without pre-existing findings blocking every build. Findings are matched by vulnerability ID, target, and package name.

### Changed
- **Cleaner terminal output**: internal logs now write to `stderr` instead of `stdout` and stay quiet in CLI mode, so raw location-tagged log lines no longer interleave with the tool's user-facing messages. Set `DOCKSEC_LOG_LEVEL` to restore verbose logging.
- `docker_scanner.py`'s Hadolint/Trivy/Docker Scout error and troubleshooting messages now route through `docksec.output` instead of raw `print()`, so they're consistently styled and honor `--quiet`/`--no-color`/`--json` like the rest of the tool's output.
- The security score is now rendered once, in the result summary, instead of mid-scan.
- Report generation runs silently and the CLI renders a single report summary from the result (removes the misleading progress bars).
- **Honest exit codes**: a failed scan (for example, an image that is not found) now exits non-zero instead of ending with "Analysis complete!".

### Fixed (GitHub Action)
- The Action's `output` input was passed to the CLI as `-o`/`--output`, a flag removed earlier in this release; setting it caused every run to fail with an argument-parsing error. It is now remapped to `--output-dir` (kept as a deprecated alias; the new `output_dir` input is preferred).

### Fixed
- **PDF report encoding**: PDF generation no longer fails on non-latin-1 characters (bullets, smart quotes, em dashes, emoji) in vulnerability titles, scanner output, or AI findings; such characters are sanitized consistently across the whole document.
- Suppressed the noisy `PyFPDF & fpdf2` import warning that printed on every run.
- Fixed report progress output that printed each step twice and out of order (caused by mixing `print()` with a live progress display).

### Removed
- Removed the unused `-o/--output` CLI flag, which was declared but never wired up.
- Removed dead duplicate report-writer methods from `DockerSecurityScanner`; report generation is handled solely by `ReportGenerator`.
- Removed the leftover `compose_scanner_cli.py` placeholder module.

## [2026.5.22.2] - 2026-05-22

### Changed
- **CLI Help**: Updated help text and documentation to reflect modern 2026 model names (e.g., `claude-haiku-4-5`).
- **Documentation**: Clarified default model behavior in Getting Started guide.

## [2026.5.22.1] - 2026-05-22

### Fixed
- **Multi-LLM Compatibility**: Fixed `json_mode` errors when using Anthropic, Google, or Ollama providers.
- **Provider Defaults**: Added smart model defaults when switching providers (e.g., automatically selecting Claude 3.5 Sonnet when `LLM_PROVIDER=anthropic`).
- **Linting**: Resolved unused variable warnings in configuration.

## [2026.5.22] - 2026-05-22

### Added
- **Centralized Reporting**: All scan reports are now neatly organized in `~/.docksec/results/` by default, following industry standards for professional CLI tools.
- **Enhanced `--scan-only` Mode**: Improved the scanner to support Dockerfile-only scans without requiring a Docker image name, enabling high-speed static analysis in any environment.

### Changed
- **Modernized PDF Engine**: Refactored the PDF generation to use the latest `fpdf2` APIs, improving performance and future-proofing the reporting engine.
- **Improved Storage Logic**: Added automatic directory creation and a smart fallback to local storage if the home directory is not writable.
- **CLI Feedback**: The tool now explicitly prints the report storage location at the start of every scan for better visibility.

### Fixed
- **PDF Layout**: Resolved the "Not enough horizontal space" error that occurred during PDF generation for complex scan results.
- **Deprecation Warnings**: Eliminated all font and layout-related deprecation warnings from the `fpdf2` library.
- **Test Suite**: Updated and expanded the unit test suite to cover new reporting logic and dynamic tool requirements, achieving 100% pass rate.

---

## [2026.5.21] - 2026-05-21

### Added
- **OWASP Project Website**: Launched the official project site at `https://owasp.org/DockSec/` with a modern, tabbed interface.
- **GitHub Action for Marketplace**: Created a Docker-based GitHub Action (`action.yml`) with pre-installed security tools (**Trivy** and **Hadolint**) for seamless CI/CD integration.
- **Governance & Community**:
  - Added `MENTORS.md` to support new contributors.
  - Added `SPONSORSHIP.md` to facilitate project funding.
  - Enabled GitHub Sponsors via `.github/FUNDING.yml`.
  - Integrated official Slack channel (`#project-docksec`).
- **Developer Tooling**: Added a root-level `Makefile` to standardize environment setup, linting, testing, and security scanning.

### Changed
- **Branding & UI**:
  - Redesigned `README.md` and `index.md` with a centered "pyramid" badge layout and professional `for-the-badge` styling.
  - Updated project logo rendering using modern `<picture>` tags.
- **Project Infrastructure**:
  - Standardized all repository links and documentation to point to the official `OWASP/DockSec` repository.
  - Standardized project URL to `https://owasp.org/DockSec/`.
- **Documentation**:
  - Moved `CONTRIBUTING.md` to the root directory for better visibility.
  - Added a Mermaid workflow diagram to the contribution guide.

### Fixed
- **Website Navigation**: Standardized tab file naming and titles to resolve Jekyll build errors on the OWASP site.
- **Stats Badges**: Fixed the PyPI downloads badge to show **total overall downloads** using a reliable Shields.io provider.

---

## [2026.5.6] - 2026-05-06

### Changed
- **Major Structural Overhaul**: Restructured the project from a flat layout to a proper Python package structure.
  - Core logic moved to `docksec/` directory.
  - CLI entry point moved to `docksec/cli.py`.
  - Templates moved to `docksec/templates/`.
  - Consolidation of redundant files (`main.py` removed).
- **Packaging Improvements**:
  - Updated `setup.py` and `pyproject.toml` for better distribution.
  - Improved `MANIFEST.in` to include all necessary package data.
- **Documentation**:
  - Updated `README.md` and `CONTRIBUTING.md` to reflect the new structure.
  - Improved project structure visualization in documentation.

### Fixed
- Internal import paths updated to use absolute package imports.
- Metadata artifacts (`*:Zone.Identifier`) removed from the repository.

---

## [2026.2.23] - 2026-02-23

### Added
- Multiple LLM Provider Support
  - OpenAI (GPT-4o, GPT-4 Turbo, GPT-3.5 Turbo)
  - Anthropic Claude (Claude 3.5 Sonnet, Claude 3 Opus)
  - Google Gemini (Gemini 1.5 Pro, Gemini 1.5 Flash)
  - Ollama (Llama 3.1, Mistral, Phi-3, and other local models)
  
- New CLI Options
  - `--provider` flag to select LLM provider (openai, anthropic, google, ollama)
  - `--model` flag to specify model name
  - Environment variables: LLM_PROVIDER, LLM_MODEL, ANTHROPIC_API_KEY, GOOGLE_API_KEY, OLLAMA_BASE_URL

- Enhanced Configuration
  - config_manager.py now supports multiple providers with validation
  - Automatic provider detection from environment variables
  - Configurable Ollama base URL for custom deployments

### Changed
- Core Architecture Updates
  - utils.py get_llm() function completely rewritten to support multiple providers
  - Graceful fallback and improved error messages for missing API keys
  - Better provider validation and configuration handling

- Documentation Improvements
  - README updated with multi-provider setup instructions
  - New troubleshooting section for each provider
  - Updated CLI examples showing provider selection

### Fixed
- API key handling improved with provider-specific validation
- Better error messages indicating which provider and API key is needed

### Migration Guide
For existing users:
- **No Breaking Changes**: OpenAI remains the default provider
- Existing OPENAI_API_KEY environment variable still works as before
- To switch providers, simply set LLM_PROVIDER environment variable or use --provider flag

Example migration to Claude:
```bash
export ANTHROPIC_API_KEY="your-key"
export LLM_PROVIDER="anthropic"
export LLM_MODEL="claude-3-5-sonnet-20241022"
docksec Dockerfile
```

Or use local models with Ollama:
```bash
# No API key needed!
ollama pull llama3.1
export LLM_PROVIDER="ollama"
export LLM_MODEL="llama3.1"
docksec Dockerfile
```

### Deprecations
- None. GPT-4 support continues but GPT-4o is recommended for better performance.

---

## [0.0.20] - 2026-01-09

### Added
- 📚 **Comprehensive Documentation Suite**
  - Complete CHANGELOG.md with full version history from v0.0.3 to present
  - SECURITY.md with vulnerability reporting process and security best practices
  - CONTRIBUTING.md with detailed contribution guidelines and development setup
  - PUBLISHING_GUIDE.md for maintainers

- 📁 **Complete Examples Directory**
  - Secure Python Flask application example (Score: 90+) with best practices
  - Vulnerable Node.js application example (Score: 30-) for educational purposes
  - Multi-stage Golang build example (Score: 95+) with distroless base
  - Detailed README for each example explaining security features
  - Examples overview and learning path guide

- 🎫 **GitHub Templates**
  - Bug report issue template with structured format
  - Feature request issue template with use case analysis
  - Question issue template for community support
  - Pull request template with comprehensive checklist

- 📖 **README Enhancements**
  - Quick Start section with 3-step getting started guide
  - Examples & Screenshots section with sample output
  - Documentation section linking to all major docs
  - Roadmap section showing upcoming features
  - Code quality badges (PyPI version, Python version, CI status, Code style)

### Fixed
- 🔗 **Broken Links and References**
  - Fixed GitHub stars badge URL (docksec/docksec → OWASP/DockSec)
  - Removed placeholder Docker Hub link
  - Fixed CONTRIBUTING.md reference (file now exists)
  - Replaced "Coming Soon" demo video section with actual examples

- 🎨 **Badge Updates**
  - Corrected repository URLs in all badges
  - Added PyPI version badge
  - Added Python version support badge
  - Added CI/CD status badge
  - Added code style (black) badge

### Improved
- 📝 **Documentation Quality**
  - Better README structure and navigation
  - More professional appearance for open source promotion
  - Clear learning paths and getting started guides
  - Comprehensive troubleshooting section
  - Security-first documentation approach

- 🏗️ **Repository Structure**
  - Professional GitHub presence with all templates
  - Clear contribution workflow
  - Security policy for vulnerability reports
  - Examples demonstrating best practices

### Developer Experience
- Complete development environment setup guide
- Code style and testing guidelines
- Commit message conventions
- Local testing procedures before PyPI publication

### Community
- Clear paths for bug reports, feature requests, and questions
- Recognition system for contributors
- Transparent roadmap and feature voting

### Notes
This release focuses on documentation, community building, and making DockSec ready for broader open source promotion. No functional changes to the core scanning engine.

---

## [0.0.19] - 2025-06-26

### Added
- Latest stable release with full feature set
- Enhanced error handling and retry mechanisms
- Improved documentation and examples

## [0.0.18] - 2025-06-26

### Added
- Production-ready reliability features
- Automatic retry logic with exponential backoff
- Rate limiting support for OpenAI API
- Configurable timeouts for all scanning tools
- Comprehensive error recovery mechanisms

### Improved
- Enhanced logging with structured output
- Better progress indicators for long-running operations
- More actionable error messages with troubleshooting steps

## [0.0.17] - 2025-06-26

### Added
- Multi-format report generation (JSON, CSV, PDF, HTML)
- Professional HTML reports with interactive styling
- Security score calculation (0-100 rating)

### Fixed
- Report generation issues with special characters
- PDF formatting improvements
- CSV export compatibility

## [0.0.16] - 2025-06-26

### Added
- Image-only scanning mode
- Support for scanning Docker images without Dockerfile
- Enhanced Docker Scout integration

### Improved
- CLI argument validation
- Better error messages for missing dependencies

## [0.0.15] - 2025-06-25

### Added
- AI-only analysis mode
- Scan-only mode (no AI required)
- Configuration via environment variables
- Support for .env files

### Changed
- Refactored CLI interface for better usability
- Improved help documentation

## [0.0.14] - 2025-06-25

### Added
- Rich terminal formatting with progress bars
- Real-time scan progress indicators
- Color-coded severity levels

### Improved
- Terminal output formatting
- Progress tracking for long operations

## [0.0.13] - 2025-06-24

### Added
- Docker Scout integration for vulnerability scanning
- Support for multiple scanning tools (Trivy, Hadolint, Docker Scout)
- Severity-based filtering (CRITICAL, HIGH, MEDIUM, LOW)

## [0.0.12] - 2025-06-24

### Fixed
- Dependency resolution issues
- Package installation errors
- Import path corrections

## [0.0.11] - 2025-06-24

### Added
- LangChain integration for AI-powered analysis
- OpenAI GPT-4 support for intelligent recommendations
- Context-aware security suggestions

## [0.0.10] - 2025-06-24

### Added
- Automated security scoring system
- CVE detection and analysis
- CVSS score reporting

## [0.0.9] - 2025-06-24

### Added
- Trivy integration for comprehensive vulnerability scanning
- Hadolint integration for Dockerfile best practices

## [0.0.8] - 2025-06-24

### Changed
- Major refactoring of core scanning engine
- Improved code organization and modularity

## [0.0.7] - 2025-06-24

### Added
- Basic report generation capabilities
- JSON output format

## [0.0.6] - 2025-06-24

### Fixed
- Critical bug fixes in scanning logic
- Improved error handling

## [0.0.5] - 2025-06-12

### Added
- Initial CLI interface
- Basic Dockerfile analysis

## [0.0.4] - 2025-06-12

### Changed
- Package structure improvements
- Better dependency management

## [0.0.3] - 2025-06-11

### Added
- Initial public release
- Basic Docker security scanning functionality
- AI-powered recommendations using OpenAI
- Support for Dockerfile analysis

### Features
- Command-line interface for easy usage
- Integration with external security tools
- Automated report generation

---

## Version History Notes

### Breaking Changes
- v0.0.15: CLI argument structure changed - see documentation for migration guide
- v0.0.10: Report format updated - old reports may not be compatible

### Deprecations
- v0.0.15: Legacy Python script execution (`python main.py`) still supported but deprecated in favor of CLI (`docksec`)

### Security Updates
- All versions include security-focused scanning and analysis
- Regular updates to vulnerability databases
- No known security issues in any released versions

---

## Upcoming Features (Roadmap)

### Planned for v0.1.0
- [x] Docker Compose support
- [x] Multi-container analysis
- [ ] Kubernetes manifest scanning
- [ ] Custom rule engine
- [ ] Plugin system for extensibility

### Planned for v0.2.0
- [ ] Web dashboard interface
- [ ] Team collaboration features
- [ ] Historical trend analysis
- [ ] Integration with CI/CD platforms (GitHub Actions, GitLab CI, Jenkins)

### Under Consideration
- [ ] Support for additional LLM providers (Claude, Gemini, local models)
- [ ] Offline mode with cached vulnerability databases
- [ ] Container runtime security monitoring
- [ ] Image signing and verification
- [ ] SBOM (Software Bill of Materials) generation

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for details on how to contribute to this project.

## Support

For issues, questions, or feature requests, please visit:
- GitHub Issues: https://github.com/OWASP/DockSec/issues
- Documentation: https://github.com/OWASP/DockSec/blob/main/README.md
