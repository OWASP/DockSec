import type {TerminalLine} from './Terminal';

/**
 * Real output, captured from actual runs. Do not edit a line by hand: when
 * DockSec's output changes, re-run the command in the comment with the latest
 * release, copy the new output here and update CAPTURED.
 *
 * Every line is as DockSec printed it. "lines not shown" marks each place where
 * a long run was shortened.
 *
 * Keep these honest. The value of showing a scan is that a reader can run the
 * same command and see the same shape of answer.
 */

/** The release and the date (UTC) behind every transcript in this file. */
export const CAPTURED = {version: '2026.12.29.1', date: '2026-12-29'};

/**
 * docksec -i node:18 --image-only
 *
 * The 3,218 total counts CRITICAL and HIGH findings, the default --severity.
 * The 586 unrated findings are counted separately.
 */
export const TRIAGE_TRANSCRIPT: TerminalLine[] = [
  {text: 'docksec -i node:18 --image-only', tone: 'command'},
  {text: '[... 1 line not shown ...]', tone: 'dim'},
  {text: 'DockSec 2026.12.29.1  -  Docker Security Scanner'},
  {text: '[... 15 lines not shown ...]', tone: 'dim'},
  {text: 'Results', tone: 'heading'},
  {text: ''},
  {text: '┌──────────┬──────┬────────┬─────┬─────────┐'},
  {text: '│ Critical │ High │ Medium │ Low │ Unrated │'},
  {text: '├──────────┼──────┼────────┼─────┼─────────┤'},
  {text: '│   233    │ 2985 │   0    │  0  │   586   │'},
  {text: '└──────────┴──────┴────────┴─────┴─────────┘'},
  {text: ''},
  {text: 'Security Score  28.6 / 100   POOR'},
  {text: ''},
  {text: 'Priority', tone: 'heading'},
  {text: '  Fix Now       38', tone: 'fixnow'},
  {text: '  Fix Soon      3180', tone: 'dim'},
  {text: '  KEV           10  known exploited (CISA KEV)', tone: 'fixnow'},
  {text: ''},
  {text: '[... 5 lines not shown ...]', tone: 'dim'},
  {text: 'Fix commands', tone: 'heading'},
  {text: '  > apt-get install --only-upgrade -y imagemagick=8:6.9.11.60+dfsg-1.6+deb12u17'},
  {text: '      Fix Now  CRITICAL - 8:6.9.11.60+dfsg-1.6+deb12u3 -> 8:6.9.11.60+dfsg-1.6+deb12u17  (CVE-2025-53014, CVE-2025-53101, CVE-2025-55298 +77)', tone: 'fixnow'},
  {text: '[... 6 lines not shown ...]', tone: 'dim'},
  {text: '  > apt-get install --only-upgrade -y libbrotli1=1.0.9-2+deb12u1'},
  {text: '      Fix Now  CRITICAL - 1.0.9-2+b6 -> 1.0.9-2+deb12u1  (CVE-2026-111497)  KEV: known exploited, CISA due 2026-11-10', tone: 'fixnow'},
  {text: '[... 24 lines not shown ...]', tone: 'dim'},
  {text: '  > apt-get install --only-upgrade -y linux-libc-dev=6.1.195-1'},
  {text: '      Fix Now  CRITICAL - 6.1.137-1 -> 6.1.195-1  (CVE-2025-39682, CVE-2026-139281, CVE-2026-23112 +1062)  KEV: known exploited, CISA due 2026-05-15', tone: 'fixnow'},
  {text: '  > apt-get install --only-upgrade -y openssl=3.0.22-1~deb12u2'},
  {text: '      Fix Now  CRITICAL - 3.0.16-1~deb12u1 -> 3.0.22-1~deb12u2  (CVE-2026-31789, CVE-2025-15467, CVE-2025-69421 +6)', tone: 'fixnow'},
  {text: '[... 6 lines not shown ...]', tone: 'dim'},
  {text: '  > apt-get install --only-upgrade -y libsqlite3-0=3.40.1-2+deb12u2'},
  {text: '      Fix Now  HIGH - 3.40.1-2+deb12u1 -> 3.40.1-2+deb12u2  (CVE-2025-6965)', tone: 'fixnow'},
  {text: '[... 249 lines not shown ...]', tone: 'dim'},
  {text: 'Applying all of the above resolves 2662 of 3218 finding(s); 556 have no mechanical fix yet.', tone: 'dim'},
  {text: ''},
  {text: 'Coverage', tone: 'heading'},
  {text: '  ! 556 finding(s) have no fixed version available upstream; no upgrade will resolve them yet.', tone: 'dim'},
  {text: '  ! 586 finding(s) have no severity rating yet, so the score and --fail-on do not count them. DockSec lists 0 of them, and 478 have no EPSS score. Add UNKNOWN to --severity to list them all.', tone: 'dim'},
  {text: '  . Findings are matched against advisory data; exploitability and runtime reachability are not proven.', tone: 'dim'},
  {text: '  . Image-only scan: the Dockerfile was not analyzed for misconfigurations.', tone: 'dim'},
  {text: '  . AI analysis did not run, so there is no plain-English explanation or contextual remediation in this report.', tone: 'dim'},
  {text: '  . Secrets committed elsewhere in the build context are not scanned.', tone: 'dim'},
  {text: '  . Findings depend on scanner versions: hadolint 2.15.1, trivy 0.74.0. A different version may report a different set.', tone: 'dim'},
  {text: '[... 2 lines not shown ...]', tone: 'dim'},
];

/**
 * docksec --compose docker-compose.yml --scan-only
 *
 * docker-compose.yml is examples/compose/docker-compose-insecure.yml.
 */
export const CHAIN_TRANSCRIPT: TerminalLine[] = [
  {text: 'docksec --compose docker-compose.yml --scan-only', tone: 'command'},
  {text: '[... 1 line not shown ...]', tone: 'dim'},
  {text: 'DockSec 2026.12.29.1  -  Docker Security Scanner'},
  {text: '[... 32 lines not shown ...]', tone: 'dim'},
  {text: 'Exploit chains', tone: 'heading'},
  {text: '  [CRITICAL] \'web\' publishes a port and mounts the Docker socket', tone: 'critical'},
  {text: '      services: web', tone: 'dim'},
  {text: '      combines: compose-docker-socket-mount, compose-port-bound-all-interfaces', tone: 'dim'},
  {text: '      \'web\' is reachable from outside the host and mounts the Docker socket. Any remote code execution in this service is a host compromise rather than a container one: the escape path is already open, so the container boundary provides no containment.'},
  {text: '      break it: Remove the socket mount first - it is what turns a service compromise into a host compromise.', tone: 'good'},
  {text: '  [CRITICAL] PostgreSQL on \'db\' is reachable from any host and its credential is in the compose file', tone: 'critical'},
  {text: '      services: db', tone: 'dim'},
  {text: '      combines: compose-port-bound-all-interfaces, compose-plaintext-secret-env', tone: 'dim'},
  {text: '      Port 5432 is published with no host IP, so it binds 0.0.0.0 and accepts connections from outside the host. The credential in POSTGRES_PASSWORD is committed alongside it, so anyone who can read the repository can authenticate to the datastore directly - no application vulnerability required.'},
  {text: '      break it: Bind the port to 127.0.0.1 (or drop it and use \'expose\'), and move POSTGRES_PASSWORD to a Docker secret.', tone: 'good'},
  {text: '  [HIGH] \'db\' is internet-facing and can reach \'web\' with a committed credential', tone: 'high'},
  {text: '      services: db, web', tone: 'dim'},
  {text: '      combines: compose-plaintext-secret-env, compose-no-network-segmentation', tone: 'dim'},
  {text: '      \'db\' accepts connections from outside the host and shares the default network, which every service joins when none is specified with \'web\'. \'web\' is not exposed directly, but its credential (MYSQL_ROOT_PASSWORD) is in the compose file, so compromising \'db\' yields authenticated access to it. Neither service looks critical on its own.'},
  {text: '      break it: Put \'web\' on its own network that \'db\' does not join, or move MYSQL_ROOT_PASSWORD to a Docker secret so a compromise of \'db\' does not hand over the password.', tone: 'good'},
  {text: '[... 36 lines not shown ...]', tone: 'dim'},
];

/**
 * docksec Dockerfile --scan-only --fix --dry-run
 *
 * Dockerfile is examples/dockerfile/Dockerfile.python-insecure.
 */
export const FIX_TRANSCRIPT: TerminalLine[] = [
  {text: 'docksec Dockerfile --scan-only --fix --dry-run', tone: 'command'},
  {text: '[... 1 line not shown ...]', tone: 'dim'},
  {text: 'DockSec 2026.12.29.1  -  Docker Security Scanner'},
  {text: '[... 49 lines not shown ...]', tone: 'dim'},
  {text: 'Automatic fixes', tone: 'heading'},
  {text: ''},
  {text: '--- a/Dockerfile', tone: 'dim'},
  {text: '+++ b/Dockerfile', tone: 'dim'},
  {text: '@@ -7,12 +7,15 @@', tone: 'dim'},
  {text: ' ENV AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY'},
  {text: ' ENV FLASK_SECRET=super-secret-session-key'},
  {text: ' '},
  {text: '-RUN apt-get update && apt-get install -y build-essential curl', tone: 'critical'},
  {text: '+RUN apt-get update && apt-get install --no-install-recommends -y build-essential curl', tone: 'good'},
  {text: ' '},
  {text: '-ADD requirements.txt /srv/requirements.txt', tone: 'critical'},
  {text: '+COPY requirements.txt /srv/requirements.txt', tone: 'good'},
  {text: ' RUN pip install -r requirements.txt'},
  {text: ' '},
  {text: ' COPY . .'},
  {text: ' '},
  {text: ' EXPOSE 8000'},
  {text: '+# Added by docksec --fix: run as a non-root user', tone: 'good'},
  {text: '+RUN useradd --create-home --shell /bin/false appuser || adduser -D -s /bin/false appuser', tone: 'good'},
  {text: '+USER appuser', tone: 'good'},
  {text: ' CMD ["python", "-m", "flask", "run", "--host=0.0.0.0"]'},
  {text: ''},
  {text: 'Would apply 3 change(s)', tone: 'heading'},
  {text: '  - inserted \'USER appuser\' before line 18  [DS002]'},
  {text: '  - added --no-install-recommends on line(s) 10  [DS029]'},
  {text: '  - converted ADD to COPY on line(s) 12  [DL3020]'},
  {text: ''},
  {text: 'Needs review (4)', tone: 'heading'},
  {text: '  - Move the secret out of ENV; inject it at runtime or use a build secret'},
  {text: '      no mechanical edit is defined', tone: 'dim'},
  {text: '  - Pin apt package versions (pkg=version)'},
  {text: '      no mechanical edit is defined', tone: 'dim'},
  {text: '  - Add a HEALTHCHECK that tests whether the application is ready'},
  {text: '      only you know what ready means for this service; add a HEALTHCHECK that tests it'},
  {text: '  - Delete /var/lib/apt/lists after installing packages'},
  {text: '      no mechanical edit is defined', tone: 'dim'},
  {text: ''},
  {text: 'Dry run: no files were changed. Re-run without --dry-run to apply.', tone: 'dim'},
];
