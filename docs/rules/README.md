# Rule reference

[Compose rules](#compose-rules) · [Dockerfile AI model serving rules](#dockerfile-ai-model-serving-rules) · [Image signature rules](#image-signature-rules)

Every Docker Compose, Dockerfile AI, and image signature rule DockSec applies, what it catches, why it matters, and when you might
reasonably keep the pattern it flags.

Each rule ID is stable and can be used to suppress a finding, either permanently with
[`rules.disabled`](https://owasp.github.io/DockSec/docs/configuration#disabling-rules) or per-finding with an auditable
[waiver](https://owasp.github.io/DockSec/docs/configuration#waivers).

Several of these rules also combine into [exploit chains](https://owasp.github.io/DockSec/docs/exploit-chains) - cases where two
findings that look minor individually form one exploitable path.

## Compose rules

| Rule | Severity | Catches |
| --- | --- | --- |
| [`compose-dangerous-capabilities`](compose-dangerous-capabilities.md) | CRITICAL | `cap_add` includes `SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `SYS_RAWIO`, `DAC_READ_SEARCH`, or `ALL`. |
| [`compose-disabled-security-opt`](compose-disabled-security-opt.md) | HIGH | `security_opt` sets `apparmor:unconfined`, `seccomp:unconfined` or `systempaths=unconfined`. |
| [`compose-docker-socket-mount`](compose-docker-socket-mount.md) | CRITICAL | A service bind-mounts `/var/run/docker.sock`. |
| [`compose-env-file-secret-risk`](compose-env-file-secret-risk.md) | MEDIUM | A service uses `env_file:`. |
| [`compose-host-namespace`](compose-host-namespace.md) | CRITICAL | A service sets `pid: host` or `ipc: host`. |
| [`compose-host-network`](compose-host-network.md) | CRITICAL | A service sets `network_mode: host`. |
| [`compose-latest-or-untagged-image`](compose-latest-or-untagged-image.md) | MEDIUM | `image:` uses `:latest` or has no tag at all. |
| [`compose-missing-healthcheck`](compose-missing-healthcheck.md) | LOW | A service has no `healthcheck:` block. |
| [`compose-no-network-segmentation`](compose-no-network-segmentation.md) | LOW | No service defines a `networks:` key, so every service sits on the default network. |
| [`compose-no-new-privileges`](compose-no-new-privileges.md) | LOW | `security_opt` does not include `no-new-privileges:true`. |
| [`compose-no-non-root-user`](compose-no-non-root-user.md) | MEDIUM | A service has no `user:` directive, so it runs as whatever the image defaults to - usually root. |
| [`compose-no-resource-limits`](compose-no-resource-limits.md) | LOW | A service sets neither `deploy.resources.limits` nor `mem_limit`/`cpus`. |
| [`compose-plaintext-secret-env`](compose-plaintext-secret-env.md) | HIGH | An `environment` entry whose key names a credential carries a literal value. |
| [`compose-port-bound-all-interfaces`](compose-port-bound-all-interfaces.md) | HIGH | A database, cache, broker, or admin port is published with no host IP, so it binds 0.0.0.0. |
| [`compose-privileged`](compose-privileged.md) | CRITICAL | A service sets `privileged: true`. |
| [`compose-sensitive-host-mount`](compose-sensitive-host-mount.md) | CRITICAL | A service bind-mounts `/`, `/etc`, `/root`, `/run`, `/var/run`, `/proc`, or `/sys`. |
| [`compose-writable-root-fs`](compose-writable-root-fs.md) | LOW | A service does not set `read_only: true`. |

## Dockerfile rules

Hadolint and Trivy report most Dockerfile issues under their own IDs. These are DockSec's own:

| Rule | Severity | Catches |
| --- | --- | --- |
| [`DOCKSEC-EOL-BASE`](docksec-eol-base.md) | HIGH | A base image runs a release past its end of life (MEDIUM within 90 days of it). |

## Dockerfile AI model serving rules

Static checks applied to Dockerfiles that package or serve AI models.

| Rule | Severity | Catches |
| --- | --- | --- |
| [`dockerfile-ai-baked-credential`](dockerfile-ai-baked-credential.md) | HIGH | `ENV` or `ARG` sets `HF_TOKEN`, `HUGGING_FACE_HUB_TOKEN`, `OPENAI_API_KEY`, or `ANTHROPIC_API_KEY` to a literal value (suppressed when Trivy already flags the same line). |
| [`dockerfile-ai-pickle-model`](dockerfile-ai-pickle-model.md) | MEDIUM | `COPY` or `ADD` copies pickle-based model files (`*.pt`, `*.pth`, `*.pkl`, `*.pickle`, `*.joblib`, or `*.bin` under a model directory) into the image. |
| [`dockerfile-ai-unverified-model-download`](dockerfile-ai-unverified-model-download.md) | MEDIUM | `RUN` downloads models from `huggingface.co`, `*.hf.co`, or model URLs via `curl`, `wget`, or `huggingface-cli`/`hf download` without a pinned revision or checksum. |

## Image signature rules

Applied to `FROM` images and the `-i` image when
[image verification](https://owasp.github.io/DockSec/docs/configuration#verifying-base-images) is on.

| Rule | Severity | Catches |
| --- | --- | --- |
| [`image-unexpected-signer`](image-unexpected-signer.md) | HIGH | An image is signed, but not by an identity the trust policy lists for it. |
| [`image-unsigned`](image-unsigned.md) | MEDIUM | An image has neither a cosign signature nor SLSA build provenance. |
