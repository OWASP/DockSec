---
title: Rules
---

DockSec checks Docker Compose files for configuration issues that can expose
containers and the host to unnecessary risk. Image signature rules check that
base images come from trusted publishers.

The reference below lists DockSec rules by category, severity, and what they
detect. Each rule page includes an example, an explanation of the risk, and
guidance on fixing or suppressing the finding.

| Rule | Severity | What it catches |
| --- | --- | --- |
| [compose-dangerous-capabilities](compose-dangerous-capabilities.md) | CRITICAL | `cap_add` includes `SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `SYS_RAWIO`, `DAC_READ_SEARCH`, or `ALL`. |
| [compose-disabled-security-opt](compose-disabled-security-opt.md) | HIGH | `security_opt` sets `apparmor:unconfined`, `seccomp:unconfined` or `systempaths=unconfined`. |
| [compose-docker-socket-mount](compose-docker-socket-mount.md) | CRITICAL | A service bind-mounts `/var/run/docker.sock`. |
| [compose-env-file-secret-risk](compose-env-file-secret-risk.md) | MEDIUM | A service uses `env_file:`. |
| [compose-host-namespace](compose-host-namespace.md) | CRITICAL | A service sets `pid: host` or `ipc: host`. |
| [compose-host-network](compose-host-network.md) | CRITICAL | A service sets `network_mode: host`. |
| [compose-latest-or-untagged-image](compose-latest-or-untagged-image.md) | MEDIUM | `image:` uses `:latest` or has no tag. |
| [compose-missing-healthcheck](compose-missing-healthcheck.md) | LOW | A service has no `healthcheck:` block. |
| [compose-no-network-segmentation](compose-no-network-segmentation.md) | LOW | No service defines a `networks:` key, so every service sits on the default network. |
| [compose-no-new-privileges](compose-no-new-privileges.md) | LOW | `security_opt` does not include `no-new-privileges:true`. |
| [compose-no-non-root-user](compose-no-non-root-user.md) | MEDIUM | A service has no `user:` directive, so it runs as whatever the image defaults to. |
| [compose-no-resource-limits](compose-no-resource-limits.md) | LOW | A service sets neither `deploy.resources.limits` nor `mem_limit`/`cpus`. |
| [compose-plaintext-secret-env](compose-plaintext-secret-env.md) | HIGH | An `environment` entry whose key names a credential carries a literal value. |
| [compose-port-bound-all-interfaces](compose-port-bound-all-interfaces.md) | HIGH | A sensitive port is published without a host IP, binding it to `0.0.0.0`. |
| [compose-privileged](compose-privileged.md) | CRITICAL | A service sets `privileged: true`. |
| [compose-sensitive-host-mount](compose-sensitive-host-mount.md) | CRITICAL | A service bind-mounts a sensitive host path such as `/`, `/etc`, or `/var/run`. |
| [compose-writable-root-fs](compose-writable-root-fs.md) | LOW | A service does not set `read_only: true`. |

## Image signature rules

These rules apply to `FROM` images and the `-i` image when
[image verification](../configuration.md#verifying-base-images) is on.

| Rule | Severity | What it catches |
| --- | --- | --- |
| [image-unexpected-signer](image-unexpected-signer.md) | HIGH | An image is signed, but not by an identity the trust policy lists for it. |
| [image-unsigned](image-unsigned.md) | MEDIUM | An image has neither a cosign signature nor SLSA build provenance. |
