---
title: "compose-docker-socket-mount: Docker socket mount"
---

# compose-docker-socket-mount: Docker socket mount

**Severity:** CRITICAL &nbsp;·&nbsp; **Rule ID:** `compose-docker-socket-mount`

## What it catches

A service bind-mounts a host Docker socket, including rootful sockets (`/var/run/docker.sock` or `/run/docker.sock`) and rootless sockets (such as `/run/user/<uid>/docker.sock` or `${XDG_RUNTIME_DIR}/docker.sock`). Detection is based on the host-side mount source, not the container-side destination.

## Example

```yaml
services:
  web:
    image: nginx
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock   # <- full control of the host daemon
```

## Why it matters

A rootful Docker socket exposes the daemon's full control API. A process that can write to it can
start containers with host resources mounted and potentially gain host-root access. A rootless Docker
socket instead grants control over the rootless daemon and the resources available to its owning user;
it does not by itself grant host-root privileges. In both cases, unintended socket access can give a
compromised service significant control over the daemon.

This is one of the most consequential misconfigurations in a compose file, which is why it is also
a component of the [exploit chains](../exploit-chains.md) DockSec reports.

## How to fix it

Remove the mount. If the service genuinely needs to talk to Docker - a CI runner, a
reverse proxy doing service discovery - put a scoped socket proxy in front of it so only the
specific API calls it needs are reachable:

```yaml
services:
  socket-proxy:
    image: tecnativa/docker-socket-proxy
    environment:
      CONTAINERS: 1      # allow only what is needed
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
  web:
    image: nginx
    environment:
      DOCKER_HOST: tcp://socket-proxy:2375
```

## When you might keep it

Almost never in production. A local development stack for a tool that manages containers
(Portainer, a CI agent, Traefik's Docker provider) is a legitimate use case. However, a read-only bind mount does not make the Docker API read-only or prevent API operations. Prefer the scoped socket proxy above.

## Suppressing this rule

Permanently, for the whole repository:

```yaml
# .docksec.yml
rules:
  disabled:
    - compose-docker-socket-mount
```

Or per finding, with a reason and an expiry that keeps the decision auditable:

```yaml
# .docksec-ignore.yml
ignores:
  - id: compose-docker-socket-mount
    reason: "why this is accepted here"
    expires: 2027-01-01
```

## References

- Implementation: [`docksec/compose_scanner.py`](https://github.com/OWASP/DockSec/blob/main/docksec/compose_scanner.py)
- [All compose rules](index.md) - [Exploit chains](../exploit-chains.md)

Unresolvable bare variables (such as `$DOCKER_SOCK` or `${DOCKER_HOST_SOCK}`) are matched by variable-name heuristic (`*DOCKER_SOCK` / `*DOCKER_SOCKET`), while `${VAR:-default}` and `${VAR}/...` paths are normalized against known socket locations.
