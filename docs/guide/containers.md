# Containers in an environment

A sandbox must never reach the container engine of your host, because whoever talks to
it can have any file of the host mounted into a new container. Bailey therefore
[keeps its socket out](/reference/config#the-host-s-container-engine). An
[environment](/guide/agent-environments) can run an engine of its own instead:

```sh
cd ~/projects/thing
bailey env create --containers
bailey env enter
podman run --rm -it docker.io/library/alpine
```

This is your installed Podman, as it is, without root and without a daemon. Images,
containers and volumes are kept in the home of the environment, so they are apart from
those of your host, count towards its disk cap, and are deleted with it.

## What holds in a container

Everything runs inside the environment, so a container can do no more than a session of it:

- It reaches only the destinations that the policy allows.
- A volume on the project is copy-on-write. What a container changes there shows in
  `bailey env diff`, and reaches the real directory only with `bailey env apply`, as files
  of your own. In a [live environment](/guide/agent-environments#working-on-the-project-itself)
  it is the real directory, and the files are given to you when the environment stops.
- A denied path is as absent in a container as it is in the session.
- The limits of the environment hold for all its containers together. Limits for one
  container, such as `--memory`, have no effect, because an environment has no cgroups of its
  own.

## Network

A pulled image needs egress. Allow all of it, or name the registry and what it redirects to:

```toml
[network]
mode = "private"
egress = "allow"
```

Containers find each other by name on a network made with `podman network create`, and
`podman compose` works, as `podman-compose` does. A published port is reached from every
session of the environment, at `127.0.0.1`. To reach it from the host as well, publish it
from the environment too, with `--publish-port`.

::: tip With an egress broker
The [broker](/guide/network) listens on the loopback device of the environment. A container on
a network of its own does not see that, so it has no egress. Use `--network host` for the
containers and builds that need it, which is the network of the environment and not of your
host, or name the destinations in `egress_allow` instead of using a broker.
:::

## Docker

`DOCKER_HOST` names the place of Podman's own socket. Start it in the environment, and
programs that speak to Docker work with the Podman inside:

```sh
podman system service --time 0 &
```

Docker itself runs there as well, in its rootless mode. Start its daemon in the environment
and name its socket instead:

```sh
dockerd-rootless.sh --firewall-backend=nftables > ~/dockerd.log 2>&1 &
export DOCKER_HOST=unix://$XDG_RUNTIME_DIR/docker.sock
docker run --rm -it alpine
```

The daemon would otherwise set up its networks with `iptables`, which may need a kernel module
that nothing in an environment can load. Images are kept in the home of the environment, and
the daemon runs until `bailey env stop`.

## Leaving

Podman leaves a small process running after its first command, so the environment stays up
when you leave it. End it with `bailey env stop`, which `apply`, `reset` and `remove` need
anyway.

## What it needs

Images have more than one user, so an environment for containers has more than one id. The
host assigns them to you in `/etc/subuid` and `/etc/subgid`, and its programs `newuidmap` and
`newgidmap` hand them out. Most distributions set this up with the first user. `bailey doctor`
says whether it is there, and `create --containers` names what is missing.

An environment keeps the ids it was first started with, because files in its storage may
belong to them. Without `--containers` none of this is there. Add the flag to an existing
environment with `bailey env update --containers`, together with the other flags it has.

A container opens more of the kernel to a program than bubblewrap does. The
[warning about user namespaces](/guide/agent-environments#sandboxes-inside) applies.
