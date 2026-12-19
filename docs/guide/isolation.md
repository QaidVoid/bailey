# Namespace isolation

```sh
bailey run ./program              # isolated
bailey run --no-isolate ./program # Landlock and seccomp only
```

Landlock denies access to ungranted paths. Isolation goes further: it rebuilds the
world so those paths are not there. It is the default, because four things stop
being enforceable without it: a nested `deny`, a `read_only` island, the private
`/tmp`, and the private home at your real home's path.

## What changes

**Filesystem.** The program gets a fresh root, built on tmpfs, containing only the
paths the policy grants plus the essential system paths. Everything else is absent
from its mount table. `ls /home` does not return a permission error; it returns
nothing, because `/home` does not exist in that world.

**Processes.** A new PID namespace, with a fresh `/proc`. The program is a child
of PID 1, a supervisor bailey runs for the purpose, and cannot see or signal
anything outside its own tree. The supervisor reaps the orphans the program
leaves, so they cannot pile up as zombies pinning the host's process IDs.

**Denials.** A path denied by the policy is covered with an empty read-only
filesystem, so a `deny` on a subdirectory of a granted directory is actually
enforced. This is the only place it can be: Landlock rules add access and never
subtract it.

**Privilege.** All of it happens inside a user namespace, so none of it needs
root. What permits the mount operations is `CAP_SYS_ADMIN` in that namespace,
which its creator holds whatever uid the map names, so the map is an identity
one: you are yourself inside the sandbox. Mapping to 0 instead would buy
nothing and cost two things, a program that refuses to run as root, Electron
and Chromium among them, and D-Bus `EXTERNAL` authentication, which fails when
the uid the client offers is not the one the daemon reads from `SO_PEERCRED`.

## How it is built

Inside the pre-exec child:

1. `unshare(CLONE_NEWUSER)`, then write `uid_map` and `gid_map` with `setgroups`
   denied. Where the run builds its namespaces from the host, this first
   namespace is a guard: after the same mapping, bailey writes
   `/proc/sys/user/max_user_namespaces` in it to 1, and the namespace created in
   the next step spends that one. The kernel charges every namespace creation to
   each namespace above it and refuses with `ENOSPC` once an ancestor's limit is
   reached, so nothing the program does can create a user namespace of its own,
   and raising the limit from inside its own namespace does not lift the one
   above. Without a guard, the program could create a user namespace beneath the
   run's and hold every capability inside it. A proxied run has no separate
   guard, because the private namespace pasta joins already is one, and its
   limit leaves room for the run's namespace, or nothing at all when the program
   runs in it directly.
2. `unshare(CLONE_NEWNS | CLONE_NEWPID)`.
3. Fork. A PID namespace only takes effect for a child of the process that
   unshared it, so that child is PID 1 of the new namespace. The intermediate
   process waits for it and exits with its status.
4. Make the mount tree private, mount a tmpfs as the new root, and bind-mount each
   granted path into it. A [workspace overlay](/guide/workspace) goes in next,
   over any bind that would carry its directory. Its layer is a tmpfs that is
   detached again before the program starts, so no path leads to it. Denied paths
   are covered after that.
5. Mount a fresh `/proc`.
6. `pivot_root` into the new root and detach the old one.

Landlock is applied after this, against the reconstructed root. Because Landlock
governs inodes and the granted directories are bind mounts of the same inodes,
enforcement holds on both sides of the pivot.

PID 1 is not the program itself. The kernel hands every orphaned process to PID 1
and reaps nothing on its behalf, so a program that held the role would leave one
immortal zombie per grandchild that outlived its parent, each pinning a host
process ID until the run ended. On a host that runs many sandboxes, enough leaked
zombies exhaust the kernel's PID space and `fork` starts failing everywhere. So
after confinement is complete, PID 1 spawns the program as its child, waits on
`waitpid(-1)`, reaps whatever reparents to it, and exits with the program's own
status.

## The bind set

The paths bound into the new root come from the policy: every filesystem grant and
every device grant. Nested paths under an already-bound directory are skipped,
since they arrive with the parent. `/proc` is excluded, because a fresh one is
mounted inside the new PID namespace.

A grant naming a path that does not exist on the host is skipped. A denied path
is never bound, and where it arrives inside a bound parent it is covered over
afterwards.

## Graceful degradation

Isolation needs unprivileged user namespaces, which some distributions and
security policies disable. Bailey probes for real rather than trusting a sysctl:
it forks a throwaway child that attempts the actual setup, including the uid map
and a tmpfs mount, since a host can report user namespaces as permitted while a
policy such as AppArmor still blocks the unshare.

If the probe fails, the run continues with Landlock and seccomp only, and says so:

```
bailey: warning: unprivileged user namespaces unavailable; running without namespace isolation
```

## What else the new root contains

Beyond the granted paths, isolation provides the writable areas a normal program
expects, described in [environment and storage](/guide/environment):

- A private `/tmp` and `/dev/shm`, on tmpfs, discarded when the run ends.
- The target's private home, mounted where your real home would be.
- The directory you invoked the program from, so relative paths resolve.

The network namespace is part of the same layer; see
[network confinement](/guide/network).
