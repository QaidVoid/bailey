# Embedding bailey

A service supervisor can confine the services it starts with bailey as a
library, instead of wrapping each one in `bailey run`. The part of the `bailey`
crate made for this is the `embed` module, together with `policy`. Anything else
in the crate can change in any release.

It differs from the CLI in what it takes for granted:

- **Nothing is read from the surroundings.** The policy is built in code. No
  config file, trust record or environment variable changes it.
- **Nothing is printed.** Everything the CLI would tell the user is in a report.
- **A gap is an error.** Where the host cannot enforce a restriction, the target
  is not started, unless the caller said it can do without that restriction.
- **Root may call it.** The CLI refuses root. Here a root caller names the
  account the target runs as.
- **There is no [isolation layer](/guide/isolation).** The target sees the
  host's mounts and processes. A policy that needs isolation is refused.

## Spawning a target

```rust
use bailey::embed::{Confinement, Restriction, Target, spawn};
use bailey::policy::{Access, FsRule, Policy};

let read = |path: &str| FsRule {
    path: path.into(),
    access: Access::READ | Access::EXECUTE,
    at: None,
};
let confinement = Confinement {
    policy: Policy {
        filesystem: vec![read("/usr"), read("/lib"), read("/lib64")],
        ..Policy::default()
    },
    allow_degraded: vec![Restriction::LandlockScoping],
    ..Confinement::default()
};
let mut target = Target::new("/usr/bin/id");
target.env.push(("PATH".into(), "/usr/bin".into()));

let mut run = spawn(&confinement, target)?;
for (restriction, reason) in run.report().degraded() {
    eprintln!("running without {restriction}: {reason}");
}
assert_eq!(run.wait()?.exit.code, 0);
```

`spawn` returns once the target is executing. The handle signals it through a
pidfd, so a reused process id is never signalled by mistake. `try_wait` polls,
`wait` blocks, and `kill` ends the whole cgroup when the caller gave one.
Dropping the handle leaves the target running, for the caller to reap.

## What the target gets

| Field of `Target` | What the target has |
| ----------------- | ------------------- |
| `program`, `args` | The path to execute. `PATH` is not searched. |
| `env` | Exactly these variables, and `BAILEY_SANDBOX`. |
| `cwd` | This directory, entered with the target's own identity. |
| `identity` | This user, group and list of groups, and no others. |
| `capabilities` | These capabilities, and no others, in every set. A program with file capabilities of its own gets only those of them that are named. |
| `descriptors` | These descriptors, by the number each has in the target. |

Standard input, output and error are `/dev/null` where they are not named, so
name them to send output to a log. A listening socket can be passed the same way,
as descriptor 3 for example. Signal handling starts out at its defaults, whatever
the caller ignores or blocks.

Some capabilities undo the confinement of whoever holds them, and asking to keep
one is refused: `CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_SYS_RAWIO`,
`CAP_SYS_PTRACE`, `CAP_BPF`, `CAP_SETPCAP`, `CAP_MAC_ADMIN` and
`CAP_MAC_OVERRIDE`.

A service that calls `memfd_create` needs `SyscallGroup::MemoryFiles` in
`syscall_groups`, since the [filter](/guide/enforcement#seccomp) refuses it
otherwise.

## The cgroup

Resource limits on memory, processes and processor time need a cgroup, and
bailey creates none for an embedding caller. Create a directory for this target
alone and name it in `Confinement::cgroup`. The caller needs write access to its
`cgroup.procs` and `cgroup.kill`. bailey writes the limits to it, and
the target joins it before it changes identity. The directory is yours, so
bailey never removes it.

## The network

A policy without any network access gives the target an empty network namespace,
with only a loopback of its own. No protocol reaches anything outside it.

A policy that allows some ports leaves the target on the host's network, where
Landlock limits TCP and nothing else. UDP and the other protocols stay open, so
such a spawn fails unless `allow_degraded` names
`Restriction::OtherProtocols`.

## Restrictions that can be missing

| `Restriction` | Missing when |
| ------------- | ------------ |
| `LandlockFilesystem` | The kernel has no Landlock, or an ABI below 5. |
| `LandlockNetwork` | The policy limits ports and the ABI is below 4. |
| `LandlockScoping` | The ABI is below 6. |
| `OtherProtocols` | The policy limits TCP to some ports, or the empty namespace cannot be made. |
| `BeneathGrant` | The policy denies a path beneath a granted one, or makes it read-only, which needs isolation. |
| `ResourceLimits` | The policy limits memory, processes or processor time, and no cgroup is given or its controllers are not enabled. |
| `BoundingSet` | The caller lacks `CAP_SETPCAP` and the target has network access. |
| `Seccomp` | The kernel refuses the filter. |

A read-only path that covers a whole grant takes writing from it. As with any
grant without write access, the target can still change the mode, group and
times of files it owns there, which Landlock does not cover.

The error of a refused spawn names each one that is missing and not allowed, as
far as that is known before the target is set up. Name in `allow_degraded` only those you have decided to
live without. The
[kernel requirements](/reference/kernel) say which kernel has which ABI.

## Confining in place

Supervisors such as runit, s6 and dinit watch the process they started. A
launcher that forks the service would have to stay around and pass every signal
on. `confine_in_place` confines the launcher itself, and `exec` turns it into
the service, which keeps the process id the supervisor knows:

```rust
use std::os::fd::AsFd;

use bailey::embed::{Confinement, Identity, Target, confine_in_place};

fn become_web(confinement: &Confinement) -> Result<(), Box<dyn std::error::Error>> {
    let mut target = Target::new("/usr/bin/web");
    target.identity = Some(Identity {
        user: 1001,
        group: 1001,
        groups: vec![50],
    });
    let log = std::io::stderr().as_fd().try_clone_to_owned()?;
    target.descriptors.push((2, log));
    let confined = confine_in_place(confinement, target)?;
    for note in confined.report().notes() {
        eprintln!("web: {note}");
    }
    Err(confined.exec().into())
}
```

The function returns only when something failed. Because the target's standard
error is the launcher's own, the launcher can still report that. The policy has
to let the service execute its program and read its libraries, as in the first
example.

Between the two calls the launcher already runs as the service's account under
its filter, so do little there beyond logging the report.

A failure says whether the process is still usable. After
`InPlaceError::Unchanged` it is as it was. After `InPlaceError::Changed` it is
partly confined and should exit. A process with more than one thread is refused,
since its other threads would stay unconfined.

## Before you rely on it

[Known limitations](/security/limitations#embedding) lists what a target can
still do when it runs as root or inherits a descriptor.
