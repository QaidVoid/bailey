# Troubleshooting

Almost every problem is the same problem: the policy is missing something. These
are the shapes it takes.

## The program does not start at all

```
bailey: io error: Permission denied (os error 13)
```

Bailey could not exec the target. The target is granted implicitly, so this means
a config layer retracted that grant. `bailey show <target>` prints the denials;
bailey also warns up front when the policy denies the target itself.

## The program starts and immediately fails

Usually a missing library, config file, or device. Confirm what the policy actually
is:

```sh
bailey show ./program
```

Check that the layer you expected is listed. Each is labelled with the walk that
found it, `target` or `working dir`, which is usually enough to explain a config
that did not apply.

Then run it again and let bailey say what the policy did not grant it:

```sh
bailey run --explain ./program
```

The output ends with the command that grants it. See
[auditing a program](/guide/audit).

Without any observer (no helper, and a kernel older than the seccomp fallback
needs), `strace -f -e trace=file ./program` outside the sandbox gives you a
rougher version of the same answer.

## Something that exists says "No such file or directory"

```
/bin/sh: /home/you/.local/share/bun/bin/pi: No such file or directory
```

The path is right there on the host, so this reads as nonsense. It usually means
a **symlink whose target you did not grant**. Modern toolchain installers put a
farm of links on your `PATH` pointing into a store somewhere else:

```sh
readlink -f "$(command -v pi)"
# /home/you/.local/share/bun/install/global/node_modules/.../dist/cli.js
```

Granting the `bin` directory grants the links. Their targets are elsewhere, so
under isolation they are absent, and following one lands on nothing. Grant both:

```toml
[filesystem]
read = ["~/.local/share/bun/bin", "~/.local/share/bun/install/global/node_modules"]
execute = ["~/.local/share/bun/bin", "~/.local/share/bun/install/global/node_modules"]
```

`bun`, `mise`, `npm`, `pnpm`, and `nvm` all have this shape, and a version
manager adds a second hop: `.../node/latest/bin/node` is itself a link to
`.../node/26.7.0/bin/node`.

::: tip A symlinked target is fine
This applies to links a program follows at run time. The target you name on the
command line is bind-mounted, and a bind follows the link, so
`bailey run ~/.local/bin/some-link` works without granting anything extra.
:::

## An interpreter is not found

```
env: 'node': No such file or directory
```

A `#!/usr/bin/env foo` script looks for `foo` on `PATH`, and the sandbox `PATH`
is `/usr/local/bin:/usr/bin:/bin` rather than yours. An interpreter installed
under your home is not on it, so the script never finds it.

```toml
[filesystem]
read = ["~/.local/share/mise/installs/node/26.7.0"]
execute = ["~/.local/share/mise/installs/node/26.7.0"]

[env]
path = ["~/.local/share/mise/installs/node/26.7.0/bin"]
```

The [toolchain profiles](/guide/profiles#toolchains) do this for the common version
managers, so `--profile mise` is enough here. `path` is better than passing your own
`PATH` through, which would name directories the policy does not grant.

Neither `--explain` nor `bailey audit` can help you find this one: a program that
never looks somewhere opens nothing there, so there is nothing to record.

## A `bailey.toml` next to the program is ignored

```
bailey: not applying `/home/you/src/thing/bailey.toml`: you have not trusted it
bailey:   bailey trust /home/you/src/thing/bailey.toml
```

A discovered config applies only once accepted, because a file found by walking a
directory can have arrived with the code being confined. Run the command in the
second line. If it says the file changed instead, it was edited since you
accepted it: read the change and accept it again. See
[trusting a config](/guide/trusting-a-config).

## Landlock is not enforcing

```
bailey: warning: Landlock is not enforced by this kernel
```

The kernel has no Landlock support, or it is not enabled. Check:

```sh
grep landlock /sys/kernel/security/lsm
```

If it is absent, Landlock needs to be in the kernel's `lsm=` list. Bailey still
applies seccomp and cgroups, but the filesystem and network policy is not being
enforced.

## Isolation is skipped

```
bailey: warning: unprivileged user namespaces unavailable; running without namespace isolation
```

Unprivileged user namespaces are disabled or blocked by a security policy such as
AppArmor. The run continues with Landlock and seccomp. To check:

```sh
cat /proc/sys/user/max_user_namespaces
sysctl kernel.unprivileged_userns_clone 2>/dev/null
```

## Resource limits are skipped

```
bailey: warning: resource limits not applied: ...
```

There is no writable delegated cgroup v2 for your session. On a systemd system,
running inside a user session usually provides one; running from a bare TTY or an
unusual init may not.

On a systemd host, bailey asks the user manager for a delegated scope instead.
`bailey doctor` names whatever stopped that, and each reason has its own
remedy:

- systemd is not init, or there is no user manager: there is nothing to ask.
  `BAILEY_CGROUP_ROOT` pointing at a delegated directory is the way out.
- bailey runs outside the user manager's tree, as anything started from an SSH
  or TTY login does: such a login's processes sit in a session scope the
  manager cannot move them out of. Start the shell under the manager with
  `systemd-run --user --pty $SHELL`, and runs from it can be given a scope.
- The user manager does not linger: `loginctl enable-linger` starts a manager
  that runs without a session, which is what lets bailey hand the scope back
  after the run instead of taking detached jobs (`tmux`, `nohup`) down at the
  last logout with it.
- No private socket at `$XDG_RUNTIME_DIR/systemd/private`, or one not owned and
  served by your uid: the manager bailey would ask is not the caller's own, and
  nothing is sent to one it cannot prove is.

## Relative paths fail

```
cat: ./file.txt: No such file or directory
```

The target keeps the directory you invoked it from, but under isolation that
directory only exists inside the sandbox if the policy grants it, or something
beneath it. Where it does not, the run says so and starts in the private home
instead:

```
bailey: warning: the target cannot see the current directory, so it starts in its
private home, /home/you/.local/share/bailey/tool/home. Pass `--allow-read .` to show it the
directory, and `--allow-write .` to let it change files there.
```

Grant the directory, and the relative path resolves. If only a part of the directory
is granted, the target starts there and sees that part alone. The run says that too.

## The audit helper will not start

```
bailey: audit helper did not start; it needs CAP_BPF and CAP_PERFMON
```

Bailey found a trusted helper and started it, but it sent no greeting. That is
almost always missing capabilities. Check them:

```sh
getcap /usr/local/bin/bailey-bpf-helper
sudo setcap cap_bpf,cap_perfmon+ep /usr/local/bin/bailey-bpf-helper
```

When no helper is trusted at all, the message is `no trusted
bailey-bpf-helper` instead, followed by why each of the two accepted paths was
refused. Bailey only accepts `/usr/local/bin/bailey-bpf-helper` or
`/usr/bin/bailey-bpf-helper`, root-owned and not group or world writable, in
directories that are root-owned and not writable by anyone else. A helper on
`PATH` or beside the `bailey` executable is ignored. `bailey doctor` names each
path and why it was refused.

A missing helper does not stop an audit: bailey falls back to the unprivileged
seccomp observer and says so. Follow that warning back to the helper if you
want the fuller trace, or pass `--observer seccomp` deliberately. Use
`--observer ebpf` to fail instead of falling back.

## A network rule seems to do nothing

Look at the `mode` line of `bailey show`. In a network of the run's own, which is the
default where the kernel allows one, the rules hold for every protocol. With
`mode = "host"`, or where bailey had to fall back to it, only TCP connections and
ports to bind are restricted, and UDP, QUIC and DNS are not. See
[network modes](/guide/network).

A rule with no `port` no longer fails quietly: it is a resolution error naming
the layer.

## A `deny` seems to do nothing

Check whether the run had the isolation layer. A denial nested inside a granted
directory is enforced by covering the path over, which needs the mount namespace,
so under `--no-isolate` the run says:

```
bailey: warning: `/home/you/.ssh` is denied but nested under a granted path, and
is not enforced without namespace isolation. Drop `--no-isolate`, or grant the
specific subdirectories you need instead of granting the parent.
```

`bailey show <target>` marks the same paths `(nested under a grant: needs
isolation)`. Isolation is the default, so this is usually a `--no-isolate` you
did not mean to keep.

Where you do need `--no-isolate`, grant the specific children instead of granting
a parent and carving out an exception:

```toml
[filesystem]
# Under --no-isolate, does not protect ~/.ssh:
# read = ["~"]
# deny = ["~/.ssh"]

# Does, everywhere:
read = ["~/Documents", "~/Downloads"]
```

A `read_only` island has the same shape: it is a read-only mount, so it needs the
same layer and warns the same way.
