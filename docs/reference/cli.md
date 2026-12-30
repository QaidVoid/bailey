# CLI reference

```
bailey <COMMAND>

Commands:
  run      Run a target under enforcement
  shell    Run a shell confined to this directory, covering everything it starts
  audit    Run a target under audit, recording its access and reconciling it
  ps       List the runs and environments that are live, by name
  kill     End a live run or environment by name, with every process in it
  changes  Review, commit or drop the workspace changes that runs kept
  env      Give coding agents environments that persist, in which they can run sandboxes of their own
  show     Resolve and print the effective policy for a target
  profile  Inspect bundled profiles and generate profiles from audit traces
  trust    Accept a discovered config file, or list what has been accepted
  untrust  Withdraw a config file's acceptance
  hook     Emit shell integration, so a directory's policy announces itself
  doctor   Report what this host can enforce, and what each gap costs
```

## `bailey run`

```
bailey run [OPTIONS] <TARGET> [ARGS]...
```

Resolves the policy for `TARGET`, runs any `pre_launch` hooks, launches the
target under enforcement, runs any `post_exit` hooks, and exits with the target's
exit status.

| Option | Description |
| --- | --- |
| `--name <NAME>` | Name the run, for [`bailey ps`](#bailey-ps) and [`bailey kill`](#bailey-kill). Refused when a live run holds the name. Defaults to one derived from the target |
| `-c, --config <FILE>` | Explicit config file, highest precedence |
| `--allow-read <PATH>` | Grant read access to a path, above every config layer. Repeatable |
| `--allow-write <PATH>` | Grant write access to a path. Repeatable |
| `--allow-exec <PATH>` | Grant execute access to a path. Repeatable |
| `--read-only <PATH>` | Keep a path read-only inside an allowed writable parent. Repeatable |
| `--deny <PATH>` | Deny a path outright, retracting any grant. Repeatable |
| `--allow-connect <PATH>` | Allow connecting to a UNIX socket at this path, reading and writing it. Repeatable. Unset or empty variables refuse the flag, and the session runtime directory is off limits |
| `--allow-net <PORT>` | Allow outbound TCP to this port, on any host. Repeatable |
| `--http-intercept <HOST>` | Intercept HTTP on a host, so the built-in broker terminates TLS and decides each request inside. Repeatable |
| `--http-allow <RULE>` | Allow an HTTP request, as `[METHOD] HOST[:PORT][/PATH]`, where a path ending in `*` bounds the prefix. Repeatable |
| `--http-deny <RULE>` | Deny an HTTP request, in the same form, ahead of every allowance. Repeatable |
| `--http-credential <BINDING>` | Attach a credential to an intercepted host, as `HOST AUTH SOURCE`, with `AUTH` one of `bearer`, `header:NAME`, and `SOURCE` one of `env:NAME`, `file:PATH`, `fd:N`. Repeatable |
| `--http-log <PATH>` | The append-only JSONL audit log of the built-in broker's decisions |
| `-p, --profile <NAME>` | Profile used as the base, bundled or your own. Repeatable, and each adds to the ones before it. Defaults to one that claims the target, else `untrusted` |
| `--proxy-net` | Ask for the private network namespace outright; the run is refused where the host cannot provide it |
| `--publish-port <PORT>` | Publish a sandbox TCP port at host `127.0.0.1:PORT`. Repeatable; needs the private namespace, isolation, and allowed egress |
| `--no-proxy-net` | Share the host's network namespace, with Landlock's TCP rules as the only restriction |
| `--egress-proxy <ADDR:PORT\|builtin>` | Restrict egress to a broker: one on the host at ADDR:PORT, or `builtin` for bailey's own broker, with the `--http-*` flags as its rules |
| `--no-isolate` | Run without namespace isolation, leaving Landlock and seccomp |
| `--no-terminal` | Give the program your terminal itself, in place of [one of its own](/guide/environment#the-terminal) |
| `--isolate` | Accepted and redundant: isolation is the default |
| `--overlay <PATH>` | Work on this directory copy-on-write, in place of the one the policy names. See [a copy-on-write workspace](/guide/workspace) |
| `--dry-run` | List what the target would change and drop it. Uses the overlay the policy names, or the working directory |
| `--explain` | Watch what the target tries and, if it fails, print the command that grants what the policy did not. Needs [an observer](/guide/audit#without-the-helper), and cannot be combined with `--json`. See [auditing a program](/guide/audit) |
| `--quiet` | Do not print what the run enforced |
| `-v, --verbose` | Also print how each layer is set up: what chose the network mode, what egress it admits, and what refuses nested namespaces |
| `--json` | Print what the run enforced as JSON to standard output, after what the target printed there |
| `--report <FILE\|fd:N>` | Write the same JSON to a file, or to a descriptor the caller opened. It is also written, with the reason, for a run that is refused. See [using bailey from scripts](/guide/scripts#the-report) |
| `--timeout <DURATION>` | End the run once this long has passed since the target was executed, and exit with 124. Seconds, or a number followed by `s`, `m` or `h`. See [timeouts](/guide/enforcement#timeouts) |

`ARGS` are passed to the target untouched, as the bytes they are. Bailey stops interpreting options at
the target, so `bailey run ./tool -c ./tool.conf` gives `-c ./tool.conf` to
`./tool`. Bailey's own options go before the target.

The `--http-*` flags describe the same layer as the `[http]` keys of the
[configuration reference](/reference/config.md), and set the same things: a
rule is `[METHOD] HOST[:PORT][/PATH]`, and a binding is one argument of the form
`HOST AUTH SOURCE`, where a config names each part in a key. A
credential or log passed here stands where you stand, so it is accepted
outright; the same keys in a project's `bailey.toml`, found by walking up the
directory tree, are refused even when that file is trusted, because the file
must not choose which of your secrets leave the machine.

A target with no `/` in it is looked up on `PATH`, the way a shell would, so
`bailey run curl` means what it appears to. A target that resolves to nothing is
an error rather than a policy for a file that does not exist.

The target executable is granted read and execute implicitly, as the lowest
config layer, so a binary outside the system paths runs without config. Any user
layer can retract that grant.

For `[[forward]]` entries with allowed egress, the private namespace they are
carried by is provided by automatic mode wherever the host can, and
`--proxy-net` asks for it outright. The namespace needs isolation, pasta, and
working unprivileged user namespaces, and a run that needs it where the host
cannot provide it is refused, naming what was missing. Only the configured TCP
loopback services are exposed, while the existing internet allowance is
retained and other host loopback services stay blocked. See
[network confinement](/guide/network).

For example, with an egress allowance in the policy, publish a sandbox dev
server on port 3800:

```sh
bailey run --publish-port 3800 /usr/bin/python3 -m http.server 3800 --bind 127.0.0.1
```

`--publish-port` is repeatable for both `run` and `shell`. It does not grant
egress. Publication is IPv4 TCP only and host-loopback-only, never LAN-facing.
Port 0 and ports matching either end of a forward are refused, as are host
mode, a broker, `--no-proxy-net`, `--no-isolate`, and denied egress.
Pasta, working unprivileged user namespaces, and `nft` are needed there; a
missing prerequisite or firewall installation failure refuses the run. Each
publication is reported before the target starts. Unrelated host loopback
services stay blocked. See [publishing a sandbox service](/guide/network#publishing-a-sandbox-service).

## `bailey shell`

```
bailey shell [OPTIONS]
```

Runs a shell under the policy resolved for the current directory. The
confinement is inherited, so every process started from that shell is covered by
the same policy without being invoked through bailey.

| Option | Description |
| --- | --- |
| `--name <NAME>` | Name the run, for [`bailey ps`](#bailey-ps) and [`bailey kill`](#bailey-kill). Refused when a live run holds the name. Defaults to one derived from the target |
| `--shell <PATH>` | The shell to run. Defaults to `$SHELL`, then `/bin/sh` |
| `-c, --config <FILE>` | Explicit config file, highest precedence |
| `--allow-read <PATH>` | Grant read access to a path, above every config layer. Repeatable |
| `--allow-write <PATH>` | Grant write access to a path. Repeatable |
| `--allow-exec <PATH>` | Grant execute access to a path. Repeatable |
| `--read-only <PATH>` | Keep a path read-only inside an allowed writable parent. Repeatable |
| `--deny <PATH>` | Deny a path outright, retracting any grant. Repeatable |
| `--allow-connect <PATH>` | Allow connecting to a UNIX socket at this path, reading and writing it. Repeatable. Unset or empty variables refuse the flag, and the session runtime directory is off limits |
| `--allow-net <PORT>` | Allow outbound TCP to this port, on any host. Repeatable |
| `--http-intercept <HOST>` | Intercept HTTP on a host, so the built-in broker terminates TLS and decides each request inside. Repeatable |
| `--http-allow <RULE>` | Allow an HTTP request, as `[METHOD] HOST[:PORT][/PATH]`, where a path ending in `*` bounds the prefix. Repeatable |
| `--http-deny <RULE>` | Deny an HTTP request, in the same form, ahead of every allowance. Repeatable |
| `--http-credential <BINDING>` | Attach a credential to an intercepted host, as `HOST AUTH SOURCE`, with `AUTH` one of `bearer`, `header:NAME`, and `SOURCE` one of `env:NAME`, `file:PATH`, `fd:N`. Repeatable |
| `--http-log <PATH>` | The append-only JSONL audit log of the built-in broker's decisions |
| `-p, --profile <NAME>` | Profile used as the base. Repeatable |
| `--proxy-net` | Ask for the private network namespace outright; the run is refused where the host cannot provide it |
| `--publish-port <PORT>` | Publish a sandbox TCP port at host `127.0.0.1:PORT`. Repeatable; needs the private namespace, isolation, and allowed egress |
| `--no-proxy-net` | Share the host's network namespace, with Landlock's TCP rules as the only restriction |
| `--egress-proxy <ADDR:PORT\|builtin>` | Restrict egress to a broker: one on the host at ADDR:PORT, or `builtin` for bailey's own broker, with the `--http-*` flags as its rules |
| `--no-isolate` | Run without namespace isolation, leaving Landlock and seccomp |
| `--no-terminal` | Give the program your terminal itself, in place of [one of its own](/guide/environment#the-terminal) |
| `-v, --verbose` | Also print how each layer is set up |
| `--overlay <PATH>` | Work on this directory copy-on-write, in place of the one the policy names. See [a copy-on-write workspace](/guide/workspace) |
| `--dry-run` | List what the target would change and drop it. Uses the overlay the policy names, or the working directory |

Network options have the same behavior as for `bailey run`. Online TCP forwards
need the private namespace, which automatic mode arranges where the host can;
missing prerequisites refuse the launch. Broker mode is
also fail-closed and cannot be combined with forwards, publications, or
`--no-isolate`.
Asking for the private network does not add connectivity when policy denies
egress. See [network confinement](/guide/network).

The launch directory is granted read, write, and execute as the lowest layer, so
a shell is useful in a directory with no config; any layer can retract it. The
shell gets a private home derived from that directory, and its environment
carries `BAILEY_SANDBOX`, `BAILEY_SANDBOX_NET`, and `BAILEY_SANDBOX_DIR`.

The quick-grant flags describe the highest config layer there is, above
`--config`, and need no file and no trust step: you typed them, which is the
same standing an explicit config has. A relative path resolves against the
working directory, so `--allow-write .` means where you are. An unset variable
in a flag path is an error rather than a grant that quietly matches nothing.
`--allow-connect` is stricter still, because a socket is a door into another
program: an unset or empty variable, a variable that lands on a directory, or
an entry that lands on the session runtime directory refuses the flag instead
of granting nothing.

What was enforced is printed before the shell takes the terminal, rather than on
exit as `run` does. Exits with the shell's status. See
[a confined shell](/guide/shell).

## `bailey audit`

```
bailey audit [OPTIONS] <TARGET> [ARGS]...
```

Runs the target while recording its filesystem and network access, then prints the
`bailey run` command that grants what the current policy does not, and what is left
for you to judge.

| Option | Description |
| --- | --- |
| `--name <NAME>` | Name the run, for [`bailey ps`](#bailey-ps) and [`bailey kill`](#bailey-kill). Refused when a live run holds the name. Defaults to one derived from the target. Not available with `--unconfined` |
| `-c, --config <FILE>` | Explicit config file |
| `-p, --profile <NAME>` | Profile used as the base, as for `run`. Repeatable |
| `--allow-*`, `--read-only`, `--deny`, `--http-*`, `--proxy-net`, `--no-proxy-net`, `--publish-port`, `--egress-proxy` | The grant and network flags of [`bailey run`](#bailey-run), so that an audit sees the policy of a run that was given them |
| `--save-trace <FILE>` | Write the recorded trace as JSON |
| `--unconfined` | Run with no confinement at all, reported when used |
| `--observer <AUTO\|EBPF\|SECCOMP>` | Who records. `auto` (the default) starts the privileged helper and falls back to the unprivileged seccomp observer, loudly, when it cannot run. `ebpf` fails without the helper. `seccomp` never uses the helper; it needs Linux 5.5+ and records less: no kernel-internal opens, and every observed open, exec and connect waits for bailey |
| `--timeout <DURATION>` | End the target once this long has passed since the target was executed, and exit with 124. Seconds, or a number followed by `s`, `m` or `h`. Not available with `--unconfined`. See [timeouts](/guide/enforcement#timeouts) |

The resolved policy applies during an audit; the accesses it denies are recorded
rather than permitted. `--unconfined` lifts that, and needs `--observer ebpf`:
the seccomp observer observes through the very filter `--unconfined` would
lift, so the two cannot combine.

The seccomp observer records outbound connects only for IPv4 and IPv6
(`AF_INET`, `AF_INET6`); other address families, including UNIX sockets, are
not recorded. The eBPF observer records the same IPv4 and IPv6 coverage.

A path that was opened relatively cannot always be resolved after the fact. It is
then reported, but neither the command nor a generated profile grants it. See [auditing a program](/guide/audit).

Unlike `run`, audit does not isolate. The recorder needs the target held at
`exec`, and that stop is not inherited across the fork that puts it in a PID
namespace, so `--isolate` is rejected with an explanation rather than ignored.

An audit runs in the host's network, so a private network or a broker is reported as
not applied, and a port to publish is one the target may bind. A policy with a
workspace overlay is refused, because the target would write the real directory.

Audit needs one of its two observers: the privileged helper for eBPF, or just
Linux 5.5+ for the seccomp fallback. See [installation](/guide/installation)
and [without the helper](/guide/audit#without-the-helper).

## `bailey ps`

```
bailey ps [--json]
```

Lists your live runs: name, the bailey process that started the run, the
target's process, how long the run has lasted, how long its timeout leaves it,
whether it is isolated, and its command. A run whose hooks or helpers are still
starting has no target yet and shows as `starting`.

Running [environments](#bailey-env) are listed too, with the process that holds
them and their project.

`--json` prints one array with an object per run, with the fields `kind`, `name`,
`pid`, `target_pid`, `started`, `deadline`, `isolated`, `command` and `cwd`.
`kind` is `run` or `environment`.
Times are seconds since the Unix epoch. `target_pid` and `isolated` are null
while the run is starting, and `deadline` is null without a timeout.

### Names

`--name` names a run started by `run`, `shell` or `audit`. A name is up to 64
letters, digits, dots, dashes and underscores, and starts with a letter or
digit. A run whose name is taken by a live run is refused before its hooks run.

Without `--name`, the name is the target's file name, so `bailey run
/usr/bin/python3 app.py` is `python3`. When that is taken, `-2`, `-3` and so on
are tried up to `-999`.

Runs are registered in `$XDG_RUNTIME_DIR/bailey/runs`, with `/run/user/<uid>` as
the runtime directory when the variable is unset, or in `/tmp/bailey-<uid>/runs`
where there is no runtime directory private to you. `bailey ps` and
`bailey kill` look in both. Commands given different values of
`XDG_RUNTIME_DIR` do not see each other's runs.

Some runs are not registered. They say so, and refuse `--name`:

- a run started inside a sandbox,
- an audit with `--unconfined`,
- a run for which neither directory can be made private to you.

A run without `--name` also goes on unregistered when every name derived from
its target is taken.

## `bailey kill`

```
bailey kill [--signal <SIG>] <NAME>
```

Ends the run called `NAME` with SIGKILL, and exits once that is sent. An
isolated run ends with everything in its PID namespace, and a run in a cgroup of
its own with everything in that. A run with neither loses its target only, and
the command warns that processes the target started may survive.

`--signal` delivers a signal to the target alone instead, so it can shut down on
its own terms. The signal is a name such as `TERM` or `SIGTERM`, or a number.

A run that is still starting is refused. So is a name nothing live holds.

Where no run holds the name and an environment does, the environment is stopped,
as `bailey env stop` would. It cannot be sent a signal.

## `bailey changes`

```
bailey changes list
bailey changes show [ID]
bailey changes diff [ID]
bailey changes commit [--except <PATH>] [--theirs <PATH>] [ID] [-- <PATH>...]
bailey changes discard [--except <PATH>] [ID] [-- <PATH>...]
```

Works on the layers that runs with a
[copy-on-write workspace](/guide/workspace) kept.

| Command | Description |
| --- | --- |
| `list` | List every kept layer, newest first |
| `show` | List every path the layer changes, and where it is stored |
| `diff` | Compare its files with the project, using the system `diff` |
| `commit` | Write it to the project and drop it. Refused, with nothing written, where a path it touches changed in the project too |
| `discard` | Delete it |

Paths after `--` select what is at or beneath them, and the rest stays in the layer.

| Option | Description |
| --- | --- |
| `--except <PATH>` | Leave out what is at or beneath this path. Repeatable |
| `--theirs <PATH>` | Take the layer's version of this path although the project changed there too. What the project had is kept, and the command says where. Repeatable |

`ID` is a name from `list`. Without it, the newest layer made from the current
directory is used. When there is none, the layers are listed and the command
fails.

A layer listed as `partial` is one whose commit began and did not complete. It
can be shown, compared and discarded, and it cannot be committed. One listed as
`interrupted` was [on the disk](/guide/workspace#a-layer-on-the-disk) when its bailey was
killed, and is settled like any other.

## `bailey cache`

```
bailey cache list
bailey cache clear [NAME]
```

Works on the [shared caches](/guide/profiles#sharing-caches).

| Command | Description |
| --- | --- |
| `list` | List each with its size, and the environments that were last started with it |
| `clear` | Delete all that one holds, or that every one holds without a name. One that a running sandbox uses is left as it is, and the command names that sandbox and fails |

## `bailey env`

```
bailey env create [OPTIONS] [NAME]
bailey env update [OPTIONS] [NAME]
bailey env enter [--quiet] [NAME] [-- <COMMAND>...]
bailey env list
bailey env diff [--ignored] [NAME]
bailey env apply [--ignored] [--except <PATH>] [--theirs <PATH>] [NAME] [-- <PATH>...]
bailey env reset [--except <PATH>] [NAME] [-- <PATH>...]
bailey env stop [NAME]
bailey env remove [--force] <NAME>
```

Keeps [environments](/guide/agent-environments) that persist between sessions, in
which programs may build sandboxes of their own.

| Command | Description |
| --- | --- |
| `create` | Create one for the current directory. `--profile` names the base of its policy, `untrusted` by default |
| `update` | Change what it is started with. The flags given replace all it had. The profiles stay unless one is named |
| `enter`, `exec` | Run a command in it, or your shell, starting it if needed. Exits with the command's status |
| `list`, `ls` | List each with its state, its disk use, its project, and why it stopped |
| `diff` | Compare the changed files with the project, using the system `diff` |
| `apply` | Write the changes to the project. Refused, with nothing written, where a path it touches changed too |
| `reset` | Drop the changes and keep the home |
| `stop` | End every process in it |
| `remove`, `rm` | Delete it with its home. Refused while it holds changes that were not applied and are not ignored, unless `--force` is given |

`--live` for `create` and `update` has the environment [write the project
itself](/guide/agent-environments#working-on-the-project-itself). `diff`, `apply` and `reset`
then have nothing to work on and refuse.

Without a name, `create` uses the name of the directory. The other commands use the
environment of the current directory or of the nearest one above it, and fail with a
list if there are several. `remove` always needs a name.

`apply` and `reset` take the paths and options of [`bailey changes`](#bailey-changes), and
what is not selected stays pending.

`diff` and `apply` leave out what the project's `.gitignore` files and `.git/info/exclude`
ignore, and say how much that is. `--ignored` takes it along, and so does naming its path.
`reset` drops it with the rest.

`update`, `apply`, `reset` and `remove` need the environment stopped. A name holds
letters, digits, dots, dashes and underscores.

`create` and `update` take the grant and network flags of [`bailey run`](#bailey-run),
such as `--allow-read`, `--allow-net` and `--publish-port`. They are kept with the
environment and apply above every config file each time it starts. A file named with
`--config` is kept as it was at that moment, because it applies without being trusted
and an agent may be able to change it. Run `update` to take over a later version.
Flags that no start could use are refused.

`--containers` gives the environment the ids that the host assigns to you, so that
[Podman works in it](/guide/containers). It is kept like the other flags, and refused with
the reason where the host has no such ids.

`enter` says what holds in the environment and what does not. `--quiet` leaves that
out. `--no-terminal` gives the command your terminal itself. The session starts in the directory you are in when that is within the
project, and in the project otherwise.

## `bailey show`

```
bailey show [OPTIONS] <COMMAND>...
```

Takes what [`bailey run`](#bailey-run) takes, so replacing `run` with `show` prints what
that run would get. Options go before the target. What follows it belongs to the target.

Prints the profile base, every config file that was found in precedence order,
and the merged policy, including the workspace overlay with what set each part of
it, the hooks it will run outside the sandbox and
the network decision a run with the same invocation would make, refusal
included. Exits 0.

| Option | Description |
| --- | --- |
| `-c, --config <FILE>` | Explicit config file |
| `-p, --profile <NAME>` | Profile used as the base. Repeatable |
| `--allow-*`, `--read-only`, `--deny`, `--http-*`, `--proxy-net`, `--no-proxy-net`, `--publish-port`, `--egress-proxy` | The grant and network flags of [`bailey run`](#bailey-run), so that what is shown is what a run with the same invocation gets |

A discovered file that did not apply is listed with the reason, followed by the
command that would accept it, so the policy explains its own gaps.

## `bailey trust`

```
bailey trust <PATH>
bailey trust --list
```

Accepts a discovered config file, recording it as it currently reads, so that
discovery may apply it. With `--list`, prints each accepted path and whether it
still applies: `ok`, `changed`, `not yours`, `writable`, or `unreadable`.

A file owned by another user, or writable by group or by everyone, is refused.
So is one that could not apply, with what is wrong in it.

The commands a config will run outside the sandbox are printed before the file
is accepted: its `pre_launch` and `post_exit` hooks, named by key. A hook runs
as you, unconfined, before any layer of the sandbox is built, so accepting the
file is accepting those too. See [lifecycle hooks](/guide/hooks).

## `bailey untrust`

```
bailey untrust <PATH>
```

Withdraws acceptance, so the file stops contributing. Exits non-zero if the path
was not accepted in the first place.

See [trusting a config](/guide/trusting-a-config).

## `bailey hook`

```
bailey hook fish [--ask | --enter] [--wrap]
bailey hook bash [--ask | --enter] [--wrap]
bailey hook zsh [--ask | --enter] [--wrap]
bailey hook status [--porcelain]
bailey hook list-wrapped
```

Emits shell integration code to evaluate from your shell config. Entering a project
that has an environment or a `bailey.toml` then announces it, once.

| Option | Description |
| --- | --- |
| `--ask` | Offer to enter a confined shell rather than only mentioning one. Never offers to trust a config |
| `--enter` | Enter the one environment of the project, or a shell under a config you trusted, on arrival. `exit` leads back |
| `--wrap` | Define a function for each program your own profiles claim with `applies_to` |

`bailey hook status` prints what the hook would say about the current directory,
and is what the emitted code calls. `--porcelain` puts a state, the project and the
command that enters it before the message, with tabs between them.
`bailey hook list-wrapped` names the programs `--wrap` shadows.

With `BAILEY_HOOK=off` in the environment it says nothing.

A shell with no integration is refused rather than given untested code. See
[shell integration](/guide/hook).

## `bailey doctor`

Reports what this host can enforce and what each gap costs: the Landlock ABI and
which policy elements it covers, user namespaces, cgroup delegation, kernel BTF,
whether a workspace overlay and environments work, whether the private network mode is available,
with what automatic mode will do as a result, and which audit observer is available: whether the helper
can actually load its programs, and whether the seccomp fallback is possible.
See [knowing what was enforced](/guide/diagnostics).

## `bailey completions <shell>` and `bailey man`

Emit a shell completion script or a man page, generated from the command
definitions.

## `bailey profile list`

Lists the bundled profiles with their descriptions, marking the default base, and
then any profiles of your own with the file each came from.

## `bailey profile show`

```
bailey profile show <NAME>
```

Prints a profile's TOML, bundled or your own, so it can be copied and edited.

## `bailey profile generate`

```
bailey profile generate --trace <FILE> --target <PATH> [OPTIONS]
```

Reads a saved trace, diffs it against the resolved policy for `--target`, and
writes a deny-by-default profile to stdout granting the routine findings.

| Option | Description |
| --- | --- |
| `--trace <FILE>` | Trace written by `audit --save-trace` |
| `--target <PATH>` | The target the trace was recorded for |
| `-c, --config <FILE>` | Explicit config file used when resolving the base policy |
| `-p, --profile <NAME>` | Profile used as the base when resolving. Repeatable |
| `--include-high-risk` | Include network egress and credential access |
| `--accept-truncated` | Generate from a trace known to be missing events |

High-risk findings are excluded unless `--include-high-risk` is given, and the
number excluded is reported on stderr. That flag does not include `/`, your
home, or credential paths: they are never generated, whatever the flags, and
are named on stderr when a trace touches them.

## Environment variables

| Variable | Effect |
| --- | --- |
| `BAILEY_CGROUP_ROOT` | Cgroup to create runs in, when the search finds the wrong one |
| `XDG_CONFIG_HOME` | Location of the global config, `$XDG_CONFIG_HOME/bailey/config.toml` |
| `XDG_STATE_HOME` | Location of the trust store, `$XDG_STATE_HOME/bailey/trusted.toml`, of kept workspace changes, `$XDG_STATE_HOME/bailey/changes`, and of environments, `$XDG_STATE_HOME/bailey/envs` |
| `XDG_DATA_HOME` | Location of private homes, `$XDG_DATA_HOME/bailey/<target>/home` |
| `HOME` | Used for `~` expansion in config, and for the global config fallback |

Set by bailey, inside the sandbox:

| Variable | Meaning |
| --- | --- |
| `BAILEY_SANDBOX` | `1` in every confined run |
| `BAILEY_SANDBOX_ROOT` | `private` where the run or the one around it built a root of its own |
| `BAILEY_SANDBOX_NET` | `isolated`, `broker`, or `host`, the network the run was given |
| `BAILEY_SANDBOX_DIR` | The directory a confined shell resolved its policy for |

Set for hook commands:

| Variable | Where |
| --- | --- |
| `BAILEY_EXIT_CODE` | `post_exit` hooks |

## Exit status

`bailey run`, `bailey shell`, `bailey audit` and `bailey env enter` exit with the
target's status. A target killed by a signal reports `128 + signal`, as a shell does,
so SIGKILL reads as 137. When the target did not decide the status, these commands
use one of the following:

| Status | Meaning |
| --- | --- |
| 124 | `--timeout` ended the run |
| 125 | Bailey failed. The options or the policy were not valid, or the sandbox could not be made |
| 126 | The target was found and could not be executed |
| 127 | The target was not found |

A target can exit with any of these on its own. The [report](/guide/scripts#the-report)
says which of the two it was, in `status_from`.

A run whose workspace changes could not be committed, or not be kept, exits with
1 when the target's own status was 0. The `exit_code` in the JSON summary stays
the target's.

The other commands exit with 1 when they fail, and with 2 when their options are not
valid. A failure of bailey comes with a message on stderr prefixed `bailey:`.
