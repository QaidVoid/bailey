# Environment and private storage

Access control decides what a program may reach. This page is about what it is
handed before it starts, which is a separate question with the same stakes: an
inherited `SSH_AUTH_SOCK` is a live credential that no filesystem rule can take
back.

## The environment is built, not inherited

A target starts with an empty environment. Bailey then adds a small base set, and
nothing else crosses from your shell unless you name it.

```sh
AWS_SECRET_ACCESS_KEY=hunter2 bailey run /usr/bin/env
```

```
HOME=/home/you/.local/share/bailey/env/home
LANG=C.UTF-8
LOGNAME=you
PATH=/usr/local/bin:/usr/bin:/bin
SHELL=/bin/bash
TERM=xterm-256color
USER=you
```

The base set is `PATH` (a sandbox-appropriate one, not yours), `HOME`, `TMPDIR`
where a private `/tmp` applies, the locale and terminal variables `TERM`, `LANG`,
`LC_*`, `USER`, `LOGNAME`, `SHELL`, and `TZ`, and two variables naming the
sandbox itself:

| Variable | Meaning |
| --- | --- |
| `BAILEY_SANDBOX` | `1`, in every confined run |
| `BAILEY_SANDBOX_ROOT` | `private`, where the run or the one around it built a root of its own |
| `BAILEY_SANDBOX_NET` | `isolated` when the run has a network namespace of its own with no route off the host, `broker` when its egress is held to an `--egress-proxy` broker, `host` when it shares yours |

These are what let a bailey run *inside* a sandbox report what it inherited
rather than guess, and what lets your prompt show that a shell is confined. They
are ordinary variables: `deny` removes them like any other.

`bailey show <target>` prints the exact environment a target will receive, and
where each variable came from.

## Passing variables through

```toml
[env]
pass = ["STEAM_COMPAT_DATA_PATH", "MANGOHUD*"]
set = { RUST_LOG = "debug" }
path = ["~/tools/bin"]
deny = ["TERM"]
# reset = true    # discard everything lower layers passed or set
```

- **`pass`** forwards a variable from the caller. A trailing `*` matches by
  prefix.
- **`set`** defines a variable outright, whatever the caller has.
- **`path`** puts directories in front of `PATH`. It takes a grant as well, since a
  directory the target cannot run programs from is left out.
- **`deny`** removes a variable from the final environment, including one from
  the base set or from a lower layer.

An allowlist is the only model where adding a new secret to your shell profile
does not silently widen every sandbox you already configured.

## Display and audio variables follow their grants

`WAYLAND_DISPLAY`, `XDG_RUNTIME_DIR`, `PULSE_SERVER`, and `XDG_SESSION_TYPE` are
passed when the policy grants your session's runtime directory, or when a
`connect` entry names a socket beneath it. `DISPLAY` and `XAUTHORITY` are passed
when `/tmp/.X11-unix` is granted, or when a `connect` entry names a socket in it.

The variable without the socket is useless, and the socket without the variable
is a program that cannot find its display, so bailey derives one from the other.

When the policy
[relays service sockets](/guide/desktop) instead of granting the directory, the
same variables are set by a different road: `XDG_RUNTIME_DIR` names a per-run
directory the target owns, the relayed sockets appear at their usual paths
inside it, and each named service sets the variables that point a program at
it.

## The private home

Each target gets its own home directory at
`$XDG_DATA_HOME/bailey/<target>/home`, created on first use, and `HOME` names it.
Programs write their settings and save data there; your real home stays
unreachable.

```sh
bailey run ./program        # writes land in the private home
```

It persists between runs, so settings and saves survive. Under isolation, which
is the default, it is mounted at the path your real home would have, so a program
that hard-codes `/home/you/.config/...` still writes inside the sandbox. Under
`--no-isolate` it stays at its own path, and only `HOME` points at it.

Two targets with the same file name share a private home. Override the location
per target:

```toml
home = "~/games/thegame/home"
```

To opt out entirely and give a program your real home, grant the home itself:

```toml
[filesystem]
read = ["~"]
```

Only a grant on the home directory itself, or on an ancestor of it, does that. A
grant on something *inside* your home, such as a project directory, leaves the
private home in place, and under isolation that granted path appears within it.
Most programs live under your home, and the target is granted implicitly, so the
narrower rule is what keeps the private home from switching itself off.

A grant inside the home keeps the rights it was written with. The private home is
granted read-write, because a program has to be able to write its own home, and
Landlock rights only add, so a path granted read-only beneath it would inherit
that write right. Bailey remounts those paths read-only inside the sandbox, which
the VFS enforces whatever Landlock says:

```toml
[filesystem]
read = ["~/.config/nvim"]   # readable in the sandbox, and not writable
```

## Private temporary storage

Under isolation, `/tmp` and `/dev/shm` are fresh tmpfs mounts private to the run.
The host's `/tmp` is not visible, nothing written there reaches the host or
another sandbox, and everything is discarded when the run ends. Under
`--no-isolate` the host's `/tmp` is what the program gets.

```toml
[resources]
tmp_size = "256MiB"     # default 64MiB
shm_size = "512MiB"     # default 256MiB
```

The shared `/tmp` is a world-writable channel between every program on your
machine, which is where cross-application snooping and symlink games live, so a
sandbox that shares it has left a side door open.

::: warning A grant under /tmp turns it off
If the policy grants any path under `/tmp`, bailey does not provide a private
`/tmp`. Making the private one usable means granting it read-write, and Landlock
rights only add, so that grant would silently widen a narrower grant on a path
that happens to live under `/tmp`.
:::

## The terminal

Where you run a program from a terminal, an isolated program gets a new one inside the sandbox.
bailey carries what you type and what it prints between the two. Yours is never passed on, so
nothing that the program starts can read from it later or change its modes.

Keys work as they do without bailey. ^C interrupts the program, and ^Z suspends the run until
you type `fg`. Editors, password prompts and changes of the window size work too. A program can
open more terminals without a grant, so `tmux` and `script` work, and it sees none of the host's.

Only the streams that are your terminal are replaced. One that is another terminal, as in
`2>/dev/pts/7`, is passed as it is. In `bailey run ./tool > file` the output is the
file itself. In a pipeline such as `bailey run ./tool | less`, your terminal is left alone until
the program reads from it, so the keys you press are for `less`. The same holds for a run in
the background, and for one whose input is not the terminal.

`--no-terminal` gives the program your terminal itself, for one that needs it. The summary says
so. `--no-isolate` does the same, because the new terminal is part of the rebuilt world.

What you type [ahead](/security/limitations#what-you-type-ahead-goes-to-the-program) while a
program runs is for that program.

## The working directory

A target starts in the directory you invoked it from, so relative paths behave as
they do outside the sandbox. Under isolation that directory only exists inside
the sandbox if the policy grants it, or something beneath it. In the second case the
target sees only what is granted there. Where there is neither, the target starts in
its private home and the run says so:

```
bailey: warning: the target cannot see the current directory, so it starts in its
private home, /home/you/.local/share/bailey/tool/home. Pass `--allow-read .` to show it the
directory, and `--allow-write .` to let it change files there.
```
