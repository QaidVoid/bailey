# Environments for coding agents

A coding agent works on a project for days, installs tools, keeps a login, and
often starts a sandbox of its own around the commands it runs. An ordinary run
forgets everything when it ends and refuses that inner sandbox. An environment
does neither: it stays between sessions, and the programs in it may build
sandboxes.

```sh
cd ~/projects/thing
bailey env create
bailey env enter                  # a shell
bailey env enter -- agent-cli     # or a command
bailey env diff
bailey env stop
bailey env apply
```

An environment is called after its directory, and the commands find it from there. Give
each a name to have several for one project, as in `bailey env create review` and
`bailey env enter review`.

The agent sees the project at its usual path. What it changes goes to a layer on
your disk, and the real directory stays as it is until you apply the layer.

## Working on the project itself

A layer suits an agent whose work you review. For your own work inside, make a live
environment:

```sh
bailey env create --live
```

It writes the real directory, so each change is there at once on both sides, and there is
nothing to apply. Everything else about the environment stays the same, and nothing outside
the project can be written. `bailey env update --live` turns an environment without pending
changes into a live one, and `update` without the flag turns it back. A config file cannot
ask for it.

What you give up is the review. A program in it can change a file that a tool on your
machine runs by itself, such as `.git/config`, a git hook or a `mise.toml`. bailey names
[such files](/guide/workspace#files-that-run-by-themselves) when a session ends, if they
changed since the environment started. What a program does after its session is named when
you stop the environment, or at the next session. That tells you afterwards and prevents
nothing. bailey does not look in `node_modules`, `target`, `.venv` and `.jj`.

A path that is there already can be closed in the config, such as the hooks of git:

```toml
[filesystem]
read_only = ["./.git/hooks"]
```

::: warning A closed path in a live project may open again
`deny` and `read_only` cover a path that exists when the environment starts. The cover is
lost when a program outside replaces the file or directory, and most editors, and git with
its config, save a file by replacing it. The sessions can then read and write the new one.
bailey names the paths that lost their cover when a session ends, and closes them again at
the next start. Keep a secret outside the project, or use an environment with a layer, where
such a path stays closed.
:::

A process on your machine that listens on a socket in the project can be reached from
inside, as an editor or a development server may do.

Files that a container left in the project are given to you when the environment stops. Until
then they belong to ids of the container, and you may not be able to open them outside. So
the data of a database that runs in a container changes its owner at each stop. Keep it in a
named volume. What belonged to such ids before the environment started is left as it is, and
so is everything while another live environment with containers uses the project.

Take the default for an agent that works alone or for code you do not trust yet, and
`--live` where you would otherwise work on your machine directly.

## What an environment has

- **The project**, copy-on-write unless the environment is live. Your own edits show
  through where the agent did not change the same file, though the kernel does not promise
  when, so stop the environment before you edit much.
- **A home of its own**, empty at first. `create` prints where it is. Log in to
  the agent's service from inside, so that your own credentials stay out of it.
- **What the policy grants**, read-only without exception. The policy is the one
  an ordinary run in the project would get, with your global config and a
  [trusted](/guide/trusting-a-config) project config.
- **A network of its own**, as the policy says. A denied egress leaves only the
  loopback device.
- **A private `/tmp`** on your disk, which is dropped when the environment stops. Set
  `[resources] tmp_size` for one in memory.
- **Terminals of its own**. Yours is [not passed on](/guide/environment#the-terminal), so
  what a session leaves running cannot read what you type afterwards.

Programs in `~/.local/bin` of its home are found by name.

Downloads are its own too. To have several environments use the same, see
[sharing caches](/guide/profiles#sharing-caches).

Several sessions can be open at once. They share processes, files and network, so
a server started in one is reachable from another. The environment starts with the
first session and ends when its last process does. A server left in the background
keeps it running until `bailey env stop`.

The policy is read when the environment starts. After you change it, stop the
environment and enter it again.

A one-off need takes no config file. Flags given to `create` are kept with the
environment, and `update` replaces them:

```sh
bailey env create --profile ai-agent --profile node --allow-read ~/reference
bailey env update --allow-net 443 --publish-port 3000
```

The [toolchain profiles](/guide/profiles#toolchains) bring the compilers and runtimes
that you installed in your home.

## Sandboxes inside

Up to 63 user namespaces may exist inside at a time. That is enough for tools
such as bubblewrap, and for agents and browsers that sandbox their own children. With
`--containers` an environment also [runs Podman](/guide/containers).

::: warning This opens kernel code that an ordinary run keeps closed
A program that may create a user namespace reaches parts of the kernel that only
root could reach otherwise, and flaws are found there regularly. Everything else
that keeps an environment from the host relies on the kernel being sound. Use an
ordinary [run with an overlay](/guide/workspace) for a program that needs no
sandbox of its own, and a virtual machine for one you believe to be hostile.
:::

Every host path, but the project of a live environment, is mounted read-only from outside the namespaces an agent can
create, so it can neither make one writable nor take away what covers a denied
path. The agent holds no capability in the environment itself.

## What does not hold

Landlock rules forbid every mount, so an environment has none. Entering one says
what is missing:

- **Execute rights.** Everything the agent can read, it can run.
- **Rules on ports to bind.** They concern the environment's own network.
- **Read against write on a device.** A granted device can be used in full.
- **Sockets in a granted directory.** The agent can connect to every one. Grant
  the one it needs with a [`connect`](/reference/config#filesystem) entry.

Where a rule could protect the host only through Landlock, the environment refuses
to start instead, and names the rule:

- write access outside the project
- a grant that holds your home, or the directory of your session's sockets
- `tmp_dir`, `self_fuse` and `[[fuse]]` mounts

## Taking the changes over

`bailey env diff` works at any time. `bailey env apply` needs the environment
stopped. It checks everything first and writes nothing if you changed a path that
the agent changed too. Afterwards the layer holds nothing but ignored files, and the
home is untouched.

Only an edit that the agent did not see is a conflict. bailey notes for each path in which
period, from a start of the environment to its stop, the agent first changed it. What you
changed before that period is what the agent worked on, so your own commits between two
sessions are no conflict.

What the project's `.gitignore` files or its `.git/info/exclude` ignore stays in the
environment, such as `node_modules` or `target`. The next session finds it there, and it does
not reach the real project. `diff` and `apply` say how much they left out and where. To take
it along, pass `--ignored` or name its path.

The rules are those a session sees, so a `.gitignore` that the agent wrote counts too, and one
in a directory above the project does not. bailey does not ask git, which makes a difference in
three cases:

- A file that is tracked although a rule ignores it is left out until you name it.
- The project's rules also hold in a repository within it.
- Where the agent deleted a directory and made it again, applying it deletes the ignored files
  that the real one had, or replaces them with the agent's.

Name paths after `--` to take a part, or leave some out. The rest stays pending:

```sh
bailey env apply -- src docs/api.md
bailey env apply --except Cargo.lock
bailey env reset -- Cargo.lock
```

[A conflict](/guide/workspace#what-a-commit-checks) is settled with the same options as one
of a kept layer. `--theirs` takes the agent's version and keeps yours beside, and `reset`
drops the agent's.

Read the diff with the care a patch from a stranger deserves. A changed `mise.toml`,
`.envrc` or hook of git runs with your authority once it is in the project, without you
starting it. `diff` and `apply` name
[such files](/guide/workspace#files-that-run-by-themselves) first.

`bailey env reset` drops the project changes and keeps the home. An apply that stopped part way may have
written some of the changes to the project already, and a reset does not undo
those.

`bailey env remove` refuses while there are changes you did not apply. `--force` drops
them. Ignored files do not count, and go away with the environment.

## Disk use

The disk cap does not cover the project of a live environment.

The layer, the home and `/tmp` are on your disk, in `$XDG_STATE_HOME/bailey/envs`, or
`~/.local/state/bailey/envs`. `[resources] disk` caps them together, at 20 GiB by
default. The cap is soft: bailey measures at intervals, stops an environment that
is over it, and refuses to start it again until you make room. `bailey env reset`
frees the layer. `bailey env list` shows the last measurement.

[Shared caches](/guide/profiles#sharing-caches) do not count. They have a cap of their own.

The private `/dev/shm`, and a `/tmp` with a `tmp_size`, are in memory and do not count. Set
`[resources] memory` beside `disk` to bound them.

## What it needs

An environment needs unprivileged user namespaces, and a filesystem for its
storage that overlayfs accepts for writing and that holds `user.` extended
attributes. ext4, XFS and Btrfs do. `bailey doctor` tries it and names what is
missing. It cannot be entered from inside a sandbox, or as root.
