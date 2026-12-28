# Quick start

This walks through confining a program you do not trust, from nothing to a
working policy. The program in it reads `settings.conf` from the directory it is in,
and writes to `data/save` there.

## 1. Look before you run

Every run resolves a policy first. Ask what it will be:

<!-- example -->
```sh
bailey show ./program
```

<!-- output -->
```
profile base: untrusted
config layers: (none)

filesystem:
  r-x- /bin
  r--- /etc
  r-x- /lib
  r-x- /lib64
  r--- /proc
  r-x- /sbin
  r--- /sys
  r-x- /home/you/programs/program
  r-x- /usr
network:
  egress: denied
  dns: auto (dropped)
  bind_ports: []
  publish_ports: []
  mode: isolated (the policy denies egress: ...)
devices:
  rw-- /dev/full
  rw-- /dev/null
  r--- /dev/random
  rw-- /dev/tty
  r--- /dev/urandom
  r--- /dev/zero
resources:
  (no limits)
home: /home/you
  (private; kept in /home/you/.local/share/bailey/program/home)
environment:
  HOME=/home/you  (base)
  ...
```

That is the `untrusted` floor profile, plus the target itself: enough for a
dynamically linked binary to start, and nothing else. No home directory, no
network, no GPU.

The last three sections are worth reading as carefully as the first. `mode` says
how the network policy will actually be enforced, `home` says where the program's
writes will land, and `environment` is the exact set of variables it will be
handed.

## 2. Run it

<!-- example: exits 1 -->
```sh
bailey run --explain ./program
```

The program itself is granted implicitly, as the lowest layer, so a binary
outside the system paths starts without any config. Everything else it wants is
denied, so it fails. `--explain` says what was missing, and prints the command
that grants it:

<!-- output -->
```
cat: settings.conf: No such file or directory
...
This command grants it:
  bailey run --allow-read ./settings.conf ./program
```

Read what it grants, and run it if you agree. A program stops at the first thing
it cannot do without, so it may take a few rounds:

<!-- example: exits 2 -->
```sh
bailey run --explain --allow-read ./settings.conf ./program
```

<!-- output -->
```
volume = 11
...
This command grants it:
  bailey run --allow-read ./settings.conf --allow-write ./data ./program

What it grants:
  write    ./data  to create ./data/save
```

<!-- example -->
```sh
bailey run --allow-read ./settings.conf --allow-write ./data ./program
```

What you should decide yourself, such as a key or a connection, is listed below the
command and is not in it. See [auditing a program](/guide/audit).

## 3. Keep what it needs

Put the grants in a `bailey.toml` next to the program:

<!-- file -->
```toml
# bailey.toml
[filesystem]
read = ["./settings.conf"]
write = ["./data"]
```

Paths are relative to the config file's own directory.

A config found by walking a directory could have arrived with the program.
Review the whole file, including any hooks, before you accept it:

<!-- example -->
```sh
bailey trust ./bailey.toml
bailey run ./program
```

After an edit, bailey reports and skips the file until you approve the new
contents. Check `bailey show ./program` before running again. See
[trusting a config](/guide/trusting-a-config).

For a program that needs more than a handful of paths, let bailey
[write the profile](/guide/audit#generating-a-profile) from a recording.

## 4. Know what isolation is doing

Landlock alone denies ungranted paths but leaves them visible: the program can
see that `/home/you/.ssh` exists, it just cannot open it. Isolation rebuilds the
world so those paths are not there at all, and host processes are invisible.

It is on by default. Turning it off leaves Landlock and seccomp:

<!-- example -->
```sh
bailey run --no-isolate ./program
```

Four things stop being enforceable without it: a nested `deny`, a `read_only`
island, the private `/tmp`, and the private home at your real home's path. Each
is reported as unenforced rather than silently dropped.

Isolation needs unprivileged user namespaces. Where they are unavailable, bailey
warns and falls back to Landlock and seccomp on its own.

It also gives the program a private `/tmp`, a private home, and the directory you
invoked it from, so relative paths work as they do outside. See
[environment and storage](/guide/environment).

## 5. Start from a profile

Rather than building a policy from nothing, start from one shaped for your case:

```sh
bailey profile list
bailey run --profile native-game ./game
```

Profiles are additive over the `untrusted` floor, and your own config layers on
top of them. See [profiles](/guide/profiles).

## 6. Confine a session instead of a command

Everything above confines one program at a time. When the thing you want to
confine is the work rather than a single binary, start a shell instead:

```sh
cd ~/projects/thing
bailey shell
```

The policy is resolved for that directory and inherited by every process the
shell starts, so it covers the commands you did not think to prefix. See
[a confined shell](/guide/shell).

## Where to go next

- [Configuration](/guide/configuration) for the full config model.
- [The policy model](/guide/policy-model) for how layers resolve.
- [Known limitations](/security/limitations) for what is not enforced yet. Read
  this one before you rely on the sandbox for anything that matters.
