# Recipe: a downloaded binary

You downloaded a release binary. You want to run it without giving it your home
directory.

## Set it up

Put it in its own directory with a config next to it:

```
~/sandbox/thing/
  bailey.toml
  thing
```

```toml
# ~/sandbox/thing/bailey.toml
[filesystem]
read = ["."]
write = ["./out"]
execute = ["./thing"]

[network]
egress = "deny"

[resources]
memory = "1GiB"
pids_max = 128
```

Bailey skips a discovered `bailey.toml` until you trust it. Review the entire
file, including any hooks, before approving it:

```sh
bailey trust ~/sandbox/thing/bailey.toml
```

## Check before you run

```sh
bailey show ~/sandbox/thing/thing
```

Read the filesystem list. Everything on it is something the program can reach. If
your home directory is on that list or `bailey.toml` says `not applied`, stop
and find out why. The program may be missing a restriction you counted on.

## Run it

```sh
bailey run ~/sandbox/thing/thing
```

Isolation is on by default, so the program's world contains the system paths, its
own directory, and nothing else. Your home directory does not exist in there.

Under `--no-isolate` the same policy is enforced, but the rest of the filesystem
remains visible, just unreadable.

## Or poke at it from a confined shell

Unpacking, reading, and running a downloaded thing is several commands, and
prefixing each one is how you forget one. Take a shell in its directory instead:

```sh
cd ~/sandbox/thing
bailey shell
```

The directory is granted, everything else is not, and every command you type is
covered. See [a confined shell](/guide/shell).

## Find out what it wanted

If it fails, leave the confined shell before recording a session. Use a fresh
trace name.

```sh
cd ~/sandbox/thing &&
  bailey audit --save-trace trace.json ./thing
```

Read the output. A tool that reads a config file under `/etc` is unremarkable. A
tool that reads `~/.ssh/id_ed25519` and connects to an address you do not
recognise has told you something, and you should not grant it.

## Tighten from the trace

Stay in `~/sandbox/thing` with the same policy. Repeat any `-p` and `-c`
options from the audit. Generate a supplement, not a replacement:

```sh
review=$(mktemp -d) &&
  bailey profile generate --trace trace.json --target ./thing > "$review/grants.toml" &&
  printf 'Review %s\n' "$review/grants.toml"
```

On success, review the file at the printed path. If generation fails or you
reject the supplement, stop without editing `bailey.toml` or renewing trust.

Merge only the grants you choose into the original file. For example, add a
needed write path alongside `"./out"` rather than replacing the list. Keep
the original reads and execution rights, denied egress, `1GiB` memory limit
and `pids_max = 128`.

Read the entire edited file, including hooks. Only if you approve it, renew
trust and check those grants and limits before running again:

```sh
bailey trust ./bailey.toml &&
  bailey show ./thing
```

::: warning An audit is one run
The policy applies during an audit, so the program is confined while it is being
watched, but a trace only shows what happened this time. For a binary you
genuinely do not trust, run it under enforcement and widen the policy from the
failures rather than granting whatever it reached for.
:::
