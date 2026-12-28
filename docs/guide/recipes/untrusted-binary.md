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

<!-- file -->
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

<!-- example -->
```sh
bailey trust ~/sandbox/thing/bailey.toml
```

## Check before you run

<!-- example -->
```sh
bailey show ~/sandbox/thing/thing
```

Read the filesystem list. Everything on it is something the program can reach. If
your home directory is on that list or `bailey.toml` says `not applied`, stop
and find out why. The program may be missing a restriction you counted on.

## Run it

<!-- example: exits 2 -->
```sh
cd ~/sandbox/thing
bailey run --explain ./thing
```

Isolation is on by default, so the program's world contains the system paths, its
own directory, and nothing else. Your home directory does not exist in there.

Under `--no-isolate` the same policy is enforced, but the rest of the filesystem
remains visible, just unreadable.

## Find out what it wanted

`--explain` made the run above say what the policy did not grant once the program
failed. This one writes to `data`, and the config lets it write to `out` alone:

<!-- output -->
```
This command grants it:
  bailey run --allow-write ./data ./thing

What it grants:
  write    ./data  to create ./data/save
```

A tool that writes beside itself is unremarkable. A tool that reads `~/.ssh/id_ed25519`
and connects to an address you do not recognise has told you something. Both would be
listed below the command, with the reason, and are never in it.

Try the command, and add what you accept to the original file: here `"./data"` beside
`"./out"`. Keep the other reads and execution rights, the denied egress, the memory limit
and `pids_max = 128`. Then read the whole file again, renew the trust, and check the
result:

<!-- example -->
```sh
bailey trust ./bailey.toml &&
  bailey show ./thing
```

## Or poke at it from a confined shell

Unpacking, reading, and running a downloaded thing is several commands, and
prefixing each one is how you forget one. Take a shell in its directory instead:

<!-- example -->
```sh
cd ~/sandbox/thing
bailey shell
```

The directory is granted, everything else is not, and every command you type is
covered. See [a confined shell](/guide/shell).

::: warning One run is one run
The program is confined while it is being watched, but an explanation only shows
what happened this time. For a binary you
genuinely do not trust, run it under enforcement and widen the policy from the
failures rather than granting whatever it reached for.
:::
