# Trusting a config

A `bailey.toml` found by walking up from the target or from your working
directory is a file that decides how much of the sandbox to open. It can also be
a file that arrived with the code you are trying to confine: cloned with a
repository, unpacked from an archive, written by the program you ran yesterday.

A discovered config contributes nothing until you accept it. Read the whole
file, including any hooks, before you do:

```sh
bailey trust ./bailey.toml
```

## What a run does when it meets one

Bailey reports and skips an untrusted or changed discovered file without
prompting. The run proceeds with the other layers:

```
bailey: not applying `/home/you/src/thing/bailey.toml`: you have not trusted it
bailey:   bailey trust /home/you/src/thing/bailey.toml
```

Skipping drops both grants and restrictions. If only the project granted
writes to `./out`, those writes lose their grant. If the global config granted
a read of `/srv/data` and the project denied that same path, the global read
now applies.

Before relaunching, check the policy from the launch directory. Include the
same profile, config and other policy options you intend to use:

```sh
bailey show ./program
```

Look for `not applied` beside the file, then check the remaining grants,
denials and limits. If a restriction you need is missing, do not launch.

## What trust is recorded against

The file's contents, not its path alone. Editing a trusted config revokes it:

```
bailey: not applying `/home/you/src/thing/bailey.toml`: it changed since you trusted it
bailey:   review the change, then run: bailey trust /home/you/src/thing/bailey.toml
```

That covers the case the path alone would miss, where a repository ships a
harmless config, gets accepted, and changes it in the next commit. Restoring the
contents you accepted restores trust with no further action, because the record
is a hash rather than a timestamp.

To approve an edit, review the complete new file, including hooks, before
running `bailey trust ./bailey.toml` again. Check `bailey show ./program`
with your launch options to confirm the file now applies.

## Listing and revoking

```sh
bailey trust --list
```

```
  ok         /home/you/src/mine/bailey.toml
  changed    /home/you/src/thing/bailey.toml
  unreadable /home/you/src/deleted/bailey.toml
```

The status is computed against the file as it is now, so the list says what will
happen on the next run rather than what happened when you accepted it.

```sh
bailey untrust ./bailey.toml
```

The store lives at `$XDG_STATE_HOME/bailey/trusted.toml`, or
`~/.local/state/bailey/trusted.toml`. An isolated run cannot reach that
directory, whatever it is granted.

## Files bailey will not trust

A config that someone else can change is refused, both when you try to trust it
and on every run afterwards:

- **Owned by another user.** The command fails and names the owner.
- **Writable by group or by everyone.** A recorded hash is only a guarantee if
  the file cannot change behind it; otherwise it is a race. `chmod go-w` fixes
  it.

## What needs no trust

| Source | Why |
| --- | --- |
| `$XDG_CONFIG_HOME/bailey/config.toml` | Your own file, in your own directory |
| Profiles under `$XDG_CONFIG_HOME/bailey/profiles/` | The same |
| `--config <file>` | You named it on the command line, for this run |

The last one is a sharp edge worth stating plainly: `bailey run --config
./repo/bailey.toml ./repo/program` applies the repository's file, because you
pointed at it. Every tool treats an explicit argument that way, and unlike
discovery it is visible in the command you typed rather than implied by where
your shell happens to be.

## A program cannot change its own config

A policy often grants the whole project, and the config lies in it. A sandboxed program can
read that file, but it cannot write, replace or remove it. The same goes for a file you name
with `--config`, and for your global config and profiles, however wide the grant above them is.
A `git checkout` inside that has to change `bailey.toml` therefore fails.

If you replace one of these files yourself while a run goes on, as many editors do when they
save, the run can change the new file. Your global config and profiles stay closed to it, since
their directory is. A changed `bailey.toml` has to be trusted again. A file named with
`--config`, and one that a link in your config directory leads to, need no trust, so keep them
where the program cannot write.

With a [workspace overlay](/guide/agent-environments) the program can change the file, because
you are asked about it before it reaches your project. You then have to trust it again.

This needs namespace isolation, which every run has by default. An audit and a run with
`--no-isolate` go without it, and warn when a grant covers one of these files. A program with
[`self_fuse`](/reference/config#self-fuse) can undo it. See also what
[a grant of your configuration](/security/limitations#a-grant-of-your-configuration-is-a-way-out)
means.

## What this does not do

Bailey can tell you who owns a config and whether it changed since you looked. It
cannot tell you whether what it says is wise. `bailey show <target>` shows
the policy that applies now, not what a skipped file would add or remove.
