# A copy-on-write workspace

A program that may write your project may also ruin it. With an overlay, it works
on what looks like the project, your files stay as they are, and you decide what
happens to its changes once it is done.

```sh
cd ~/projects/thing
bailey run --overlay . /usr/bin/agent-cli
```

```
bailey: workspace /home/you/projects/thing: 1 added, 1 modified, 1 deleted, 36 KiB of 1 GiB used
  modified  src/main.rs
  added     src/parse.rs
  deleted   src/old.rs
bailey: commit these changes to /home/you/projects/thing? [c]ommit, [d]iscard, or keep them for later:
```

The same works for a shell, and `--dry-run` answers a different question: what
would this program do here?

```sh
bailey shell --overlay .
bailey run --dry-run /usr/bin/python3 migrate.py
```

A dry run prints what changed and drops it. It uses the overlay your policy
names, or the directory you are in when it names none.

A policy can ask for the overlay itself:

```toml
[workspace]
overlay = "."
on_exit = "keep"

[resources]
disk = "4GiB"
```

## What the target sees

The project is at its usual path, readable and writable. Files the target does
not touch are read from the real directory. What it writes, deletes or changes
the mode of goes to a layer above, in memory unless you choose
[the disk](#a-layer-on-the-disk).

The overlay brings a read and write grant on its directory, so the policy needs
none. If the policy grants the directory, or one above it, for reading only,
the overlay wins and the run says so, because a commit can then write there.
Executing files in it still needs a grant. A `deny` or a `read_only` path inside
the project holds as it does without an overlay.

The rest of the policy is unchanged. A writable grant on another directory still
writes to the real one.

A few things differ from a plain directory:

- Renaming a directory that exists in the real project fails with `EXDEV`. `mv`
  and most tools then copy it, as they do between filesystems.
- A file or directory whose group is not your primary one cannot be changed. A run
  in a project directory of such a group warns about it.
- A file with several hard links becomes separate files once one is written.
- A filesystem mounted inside the project shows as an empty directory.
- Do not edit the real project while the target runs and expect the target to see
  it. The kernel leaves that undefined. A commit is refused where it meets an
  edit of yours, with the [exceptions](/security/limitations#workspace-overlay)
  listed there.
- Do not move or remove the project's own directory while the target runs. The
  overlay is mounted on it and goes with it.

## How much it may write

`[resources] disk` caps the layer, at 1 GiB by default. A write past the cap
fails with "No space left on device". Changing one byte of a file copies the
whole file into the layer.

The layer is memory by default. Where `memory` can be enforced, it counts what the layer
holds, so set both when you raise the cap. Without that limit, the cap is what
bounds the memory.

### A layer on the disk

For a build that is larger than your memory, or a run you would hate to lose, keep the
layer on the disk:

```toml
[workspace]
overlay = "."
storage = "disk"
```

The cap is then 20 GiB by default, and it is soft. An unprivileged program cannot be
given a quota, so bailey measures the layer about once a second and ends a run that is
over. Its changes are kept.

Such a layer outlives a bailey that was killed. Once everything in the run has ended,
`bailey changes list` shows it as `interrupted`, and you review and commit it like any
other.

## When the run ends

Bailey lists what changed, then does what `on_exit` says:

| `on_exit` | What happens |
| --- | --- |
| `ask` | Asks you, which is the default. Without a terminal, or with `--quiet` or `--json`, it keeps |
| `commit` | Writes the changes to the project if the target exited with 0, and keeps them otherwise |
| `discard` | Drops them |
| `keep` | Stores them for [`bailey changes`](#reviewing-what-was-kept) |

The list shows up to 40 paths, and always the ones that need your attention:

- `points outside the project` marks a symlink that leads out of it. It is
  committed as written, so look before you agree.
- `refused: the policy keeps it from being written` marks a path under `deny`,
  or one under `read_only` that did not exist when the run started. No commit
  writes it.
- `cannot be committed` marks a socket, a named pipe, or something the target
  left unreadable.
- `replaces a directory and everything in it` marks a file or symlink where a
  directory of yours is.

Read the list with the same care as a patch from a stranger. A script, a Makefile
or a file in `.git` that you commit runs with your authority the next time a tool
of yours picks it up, and `git status` alone is enough for some settings in
`.git/config`.

### Files that run by themselves

Some files need no command of yours. mise reads `mise.toml` when you enter the directory,
git runs its hooks, and an editor starts its tasks. A program that may write the project
can leave you such a file, and the next prompt runs it outside the sandbox. mise trusts a
directory and not what its file says, so it does not ask again.

bailey lists the ones it knows first, with the tool that runs them:

```
bailey: workspace /home/you/projects/thing: 1 added, 2 modified, 0 deleted, 12 KiB of 2 GiB used
  run on this machine by themselves once they are in the project, among the files bailey knows of:
    modified  mise.toml  [mise]
  the others:
  added     src/new.rs
  modified  src/main.rs
```

The list knows mise, direnv, git, husky, lefthook, pre-commit, common editors, Cargo,
Claude Code, Cursor, CI workflows and `bailey.toml`. It cannot be complete.

A `post_exit` hook runs after this, so it sees the committed project.

Several names for one file count once towards the cap, and each becomes a file of
its own in the project. When that adds up to more than the cap, `on_exit =
"commit"` keeps the changes, so that a target cannot fill your disk on its own.
`bailey changes commit` writes them if you agree.

If the changes cannot be committed as asked, they are kept and bailey exits with
1, unless the target failed with a status of its own.

::: warning The layer lives as long as bailey does
Changes are in memory until the run ends. If bailey itself is killed with
`SIGKILL`, they are gone and the project is untouched, unless the layer is
[on the disk](#a-layer-on-the-disk). Ctrl-C, `SIGTERM` and a
`--timeout` end the target, and its changes are kept.
:::

## Reviewing what was kept

```sh
bailey changes list
bailey changes show
bailey changes diff
bailey changes commit
bailey changes discard
```

Each takes the name of a layer, as `list` prints it. Without one, it uses the
newest layer made from the directory you are in.

`commit` and `discard` also take a part of a layer. Name the paths after `--`, or leave
some out with `--except`. A path means what it does to other commands, from the
directory you are in. What you did not select stays in the layer:

```sh
bailey changes commit -- src docs/api.md
bailey changes commit --except Cargo.lock
bailey changes discard -- Cargo.lock
```

A new directory above a selected file is made with it. Where the target replaced or
deleted a whole directory, that is one change, and it is selected by its own name.

Kept layers are in `$XDG_STATE_HOME/bailey/changes`, or
`~/.local/state/bailey/changes`, readable by you alone. An isolated run cannot
reach them, whatever it is granted, unless its policy sets `self_fuse`.

## What a commit checks

You may have changed the project since. Before it writes anything, a commit looks
at each path it would write or remove, and refuses if one of them changed after
the run started, naming each. Files the target did not touch do not matter.

```
bailey: the changes to /home/you/projects/thing were not committed, because it changed too:
  src/main.rs: changed in the project too
add `--theirs src/main.rs` to take the layer's version of it, or `--except src/main.rs` to leave it for later
```

So take everything else first, and then look at the one that is left:

```sh
bailey changes commit --except src/main.rs
bailey changes diff
```

Where the layer's version is the better one, take it. The version it replaces is kept,
and the command says where, until the next time something is replaced in this project:

```sh
bailey changes commit --theirs src/main.rs
```

Where yours is, `bailey changes discard` drops the rest. When you want some of both, the
layer's files are in `files/` of the directory that `bailey changes show` names, for your
merge tool.

A file the target moved to another name reads as one that was there before, so a
commit is also refused when that name is free and you changed its directory
during the run.

A commit replaces each file in one step, but not all of them together. If it
stops part way, on a full disk for example, it says what was and was not written,
and the layer is listed as `partial`. Such a layer cannot be committed again. It
can still be compared and discarded.

## What it needs

Linux 6.6 or later, or 5.15 with a layer [on the disk](#a-layer-on-the-disk), and
[namespace isolation](/guide/isolation). `bailey doctor`
says whether this host can do it. Where it cannot, a run that names an overlay is
refused rather than let loose on your files. So is a run whose policy could reach
the project by another way: a second grant that shows it at another path, a
`self_fuse` policy, or an overlay on your home or on `/`.

`bailey audit` does not take an overlay.

See [known limitations](/security/limitations#workspace-overlay) for the edges.
