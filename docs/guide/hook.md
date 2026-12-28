# Shell integration

A directory's policy is invisible until you remember it is there. The hook makes
it announce itself.

```fish
# ~/.config/fish/config.fish
bailey hook fish | source
```

```bash
# ~/.bashrc, or ~/.zshrc with `zsh`
eval "$(bailey hook bash)"
```

Then entering a project says so, once:

```
bailey: this directory has a policy; `bailey shell` works under it
```

A project is the nearest directory, from the one you are in up to your home, that has an
[environment](/guide/agent-environments) or a `bailey.toml`.

## What it cannot do

It cannot confine the shell you are in. Landlock restricts a process for its
lifetime, and by the time a shell can run a hook it already exists with the
authority it was given. Nothing can take that back.

So the hook tells you, and can start something confined for you. With
[`--enter`](#entering-by-itself) it does so whenever you arrive.

## What it says

| State | What you see |
| --- | --- |
| An environment | its name, and that `bailey env enter` works in it |
| Several environments | their names |
| A trusted config | there is a policy here, and `bailey shell` works under it |
| A config you have not accepted | what it is, and the `bailey trust` command that would accept it |
| A config that changed since you accepted it | that it changed, and the command to accept it again |
| None of them | nothing at all |

An environment comes before a config in the same directory, because the changes made in
it are held back until you apply them. Moving around within the project says nothing
more. A `bailey.toml` in your home itself is not a project's, and `bailey show` lists it
with the others that apply.

`BAILEY_HOOK=off` keeps the hook quiet in one shell.

## Entering by itself

```fish
bailey hook fish --enter | source
```

Arriving in a project starts its confined shell without a question:

```
~> cd projects/thing
bailey: this directory has the environment `thing`; `bailey env enter` works in it
bailey: entering it; `exit` leads back here
```

It enters the environment where there is one, and otherwise `bailey shell` under a config
that you trusted. It never creates or trusts anything, and with several environments it
names them and stays outside.

`exit` leads back to the shell outside, which stays outside until you leave the project
and come back. Do that to push, or to go to another project: the confined shell sees
only its own.

It enters only where you type. A script, `zsh -i -c`, and an editor that starts a shell
to read your environment are left alone.

::: warning What still runs outside
- Your shell outside runs the hooks of other tools, such as mise and direnv, when you
  arrive and after each `exit`. mise acts on the change of directory itself, which is
  before bailey enters whatever the order of the two lines is. What keeps a program from
  leaving a file for them is an environment or an overlay. See
  [files that run by themselves](/guide/workspace#files-that-run-by-themselves).
- A `pre_launch` hook in the config runs on `cd`. You accepted it with `bailey trust`,
  and a changed file has to be accepted again.
:::

Tools that a version manager chose are found in the confined shell with a
[toolchain profile](/guide/profiles#toolchains).

## Being asked instead of told

```fish
bailey hook fish --ask | source
```

Entering a project with an environment or a trusted config now offers:

```
bailey: this directory has a policy; `bailey shell` works under it
bailey: enter a confined shell here? [y/N]
```

Answer `n` and it does not ask again for that project in that session. Answer
`y` and you get a confined shell; leave it with `exit` and you are back where you
were, unconfined.

::: warning It never offers to trust
The offer is only ever to enter a sandbox, which narrows what your next commands
can do and costs nothing to refuse. Accepting a config is the opposite: it widens
what a program may reach, and it is exactly the decision that should not be made
while you are in the middle of something else. That is why an untrusted config is
reported and never prompted. See [trusting a config](/guide/trusting-a-config).
:::

## Running a claimed program by name

A profile can name the programs it is for:

```toml
# ~/.config/bailey/profiles/agent.toml
applies_to = ["my-agent"]
```

That picks the profile when bailey runs the program. It does not make typing
`my-agent` run it under bailey, because nothing intercepts your shell. With
`--wrap`, the hook defines a function that does:

```fish
bailey hook fish --wrap | source
```

```sh
bailey hook list-wrapped     # exactly which names are shadowed
command my-agent             # the program itself, unconfined
```

This is opt-in because shadowing a command is a surprise, and a surprise in a
shell is a bug report. Only bare names from your own profiles are wrapped; a
claim written as a path names one executable, and a function of that name would
catch every program that happens to share it. Bundled profiles claim nothing.

## Inside a confined shell

The hook goes quiet, with one exception:

```
bailey: this shell is confined to /home/you/projects/thing, so the policy does
not cover the directory you are now in
```

The policy was resolved when the shell started and does not follow a `cd`.
Without that line, moving to another project inside a confined shell produces
permission errors that look like a broken tool rather than a working sandbox.
