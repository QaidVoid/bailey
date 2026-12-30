# Profiles

A profile is a named config fragment shipped with bailey. It is the starting
point, applied beneath your own config so you can extend it rather than write a
policy from nothing.

```sh
bailey profile list
bailey run --profile native-game ./game
```

## `untrusted`

The deny-by-default floor. It is applied to **every** run, including runs that
select another profile, and it grants only what a dynamically linked binary needs
to start:

```toml
[filesystem]
read = ["/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/proc", "/sys"]
execute = ["/usr", "/lib", "/lib64", "/bin", "/sbin"]
```

Plus the device nodes nearly every program opens: `/dev/null`, `/dev/zero`,
`/dev/full`, `/dev/urandom`, `/dev/random`, `/dev/tty`.

No home directory. No network. No GPU, audio, or input. If a program needs any of
that, it has to be granted.

## `native-game`

Additive over the floor, for a native Linux game. Fonts, icons, and the Vulkan
and GLVND data; write access to your own session runtime directory, which is
where the compositor and audio sockets live; the compositor and audio sockets
themselves, named in the profile's `connect` list; the render nodes under
`/dev/dri` and the NVIDIA device nodes for the proprietary driver; `/dev/snd`;
and `/dev/input` for controllers.

```sh
bailey profile show native-game
```

`${XDG_RUNTIME_DIR}` expands to your own runtime directory, so the grant covers
your session rather than `/run/user`, which would cover every logged-in account.
A device node that does not exist is skipped, so the NVIDIA entries cost nothing
on a Mesa system.

It deliberately does not grant the game's own directory or its save location: those
are per-game decisions that belong in a `bailey.toml` next to the game.

::: tip Device grants are the expensive ones
`/dev/input` covers every input device, including your keyboard, which is a
keylogging surface. Grant the specific `event*` node for your controller where
you can identify it.
:::

## `desktop-app`

Display, audio, fonts, icons, and your session's runtime directory, with no
controllers and no direct GPU nodes beyond rendering. The right base for an
ordinary graphical application.

The compositor and audio sockets are named one by one in the profile's
`connect` list, since on a kernel with Landlock ABI 9 a directory grant no
longer connects to the sockets in it. The session bus is deliberately absent:
through it a program can ask `systemd --user` to start a process outside any
sandbox. The profile's comment carries the one line that adds it back, for a
program that cannot work without the bus.

## `ai-agent`

For a coding agent: one project, and the API it talks to. Outbound HTTPS, no home
directory, no devices.

Allowing egress at all gives up the network namespace, so the agent shares your
network namespace where UDP, DNS and your host's loopback are reachable and only
TCP ports are enforced. That is the price of a program that must call an API. For
an agent that must *not* reach the network, use `untrusted`, which denies it
outright.

It cannot know where your project is, so grant that yourself:

```toml
# ~/projects/thing/bailey.toml
[filesystem]
read = ["."]
write = ["."]
deny = ["./secrets"]
```

```sh
bailey trust ~/projects/thing/bailey.toml
bailey run --profile ai-agent agent-cli
```

The isolation layer is what makes that `deny` enforceable and what puts the agent
in a world where your other projects do not exist. It is on by default; do not
reach for `--no-isolate` here.

Remember that nothing intercepts your shell. Running `agent-cli` on its own runs
it unsandboxed; the policy applies only when you launch it through bailey. The
`bailey: enforced:` line after a run is the confirmation.

## `network-client`

The floor plus outbound TCP on 443 and the certificates to verify it. Remember
that allowing egress at all gives up the network namespace, so UDP is
unrestricted in this mode; see [network confinement](/guide/network).

## `project`

The directory a command starts in, readable, writable and executable, and no network. It
is the answer to "run this here and nowhere else":

```sh
bailey run --profile project ./build.sh
```

Start it from the project. From your home directory it would grant all of your home, and
bailey warns about that.

## Toolchains

Each of these grants a toolchain that you installed in your home, for reading and
execution only, and puts it on `PATH`. A manager you do not use costs nothing, because a
directory that is not there is skipped.

| Profile | Finds |
| --- | --- |
| `rust` | rustup, and the tools in `~/.cargo/bin` |
| `node` | nvm, fnm, Volta and n, with pnpm, Yarn and Bun |
| `python` | pyenv and uv, with Poetry |
| `go` | `/usr/local/go`, `~/sdk`, goenv, and the tools in `~/go/bin` |
| `mise` | The tools mise installed, in the version the project names |
| `browser` | The browsers that Playwright and Puppeteer downloaded. See [the recipe](/guide/recipes/playwright) |

Combine them with a profile that says what the program may do:

```sh
bailey run --profile project --profile rust cargo build --offline
bailey env create --profile ai-agent --profile rust --profile node
```

Caches and logins are not shared unless you [say so](#sharing-caches). A build fills a cache in the
[private home](/guide/environment), and files that can hold a token, such as `.npmrc`,
`.pypirc` and `~/.cargo/credentials.toml`, are not granted. That includes a global
`npmrc` or `pip.conf` that is kept with an installed version, which needs the isolation
layer to be withheld. What a program installs for
itself goes to `~/.local/bin` of the private home, which an
[environment](/guide/agent-environments) searches.

A tool in another place takes a grant and an entry in
[`path`](/reference/config#env).

## Sharing caches

Every project downloads its own copy of what it needs. With the profile `caches` the
projects that use it share one:

```sh
bailey env create --profile ai-agent --profile rust --profile caches
```

It covers cargo, npm, pnpm from version 11, Bun, uv, pip, Go modules, and the browsers of Playwright and
Puppeteer. The caches are bailey's own. Yours are neither used nor changed.

::: warning A shared cache joins the projects that use it
A program in one of them can replace a download that another one builds or runs later, and
the tools do not notice. cargo, for example, compares the checksum of a crate when it
downloads it and not when it unpacks it. Share caches among projects that you trust alike.
:::

The name of a cache is the group. To keep some projects apart, give them a
[profile of their own](#writing-your-own) instead. Start from `bailey profile show caches`
and change the names:

```toml
[caches]
cargo-work = "~/.cache/cargo"
npm-work = "~/.npm"
```

A cache is the whole directory that holds the locks of its tool. For cargo that is
`CARGO_HOME`, which the profile sets to `~/.cache/cargo`, so a `cargo login` made inside is
shared as well.

`bailey cache list` shows what each takes, and `bailey cache clear` empties one or all. The
[config reference](/reference/config#caches) describes the table and the cap.

## Combining profiles

`--profile` can be given several times. Each adds to the ones before it, and where two set
the same thing the later one wins. A config file can list the ones it builds on:

```toml
profiles = ["rust", "node"]
```

## Copying a profile

```sh
bailey profile show native-game > bailey.toml
```

Profiles are ordinary config, so this is a starting point you can edit rather
than a black box.

## Writing your own

A profile is just a TOML fragment, so you can add your own in
`$XDG_CONFIG_HOME/bailey/profiles/<name>.toml`, and select it by name:

```toml
# ~/.config/bailey/profiles/claude.toml
[filesystem]
read = ["~/.local/share/claude"]

[network]
egress_allow = [{ host = "*", port = 443 }]
```

```sh
bailey run --profile claude claude
```

A profile in your own config directory needs no trust record: you wrote it, and
unlike a project's `bailey.toml` it did not arrive with code you cloned. That is
a good reason to keep a rule in a profile rather than repeating it per project.

::: warning It still has to be only yours
Needing no trust record is a claim about who *wrote* the file, which says nothing
about who can write it now. A profile owned by another user, or writable by group
or by everyone, is refused: ignored with a warning when it claims a target
through `applies_to`, and a hard error when you name it with `--profile`. The
same check `bailey trust` applies to a discovered config, applied here, because a
profile needs no acceptance and can claim targets on its own.
:::

`bailey profile list` shows yours under the bundled ones, and
`bailey profile show <name>` prints either. The bundled names are reserved: a
file called `untrusted.toml` is ignored with a warning rather than quietly
replacing the safe floor.

## Letting a profile claim a program

Naming the profile on every run gets old. A profile can say which programs it is
for, and bailey will pick it up automatically:

```toml
# ~/.config/bailey/profiles/claude.toml
applies_to = ["claude"]
```

```sh
bailey run claude          # uses the claude profile, wherever you are
```

```
bailey: using profile `claude`, which claims this target
```

An entry with no `/` matches the program's file name, so it works wherever the
binary is installed. An entry with a `/` must match the resolved path exactly.

A profile that fails to parse is reported and ignored, rather than quietly
ceasing to apply.

## Granting the directory you are in

A profile cannot name your project, but it can name *wherever you launched from*:

```toml
# ~/.config/bailey/profiles/agent.toml
applies_to = ["my-agent"]

[filesystem]
read = ["${PWD}"]
write = ["${PWD}"]
```

That is the answer to "must I write a `bailey.toml` in every project": no, if the
rule belongs to the program rather than to the place. Put it in the profile and
launch the program from the directory you want it to have.

Keep in mind what it means literally. Launch from your home directory and you
have granted your home; the sandbox will not save you from a `cd` you did not
think about.

Two rules keep this from becoming surprising: an explicit `--profile` always
wins, and a run says which profile was chosen for it. If two profiles claim the
same program, the run stops and names both rather than picking one.

## Sharing rules by location instead

Where the rules belong to a place rather than a program, the cascade already
covers it: put them in a `bailey.toml` high in a directory tree and everything
below inherits them.

```
~/games/
  bailey.toml        # GPU, audio, fonts: applies to everything below
  factory-game/
    bailey.toml      # this game's directory and saves
    game
```

Each of those files is accepted separately with `bailey trust`, and editing one
asks again. The trade-off against a profile is exactly that: a `bailey.toml`
lives where the code lives, so it carries a decision, while a profile lives in
your config directory and does not.

## Choosing a base

| Situation | Start with |
| --- | --- |
| A binary you downloaded and want to poke at | `untrusted` |
| A native Linux game | `native-game` plus a per-game config |
| A graphical application | `desktop-app` |
| A coding agent | `ai-agent` plus a grant on the project directory |
| Something that only fetches over HTTPS | `network-client` |

Then run it with [`--explain`](/guide/audit) to find what is missing rather than
guessing.
