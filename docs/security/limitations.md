# Known limitations

Every item here has been verified against the current implementation. A sandbox
that overstates itself is worse than one that does not exist, because you make
different decisions.

## Network

### The host's namespace fallback restricts TCP only

When the policy allows egress, automatic mode provides the private namespace
wherever the host can, and there the destination rules govern TCP and UDP
alike, per address. Where the host cannot provide it, and nothing in the
policy needs the private one, the run stays in the host's network namespace
and only Landlock's TCP port rules apply. Landlock has no rule for any other
protocol, so UDP, QUIC, DNS, ICMP, and stream protocols such as SCTP are
unrestricted in that mode, and the run says so:

```
bailey: warning: outbound access is restricted by TCP port only;
non-TCP protocols such as UDP, QUIC, SCTP, and DNS are not restricted
```

A policy that names destinations refuses in that situation instead of falling
back, since a rule the host's namespace cannot enforce would resolve into a
policy that means something else.

The MPTCP and SMC socket families are refused outright in every mode, because
they reach TCP endpoints without Landlock's port rules seeing them.

The host's namespace also leaves the host's loopback reachable, since the
target shares your network namespace.

A full `egress = "deny"`, which is the default, has neither problem: the target
gets its own network namespace with no route off the host and no access to your
loopback, so every protocol fails.

### Pathname UNIX sockets are granted one connection at a time

Connecting to a pathname UNIX socket has its own grant: a `connect` entry
naming the socket. Read or write on a directory does not carry it, and never
did carry it usefully, since a pathname socket is a door into another program.

The control is enforced by Landlock ABI 9 (Linux 7.1) and later. On an older
kernel the run says so in its summary, and there the old rules apply in full: a
read grant on a directory was enough to connect to any socket in it, and under
`--no-isolate` no grant at all was needed for a socket the target could reach
by path. Socket connects are also not part of the egress policy, and `bailey
audit` does not yet record them.

What is enforced is per connection, not per service identity. A socket a run
lists is connectable until the run ends, and if the service behind it restarts
on a different socket, the listed path now leads to whatever keeps that name.
Grant the socket, not the service: an entry under a name an attacker can create
is a door they can stand behind. A socket the target's own domain created, such
as one of its own servers, stays connectable without an entry; the kernel
exempts sockets created inside the run, which is what keeps a compositor able
to reach the helpers it started.

### The host's container engine

[Its socket is kept out](/reference/config#the-host-s-container-engine) of every sandbox,
but only where bailey looks for it. Not found are:

- an engine that listens at another path, or on TCP where the policy allows that
  connection
- one that starts at a path beneath a granted directory while the run is going on
- with `--no-isolate` on a kernel before 7.1, one that no grant holds. No grant is needed
  there to connect to a socket the user can reach

### A bound port is reachable only from inside the sandbox

A policy that denies egress keeps its own network namespace even when it binds a
port. Loopback is up in there, so the service can be reached by anything else in
the same sandbox, on whatever port it listens.

Nothing outside can reach it. Publishing the port would mean using the host's
network namespace, and that hands the run UDP, QUIC, DNS and ICMP as well, none
of which Landlock gates: the port would be served at the cost of everything else
being unrestricted. A policy that needs the port reachable from outside should
allow egress, which keeps the host's namespace and says so in the run summary.

### A destination rule admits the address, not the service

`egress_allow = [{ host = "api.example.com", port = 443 }]` resolves the name
once, before the target starts, and admits the addresses it returned. Three
things follow, all inherent to address-based enforcement:

- **Shared-address hosting.** Whatever else answers on an admitted address is
  admitted with it. On shared hosting, a neighbour's site can be on the same
  address and port; the rule cannot tell them apart, because the firewall sees
  addresses and ports, not names.
- **Pinning staleness.** A hostname whose DNS record changes while the run is
  up is still admitted at its old addresses, and a new address is not admitted
  until the next run. The inside-the-sandbox name resolution is pinned the same
  way, so the target resolves the same addresses the firewall admits; the
  consistency is deliberate, but it is a snapshot, not a live DNS view.
- **No wildcard subdomains.** `host = "*.example.com"` is refused at config
  time: netfilter matches addresses, and there is no honest way to admit a
  family of names without admitting whatever resolves anywhere beneath it.
  Name each host, or allow the block its addresses live in.

Round-robin or anycast names that return several addresses are admitted at all
of them; a name with a short TTL that fails over mid-run may reach a new
address only in the next run.

### A tunnelled host answers for whatever shares its front end

The built-in broker grants a CONNECT on the name it names, checks that the TLS
ClientHello agrees, and then relays the tunnel byte for byte: the TLS session
and everything in it belong to the client and the server, end to end. Inside
that tunnel the HTTP `Host` header decides which site answers, and a front end
that serves several origins on one address and port cannot tell an allowed
origin from its neighbours. A target granted `example.com` can therefore reach
whatever else that front end serves, by sending `Host:` headers naming it. The
broker never sees the header, so no rule can stop this; grant hosts whose
front ends serve only what you would allow.

### A deny rule cannot know a server's own path equivalences

On an intercepted host the broker matches the path exactly as the client sent
it and forwards those bytes. A server is free to route several different paths
to the same resource: a trailing slash, a case difference, a name it
unescapes itself, a query that changes where a request lands. A deny rule for
`/admin` therefore stops `/admin` and refuses tricks that could disguise it
(`/%61dmin`, `/admin/../admin`), but it cannot stop `/ADMIN` or `/admin/`
reaching a handler that treats them as the same thing. Interception narrows
what a target can ask for; it does not model the server. Deny hosts outright
when the path is what matters.

### A credential is the target's authority within the rules

The broker attaches the credential to every allowed request the target sends
to the bound host. Which requests those are is the target's decision: a target
that spends the key's quota, sends a request the user did not intend, or
shapes a request to reach a different endpoint on the same origin acts within
its rules and the broker supplies the key all the same. The binding removes
the secret from the target's reach, not the authority from the target. Grant
a credential to code you trust to use the account it opens, and keep the
allow rules tight enough that what it can ask for is what you would send.

### An upstream that echoes or stores headers hands the key back

Whatever an upstream does with the attached header is outside bailey's reach.
A service that echoes request headers into its responses, logs them
 verbatim, or forwards them to another service (a payment processor, a
monitoring relay, a misconfigured proxy) copies the credential to wherever
those bytes end up. Interception sees the request and the response; it cannot
see what the upstream does afterwards. Treat a credential bound to a host as
readable by everything that host's operators can read.

### Compiled-in roots fail closed under interception

A client whose trust anchors are compiled into its own binary, and which reads
neither the system bundle path nor any of the CA variables bailey sets, will
not trust the run's interception CA. Its TLS handshakes to intercepted hosts
fail, and nothing is forwarded. That is deliberate: interception never asks a
client to accept an unverifiable certificate, so a client bailey cannot teach
to trust the run simply does not reach intercepted hosts. Such a target needs
those hosts left out of `intercept` (host-and-port tunnel rules still work),
or its own trust configuration pointed at the bundle path inside the sandbox.

### `*` reaches the LAN

`host = "*"` in an allow rule admits every name, and the broker dials private
addresses, the RFC 1918 ranges included, because a rule naming an internal
service is a normal thing to write. A run allowed `*` can therefore reach your
local network: printers, admin panels, whatever answers there. The address
filter still refuses loopback, `0.x.x.x`, `169.254.x.x`, multicast and the
broadcast address, so the run reaches neither your machine nor the link-local
range; it is everything behind the router that `*` opens. Name the hosts you
mean, or accept that the rule is "anything, anywhere".

## Filesystem

### Taking access away needs the isolation layer

```toml
[filesystem]
read = ["."]
deny = ["./secret"]
read_only = ["./versions"]
```

With isolation, which is the default, both are enforced: `./secret` becomes an
empty read-only filesystem, and `./versions` is remounted read-only. Under
`--no-isolate` neither is, and the run says so before it starts:

```
bailey: warning: `/work/secret` is denied but nested under a granted path, and
is not enforced without namespace isolation. Drop `--no-isolate`, or grant the
specific subdirectories you need instead of granting the parent.
```

The reason is structural. Landlock resolves access by walking up from the
accessed file, and any ancestor rule that grants the access allows it, so a
narrower rule on a subpath cannot take rights away; a rule with no access rights
at all is rejected by the kernel. Taking access away from a granted hierarchy is
only possible by covering the path over or remounting it, which is what the mount
namespace does.

For runs without isolation, grant the specific subdirectories you want instead of
granting the parent and carving out exceptions.

### A read grant still allows metadata to be changed without isolation

Landlock governs the content of a file and the shape of a directory. It does not
govern a file's mode, its owner, its timestamps, or its extended attributes, so
`chmod`, `chown`, `utimensat` and `setxattr` are not rights it can withhold.
Measured with Landlock alone on a read-granted path: creating, writing,
deleting, linking and binding are all refused, and those four return `OK`.

The isolation layer closes this. A path the policy grants read and nothing else,
with no writable grant overlapping it in either direction, is remounted
read-only, and the kernel then refuses the metadata change before it looks at
ownership, so `CAP_FOWNER` inside the user namespace does not help. A path the
policy makes writable keeps the metadata rights that come with writing, which is
what the policy asked for.

Under `--no-isolate` the gap is open again, and the run says namespace isolation
is not enforced. seccomp cannot close it: it matches syscall numbers and
register values, not resolved paths, so it cannot tell `chmod` on a granted path
from `chmod` on a path outside one, and a target that may not `chmod` inside its
own workspace is not a working sandbox. The boundary belongs in Landlock, which
does not yet express it.

Grant read where a target genuinely needs to read. A path granted for the sake
of one file inside it exposes the metadata of everything else in it.

## Workspace overlay

### The project looks slightly different through it

Renaming a directory that exists in the real project fails with `EXDEV`, hard
links to a file split once it is written, a filesystem mounted inside the project
is empty, and a file another user owns cannot be changed even where its
directory is yours. Nor can one of yours whose group is not your primary one: the
sandbox has no number for that group, so the kernel cannot copy the file, and the
target sees "Value too large for defined data type". What a target sees when the real project changes during the
run is undefined.

### Another name for the project goes around it

The overlay covers a path. A writable bind mount of the project elsewhere on the
host, granted by that other path, reaches the real files, and so does a hard link
to one of them. A second path through the policy itself is refused.

### A layer in memory ends with bailey

Without an enforced `memory` limit, `disk` is all that bounds what the layer
takes. If bailey is killed with SIGKILL before the run ends, the changes are
lost. The project is untouched by that.

With `storage = "disk"` the changes survive, and the cap is soft: bailey measures and ends
a run that is over, so the layer may hold more for a moment. A filesystem that is slow to
account for what was written makes that moment longer.

The overlay is mounted on the project's directory. If you move or remove that
directory during the run, the overlay goes with it, and with a writable grant on
a directory above, the target then writes to whatever you put in its place.
Bailey warns about this once the run ends.

A process outside the sandbox that the target can reach over a granted socket may
be handed a descriptor into the overlay. It can then still write to the layer
while bailey reads it.

### Without an overlay a file that runs by itself takes effect at once

A project that is granted with `--allow-write` is the real one. A target that writes a
`mise.toml`, an `.envrc` or a hook of git there has a tool on the host run it, at your
next prompt or commit and with your authority. An overlay, or an environment with a layer, holds
it back, and [names the ones bailey knows](/guide/workspace#files-that-run-by-themselves)
before a commit.

An environment made with
[`--live`](/guide/agent-environments#working-on-the-project-itself) writes the real project
as well. It names such files when a session ends, which may be after a tool has run them. It
does not search `node_modules`, `target`, `.venv` and `.jj`, or anything more than 32
directories deep.

### A closed path in a project that is written directly may open again

`deny` and `read_only` cover a path with a mount, and the kernel takes that away when the
file or directory beneath is replaced or removed from elsewhere. Where the project is the
real one, an editor or git on the host does so whenever it saves the file. The environment
then sees the new one, open, until it is stopped. `bailey env` names such a path when a
session ends. Whether a program inside can bring this about has not been ruled out either,
so do not take a `read_only` path in a live project for a guarantee. In a layer the host
cannot take the cover away.

### A commit is atomic per file, not as a whole

Each file is replaced in one step. A commit that stops, or is killed, leaves the
project part written. A record of it is made first, so `bailey changes show` names
every path it was to change. When it was the commit at the end of a run that was
killed, the contents that were not yet written are lost.

A commit checks the project and then writes. An edit that lands between the check
of a file and its replacement is overwritten, and one that lands in a directory
the commit removes goes with it. Do not edit the project while a commit runs.

### Conflicts rely on the clock

A path counts as changed when the kernel stamped its change time after the run
started. If the clock was set back in between, an edit can look older than the run
and be overwritten. So can a file that moved in with its directory: when you
rename another directory into the place of one the target changed, the files in it
keep their old change times.

A file with hard links carries no record of where it came from. If you deleted
such a file while the target changed it, the commit creates it again.

### Committed files are new files

A commit writes a new file and puts it in place of the old one. It keeps the
permission bits, without setuid and setgid, and the modification time. Hard links,
extended attributes and ACLs of the old file are not carried over. Symlinks are
committed as the target wrote them, and those that lead out of the project are
marked in the list.

### A denied path that did not exist can be created in the layer

A `deny` covers what exists when the run starts, and so does `read_only`. A target
can create such a path that did not exist, in the layer. The path is marked in the list, and no commit
writes it.

### Kept layers are exposed without isolation

Every isolated run covers the store of kept layers, whatever its policy grants.
`--no-isolate` has nothing to cover it with, and a `self_fuse` target may mount and
can take the cover down. Where such a run's grants reach the store, it says so
before it starts.

### `bailey changes diff` prints what the target wrote

File names are quoted where they hold control characters. The contents of the
files are printed by `diff` as they are, so a file made for it can send escape
sequences to your terminal. Pipe the output through `cat -v` when that matters.

### A program can print anything to your terminal

An isolated program has a terminal of its own, so it cannot read what you type once it has
ended, or change the modes of yours. What it prints is carried to your screen as it is,
escape sequences included. `--no-isolate`, `--no-terminal` and `bailey audit` give a program
your terminal itself. One that stays alive can then read from it later.

### What you type ahead goes to the program

While a run is in the foreground of a terminal, what you type is for the program, as it is
with `ssh`, whether or not the program reads it. What it leaves unread is gone when it ends.
So when you paste several lines, those after a `bailey run` do not reach your shell. Put them
in a script, or use `--no-terminal`.

### In a pipeline, a program has to read to get the keys

A run in a pipeline, or one whose input is a file, takes nothing until it reads from the
terminal or changes its modes, as an editor or a password prompt does. A program that waits for
input with `poll` or `epoll` first, such as one written for Node.js, waits for ever there. Use
`--no-terminal` for it.

bailey cannot give it the keys on its own account. Another program of the pipeline may open the
terminal at any time, as `ssh` does to ask for a password, and the sandboxed program would get
what you type for that.

## Environments for coding agents

### Nested namespaces widen what a kernel flaw is worth

Programs in an [environment](/guide/agent-environments) may create user namespaces,
and hold full capabilities within them. That reaches kernel code, such as
filesystem mounting and packet filtering, which an ordinary run keeps out of reach
and in which privilege escalations are found regularly. The number of namespaces
is bounded, which bounds what they use up and not what they can reach.

### The disk cap is measured, not enforced

Storage is measured at intervals of 30 seconds or more, so an environment can go
over its cap by what it writes in between. A directory its owner may not list, and
a file that was deleted while a process holds it open, are not counted. Put the
store on a filesystem with a quota where the bound has to hold.

### Several sessions share one environment

Sessions of an environment can signal each other, trace each other where the host
allows it, and share its home and its network. Use one environment for each agent you want to keep apart.

### A shared cache joins the sandboxes that name it

A program in one sandbox can change what is in a [shared cache](/guide/profiles#sharing-caches),
and another sandbox that names it builds or runs that later. Tools check a download when it
arrives and rarely after that. bailey checks nothing there. No cache is shared unless the policy
names it, and two groups of projects stay apart if they use other names. The cap on their size
is measured when a sandbox starts, so one that runs can go over it.

### Limits without a cgroup

Where no cgroup is delegated, `memory` is not enforced, and `pids_max` holds as a
limit that every session counts towards.

## Environment

### A deny does not cover another name for the same file

`deny` takes a path out of the granted set and, where the denied path sits under
a granted one, covers it in the mount namespace. Both work on paths, while the
mechanisms underneath do not: Landlock rules apply to inodes reached by walking
from a granted directory, and a mount covers one location rather than an inode.

So a hard link to a denied file, made anywhere under a granted directory before
the run, is still readable, and so is a bind mount of a denied directory placed
under a granted path. Neither needs the target to do anything; the aliases exist
already. A target cannot create such a link to a file it could not already read,
so this limits what `deny` means rather than opening a way in.

Where a file must be withheld and may have other names, do not grant the
directory that holds them.

### Watches follow whatever is visible

`inotify_add_watch` is not an access Landlock understands, and the filter does
not deny it. Anything the target can reach by path can be watched: under
isolation that is what the policy put in the reconstructed root, and without it
every path the user can traverse. A watch reports names, sizes and timing rather
than contents, and is an aid to winning a race. `fanotify` needs a capability in
the initial namespace and is out of reach.

### Hooks run before the sandbox, as the caller

`pre-launch` and `post-exit` hooks run with `sh -c` in the bailey process,
before any layer of confinement is built, with the caller's environment. A
trusted config is therefore more than a policy: it is also the commands it
names, run unconfined as the user. Trusting a config that sets hooks is
trusting whoever can write it to run programs as you.

### A grant of your configuration is a way out

Your shell, your desktop and your editor start programs that are named in files beneath
`~/.config`, `~/.local` and `~`. A target that can write there can have something started later
without a sandbox. bailey keeps only [its own files](/guide/trusting-a-config#a-program-cannot-change-its-own-config)
out of reach of such a grant. Grant the directories that a program needs, such as
`~/.config/thing`, or let it write to its private home.

A path that is read-only or denied cannot be moved away either, nor can the directories of the
host above it. Each of them is a mount of its own then, so moving a file across them copies it,
and a hard link across them is refused. Where one of these paths is reached through a symbolic
link that the target can replace, bailey warns, since a mount holds only what a link leads to.

### A passed variable is passed in full

The environment is deny-by-default, but `pass` forwards a variable verbatim. If
you pass a variable that holds a credential, that credential is in the sandbox.
Bailey does not inspect values.

## Desktop relays and mounts

### A relayed Wayland socket is your compositor

The `[[socket]]` relay keeps the rest of the runtime directory out of reach,
ssh-agent included, but a client that reaches the compositor through the relay
can screenshot and inject input unless the compositor itself restricts it. That
is a property of the Wayland protocol, not of the relay. Relay Wayland to
programs you would let use your desktop; prefer the `url-open` broker when the
only thing a program needs from your desktop is a browser.

### A FUSE mount command runs before the sandbox, as the caller

A `[[fuse]]` entry runs its command with `sh -c` in the bailey process, before
any confinement exists, exactly where a `pre_launch` hook runs. Trusting a
config with a `[[fuse]]` entry is trusting whoever can write it to run programs
as you. The target never holds the mount syscalls: the seccomp filter denies
them and the capability drop leaves nothing to mount with.

### A hard-hung mount can hold the run at startup

A mount whose server has gone away answers reads with an error once the
connection is torn down, and hangs before that. Bailey refuses a run whose
granted path cannot be read, naming the path and the error, but it cannot
answer for the kernel before the kernel does: a mount that hangs `stat` hangs
the run the same way it would hang any program touching it.

### The URL broker opens only http and https

The `url-open` relay validates the scheme, refuses anything else, and hands the
URL to `xdg-open` as a single argument, never through a shell. What it grants
is the browser's dispatcher, not the browser: a page can still be anything the
web can be, and `xdg-open` is looked up in a trusted location and refused if
someone other than its owner can write it.

### A forwarded port is a door with one number on it

The `[[forward]]` entry carries one host TCP port onto the sandbox's loopback.
What dials it reaches the host service with the host service's own powers, so
forward a service whose powers you would give the target directly. The forward
is loopback IPv4 only, needs the network namespace that isolation provides, and
carries no egress with it: everything else in the namespace stays refused. Each
forwarded port serves its connections one at a time, so a many-client port
queues rather than multiplexes.

## Isolation

### A private /tmp is skipped when the policy grants anything under /tmp

Using the private `/tmp` means granting it read-write, and Landlock rights only
add, so that grant would widen a narrower grant on a path that happens to live
under `/tmp`. Bailey leaves `/tmp` alone in that case rather than silently
widening access.

### Isolation depends on user namespaces

Both the reconstructed root and the network namespace need unprivileged user
namespaces. Where a host disables them, the run falls back to Landlock and
seccomp and reports the downgrade, which for the network means TCP-only
restriction.

### Programs that sandbox themselves with a user namespace

A program that builds a user namespace of its own, Chromium and Electron among
them, fails under bailey either way. `unshare` and `clone` with namespace flags
were refused before this, `clone3` now answers with the error libcs fall back
from, and every run that carries a user namespace also carries a kernel limit
that its own namespace already spent, so no route reaches the kernel. There is
no flag that reopens it: a user namespace of the target's own is exactly what
hands back the capabilities everything else in the sandbox takes away.

### `self_fuse` trades Landlock for mount power

`self_fuse = true` keeps the mount syscalls and `CAP_SYS_ADMIN` inside the
run's user namespace so the target can mount its own FUSE filesystems. This
kernel will not let both stand: a process under a Landlock domain is refused
every mount of a new filesystem, and a FUSE mount is a new filesystem. Binding
and remounting what is already there stays allowed, but `mount("tmpfs")` and
`mount("fuse")` return `EPERM` the moment a ruleset is applied, whichever
rights the ruleset handles, and the kernel offers no right that opts back in.

A `self_fuse` run therefore carries no Landlock ruleset. What still confines
it is the shape of the root: only granted subtrees are bound in, a `deny` no
grant reaches is simply not there, and the user namespace maps only the
target's own uid, so DAC still stops it reading files its user could not read
anyway. What weakens is everything that depended on a mount staying put:

- A `read_only` island is a read-only bind the target can remount writable,
  which would let it write a path the policy only let it read. The config
  refuses `read_only` alongside `self_fuse` rather than enforce it loosely. The
  mounts that keep a program from changing its own config can be undone as well, which the
  config does not refuse.
- A `deny` beneath a grant is an empty mount the target could remove, so the
  config refuses that combination too. A `deny` no grant reaches costs
  nothing and stays.
- An egress allowance restricts outbound TCP by port, which is a Landlock rule
  and therefore one of the things a `self_fuse` run has no ruleset for. The
  config refuses the combination rather than report a restriction it cannot
  make. Allow-everything and deny-everything are unaffected: the first promises
  no restriction, and the second is held by the run's network namespace.
- The read-only remounts bailey adds on its own, such as the metadata
  protection on read-granted paths, stay in place but are advisory: the
  target has the power to lift them, and only the target's own good behavior
  says it will not.

The pid namespace, the network namespace, the seccomp filter (which still
denies `pivot_root`, `setns`, and `unshare`), and the capability drop of
everything but `CAP_SYS_ADMIN` all hold in a `self_fuse` run. It is a real
confinement, measured by what the root contains rather than by what the
kernel promises to refuse.

## Resource limits

### Skipped without a delegated cgroup

Limits need a cgroup you may create children in, with the controllers delegated
to it. A session manager that does not hand your user such a subtree leaves
limits unenforceable: they are skipped and the run's summary says so, rather than
failing the run. `bailey doctor` reports it, and `BAILEY_CGROUP_ROOT` names one
explicitly. See [enforcement layers](/guide/enforcement).

`open_files` and `file_max` still hold, since they are rlimits, and so does the
`RLIMIT_NPROC` stand-in for `pids_max` on the runs that make a user namespace of
their own.

### The user-manager scope reaches further, on stricter terms

On a systemd host where the search finds no delegated subtree, bailey asks the
user manager for a delegated scope instead. The manager identifies bailey by
the connection's peer credentials, so no other process can be moved in bailey's
place, but the terms are the manager's. bailey must already run inside the
manager's own tree, since the manager cannot move a process out of an SSH or
TTY login's session scope or out of a system service. The manager must linger,
or a detached run would be killed at the last logout. Its private socket must
be owned and served by the calling uid. A process the target leaves behind keeps the scope
alive after bailey exits, where it is visible under `systemctl --user`; the
run's own cgroup is still removed. Hosts without systemd are unchanged and
keep needing `BAILEY_CGROUP_ROOT`.

### The address-space fallback bounds each process, not the run

Where `memory` is set and no cgroup could carry it, an explicit `address_space`
key bounds each process with `RLIMIT_AS` rather than leave the memory limit as
the only skipped one. Three properties keep it from being a memory limit. It is
per process, so a tree of N processes may hold N times the number between them
(the product bound only holds where the process-limit fallback is also in
force). It counts address ranges, so tmpfs pages leave the count once unmapped,
and page cache and kernel memory never enter it. And runtimes that reserve
large ranges fail to start under a small one: the JVM, node and other V8
embedders, browsers, and sanitizer builds all need a number well above their
resident size, measured on one host at about 4 GiB for node and 16 GiB for the
JVM on a 30 GiB machine, because the JVM's reservation tracks physical RAM.
Set it well above the target's largest reservation, and read it as the bound
for the common runaway case, which is what the run's summary calls it.

## Ending runs

### Without isolation or a cgroup, only the target is ended

`bailey kill` and `--timeout` end an isolated run whole through its PID
namespace, and an unisolated one through a cgroup of its own. An unisolated run
gets such a cgroup when it has a timeout or resource limits, and only where one
can be made. Otherwise the target alone is killed, and processes it started may
survive. Both say so.

### A killed bailey leaves its target running

Killing the bailey process that started a run with SIGKILL does not end the
target. The run is no longer listed from that moment, and `bailey kill` cannot
reach it. What cleans up depends on the network:

- In a private network namespace that carries egress, a second bailey process
  remains until the target exits and cleans up after it. The name stays taken
  until then.
- Otherwise nothing cleans up. The name is free at once. The next run removes the
  leftover staging directory, and the cgroup once the target is gone.

### A target that can write the registry can hide runs

Isolation covers the registry over. A run with `--no-isolate` that is granted
the runtime directory, or `/tmp` where the registry is there, can write it, and
a `self_fuse` target can remove the cover. Such a target can hide, rename or
block runs. It cannot aim `bailey kill` at a process outside a run, because the
lock, its holder's program and the process tree are checked with the kernel. The
exception is a target that can also write the directory another program was
started from. It can rename that program to `bailey` and have a file that
program holds locked taken for a run's.

The cover assumes that the directory above the runtime directory is not granted
for writing, as `/run/user` is not writable to you. If `XDG_RUNTIME_DIR` is
beneath a writable grant, a target can move the whole runtime directory aside.

An unconfined process of yours that writes a record of its own can make
`bailey kill` end a cgroup it moved a process into. It could already end that
cgroup itself.

## Embedding

These apply to a program that uses bailey [as a library](/guide/embedding).

### A root caller is trusted with everything it names

A caller running as root chooses the target's account, capabilities, cgroup and
descriptors, and bailey uses them as given. It refuses the capabilities that
undo the confinement and a root caller that names no account. It does not judge
whether the account or a remaining capability is wise for the program.

### A target that runs as root still owns root's files

A target runs as uid 0 only when its caller names that, and the report says so.
It has no capability it was not given. It does own every root-owned file, so
within the paths the policy grants it can do what the owner of those files can.
Landlock does not cover changes to mode, group and times, so it can make those
to root-owned files outside the granted paths too. On a kernel without Landlock,
nothing limits what it reads and writes to those paths.

### A passed descriptor keeps the access it was opened with

Landlock checks a file when it is opened. A descriptor the caller opened and
passed on works in the target whatever the policy says about its path.

### Isolation is not available

A target started through the library sees the host's mounts and processes, and a
policy that asks for isolation is refused. A path denied beneath a granted one
cannot be enforced there, so it fails the spawn unless the caller allows that
gap.

## Audit

### A short-lived child can be missed without a cgroup

Where the run gets a cgroup, scoping is exact: membership is inherited at fork,
so nothing can be missed. Where no cgroup can be created, observation falls back
to following the process tree through `/proc`, and a process born and reaped
between two passes is never added. In practice such a child's file reads are
captured and its `exec` is not.

The run warns when it is on the fallback, and `bailey doctor` reports whether
this host can provide a cgroup.

### A fallback trace is not a subset of an eBPF trace

When the privileged helper is unavailable, audit records with the seccomp
notification observer, which sees less and sees it differently:

- It records the opens it is notified of: `open`, `openat`, `openat2` and
  `execve`. The opens the kernel performs on the target's behalf, such as
  loading the ELF interpreter and a script's interpreter, never pass through
  the target's syscalls and are not seen.
- Its view of a path depends on memory reads that can lose a race. A writer
  that replaces a string between the syscall and bailey's read can skew what
  was recorded. Rare, but a hostile target can try to cause it.
- A trace recorded with it says so: the run prints a note after its findings
  and `profile generate` writes the same note into any profile it generates.

An eBPF trace records events as the kernel streams them, with none of this.

### The fallback observer adds latency the eBPF observer does not

Every syscall the filter notifies stops the target until bailey has read what
it needs from the target's memory and answered. Measured at about 7.5
microseconds per observed open, exec and connect, paid once per syscall. A
workload that opens tens of thousands of files pays it on every one.

### A descendant left behind by a fallback audit loses its syscalls

A fallback audit observes while the audited target lives. The seccomp filters
it installs are inherited by every process the target creates, and inherited
filters cannot be removed. When the target exits, bailey stops answering, and
a descendant still running keeps filters that notify a listener that is gone.
Its next open, exec or connect fails with `ENOSYS` ("Function not
implemented"). The run ends when the target exits and does not wait for the
descendant. The eBPF observer has no such tail: it watches from outside the
target.

### The fallback target cannot install a listener of its own

seccomp user notification allows one listener per filter. During a fallback
audit the slot is bailey's, so the target cannot install its own notification
listener while it is being audited, whatever else the policy allows it. This
closes a hole, not an opening: a target that could install its own listener
would answer its own notifications.

### A failed memory read is recorded as lost, not guessed

To resolve a relative path or read a string argument, the fallback reads the
target's memory through `/proc/<pid>/mem`, and a read that takes too long is
abandoned. The event is counted in the trace's lost events, with the reason,
and `profile generate` refuses such a trace without `--accept-truncated`. The
run itself continues: the notification is answered and the syscall proceeds
unrecorded.

### The fallback does not weaken confinement

The observer and the confinement share a mechanism and do not weaken each
other. The filter a fallback audit installs lets only the audit-relevant
syscalls reach bailey's listener; everything else proceeds under the same
Landlock domain, mount namespace and capability drop as any other run. What
the listener controls is the answer to those syscalls, which during an audit
is always "continue". The target is never granted a right, an fd, or a path by
being audited.

### A trace shows one run

A program that behaves while it thinks it is being watched, or that only
misbehaves on a certain date, produces a clean trace. Audit tightens software you
have some reason to trust; it does not vet unknown code.

### The resource peaks describe one run, and a generous one

Where the audit's cgroup carries the accounting, the trace records the run's
`memory.peak` and `pids.peak`. Three things they are not:

- They describe the one run you audited. A different input, a bigger file, a
  busier day: all can need more. A limit derived from one trace can kill the
  program on the next run, which is why the suggested block is commented out.
- `memory.peak` includes page cache, so a program that read a lot of files
  reports a peak well above its working set. The number leans high, not low.
- The peak is read when the target you launched exits. A child that daemonizes
  and keeps running, or that grows after its parent is gone, is past the end of
  the trace, and its later growth is never seen.

## Other

### A denied access is not reported

Landlock denies silently, and bailey has no way to see a denial: it needs the
kernel's audit subsystem enabled at boot (`audit=1`) plus permission to read its
records, and a normal desktop provides neither. A program that fails under
enforcement gives you its own error and nothing more.

`bailey run --explain` and `bailey audit` are the answer to "what was it trying to
reach". They watch the program from outside, and compare what it tried with the policy.
What they say is as complete as [the observer](/guide/audit#without-the-helper) is.

### An open descriptor of the caller is passed on

A target inherits the descriptors that are open where bailey was started, as any
program does. That is what makes `bailey run cat <(command)` work. Landlock checks a
file when it is opened, so what the target can do with such a descriptor does not
depend on the policy. A shell has none beyond its three streams unless you opened
one. An environment passes on the three streams alone.

### A write grant beneath the home can also be read

In an isolated run the private home takes the place of your home, and the target
may read and write it. Landlock extends that right to everything mounted beneath
it, so a directory in your home that was granted with `--allow-write` alone can be
read too. Denied paths stay closed, read-only paths stay read-only, and nothing
becomes executable. Outside the home, and with `--no-isolate`, a write grant does
not include reading. Use `--deny` for what the target must not read.

### The seccomp filter is a denylist

It removes a fixed set of dangerous syscalls rather than allowing a known-good
set. It is a hardening layer, not the access control.

---

None of these are pending work with a fix on the way. Each is either a property
of the mechanisms bailey builds on, or a decision recorded in
[project status](/roadmap).
