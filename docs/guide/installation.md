# Installation

Bailey is Linux only. It builds with a stable Rust toolchain and has no system
dependencies for the enforcement path.

## From a release

Each release carries a statically linked binary for x86_64 and aarch64, so it
runs whatever your distribution's glibc is. The archive also holds shell
completions, the man page, and the licences.

```sh
tar -xzf bailey-<version>-x86_64-unknown-linux-musl.tar.gz
cd bailey-<version>-x86_64-unknown-linux-musl
install -Dm755 bailey ~/.local/bin/bailey
install -Dm644 completions/bailey.fish ~/.config/fish/completions/bailey.fish
install -Dm644 bailey.1 ~/.local/share/man/man1/bailey.1
```

Then ask what your kernel gives you:

```sh
bailey doctor
```

The audit recorder is not in the archive: it needs capabilities granted on your
own machine and a nightly toolchain to build, so it comes from source. The
sandbox itself does not need it.

## From source

```sh
git clone https://github.com/QaidVoid/bailey
cd bailey
cargo build --release
```

The binary is at `target/release/bailey`. Put it somewhere on your `PATH`.

This build gives you everything except audit recording: the policy model, the
cascading config, all enforcement layers, namespace isolation, reconciliation,
profile generation, and the CLI.

## The audit recorder

Audit mode records access with one of two observers. The eBPF observer's
programs are loaded by a separate, minimal binary, `bailey-bpf-helper`, which
is the only component that needs privilege. Keeping it separate means the main
tool carries no eBPF code and needs no capabilities. The seccomp fallback
observer needs none of this: it runs unprivileged on Linux 5.5+ and records a
less complete trace. Either one is enough to audit; the helper is what makes
the trace complete.

Building it needs a nightly toolchain and `bpf-linker`:

```sh
rustup toolchain install nightly
rustup component add rust-src --toolchain nightly
cargo install bpf-linker
cargo build --release -p bailey-bpf-helper
```

Then install it as root and grant it its capabilities, once:

```sh
sudo install -o root -g root -m 0755 target/release/bailey-bpf-helper /usr/local/bin/bailey-bpf-helper
sudo setcap cap_bpf,cap_perfmon+ep /usr/local/bin/bailey-bpf-helper
```

With that in place, `bailey audit` runs unprivileged and drives the helper. If you
would rather not use file capabilities, run the audit under `sudo` instead.
Without the helper at all, `bailey audit` still runs: it says so and records
with the unprivileged fallback, which does not see the kernel-internal opens
the eBPF observer sees. See [auditing a
program](/guide/audit#without-the-helper).

::: tip The target never runs privileged
Neither observer spawns the program being audited with elevated privilege. The
unprivileged main tool runs it (and for the eBPF observer, tells the helper
which process to observe), so the program itself never inherits elevated
privilege.
:::

### How the helper is found

Bailey accepts the helper from exactly two paths, in this order:

1. `/usr/local/bin/bailey-bpf-helper`
2. `/usr/bin/bailey-bpf-helper`

The file must be a regular file, not a symlink. It and every directory above
it must be owned by root, or by the overflow id inside a user namespace, and
none may be group or world writable or a symlink. `PATH`, the directory of the
`bailey` executable, and environment variables are never consulted. The helper
holds capabilities and bailey starts it with your authority, so a lookup
anything you run could write to would let that program choose what runs.
`bailey doctor` names each path and why it was refused.

## Checking your kernel

Bailey adapts to what the kernel offers, and reports what it cannot enforce. Ask
it before running anything:

```sh
bailey doctor
```

That covers the Landlock ABI and what it does not reach, user namespaces, cgroup
delegation, kernel BTF, and whether the audit helper can load its programs, each
with what its absence costs. See
[knowing what was enforced](/guide/diagnostics).

By hand, if you want the raw answers:

```sh
# Landlock present?
grep -q landlock /sys/kernel/security/lsm && echo "landlock: yes"

# Unprivileged user namespaces, for the isolation layer?
cat /proc/sys/user/max_user_namespaces

# BTF, for the audit backend?
test -e /sys/kernel/btf/vmlinux && echo "btf: yes"
```

See [kernel requirements](/reference/kernel) for what each feature affects and
which kernel version introduced it.

## Building and testing the workspace

```sh
cargo build              # the main tool and the shared crate
cargo test               # and their tests
```

Both act on the default members, so a stable toolchain and no system
dependencies are enough.

```sh
cargo build --workspace
cargo test --workspace
```

These add the privileged helper, which needs nightly and `bpf-linker`. Without
them the build stops with a message naming what to install; nothing else in the
workspace depends on that toolchain.

The eBPF programs themselves sit behind a `bpf` feature that only the helper's
build script enables. They compile for the BPF target and nothing else, so
without the gate every `--workspace` command would try to link them for your
machine and fail.

Some tests need more than a toolchain: a delegated cgroup, unprivileged user
namespaces, or the audit helper with its capabilities. Each of those self-skips
with a note rather than failing, so a passing run on a restricted host is not
proof that everything was exercised.

CI provides that proof separately: the kernel matrix job runs the suite inside
a virtual machine on each kernel listed in `ci/kernels.json`, from 5.15 to a
pinned recent mainline, including guests without Landlock or without a
delegated cgroup. Each run asserts exactly which tests skip on that kernel, so
a green matrix names what ran. The repository's `ci/README.md` explains how to
reproduce one kernel locally.
