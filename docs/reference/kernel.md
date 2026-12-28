# Kernel requirements

Bailey adapts to what the running kernel offers. Nothing here is a hard
requirement for the tool to run; each missing feature removes a layer, and bailey
reports what it could not enforce.

## Summary

| Feature | Needed for | Since | Without it |
| --- | --- | --- | --- |
| Landlock | Filesystem policy | 5.13 | No filesystem or network enforcement, warned |
| Landlock ABI 4 | Network rules | 6.7 | Network policy not enforced |
| Landlock ABI 5 | Device ioctl restrictions | 6.10 | That subset is skipped |
| Landlock ABI 6 | Scoping abstract sockets and signals | 6.12 | Host abstract sockets and signals are reachable |
| Unprivileged user namespaces | The isolation layer, and a denied egress | long-standing, often disabled | Falls back to Landlock and seccomp, warned; egress is restricted by TCP port only |
| `user.` extended attributes on tmpfs | The [workspace overlay](/guide/workspace), with unprivileged user namespaces | 6.6 | A run that names an overlay is refused |
| Overlayfs mounted without privileges, on a filesystem with `user.` extended attributes | [Environments](/guide/agent-environments), with unprivileged user namespaces | 5.12 | An environment is not started |
| cgroup v2 with delegation | Resource limits | long-standing | Limits skipped, warned |
| seccomp filters | Syscall denylist | long-standing | Run fails to establish |
| seccomp user notification with `SECCOMP_USER_NOTIF_FLAG_CONTINUE` | The fallback audit observer | 5.5 | Audit needs the privileged helper; without it, `bailey audit` and `bailey run --explain` refuse |
| BTF (`/sys/kernel/btf/vmlinux`) | The eBPF audit observer | 5.x with `CONFIG_DEBUG_INFO_BTF` | Audit records with the fallback observer, which sees less |

## Checking

```sh
# Landlock active?
grep landlock /sys/kernel/security/lsm

# Unprivileged user namespaces?
cat /proc/sys/user/max_user_namespaces
sysctl kernel.unprivileged_userns_clone 2>/dev/null

# cgroup v2?
stat -fc %T /sys/fs/cgroup

# BTF?
test -e /sys/kernel/btf/vmlinux && echo yes
```

## Landlock ABI negotiation

Landlock's access rights grew across versions, and asking for a right the kernel
does not know is an error rather than a no-op. Bailey requests its target ABI in
best-effort mode: the kernel applies the rights it knows and the rest are dropped,
and bailey reports what was not enforced.

The practical consequence is that on a kernel older than 6.7 your network policy
is not applied even though the config is valid. `bailey show` prints the policy as
written; it does not tell you what the kernel will do with it.

## Distribution notes

**Unprivileged user namespaces** are the most commonly disabled feature. Debian
and Ubuntu have shipped restrictions at various points, and AppArmor profiles can
block the `unshare` even when the sysctl permits it. Bailey probes by attempting
the real setup in a throwaway child rather than reading the sysctl, so its
report reflects what will actually happen.

**BTF** requires `CONFIG_DEBUG_INFO_BTF=y`. Most mainstream distribution kernels
enable it; minimal or custom kernels often do not.

**Landlock** must be in the kernel's `lsm=` boot parameter list. Most
distributions include it by default on kernels that support it.

## Architecture

x86_64 and aarch64 are supported for the seccomp filter. Other architectures fail
to build the filter and therefore fail to establish a sandbox.

Both glibc and musl targets build, and the released binaries are static musl
builds so that they do not carry a glibc version requirement.

The eBPF audit programs attach by BTF id and take their argument layout from the
running kernel, so they are not tied to one architecture. They have been
exercised on x86_64.

## Kernels exercised in CI

The repository's CI runs the test suite on pinned kernels: 5.15, 6.1, 6.12, and
a pinned recent mainline, each with `landlock` on the `lsm=` line, plus 6.12
variants without Landlock, without a delegated cgroup, and with a cgroup the
caller cannot join. Each run asserts exactly which tests skip on that kernel,
so the degradations in the table above are exercised rather than described. The
matrix, and how to reproduce one kernel locally, live in `ci/README.md` in the
repository.
