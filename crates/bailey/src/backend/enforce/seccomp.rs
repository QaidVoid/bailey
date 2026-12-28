//! The syscalls a target is refused.

use std::collections::BTreeMap;

use crate::embed::SyscallGroup;

/// `kexec_file_load`, which libc does not name on every target it exists on.
///
/// The syscall is present on aarch64, but the musl bindings have no constant for
/// it, so naming it through libc alone makes the crate build for glibc and not
/// for musl. The number is stable kernel ABI.
#[cfg(all(target_arch = "aarch64", target_env = "musl"))]
const SYS_KEXEC_FILE_LOAD: libc::c_long = 294;

#[cfg(not(all(target_arch = "aarch64", target_env = "musl")))]
const SYS_KEXEC_FILE_LOAD: libc::c_long = libc::SYS_kexec_file_load;

/// Syscalls denied to the target, each entry carrying the kernel name the
/// documentation page uses. These are not needed by normal applications and
/// are common building blocks for sandbox escape, privilege escalation, or
/// tampering with other processes. Every new refusal goes into this table or
/// one of the other named tables below, so the docs test can hold the page
/// and the filter to the same list.
fn denied_syscalls() -> &'static [(&'static str, i64)] {
    &[
        ("ptrace", libc::SYS_ptrace),
        ("add_key", libc::SYS_add_key),
        ("request_key", libc::SYS_request_key),
        ("keyctl", libc::SYS_keyctl),
        ("kexec_load", libc::SYS_kexec_load),
        ("kexec_file_load", SYS_KEXEC_FILE_LOAD),
        ("init_module", libc::SYS_init_module),
        ("finit_module", libc::SYS_finit_module),
        ("delete_module", libc::SYS_delete_module),
        ("bpf", libc::SYS_bpf),
        ("perf_event_open", libc::SYS_perf_event_open),
        ("userfaultfd", libc::SYS_userfaultfd),
        ("swapon", libc::SYS_swapon),
        ("swapoff", libc::SYS_swapoff),
        ("reboot", libc::SYS_reboot),
        ("pivot_root", libc::SYS_pivot_root),
        ("setns", libc::SYS_setns),
        ("unshare", libc::SYS_unshare),
        ("process_vm_readv", libc::SYS_process_vm_readv),
        ("process_vm_writev", libc::SYS_process_vm_writev),
        ("open_by_handle_at", libc::SYS_open_by_handle_at),
        ("acct", libc::SYS_acct),
        // `memfd_create` makes an anonymous executable inode that no
        // filesystem rule can name, so a `PathBeneath` rule on execute cannot
        // reach it. With it denied there is nothing for `execveat` to name
        // through `AT_EMPTY_PATH`, and everything the target runs comes off a
        // path the policy granted.
        ("memfd_create", libc::SYS_memfd_create),
        // Landlock is checked when a file is opened, not when a descriptor is
        // duplicated, so a descriptor taken from bailey carries the access
        // bailey had. Without a PID namespace the target can name bailey and
        // ask for one, which reaches the trust store and the config that was
        // just verified.
        ("pidfd_getfd", libc::SYS_pidfd_getfd),
        // Landlock still mediates the filesystem operations a ring issues, but
        // a ring does not go through `sys_ioctl`, so the subvolume denials
        // below would be reachable through it. Nothing here needs io_uring.
        ("io_uring_setup", libc::SYS_io_uring_setup),
        ("io_uring_enter", libc::SYS_io_uring_enter),
        ("io_uring_register", libc::SYS_io_uring_register),
        ("chroot", libc::SYS_chroot),
        ("quotactl", libc::SYS_quotactl),
        // Same-uid cross-process reach that neither Landlock nor the namespace
        // covers.
        ("kcmp", libc::SYS_kcmp),
        ("process_madvise", libc::SYS_process_madvise),
        ("process_mrelease", libc::SYS_process_mrelease),
        // Bounded only by the ambient memlock limit, which is the host's.
        ("mlockall", libc::SYS_mlockall),
    ]
}

/// The mount syscall family: `mount(2)` and the new mount API that reaches
/// the same power across several calls.
///
/// Denied by default. A policy with `self_fuse` lets them through, because
/// the kernel still gates every one on `CAP_SYS_ADMIN` in the run's user
/// namespace, which is exactly the capability `self_fuse` keeps. Each entry
/// carries the kernel name the documentation page uses.
const MOUNT_SYSCALLS: &[(&str, i64)] = &[
    ("mount", libc::SYS_mount),
    ("umount2", libc::SYS_umount2),
    ("fsopen", libc::SYS_fsopen),
    ("fsconfig", libc::SYS_fsconfig),
    ("fsmount", libc::SYS_fsmount),
    ("move_mount", libc::SYS_move_mount),
    ("open_tree", libc::SYS_open_tree),
    ("fspick", libc::SYS_fspick),
    ("mount_setattr", libc::SYS_mount_setattr),
];

/// Type bytes of the ioctl families that create a subvolume or a snapshot,
/// `_IOC_TYPE(nr)`, in bits 8 to 15 of the request.
///
/// Landlock mediates the VFS path operations, so `mkdir`, `open(O_CREAT)` and
/// `symlink` outside the granted tree are already denied. It does not mediate
/// ioctls on a directory, and a filesystem with subvolumes creates them that
/// way. A snapshot of a subvolume the target controls, taken into any host
/// directory it may merely read that sits on the same filesystem, plants a
/// directory of arbitrary files outside the sandbox. Denying these families
/// here, where Landlock cannot reach, closes that. `0x94` is btrfs (and
/// `FICLONE`, so a reflink copy is refused with it and falls back to a full
/// copy); `0xbc` is bcachefs. Each entry carries the filesystem name the
/// documentation page uses.
const SUBVOL_IOCTL_TYPES: [(&str, u64); 2] = [("btrfs", 0x94), ("bcachefs", 0xbc)];

/// Terminal requests that put bytes into the input queue of a shared tty.
///
/// `TIOCSTI` pushes a byte as though it had been typed, so a target that can
/// reach the caller's terminal can run a command in the caller's shell after
/// the sandbox exits. `TIOCLINUX` reaches the console selection buffer the same
/// way. Current kernels gate `TIOCSTI` behind a capability and a sysctl, and
/// the older ones this still supports do not. Each entry carries the request
/// name the documentation page uses.
const TERMINAL_INJECTION_IOCTLS: [(&str, u64); 2] = [("TIOCSTI", 0x5412), ("TIOCLINUX", 0x541c)];

/// The `CLONE_NEW*` flags a namespace can be built one `clone` at a time
/// with, each carrying the flag name the documentation page uses.
const NAMESPACE_CLONE_FLAGS: [(&str, u64); 7] = [
    ("CLONE_NEWNS", libc::CLONE_NEWNS as u64),
    ("CLONE_NEWCGROUP", libc::CLONE_NEWCGROUP as u64),
    ("CLONE_NEWUTS", libc::CLONE_NEWUTS as u64),
    ("CLONE_NEWIPC", libc::CLONE_NEWIPC as u64),
    ("CLONE_NEWUSER", libc::CLONE_NEWUSER as u64),
    ("CLONE_NEWPID", libc::CLONE_NEWPID as u64),
    ("CLONE_NEWNET", libc::CLONE_NEWNET as u64),
];

pub(crate) fn build_seccomp_filter(
    self_fuse: bool,
    allowed: &[SyscallGroup],
) -> anyhow::Result<seccompiler::BpfProgram> {
    use seccompiler::{
        SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule,
    };

    let mut rules = BTreeMap::new();
    for &(_, nr) in denied_syscalls() {
        // An empty rule vector matches the syscall unconditionally.
        rules.insert(nr, Vec::new());
    }
    for nr in allowed.iter().flat_map(|group| group.syscalls()) {
        rules.remove(nr);
    }
    if !self_fuse {
        for &(_, nr) in MOUNT_SYSCALLS {
            rules.insert(nr, Vec::new());
        }
    }

    // ioctl carries too much that is ordinary to deny whole, so only the
    // subvolume families are refused, each matched on the type byte of the
    // request. The rules are alternatives: an ioctl of either type is denied,
    // every other is left to the kernel.
    let mut ioctl_rules = SUBVOL_IOCTL_TYPES
        .iter()
        .map(|&(_, ty)| {
            Ok(SeccompRule::new(vec![SeccompCondition::new(
                1,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::MaskedEq(0xff00),
                ty << 8,
            )?])?)
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    // The terminal is shared with the caller's shell, and these two write to
    // it as though the user had typed. Whole request numbers rather than a
    // family, so only these are refused.
    for (_, request) in TERMINAL_INJECTION_IOCTLS {
        ioctl_rules.push(SeccompRule::new(vec![SeccompCondition::new(
            1,
            SeccompCmpArgLen::Dword,
            SeccompCmpOp::Eq,
            request,
        )?])?);
    }
    rules.insert(libc::SYS_ioctl, ioctl_rules);

    // A namespace can be built one `clone` at a time, so the `CLONE_NEW*`
    // flags are matched where they sit: in the low word of the first
    // argument. Ordinary thread and process creation sets none of them, and
    // is untouched.
    let clone_rules = NAMESPACE_CLONE_FLAGS
        .iter()
        .map(|&(_, flag)| {
            Ok(SeccompRule::new(vec![SeccompCondition::new(
                0,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::MaskedEq(flag),
                flag,
            )?])?)
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    rules.insert(libc::SYS_clone, clone_rules);
    // `clone3` carries the same flags behind a pointer, which no seccomp
    // filter can dereference. The prologue answers it `ENOSYS`, so every libc
    // and runtime that tries `clone3` first falls back to `clone`, where the
    // flags above decide, and the kernel limit in the run's guard namespace
    // holds whatever still slips through. The capability drop after everything
    // here is what leaves a namespace a target does build holding nothing it
    // could not already reach.

    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        target_arch()?,
    )?;
    Ok(prepend_seccomp_guards(filter.try_into()?))
}

/// The filter of everything that runs in an environment.
///
/// A program there may build sandboxes, so namespaces and mounts are left to
/// the kernel's own checks. What is refused reaches past every namespace: the
/// caller's terminal and keyrings, and large kernel surfaces no sandbox needs.
/// A container runtime gives each container a keyring of its own, and does
/// without one only where the kernel has none.
pub(crate) fn environment_seccomp_program() -> anyhow::Result<seccompiler::BpfProgram> {
    use seccompiler::{
        SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule,
    };

    let mut rules: BTreeMap<libc::c_long, Vec<SeccompRule>> = [
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_userfaultfd,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
    ]
    .into_iter()
    .map(|nr| (nr, Vec::new()))
    .collect();
    let injections = TERMINAL_INJECTION_IOCTLS
        .iter()
        .map(|&(_, request)| {
            Ok(SeccompRule::new(vec![SeccompCondition::new(
                1,
                SeccompCmpArgLen::Dword,
                SeccompCmpOp::Eq,
                request,
            )?])?)
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    rules.insert(libc::SYS_ioctl, injections);
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(libc::EPERM as u32),
        target_arch()?,
    )?;
    let keyrings = [libc::SYS_keyctl, libc::SYS_add_key, libc::SYS_request_key];
    let mut program: seccompiler::BpfProgram =
        keyrings.into_iter().flat_map(unimplemented).collect();
    program.extend(seccompiler::BpfProgram::try_from(filter)?);
    Ok(prepend_seccomp_guards(program))
}

/// `AUDIT_ARCH_*` value for the architecture the filter was built for. seccomp
/// reports it in `seccomp_data.arch`, and every rule's syscall number is only
/// meaningful for this one.
#[cfg(target_arch = "x86_64")]
pub(crate) const NATIVE_AUDIT_ARCH: u32 = 0xc000_003e;

#[cfg(target_arch = "aarch64")]
pub(crate) const NATIVE_AUDIT_ARCH: u32 = 0xc000_00b7;

/// Builds the guard instructions that precede every generated filter.
///
/// These carry the refusals the generated seccompiler filter cannot express,
/// because seccompiler gives every rule in a filter the same action and these
/// need errnos of their own, plus the architecture check that seccompiler
/// never writes.
///
/// seccompiler compares the syscall number and never looks at
/// `seccomp_data.arch`. A denied syscall reached through a foreign ABI carries
/// a different number under a different architecture, matches no rule, and
/// falls through to the allow action. On x86_64 both the i386 `int 0x80` entry
/// and the x32 ABI do exactly this: measured, a filter that denies a syscall by
/// its native number still runs it when it arrives as the i386 or x32 number.
///
/// The prologue refuses anything whose architecture is not the one the rules
/// were written for. On x86_64 it also refuses the x32 numbering, which shares
/// the native architecture but sets bit 30 of the number. A refused call
/// returns `EPERM`, the same as any other denial, so a foreign ABI is closed
/// rather than left to the incidental behaviour of the rest of the filter.
fn seccomp_guards() -> Vec<seccompiler::sock_filter> {
    use seccompiler::sock_filter;

    // Classic BPF opcodes and seccomp offsets, which libc does not name.
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_JMP_JGE_K: u16 = 0x35;
    const BPF_RET_K: u16 = 0x06;
    const ARCH_OFFSET: u32 = 4; // offsetof(seccomp_data, arch)
    const NR_OFFSET: u32 = 0; // offsetof(seccomp_data, nr)
    // Low words of `seccomp_data.args[0]` and `args[2]`, the `socket` family
    // and protocol. Little-endian, which is all bailey builds for.
    const SOCKET_FAMILY_OFFSET: u32 = 16;
    const SOCKET_PROTOCOL_OFFSET: u32 = 32;
    const X32_SYSCALL_BIT: u32 = 0x4000_0000;
    const RET_ERRNO_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);
    const RET_ERRNO_EAFNOSUPPORT: u32 = 0x0005_0000 | (libc::EAFNOSUPPORT as u32);
    const RET_ERRNO_EPROTONOSUPPORT: u32 = 0x0005_0000 | (libc::EPROTONOSUPPORT as u32);
    const RET_ERRNO_ENOPROTOOPT: u32 = 0x0005_0000 | (libc::ENOPROTOOPT as u32);

    const AF_SMC: i32 = 43;
    const IPPROTO_SMC: i32 = 256;
    const IPPROTO_MPTCP: i32 = 262;

    let stmt = |code: u16, k: u32| sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    };
    let jump = |code: u16, k: u32, jt: u8, jf: u8| sock_filter { code, jt, jf, k };

    let mut prologue = vec![
        // A = seccomp_data.arch
        stmt(BPF_LD_W_ABS, ARCH_OFFSET),
        // native arch: skip the refusal; otherwise fall into it
        jump(BPF_JMP_JEQ_K, NATIVE_AUDIT_ARCH, 1, 0),
        stmt(BPF_RET_K, RET_ERRNO_EPERM),
    ];
    // On x86_64 the x32 ABI shares the native arch and only differs by bit 30
    // of the syscall number, so the arch check alone does not stop it.
    #[cfg(target_arch = "x86_64")]
    {
        prologue.extend_from_slice(&[
            // A = seccomp_data.nr
            stmt(BPF_LD_W_ABS, NR_OFFSET),
            // nr with the x32 bit set: fall into the refusal; otherwise skip it
            jump(BPF_JMP_JGE_K, X32_SYSCALL_BIT, 0, 1),
            stmt(BPF_RET_K, RET_ERRNO_EPERM),
        ]);
    }

    // Landlock's TCP rules act only on sockets where `sk_is_tcp()` holds, so
    // these socket kinds would slip past every TCP port rule while still
    // reaching TCP endpoints: MPTCP is a stream protocol that falls back to
    // plain TCP on the wire, and SMC falls back through a socket the kernel
    // opens without the caller's Landlock domain. SMC answers either as its
    // own family or, on 6.11 and later, as an INET socket naming the SMC
    // protocol, so both shapes are refused at `socket()`, before a socket
    // exists to connect or bind with, and with the errno a kernel without
    // the feature returns, so aware clients fall back to TCP and stay under
    // Landlock. The block matches the arguments by their low words, as an
    // `int` argument's upper register word carries nothing the kernel itself
    // relies on. It reloads the syscall number rather than reusing the load
    // above, so it reads the same on every supported architecture.
    let mut socket_guards = vec![
        // A = seccomp_data.nr
        stmt(BPF_LD_W_ABS, NR_OFFSET),
        // not a socket call: jump past the rest of the block to the filter
        sock_filter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 0,
            k: libc::SYS_socket as u32,
        },
        // A = the family argument
        stmt(BPF_LD_W_ABS, SOCKET_FAMILY_OFFSET),
        // family AF_SMC: fall into the refusal; otherwise skip it
        jump(BPF_JMP_JEQ_K, AF_SMC as u32, 0, 1),
        stmt(BPF_RET_K, RET_ERRNO_EAFNOSUPPORT),
        // A = the protocol argument
        stmt(BPF_LD_W_ABS, SOCKET_PROTOCOL_OFFSET),
        // protocol IPPROTO_SMC: fall into the refusal; otherwise skip it
        jump(BPF_JMP_JEQ_K, IPPROTO_SMC as u32, 0, 1),
        stmt(BPF_RET_K, RET_ERRNO_EPROTONOSUPPORT),
        // protocol IPPROTO_MPTCP: fall into the refusal; otherwise skip it
        jump(BPF_JMP_JEQ_K, IPPROTO_MPTCP as u32, 0, 1),
        stmt(BPF_RET_K, RET_ERRNO_ENOPROTOOPT),
    ];
    // From the gate, a jump of `jf` skips everything between it and the first
    // instruction after the block.
    socket_guards[1].jf = (socket_guards.len() - 2) as u8;
    prologue.extend_from_slice(&socket_guards);

    // `clone3` carries the namespace flags in a struct a filter cannot read,
    // so it is refused whole, with the errno that makes libcs treat it as
    // unimplemented and fall back to `clone`, whose flags the rules in the
    // filter below do read. `EPERM` would end thread pools rather than route
    // them to the fallback. What no filter sees, the guard user namespace of
    // the run bounds instead.
    prologue.extend(unimplemented(libc::SYS_clone3));

    prologue
}

/// Refuse the call `nr` as a kernel without it does, so that a program goes on
/// without what it offers.
fn unimplemented(nr: libc::c_long) -> [seccompiler::sock_filter; 3] {
    const LOAD_NUMBER: u16 = 0x20;
    const SKIP_UNLESS_EQUAL: u16 = 0x15;
    const RETURN: u16 = 0x06;

    let op = |code, jf, k| seccompiler::sock_filter { code, jt: 0, jf, k };
    [
        op(LOAD_NUMBER, 0, 0),
        op(SKIP_UNLESS_EQUAL, 1, nr as u32),
        op(RETURN, 0, 0x0005_0000 | libc::ENOSYS as u32),
    ]
}

/// Prepends the guard prologue to a generated filter.
pub(super) fn prepend_seccomp_guards(program: seccompiler::BpfProgram) -> seccompiler::BpfProgram {
    let mut guarded = seccomp_guards();
    guarded.extend(program);
    guarded
}

fn target_arch() -> anyhow::Result<seccompiler::TargetArch> {
    #[cfg(target_arch = "x86_64")]
    {
        Ok(seccompiler::TargetArch::x86_64)
    }
    #[cfg(target_arch = "aarch64")]
    {
        Ok(seccompiler::TargetArch::aarch64)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        anyhow::bail!("unsupported architecture for seccomp")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::enforce::broker::broker_seccomp_program;
    use crate::test_support::skip;
    use std::collections::BTreeSet;

    /// `memfd_create` makes an anonymous executable inode no filesystem rule
    /// can name, so it is denied outright rather than left to the grants.
    #[test]
    fn memfd_create_is_denied() {
        assert!(denied_syscalls().contains(&("memfd_create", libc::SYS_memfd_create)));
    }

    /// The enforcement page holds the same refusal list the named tables do.
    /// The backticked names between the markers must equal the union of the
    /// tables exactly, so the next refusal updates the page in the same
    /// commit. Only the named tables are covered: a refusal written into the
    /// prologue without a table is invisible here and must be documented by
    /// hand, which the module documentation says.
    #[test]
    fn the_documented_refusals_match_the_named_tables() {
        const PAGE: &str = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/guide/enforcement.md"
        ));
        const MARKER_START: &str = "<!-- seccomp-denied:start -->";
        const MARKER_END: &str = "<!-- seccomp-denied:end -->";

        assert_eq!(
            PAGE.matches(MARKER_START).count(),
            1,
            "docs/guide/enforcement.md must contain exactly one {MARKER_START}"
        );
        assert_eq!(
            PAGE.matches(MARKER_END).count(),
            1,
            "docs/guide/enforcement.md must contain exactly one {MARKER_END}"
        );
        let (before, rest) = PAGE
            .split_once(MARKER_START)
            .expect("the start marker is present, checked above");
        let (marked, _) = rest
            .split_once(MARKER_END)
            .expect("the end marker is present, checked above");
        assert!(
            !before.contains(MARKER_END)
                && !rest[rest.rfind(MARKER_END).unwrap() + MARKER_END.len()..]
                    .contains(MARKER_START),
            "the markers must wrap one block, not overlap"
        );

        // Backticked spans are the odd segments of a backtick split.
        let documented: BTreeSet<&str> = marked
            .split('`')
            .enumerate()
            .filter(|(i, _)| i % 2 == 1)
            .map(|(_, name)| name)
            .collect();
        assert!(!documented.is_empty(), "the marked block names nothing");

        let refused: BTreeSet<&str> = denied_syscalls()
            .iter()
            .map(|(name, _)| *name)
            .chain(MOUNT_SYSCALLS.iter().map(|(name, _)| *name))
            .chain(SUBVOL_IOCTL_TYPES.iter().map(|(name, _)| *name))
            .chain(TERMINAL_INJECTION_IOCTLS.iter().map(|(name, _)| *name))
            .chain(NAMESPACE_CLONE_FLAGS.iter().map(|(name, _)| *name))
            .collect();

        let missing: Vec<_> = refused.difference(&documented).collect();
        let extra: Vec<_> = documented.difference(&refused).collect();
        assert!(
            missing.is_empty() && extra.is_empty(),
            "docs/guide/enforcement.md and the filter disagree. \
             denied by the filter but missing from the page: {missing:?}; \
             named on the page but not denied: {extra:?}"
        );
    }

    /// The namespace flags are matched on `clone`'s first argument, and the
    /// filter only proves it builds: a rule seccompiler rejected would surface
    /// here rather than as every run failing to start.
    #[test]
    fn the_seccomp_filter_builds_with_the_clone_rules() {
        assert!(build_seccomp_filter(false, &[]).is_ok());
        assert!(build_seccomp_filter(true, &[]).is_ok());
    }

    /// Mirrors `seccomp_data` so a probe can be written field by field and
    /// read back as the bytes a BPF program loads from.
    #[repr(C)]
    struct SeccompDataProbe {
        nr: i32,
        arch: u32,
        instruction_pointer: u64,
        args: [u64; 6],
    }

    const BPF_LD_W_ABS: u16 = 0x20;

    const BPF_JMP_JEQ_K: u16 = 0x15;

    const BPF_JMP_JGE_K: u16 = 0x35;

    const BPF_RET_K: u16 = 0x06;

    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;

    /// Runs the guards over a probe's bytes and returns the `SECCOMP_RET_*`
    /// action. `None` means the guards fell through to the generated filter,
    /// which is where allowed calls go.
    fn simulate_guards(guards: &[seccompiler::sock_filter], data: &[u8]) -> Option<u32> {
        let mut pc = 0usize;
        let mut acc: u32 = 0;
        loop {
            let insn = guards.get(pc)?;
            match insn.code {
                BPF_LD_W_ABS => {
                    let at = insn.k as usize;
                    acc = u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
                    pc += 1;
                }
                BPF_JMP_JEQ_K => {
                    pc = if acc == insn.k {
                        pc + 1 + insn.jt as usize
                    } else {
                        pc + 1 + insn.jf as usize
                    };
                }
                BPF_JMP_JGE_K => {
                    pc = if acc >= insn.k {
                        pc + 1 + insn.jt as usize
                    } else {
                        pc + 1 + insn.jf as usize
                    };
                }
                BPF_RET_K => return Some(insn.k),
                other => panic!("guard instruction at {pc} has unknown opcode {other:#x}"),
            }
        }
    }

    fn probe_bytes(data: &SeccompDataProbe) -> &[u8] {
        unsafe {
            std::slice::from_raw_parts(
                std::ptr::from_ref(data).cast::<u8>(),
                std::mem::size_of::<SeccompDataProbe>(),
            )
        }
    }

    /// The socket guards match the arguments by their low words at the offsets
    /// the `seccomp_data` layout defines, and refuse exactly MPTCP and SMC.
    /// The probe is built field by field, so a wrong offset in the guards
    /// reads the wrong word and fails here.
    /// An architecture other than the one the filter was built for.
    #[cfg(target_arch = "x86_64")]
    const FOREIGN_AUDIT_ARCH: u32 = 0xc000_00b7;

    #[cfg(target_arch = "aarch64")]
    const FOREIGN_AUDIT_ARCH: u32 = 0xc000_003e;

    #[test]
    fn the_socket_guards_read_the_low_words_of_the_family_and_protocol() {
        assert_eq!(std::mem::offset_of!(SeccompDataProbe, args), 16);
        assert_eq!(
            std::mem::offset_of!(SeccompDataProbe, args) + 2 * std::mem::size_of::<u64>(),
            32
        );

        let guards = seccomp_guards();
        let probe = |nr: i32, arch: u32, family: i32, protocol: i32| {
            let data = SeccompDataProbe {
                nr,
                arch,
                instruction_pointer: 0,
                args: [
                    family as u64,
                    libc::SOCK_STREAM as u64,
                    protocol as u64,
                    0,
                    0,
                    0,
                ],
            };
            simulate_guards(&guards, probe_bytes(&data))
        };

        let socket = libc::SYS_socket as i32;
        assert_eq!(
            probe(socket, NATIVE_AUDIT_ARCH, libc::AF_INET, 262),
            Some(SECCOMP_RET_ERRNO | libc::ENOPROTOOPT as u32),
            "an MPTCP socket must be refused with ENOPROTOOPT"
        );
        assert_eq!(
            probe(socket, NATIVE_AUDIT_ARCH, libc::AF_INET, 256),
            Some(SECCOMP_RET_ERRNO | libc::EPROTONOSUPPORT as u32),
            "an INET socket naming the SMC protocol must be refused with \
             EPROTONOSUPPORT, not left to become an SMC socket on kernels \
             that have it"
        );
        assert_eq!(
            probe(socket, NATIVE_AUDIT_ARCH, libc::AF_INET6, 256),
            Some(SECCOMP_RET_ERRNO | libc::EPROTONOSUPPORT as u32),
            "the SMC protocol refusal must not depend on the address family"
        );
        assert_eq!(
            probe(socket, NATIVE_AUDIT_ARCH, 43, 0),
            Some(SECCOMP_RET_ERRNO | libc::EAFNOSUPPORT as u32),
            "an AF_SMC socket must be refused with EAFNOSUPPORT"
        );
        // Both refusals must work regardless of what the other argument holds,
        // which is what pins the two offsets apart.
        assert_eq!(
            probe(socket, NATIVE_AUDIT_ARCH, 43, 262),
            Some(SECCOMP_RET_ERRNO | libc::EAFNOSUPPORT as u32),
            "the family check must fire before the protocol check"
        );
        assert_eq!(
            probe(socket, NATIVE_AUDIT_ARCH, libc::AF_INET, 0),
            None,
            "protocol 0 is ordinary TCP and must reach the filter"
        );
        assert_eq!(
            probe(socket, NATIVE_AUDIT_ARCH, libc::AF_INET, libc::IPPROTO_TCP),
            None,
            "protocol IPPROTO_TCP must reach the filter"
        );
        assert_eq!(
            probe(socket, NATIVE_AUDIT_ARCH, libc::AF_INET6, 132),
            None,
            "SCTP stays outside these guards"
        );
        assert_eq!(
            probe(socket, NATIVE_AUDIT_ARCH, libc::AF_INET6, 262),
            Some(SECCOMP_RET_ERRNO | libc::ENOPROTOOPT as u32),
            "the MPTCP refusal must not depend on the address family"
        );
        assert_eq!(
            probe(libc::SYS_clone as i32, NATIVE_AUDIT_ARCH, libc::AF_INET, 0),
            None,
            "a non-socket call must leave the guard block untouched"
        );
        assert_eq!(
            probe(socket, FOREIGN_AUDIT_ARCH, libc::AF_INET, 0),
            Some(SECCOMP_RET_ERRNO | libc::EPERM as u32),
            "a foreign architecture must still be refused with EPERM"
        );
    }

    /// Installs the built filter in a forked child and probes `clone3` and
    /// thread creation through it, so the refusal is the errno libcs fall
    /// back on and the fallback itself really runs.
    #[test]
    fn clone3_is_refused_while_threads_still_start() {
        let program = build_seccomp_filter(false, &[]).expect("the filter builds");

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed: {}", std::io::Error::last_os_error());
        if pid == 0 {
            unsafe {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    libc::_exit(PROBE_PRCTL_FAILED);
                }
                let fprog = libc::sock_fprog {
                    len: program.len() as u16,
                    filter: program.as_ptr().cast::<libc::sock_filter>().cast_mut(),
                };
                if libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, 0, &fprog) != 0 {
                    libc::_exit(PROBE_SECCOMP_FAILED);
                }
                // A clone3 asking for a fresh user namespace. The struct is
                // `clone_args`: flags first, exit signal fifth, 64 bytes.
                const CLONE_NEWUSER: u64 = 0x1000_0000;
                const CLONE_NEWNET: u64 = 0x4000_0000;
                let request: [u64; 8] = [
                    CLONE_NEWUSER | CLONE_NEWNET,
                    0,
                    0,
                    0,
                    libc::SIGCHLD as u64,
                    0,
                    0,
                    0,
                ];
                let created = libc::syscall(libc::SYS_clone3, request.as_ptr(), 64usize);
                if created == 0 {
                    // The filter let clone3 through and this is the new
                    // process it made, inside a user namespace of its own.
                    libc::_exit(1);
                }
                if created > 0 {
                    let mut status: libc::c_int = 0;
                    libc::waitpid(created as libc::pid_t, &mut status, 0);
                    libc::_exit(2);
                }
                if *libc::__errno_location() != libc::ENOSYS {
                    libc::_exit(3);
                }
                // Thread creation tries clone3 first on glibc and must reach
                // its clone fallback, which the filter leaves alone.
                extern "C" fn thread_body(_arg: *mut libc::c_void) -> *mut libc::c_void {
                    std::ptr::null_mut()
                }
                // `pthread_t` is a pointer on musl and an integer on glibc, so
                // it is zeroed rather than assigned a number.
                let mut tid: libc::pthread_t = std::mem::zeroed();
                if libc::pthread_create(
                    &mut tid,
                    std::ptr::null(),
                    thread_body,
                    std::ptr::null_mut(),
                ) != 0
                {
                    libc::_exit(4);
                }
                if libc::pthread_join(tid, std::ptr::null_mut()) != 0 {
                    libc::_exit(5);
                }
                libc::_exit(0);
            }
        }

        let mut status = 0;
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(
            waited,
            pid,
            "waitpid failed: {}",
            std::io::Error::last_os_error()
        );
        assert!(libc::WIFEXITED(status), "the probe child did not exit");
        match libc::WEXITSTATUS(status) {
            0 => {}
            code if code == PROBE_SECCOMP_FAILED => {
                skip("this host will not install an unprivileged seccomp filter")
            }
            code if code == PROBE_PRCTL_FAILED => skip("this host will not set no_new_privs"),
            1 => panic!("clone3 was not refused: a process was created in a new user namespace"),
            2 => panic!("clone3 was not refused: a child was created"),
            3 => panic!("clone3 must be refused with ENOSYS, which libcs fall back on"),
            4 => panic!("pthread_create failed under the filter"),
            5 => panic!("pthread_join failed under the filter"),
            other => panic!("the probe child exited with unexpected code {other}"),
        }
    }

    /// Exit codes the probe child reports back. 1 to 5 name the assertion that
    /// failed, 70 and 72 name the setup steps, so a host without unprivileged
    /// seccomp reads as a skip rather than as a broken filter.
    const PROBE_PRCTL_FAILED: i32 = 70;

    const PROBE_SECCOMP_FAILED: i32 = 72;

    /// Installs the built filter in a forked child and probes `socket()`
    /// through it, so each guard's errno is the one the kernel actually hands
    /// to userspace.
    #[test]
    fn the_filter_refuses_mptcp_and_smc_sockets_in_a_child() {
        let program = build_seccomp_filter(false, &[]).expect("the filter builds");

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed: {}", std::io::Error::last_os_error());
        if pid == 0 {
            unsafe {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    libc::_exit(PROBE_PRCTL_FAILED);
                }
                let fprog = libc::sock_fprog {
                    len: program.len() as u16,
                    filter: program.as_ptr().cast::<libc::sock_filter>().cast_mut(),
                };
                if libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, 0, &fprog) != 0 {
                    libc::_exit(PROBE_SECCOMP_FAILED);
                }
                let errno_of = |family: i32, kind: i32, protocol: i32| {
                    let fd = libc::socket(family, kind, protocol);
                    if fd >= 0 {
                        libc::close(fd);
                        0
                    } else {
                        *libc::__errno_location()
                    }
                };
                if errno_of(43, libc::SOCK_STREAM, 0) != libc::EAFNOSUPPORT {
                    libc::_exit(1);
                }
                if errno_of(libc::AF_INET, libc::SOCK_STREAM, 262) != libc::ENOPROTOOPT {
                    libc::_exit(2);
                }
                if errno_of(libc::AF_INET, libc::SOCK_STREAM, 256) != libc::EPROTONOSUPPORT {
                    libc::_exit(6);
                }
                if errno_of(libc::AF_INET, libc::SOCK_STREAM, 0) != 0 {
                    libc::_exit(3);
                }
                if errno_of(libc::AF_INET, libc::SOCK_STREAM, libc::IPPROTO_TCP) != 0 {
                    libc::_exit(4);
                }
                if errno_of(libc::AF_INET, libc::SOCK_DGRAM, 0) != 0 {
                    libc::_exit(5);
                }
                libc::_exit(0);
            }
        }

        let mut status = 0;
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(
            waited,
            pid,
            "waitpid failed: {}",
            std::io::Error::last_os_error()
        );
        assert!(libc::WIFEXITED(status), "the probe child did not exit");
        match libc::WEXITSTATUS(status) {
            0 => {}
            code if code == PROBE_SECCOMP_FAILED => {
                skip("this host will not install an unprivileged seccomp filter")
            }
            code if code == PROBE_PRCTL_FAILED => skip("this host will not set no_new_privs"),
            1 => panic!("the AF_SMC refusal returned the wrong errno"),
            2 => panic!("the MPTCP refusal returned the wrong errno"),
            6 => panic!("the SMC protocol refusal returned the wrong errno"),
            3 => panic!("socket(AF_INET, SOCK_STREAM, 0) was refused by the filter"),
            4 => panic!("socket(AF_INET, SOCK_STREAM, IPPROTO_TCP) was refused by the filter"),
            5 => panic!("socket(AF_INET, SOCK_DGRAM, 0) was refused by the filter"),
            other => panic!("the probe child exited with unexpected code {other}"),
        }
    }

    /// Installs the broker's filter in a forked child and probes the IPC
    /// boundary: `socket` and `socketpair` for `AF_UNIX` are
    /// refused with `EPERM`, the internet families pass.
    #[test]
    fn the_broker_filter_refuses_unix_sockets_in_a_child() {
        let program = broker_seccomp_program().expect("the filter builds");

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed: {}", std::io::Error::last_os_error());
        if pid == 0 {
            unsafe {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    libc::_exit(PROBE_PRCTL_FAILED);
                }
                let fprog = libc::sock_fprog {
                    len: program.len() as u16,
                    filter: program.as_ptr().cast::<libc::sock_filter>().cast_mut(),
                };
                if libc::syscall(libc::SYS_seccomp, libc::SECCOMP_SET_MODE_FILTER, 0, &fprog) != 0 {
                    libc::_exit(PROBE_SECCOMP_FAILED);
                }
                let errno_of = |family: i32| {
                    let fd = libc::socket(family, libc::SOCK_STREAM, 0);
                    if fd >= 0 {
                        libc::close(fd);
                        0
                    } else {
                        *libc::__errno_location()
                    }
                };
                let mut pair = [0 as libc::c_int; 2];
                let paired =
                    libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, pair.as_mut_ptr());
                let pair_errno = if paired == 0 {
                    0
                } else {
                    *libc::__errno_location()
                };
                if errno_of(libc::AF_UNIX) != libc::EPERM {
                    libc::_exit(1);
                }
                if pair_errno != libc::EPERM {
                    libc::_exit(2);
                }
                if errno_of(libc::AF_INET) != 0 {
                    libc::_exit(3);
                }
                if errno_of(libc::AF_INET6) != 0 {
                    libc::_exit(4);
                }
                libc::_exit(0);
            }
        }

        let mut status = 0;
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(
            waited,
            pid,
            "waitpid failed: {}",
            std::io::Error::last_os_error()
        );
        assert!(libc::WIFEXITED(status), "the probe child did not exit");
        match libc::WEXITSTATUS(status) {
            0 => {}
            code if code == PROBE_SECCOMP_FAILED => {
                skip("this host will not install an unprivileged seccomp filter")
            }
            code if code == PROBE_PRCTL_FAILED => skip("this host will not set no_new_privs"),
            1 => panic!("socket(AF_UNIX) was not refused with EPERM"),
            2 => panic!("socketpair(AF_UNIX) was not refused with EPERM"),
            3 => panic!("socket(AF_INET) was refused by the broker filter"),
            4 => panic!("socket(AF_INET6) was refused by the broker filter"),
            other => panic!("the probe child exited with unexpected code {other}"),
        }
    }

    #[test]
    fn seccomp_filter_builds() {
        assert!(build_seccomp_filter(false, &[]).is_ok());
        assert!(build_seccomp_filter(true, &[]).is_ok());
    }

    /// Constructs an ioctl request number the way the kernel macros do, so the
    /// test refuses the same encoding the filter matches on rather than a
    /// hand-copied constant.
    fn ioctl_nr(ty: u64, nr: u64, size: u64) -> libc::c_ulong {
        const DIR_WRITE: u64 = 1;
        ((DIR_WRITE << 30) | (size << 16) | (ty << 8) | nr) as libc::c_ulong
    }

    /// The escape is an ioctl Landlock never saw, so the proof is at the
    /// syscall boundary: with the real filter applied, a subvolume ioctl is
    /// stopped with EPERM before it reaches any filesystem, while an ordinary
    /// ioctl is left to the kernel. Run in a child because a filter cannot be
    /// lifted.
    #[test]
    fn the_filter_denies_subvolume_ioctls_and_spares_the_rest() {
        let filter: seccompiler::BpfProgram = build_seccomp_filter(false, &[]).unwrap();

        // btrfs SNAP_CREATE and SUBVOL_CREATE_V2, the pair the report used, and
        // bcachefs SUBVOLUME_CREATE, the same class on the other filesystem.
        let btrfs_snap_create = ioctl_nr(SUBVOL_IOCTL_TYPES[0].1, 1, 4096);
        let btrfs_subvol_create_v2 = ioctl_nr(SUBVOL_IOCTL_TYPES[0].1, 24, 4096);
        let bcachefs_subvol_create = ioctl_nr(SUBVOL_IOCTL_TYPES[1].1, 16, 4096);
        // FIONREAD: type 'T' (0x54), an everyday ioctl that must still reach the
        // kernel, which answers it on /dev/null with anything but the EPERM
        // seccomp would have returned.
        let fionread = libc::FIONREAD as libc::c_ulong;

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            seccompiler::apply_filter(&filter).unwrap();
            let fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY) };
            let mut out: libc::c_int = 0;
            let mut errno_of = |req: libc::c_ulong| -> i32 {
                unsafe {
                    *libc::__errno_location() = 0;
                    // The request is `c_ulong` on glibc and `c_int` on musl,
                    // and an ioctl encoding fits in 32 bits either way.
                    libc::ioctl(fd, req as _, &mut out);
                    *libc::__errno_location()
                }
            };
            let denied = errno_of(btrfs_snap_create) == libc::EPERM
                && errno_of(btrfs_subvol_create_v2) == libc::EPERM
                && errno_of(bcachefs_subvol_create) == libc::EPERM;
            // The benign ioctl must not be the one seccomp refused.
            let benign_survived = errno_of(fionread) != libc::EPERM;
            let code = if denied && benign_survived { 0 } else { 1 };
            unsafe { libc::_exit(code) };
        }

        let mut status = 0;
        unsafe { libc::waitpid(pid, &mut status, 0) };
        let exited = libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0;
        assert!(
            exited,
            "subvolume ioctls were not denied, or a benign ioctl was"
        );
    }

    #[test]
    fn terminal_injection_requests_are_named_whole() {
        // A family mask would take ordinary terminal requests with it, so
        // these two are matched as whole numbers.
        assert_eq!(
            TERMINAL_INJECTION_IOCTLS,
            [("TIOCSTI", 0x5412), ("TIOCLINUX", 0x541c)]
        );
        assert!(
            !TERMINAL_INJECTION_IOCTLS
                .iter()
                .any(|&(_, nr)| nr == 0x5401)
        );
    }

    #[test]
    fn descriptor_passing_and_rings_are_denied() {
        // A duplicated descriptor carries the access the opener had, and a
        // ring reaches ioctls without passing the ioctl rules below.
        let denied = denied_syscalls();
        for (name, nr) in [
            ("pidfd_getfd", libc::SYS_pidfd_getfd),
            ("io_uring_setup", libc::SYS_io_uring_setup),
            ("io_uring_enter", libc::SYS_io_uring_enter),
            ("io_uring_register", libc::SYS_io_uring_register),
            ("chroot", libc::SYS_chroot),
            ("quotactl", libc::SYS_quotactl),
            ("kcmp", libc::SYS_kcmp),
            ("process_madvise", libc::SYS_process_madvise),
            ("process_mrelease", libc::SYS_process_mrelease),
            ("mlockall", libc::SYS_mlockall),
        ] {
            assert!(
                denied.contains(&(name, nr)),
                "syscall {name} should be denied"
            );
        }
    }

    #[test]
    fn the_whole_mount_family_is_denied() {
        // The old mount(2) and its split successors reach the same power, so a
        // denylist that stops one but not the others stops nothing. The family
        // lives in `MOUNT_SYSCALLS` alone, which is the only thing `self_fuse`
        // lifts; the calls that would leave the namespace are denied outright
        // and never lifted.
        for &(_, nr) in MOUNT_SYSCALLS {
            assert!(
                !denied_syscalls().iter().any(|&(_, n)| n == nr),
                "syscall {nr} must sit in MOUNT_SYSCALLS alone, so self_fuse lifts it and nothing else"
            );
        }
        for (name, nr) in [
            ("pivot_root", libc::SYS_pivot_root),
            ("setns", libc::SYS_setns),
            ("unshare", libc::SYS_unshare),
        ] {
            assert!(
                denied_syscalls().contains(&(name, nr)),
                "syscall {name} must stay denied even with self_fuse"
            );
        }
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
mod arch_guard_tests {
    use super::*;

    /// setns(-1, 0) through the i386 `int 0x80` entry (i386 nr 346). Returns
    /// eax: EBADF means the kernel ran it, EPERM means the filter refused it.
    unsafe fn setns_i386() -> i32 {
        let mut ret: i32 = 346;
        unsafe {
            core::arch::asm!(
                "xchg {tmp}, rbx",
                "int 0x80",
                "xchg {tmp}, rbx",
                tmp = in(reg) -1i64,
                inout("eax") ret,
                in("ecx") 0,
                in("edx") 0,
                options(nostack),
            );
        }
        ret
    }

    /// Runs a probe in a child under the real filter and returns its exit code.
    /// A code in 0..256 is the probe's own; 256 + signal means it was killed.
    fn under_filter(probe: fn()) -> i32 {
        let filter: seccompiler::BpfProgram = build_seccomp_filter(false, &[]).unwrap();
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            seccompiler::apply_filter(&filter).unwrap();
            probe();
            unsafe { libc::_exit(0) };
        }
        let mut status = 0;
        unsafe { libc::waitpid(pid, &mut status, 0) };
        if libc::WIFSIGNALED(status) {
            256 + libc::WTERMSIG(status)
        } else {
            libc::WEXITSTATUS(status)
        }
    }

    #[test]
    fn a_denied_syscall_is_refused_through_every_abi() {
        // Native x86_64 setns is denied by a rule: EPERM.
        let native = under_filter(|| {
            let e = unsafe {
                *libc::__errno_location() = 0;
                libc::syscall(libc::SYS_setns, -1, 0);
                *libc::__errno_location()
            };
            unsafe { libc::_exit(if e == libc::EPERM { 0 } else { 1 }) };
        });
        assert_eq!(native, 0, "native setns should be EPERM");

        // i386 setns must now be EPERM, not EBADF (executed) and not a signal.
        let i386 = under_filter(|| {
            let eax = unsafe { setns_i386() };
            unsafe { libc::_exit(if eax == -libc::EPERM { 0 } else { 1 }) };
        });
        assert_eq!(
            i386, 0,
            "i386 setns via int 0x80 must be refused with EPERM"
        );

        // x32 setns (native arch, nr | 0x40000000) must be EPERM too.
        let x32 = under_filter(|| {
            let e = unsafe {
                *libc::__errno_location() = 0;
                libc::syscall(libc::SYS_setns | 0x4000_0000, -1, 0);
                *libc::__errno_location()
            };
            unsafe { libc::_exit(if e == libc::EPERM { 0 } else { 1 }) };
        });
        assert_eq!(x32, 0, "x32 setns must be refused with EPERM");
    }

    #[test]
    fn a_native_allowed_syscall_still_works() {
        // getpid is denied by nothing and native: it must run, not be refused.
        let code = under_filter(|| {
            let pid = unsafe { libc::syscall(libc::SYS_getpid) };
            unsafe { libc::_exit(if pid > 0 { 0 } else { 1 }) };
        });
        assert_eq!(code, 0, "a native, undenied syscall must still run");
    }
}
