//! The capabilities a confined process keeps, and the order that keeps them.

use std::fmt;
use std::io;

macro_rules! capabilities {
    ($($variant:ident = $number:literal, $name:literal;)*) => {
        /// A Linux capability, as `capabilities(7)` describes it.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        #[repr(u8)]
        pub enum Capability {
            $(#[doc = concat!("`", $name, "`.")] $variant = $number,)*
        }

        impl fmt::Display for Capability {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(match self { $(Self::$variant => $name,)* })
            }
        }
    };
}

capabilities! {
    Chown = 0, "CAP_CHOWN";
    DacOverride = 1, "CAP_DAC_OVERRIDE";
    DacReadSearch = 2, "CAP_DAC_READ_SEARCH";
    Fowner = 3, "CAP_FOWNER";
    Fsetid = 4, "CAP_FSETID";
    Kill = 5, "CAP_KILL";
    Setgid = 6, "CAP_SETGID";
    Setuid = 7, "CAP_SETUID";
    Setpcap = 8, "CAP_SETPCAP";
    LinuxImmutable = 9, "CAP_LINUX_IMMUTABLE";
    NetBindService = 10, "CAP_NET_BIND_SERVICE";
    NetBroadcast = 11, "CAP_NET_BROADCAST";
    NetAdmin = 12, "CAP_NET_ADMIN";
    NetRaw = 13, "CAP_NET_RAW";
    IpcLock = 14, "CAP_IPC_LOCK";
    IpcOwner = 15, "CAP_IPC_OWNER";
    SysModule = 16, "CAP_SYS_MODULE";
    SysRawio = 17, "CAP_SYS_RAWIO";
    SysChroot = 18, "CAP_SYS_CHROOT";
    SysPtrace = 19, "CAP_SYS_PTRACE";
    SysPacct = 20, "CAP_SYS_PACCT";
    SysAdmin = 21, "CAP_SYS_ADMIN";
    SysBoot = 22, "CAP_SYS_BOOT";
    SysNice = 23, "CAP_SYS_NICE";
    SysResource = 24, "CAP_SYS_RESOURCE";
    SysTime = 25, "CAP_SYS_TIME";
    SysTtyConfig = 26, "CAP_SYS_TTY_CONFIG";
    Mknod = 27, "CAP_MKNOD";
    Lease = 28, "CAP_LEASE";
    AuditWrite = 29, "CAP_AUDIT_WRITE";
    AuditControl = 30, "CAP_AUDIT_CONTROL";
    Setfcap = 31, "CAP_SETFCAP";
    MacOverride = 32, "CAP_MAC_OVERRIDE";
    MacAdmin = 33, "CAP_MAC_ADMIN";
    Syslog = 34, "CAP_SYSLOG";
    WakeAlarm = 35, "CAP_WAKE_ALARM";
    BlockSuspend = 36, "CAP_BLOCK_SUSPEND";
    AuditRead = 37, "CAP_AUDIT_READ";
    Perfmon = 38, "CAP_PERFMON";
    Bpf = 39, "CAP_BPF";
    CheckpointRestore = 40, "CAP_CHECKPOINT_RESTORE";
}

fn mask(capabilities: &[Capability]) -> u64 {
    capabilities
        .iter()
        .fold(0, |mask, capability| mask | 1 << *capability as u8)
}

/// Drop every capability but `kept` from the bounding set.
///
/// A capability dropped from it cannot be regained by any later exec. Returns
/// whether that was allowed, since it takes `CAP_SETPCAP`.
pub(crate) fn trim_bounding_set(kept: &[Capability]) -> io::Result<bool> {
    let kept = mask(kept);
    for capability in 0..u64::BITS {
        if kept & 1 << capability != 0 {
            continue;
        }
        let dropped = unsafe {
            libc::prctl(
                libc::PR_CAPBSET_DROP,
                libc::c_ulong::from(capability),
                0,
                0,
                0,
            )
        };
        if dropped != 0 {
            let error = io::Error::last_os_error();
            return match error.raw_os_error() {
                Some(libc::EINVAL) => Ok(true),
                Some(libc::EPERM) => Ok(false),
                _ => Err(error),
            };
        }
    }
    Ok(true)
}

/// Hold `kept` and nothing else in the permitted, effective, inheritable and
/// ambient sets, so that it crosses the exec of an ordinary program.
///
/// With `lock`, the securebits that stop the kernel handing capabilities back
/// across a `setuid` or an exec are set and locked. Setting them takes
/// `CAP_SETPCAP`, which is given up last for that reason. They come after the
/// ambient set, which one of them freezes.
pub(crate) fn hold_only(kept: &[Capability], lock: bool) -> io::Result<()> {
    const PR_CAP_AMBIENT_RAISE: libc::c_ulong = 2;
    const PR_CAP_AMBIENT_CLEAR_ALL: libc::c_ulong = 4;
    const NOROOT: libc::c_ulong = 1;
    const NO_SETUID_FIXUP: libc::c_ulong = 1 << 2;
    const KEEP_CAPS: libc::c_ulong = 1 << 4;
    const NO_CAP_AMBIENT_RAISE: libc::c_ulong = 1 << 6;
    const LOCKED: libc::c_ulong = NOROOT | NO_SETUID_FIXUP | KEEP_CAPS | NO_CAP_AMBIENT_RAISE;
    const SECUREBITS: libc::c_ulong = (LOCKED & !KEEP_CAPS) | LOCKED << 1;

    let wanted = mask(kept);
    let first = if lock {
        wanted | mask(&[Capability::Setpcap])
    } else {
        wanted
    };
    prctl(libc::PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0)?;
    set_capabilities(first, wanted)?;
    for capability in kept {
        prctl(
            libc::PR_CAP_AMBIENT,
            PR_CAP_AMBIENT_RAISE,
            *capability as libc::c_ulong,
        )?;
    }
    if lock {
        prctl(libc::PR_SET_SECUREBITS, SECUREBITS, 0)?;
    }
    set_capabilities(wanted, wanted)
}

/// Hold `kept` and nothing else in this process, which is to execute nothing.
pub(crate) fn hold_here(kept: &[Capability]) -> io::Result<()> {
    set_capabilities(mask(kept), 0)
}

fn prctl(option: libc::c_int, first: libc::c_ulong, second: libc::c_ulong) -> io::Result<()> {
    if unsafe { libc::prctl(option, first, second, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn set_capabilities(permitted: u64, inheritable: u64) -> io::Result<()> {
    const VERSION_3: u32 = 0x2008_0522;

    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }

    let header = Header {
        version: VERSION_3,
        pid: 0,
    };
    let data = [0, 32].map(|shift| Data {
        effective: (permitted >> shift) as u32,
        permitted: (permitted >> shift) as u32,
        inheritable: (inheritable >> shift) as u32,
    });
    if unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
