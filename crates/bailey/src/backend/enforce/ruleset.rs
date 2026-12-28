//! The Landlock ruleset a policy becomes.

use std::io;
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};

use enumflags2::BitFlags;
use landlock::{
    ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, NetPort, PathBeneath, Ruleset,
    RulesetAttr, RulesetCreated, RulesetCreatedAttr, RulesetStatus, Scope,
};

use crate::backend::enforce::broker::landlock_abi_of;
use crate::backend::report::RunReport;
use crate::backend::world::World;
use crate::policy::{self, Egress, Policy};

/// Landlock ABI the backend targets. Best-effort compatibility degrades this
/// gracefully on older kernels.
///
/// ABI 6 (Linux 6.12) adds scoping, which is what keeps a target away from
/// abstract UNIX sockets and from signalling processes outside the sandbox. It
/// adds no filesystem access rights over ABI 5, so raising the target does not
/// change how a policy's grants are interpreted.
const TARGET_ABI: ABI = ABI::V6;

/// The Landlock ABI that carries the socket connect right, newer than
/// everything else the policy uses.
pub(crate) const ABI_SOCKET_CONNECT: u32 = 9;

/// Why socket connect control is skipped, on a kernel older than ABI 9.
///
/// The run summary and `bailey doctor` say the same thing, so the wording is
/// one constant: what the kernel lacks, and what that means for every policy
/// written for the connect list.
pub(crate) const CONNECT_SKIP_REASON: &str = "needs Landlock ABI 9 (Linux 7.1); any socket the target can reach by path \
     can be connected to";

/// Open a granted path for Landlock without opening the file itself.
///
/// `O_PATH` names the path while performing no device open and requiring no
/// permission on the file, which is what lets a grant install on `/dev/tty`
/// where there is no controlling terminal, and on anything unreadable.
///
/// Written against `libc::open` rather than `landlock::PathFd::new`, which
/// opens through `std::fs::OpenOptions`: that masks custom flags with
/// `!O_ACCMODE`, and musl counts `O_PATH` within `O_ACCMODE`, so the flag is
/// dropped and the open degrades to a plain read. Both shipped binaries are
/// musl, where that failed every run with an unopenable grant.
fn open_grant(path: &Path) -> io::Result<OwnedFd> {
    let raw = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("grant holds a nul byte: {}", path.display()),
        )
    })?;
    // SAFETY: `raw` is a valid nul-terminated string, and the returned
    // descriptor, when non-negative, is owned from here on.
    let fd = unsafe { libc::open(raw.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The Landlock rules derived from a policy, owned so it can move into the
/// `pre_exec` closure.
pub(crate) struct LandlockPlan {
    pub(super) filesystem: Vec<(PathBuf, BitFlags<AccessFs>)>,
    handle_connect: bool,
    /// Whether any rule grants the socket-connect right, which decides
    /// whether the ruleset handles it at all.
    socket_connect: bool,
    handle_bind: bool,
    connect_ports: Vec<u16>,
    bind_ports: Vec<u16>,
}

impl LandlockPlan {
    /// Build the Landlock rules for a policy.
    ///
    /// `relocates` says whether a reconstructed root will be built. It decides
    /// which path a relocated grant is named by, and getting it wrong inverts
    /// the grant: with no root to pivot into, `at` names a host path the policy
    /// never granted, while the path it did grant goes unnamed.
    /// `own_network` says whether the run gets a network namespace of its own.
    /// Such a namespace has no route out, or a firewall that holds the egress
    /// rules by address, and a port rule here would only keep the target from
    /// the services on its own loopback.
    pub(crate) fn build(policy: &Policy, relocates: bool, own_network: bool) -> Self {
        let mut filesystem = Vec::new();
        let mut socket_connect = false;
        for rule in &policy.filesystem {
            socket_connect |= rule.access.contains(policy::Access::CONNECT);
            if let Some(bits) = fs_access_bits(rule.access) {
                // The path as the target sees it. Landlock is applied after the
                // pivot, so a relocated hierarchy must be named where it ended
                // up: naming the host path would open nothing and the rule
                // would be dropped as a path that does not exist. Without the
                // pivot there is no such path, and the host one is what exists.
                let path = if relocates {
                    rule.visible().clone()
                } else {
                    rule.path.clone()
                };
                filesystem.push((path, bits));
            }
        }
        for rule in &policy.devices {
            if let Some(bits) = fs_access_bits(rule.access) {
                filesystem.push((rule.path.clone(), bits));
            }
        }

        let (handle_connect, mut connect_ports) = match &policy.network.egress {
            _ if own_network => (false, Vec::new()),
            Egress::AllowAll => (false, Vec::new()),
            Egress::DenyAll => (true, Vec::new()),
            // Landlock's connect list is TCP only, so a UDP rule's port is
            // not this list's to carry: the private namespace's netfilter
            // table enforces it.
            Egress::Allow(rules) => (
                true,
                rules
                    .iter()
                    .filter(|rule| rule.protocol == crate::policy::Protocol::Tcp)
                    .filter_map(|rule| rule.port)
                    .collect(),
            ),
        };
        // DNS over TCP reaches the forwarder when the setting allows it; the
        // netfilter table is what keeps the port from anywhere else. A run
        // whose egress is allowed outright handles no connect right at all,
        // so it names no port here either: adding one would refuse the
        // ruleset the policy never asked to bind.
        if handle_connect
            && matches!(policy.network.egress, Egress::Allow(_))
            && policy.network.dns_allowed()
        {
            connect_ports.push(53);
            connect_ports.sort_unstable();
            connect_ports.dedup();
        }
        let handle_bind = handle_connect || !policy.network.bind_ports.is_empty();

        Self {
            filesystem,
            handle_connect,
            socket_connect,
            handle_bind,
            connect_ports,
            bind_ports: policy.network.bind_ports.clone(),
        }
    }

    /// Grant the writable areas the sandbox itself provides.
    ///
    /// These are not in the policy, because they are decided when the world is
    /// built: a private home the target may write to, and, under isolation, the
    /// private `/tmp` and `/dev/shm` that replace the host's shared ones.
    pub(super) fn add_world_grants(&mut self, world: &World) {
        // Read means exactly reading. `AccessFs::from_read` would also carry
        // `Execute`, which the policy never asked for here: a run would be
        // able to execute what it wrote into its private home, `/tmp`, or
        // `/dev/shm` while `policy.toml` said it could not. Execute is a
        // separate right, granted where the policy grants it.
        let read_write = AccessFs::ReadFile | AccessFs::ReadDir | AccessFs::from_write(TARGET_ABI);
        if let Some(terminal) = &world.terminal {
            self.filesystem.push((terminal.clone(), read_write));
        }
        if world.devpts {
            for path in ["/dev/pts", "/dev/ptmx"] {
                self.filesystem.push((path.into(), read_write));
            }
        }
        if world.home_host.is_some() {
            self.filesystem
                .push((world.home_inside.clone(), read_write));
        }
        if world.private_tmp {
            self.filesystem.push((PathBuf::from("/tmp"), read_write));
        }
        if world.private_shm {
            self.filesystem
                .push((PathBuf::from("/dev/shm"), read_write));
        }
    }

    pub(super) fn apply(&self) -> io::Result<()> {
        let mut net = BitFlags::<AccessNet>::empty();
        if self.handle_connect {
            net |= AccessNet::ConnectTcp;
        }
        if self.handle_bind {
            net |= AccessNet::BindTcp;
        }

        let mut ruleset = Ruleset::default()
            .set_compatibility(CompatLevel::BestEffort)
            .handle_access(AccessFs::from_all(TARGET_ABI))
            .map_err(landlock_err)?;
        // The socket connect right arrived in ABI v9, after everything else
        // the policy uses, so it is handled beside the rest: without it the
        // kernel restricts no pathname socket at all, and an unlisted socket
        // would be reachable through any granted directory. On a kernel
        // without the right, best-effort drops it, and the warning below says
        // so rather than letting a connect list quietly turn decorative.
        ruleset = ruleset
            .handle_access(AccessFs::ResolveUnix)
            .map_err(landlock_err)?;
        if !net.is_empty() {
            ruleset = ruleset.handle_access(net).map_err(landlock_err)?;
        }
        // Abstract UNIX sockets live outside the filesystem, so no path rule can
        // reach them, and signals are not filesystem access at all. Scoping is
        // the only rule that covers either. Older kernels drop it best-effort.
        ruleset = ruleset
            .scope(Scope::from_all(TARGET_ABI))
            .map_err(landlock_err)?;

        let mut created = ruleset.create().map_err(landlock_err)?;
        for (path, access) in &self.filesystem {
            match open_grant(path) {
                Ok(fd) => {
                    created = created
                        .add_rule(PathBeneath::new(fd, *access))
                        .map_err(landlock_err)?;
                }
                // A granted path that does not exist is skipped rather than
                // aborting the whole run. Anything else means the rule could
                // not be installed for a reason the policy did not ask for,
                // and carrying on would report a grant that is not there.
                Err(source) if source.kind() == std::io::ErrorKind::NotFound => {}
                Err(source) => {
                    return Err(io::Error::new(
                        source.kind(),
                        format!("could not grant {}: {source}", path.display()),
                    ));
                }
            }
        }
        for port in &self.connect_ports {
            created = created
                .add_rule(NetPort::new(*port, AccessNet::ConnectTcp))
                .map_err(landlock_err)?;
        }
        for port in &self.bind_ports {
            created = created
                .add_rule(NetPort::new(*port, AccessNet::BindTcp))
                .map_err(landlock_err)?;
        }

        created.restrict_self().map_err(landlock_err)?;
        Ok(())
    }

    /// Whether the policy limits which TCP ports the target reaches.
    pub(crate) fn limits_network(&self) -> bool {
        self.handle_connect || self.handle_bind
    }

    /// The part of the ruleset that a kernel speaking Landlock `abi` enforces in
    /// full, or `None` where it has no Landlock.
    ///
    /// Made for [`restrict_fully`], so nothing is left to best effort, and a
    /// right that means nothing for a file is not asked for on one.
    pub(crate) fn ruleset(
        &self,
        abi: u32,
        report: &mut RunReport,
    ) -> io::Result<Option<RulesetCreated>> {
        if abi == 0 {
            return Ok(None);
        }
        let level = landlock_abi_of(abi);
        let mut handled = AccessFs::from_all(level);
        if abi >= ABI_SOCKET_CONNECT {
            handled |= AccessFs::ResolveUnix;
        }
        let mut ruleset = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(handled)
            .map_err(landlock_err)?;
        let mut net = BitFlags::<AccessNet>::empty();
        if self.handle_connect {
            net |= AccessNet::ConnectTcp;
        }
        if self.handle_bind {
            net |= AccessNet::BindTcp;
        }
        net &= AccessNet::from_all(level);
        if !net.is_empty() {
            ruleset = ruleset.handle_access(net).map_err(landlock_err)?;
        }
        let scope = Scope::from_all(level);
        if !scope.is_empty() {
            ruleset = ruleset.scope(scope).map_err(landlock_err)?;
        }

        let mut created = ruleset.create().map_err(landlock_err)?;
        for (path, access) in &self.filesystem {
            let cannot = |error: io::Error| {
                io::Error::new(
                    error.kind(),
                    format!("could not grant {}: {error}", path.display()),
                )
            };
            let file = match open_grant(path) {
                Ok(fd) => std::fs::File::from(fd),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    report.note(format!(
                        "`{}` is granted and does not exist, so nothing beneath it is reachable",
                        path.display()
                    ));
                    continue;
                }
                Err(error) => return Err(cannot(error)),
            };
            let mut access = *access & handled;
            if !file.metadata().map_err(cannot)?.is_dir() {
                access &= AccessFs::from_file(ABI::V9);
            }
            if !access.is_empty() {
                created = created
                    .add_rule(PathBeneath::new(file, access))
                    .map_err(landlock_err)?;
            }
        }
        for (ports, right) in [
            (&self.connect_ports, AccessNet::ConnectTcp),
            (&self.bind_ports, AccessNet::BindTcp),
        ] {
            for port in ports.iter().filter(|_| net.contains(right)) {
                created = created
                    .add_rule(NetPort::new(*port, right))
                    .map_err(landlock_err)?;
            }
        }
        Ok(Some(created))
    }

    /// Note what this kernel leaves out of the ruleset.
    pub(super) fn report_gaps(&self, report: &mut RunReport) {
        let Some(current) = crate::backend::probe::landlock_abi() else {
            report.note("warning: Landlock is not enforced by this kernel");
            return;
        };
        // `PartiallyEnforced` is not the signal it reads as: best effort trims
        // the rights of any rule that cannot carry them, such as directory
        // rights on a file, so an ordinary run reports it on a kernel that
        // supports everything asked of it. What does mean part of the policy
        // is unexpressible is a kernel older than the ABI the rules are
        // written against, which is worth saying once.
        if current < TARGET_ABI as u32 {
            report.note(format!(
                "warning: this kernel speaks Landlock ABI {current}, and the policy is \
                 written for {}, so the rights added after it are not enforced",
                TARGET_ABI as u32
            ));
        }
        // Socket connect is newer than everything else the policy asks for, so
        // a kernel between ABI 6 and 8 enforces the rest of the policy exactly
        // while every connect listed is allowed. Saying so is the difference
        // between a degraded run and a silently open one.
        if self.socket_connect && current < ABI_SOCKET_CONNECT {
            report.note(
                "warning: connecting to UNIX sockets is not restricted on this \
                 kernel: the socket connect right needs Landlock ABI 9, so every entry \
                 in the connect list is allowed",
            );
        }
    }
}

pub(super) fn fs_access_bits(access: policy::Access) -> Option<BitFlags<AccessFs>> {
    let mut bits = BitFlags::<AccessFs>::empty();
    if access.contains(policy::Access::READ) {
        bits |= AccessFs::ReadFile | AccessFs::ReadDir;
    }
    if access.contains(policy::Access::WRITE) {
        bits |= AccessFs::from_write(TARGET_ABI);
    }
    if access.contains(policy::Access::EXECUTE) {
        bits |= AccessFs::Execute;
    }
    // Socket connect is the ABI v9 right, so naming it here is what keeps a
    // `connect` grant from being folded into a read or write grant, which
    // would hand every socket in the hierarchy to any granted path.
    if access.contains(policy::Access::CONNECT) {
        bits |= AccessFs::ResolveUnix;
    }
    if bits.is_empty() { None } else { Some(bits) }
}

/// Confine the calling thread, failing unless the kernel enforces all of
/// `ruleset`.
pub(crate) fn restrict_fully(ruleset: RulesetCreated) -> io::Result<()> {
    let status = ruleset.restrict_self().map_err(|error| {
        std::iter::successors(Some(&error as &dyn std::error::Error), |e| e.source())
            .find_map(|e| e.downcast_ref::<io::Error>()?.raw_os_error())
            .map_or_else(|| landlock_err(&error), io::Error::from_raw_os_error)
    })?;
    if status.ruleset != RulesetStatus::FullyEnforced {
        return Err(io::ErrorKind::Unsupported.into());
    }
    Ok(())
}

fn landlock_err(err: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("landlock: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Access, DeviceRule, FsRule};

    /// The skip reason is the one place a user learns what an older kernel
    /// costs a connect-list policy, so it must say both the requirement and
    /// the consequence.
    #[test]
    fn the_connect_skip_reason_names_the_kernel_and_the_cost() {
        assert!(
            CONNECT_SKIP_REASON.contains("ABI 9"),
            "the reason must name the ABI: {CONNECT_SKIP_REASON}"
        );
        assert!(
            CONNECT_SKIP_REASON.contains("can be connected to"),
            "the reason must say what the policy loses: {CONNECT_SKIP_REASON}"
        );
    }

    /// A grant descriptor must be path-only: reading through it fails.
    ///
    /// This is what proves the `O_PATH` survived. A descriptor that lost it
    /// still opens the path, so only the read tells the two apart.
    fn assert_path_only(fd: &OwnedFd) {
        use std::os::fd::AsFd;
        let file = std::fs::File::from(fd.as_fd().try_clone_to_owned().unwrap());
        let err = std::io::Read::read(&mut &file, &mut [0u8; 1]).unwrap_err();
        assert_eq!(
            err.raw_os_error(),
            Some(libc::EBADF),
            "a grant descriptor must not carry read access"
        );
    }

    #[test]
    fn grant_descriptors_are_path_only() {
        let fd = open_grant(Path::new("/dev/null")).expect("a grant opens");
        assert_path_only(&fd);
    }

    #[test]
    fn a_tty_grant_installs_without_opening_the_device() {
        // The daemon case from issue #32: a plain open of `/dev/tty` fails
        // with `ENXIO` where there is no controlling terminal, and naming it
        // must not. Skipped where the node itself is absent, which is about
        // the host rather than the grant.
        if !Path::new("/dev/tty").exists() {
            return;
        }
        let fd = open_grant(Path::new("/dev/tty")).expect("a tty grant installs");
        assert_path_only(&fd);
    }

    #[test]
    fn read_grants_read_without_execute() {
        let read = fs_access_bits(Access::READ).unwrap();
        assert!(read.contains(AccessFs::ReadFile));
        assert!(read.contains(AccessFs::ReadDir));
        assert!(!read.contains(AccessFs::Execute));

        let exec = fs_access_bits(Access::EXECUTE).unwrap();
        assert!(exec.contains(AccessFs::Execute));
        assert!(!exec.contains(AccessFs::ReadFile));

        assert!(fs_access_bits(Access::empty()).is_none());
    }

    /// Walking every combination of access bits, the socket connect right
    /// appears exactly where `Access::CONNECT` is set. Read or write on a
    /// hierarchy must never read as the right to connect to the sockets in
    /// it, and connect must never arrive unasked.
    #[test]
    fn the_connect_right_appears_only_where_connect_is_set() {
        let bits = [
            Access::READ,
            Access::WRITE,
            Access::EXECUTE,
            Access::CONNECT,
        ];
        for mask in 0..(1 << bits.len()) {
            let access = bits
                .iter()
                .enumerate()
                .filter(|(position, _)| mask & (1 << position) != 0)
                .map(|(_, bit)| *bit)
                .fold(Access::empty(), |acc, bit| acc | bit);
            let mapped = fs_access_bits(access);
            match (access.contains(Access::CONNECT), mapped) {
                (true, Some(mapped)) => {
                    assert!(
                        mapped.contains(AccessFs::ResolveUnix),
                        "`{access:?}` must carry the socket connect right"
                    );
                    let without = mapped & !AccessFs::ResolveUnix;
                    // Everything else the entry grants must survive the
                    // mapping: connect adds a bit, it does not replace any.
                    // A connect-only entry maps to the connect right alone.
                    let expected = fs_access_bits(access - Access::CONNECT).unwrap_or_default();
                    assert_eq!(
                        without, expected,
                        "`{access:?}` must map to its other rights plus connect, nothing else"
                    );
                }
                (true, None) => {
                    panic!("a connect-only grant must map to the connect right");
                }
                (false, Some(mapped)) => {
                    assert!(
                        !mapped.contains(AccessFs::ResolveUnix),
                        "`{access:?}` must not carry the socket connect right"
                    );
                }
                (false, None) => {}
            }
        }

        // The areas the sandbox provides on its own behalf are never
        // connectable: nothing the target talks to through them is a socket
        // bailey did not put there itself, and the relays carry their own
        // connect grant.
        let world = World::derive(Path::new("/bin/true"), &Policy::default(), false);
        let mut plan = LandlockPlan {
            filesystem: Vec::new(),
            handle_connect: false,
            socket_connect: false,
            handle_bind: false,
            connect_ports: Vec::new(),
            bind_ports: Vec::new(),
        };
        plan.add_world_grants(&world);
        assert!(
            plan.filesystem
                .iter()
                .all(|(_, access)| !access.contains(AccessFs::ResolveUnix)),
            "world grants must never carry the socket connect right"
        );
    }

    /// The areas the sandbox provides are granted for reading and writing,
    /// not for running what the target puts there. `AccessFs::from_read`
    /// carries `Execute`, and using it here made `/tmp` and `/dev/shm`
    /// executable in every run while the policy said otherwise.
    #[test]
    fn world_grants_read_and_write_without_execute() {
        let policy = Policy::default();
        let world = World::derive(Path::new("/bin/true"), &policy, true);
        assert!(world.private_tmp, "isolation gives the run a private /tmp");

        let mut plan = LandlockPlan::build(&policy, true, false);
        plan.add_world_grants(&world);
        let tmp = plan
            .filesystem
            .iter()
            .find(|(path, _)| path == &PathBuf::from("/tmp"))
            .map(|(_, bits)| *bits)
            .expect("the private /tmp is granted");
        assert!(tmp.contains(AccessFs::ReadFile));
        assert!(tmp.contains(AccessFs::WriteFile));
        assert!(
            !tmp.contains(AccessFs::Execute),
            "a run must not execute what it wrote into /tmp"
        );
    }

    /// A run in a network namespace of its own has its services there too, and
    /// a rule over ports could not tell those from the ones it is kept from.
    #[test]
    fn a_network_of_its_own_leaves_loopback_free() {
        for egress in [
            Egress::DenyAll,
            Egress::AllowAll,
            Egress::Allow(vec![crate::policy::EgressRule {
                host: crate::policy::Destination::Any,
                protocol: crate::policy::Protocol::Tcp,
                port: Some(443),
            }]),
        ] {
            let mut policy = Policy::default();
            policy.network.egress = egress;
            assert!(!LandlockPlan::build(&policy, true, true).limits_network());

            policy.network.bind_ports.push(8080);
            let plan = LandlockPlan::build(&policy, true, true);
            assert!(plan.handle_bind && !plan.handle_connect);
        }
    }

    #[test]
    fn plan_includes_devices_and_derives_net_handling() {
        let mut policy = Policy::default();
        policy.filesystem.push(FsRule {
            path: PathBuf::from("/usr"),
            access: Access::READ | Access::EXECUTE,
            at: None,
        });
        policy.devices.push(DeviceRule {
            path: PathBuf::from("/dev/dri"),
            access: Access::READ | Access::WRITE,
        });

        let plan = LandlockPlan::build(&policy, true, false);
        assert_eq!(plan.filesystem.len(), 2);
        // Default egress is DenyAll, so connect is handled with no allowed ports.
        assert!(plan.handle_connect);
        assert!(plan.connect_ports.is_empty());
    }

    /// DNS over TCP reaches the forwarder only when the setting allows it,
    /// and never under denied egress, where port 53 would be the one hole in
    /// an otherwise closed policy.
    #[test]
    fn landlock_connect_gains_port_53_only_when_dns_is_allowed() {
        use crate::policy::{DnsSetting, Egress, EgressRule};
        let policy = |dns, egress| {
            let mut policy = Policy::default();
            policy.network.dns = dns;
            policy.network.egress = egress;
            policy
        };
        let wildcard = |dns| {
            policy(
                dns,
                Egress::Allow(vec![EgressRule {
                    host: crate::policy::Destination::Any,
                    protocol: crate::policy::Protocol::Tcp,
                    port: Some(443),
                }]),
            )
        };
        let plan = LandlockPlan::build(&wildcard(DnsSetting::Auto), true, false);
        assert!(plan.connect_ports.contains(&53));
        assert!(plan.connect_ports.contains(&443));

        let plan = LandlockPlan::build(&wildcard(DnsSetting::Allow), true, false);
        assert!(plan.connect_ports.contains(&53));

        let plan = LandlockPlan::build(&wildcard(DnsSetting::Deny), true, false);
        assert!(!plan.connect_ports.contains(&53));
        assert!(plan.connect_ports.contains(&443));

        // A policy of named hosts only allows no DNS automatically.
        let mut named = Policy::default();
        named.network.egress = Egress::Allow(vec![EgressRule {
            host: crate::policy::Destination::Address("203.0.113.7".parse().unwrap()),
            protocol: crate::policy::Protocol::Tcp,
            port: Some(443),
        }]);
        let plan = LandlockPlan::build(&named, true, false);
        assert!(!plan.connect_ports.contains(&53));

        // Denied egress keeps the port closed whatever the setting says.
        let plan = LandlockPlan::build(&policy(DnsSetting::Allow, Egress::DenyAll), true, false);
        assert!(!plan.connect_ports.contains(&53));
    }

    /// Landlock's connect list carries TCP only, so a UDP-only allowance
    /// puts no port on it: the port a UDP rule names is the private
    /// namespace's netfilter table to carry, not Landlock's.
    #[test]
    fn a_udp_only_rule_contributes_no_landlock_connect_port() {
        use crate::policy::{Destination, Egress, EgressRule, Protocol};
        let mut policy = Policy::default();
        policy.network.egress = Egress::Allow(vec![EgressRule {
            host: Destination::Any,
            protocol: Protocol::Udp,
            port: Some(5353),
        }]);
        let plan = LandlockPlan::build(&policy, true, false);
        assert!(
            !plan.connect_ports.contains(&5353),
            "a UDP rule's port must not open TCP connect: {:?}",
            plan.connect_ports
        );
        assert!(plan.handle_connect);
    }

    #[test]
    fn a_relocated_grant_follows_the_root_that_will_exist() {
        let mut policy = Policy::default();
        policy.filesystem.push(FsRule {
            path: PathBuf::from("/host/data"),
            access: Access::READ,
            at: Some(PathBuf::from("/host/secret")),
        });

        // With a reconstructed root the grant is named where it lands.
        let relocated = LandlockPlan::build(&policy, true, false);
        assert!(
            relocated
                .filesystem
                .iter()
                .any(|(path, _)| path == Path::new("/host/secret"))
        );

        // Without one there is no such path, and naming `at` would grant a
        // host path the policy never mentioned while withholding the one it
        // did.
        let plain = LandlockPlan::build(&policy, false, false);
        assert!(
            plain
                .filesystem
                .iter()
                .any(|(path, _)| path == Path::new("/host/data"))
        );
        assert!(
            !plain
                .filesystem
                .iter()
                .any(|(path, _)| path == Path::new("/host/secret"))
        );
    }
}
