//! The steps a run takes before its fork, in the order it takes them.

use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use crate::backend::enforce::plan::{policy_with_fuse, policy_with_relays, to_host_path};
use crate::backend::network::{self, NetworkMode};
use crate::backend::report::RunReport;
use crate::backend::world::{self, World};
use crate::backend::{BackendError, Target, forward, fuse, isolation, relay};
use crate::policy::{Egress, FsRule, Policy, PortForward};
use crate::{caches, environment, workspace};

/// What a run can build on: the host, and any sandbox it is already inside.
#[derive(Clone, Copy)]
pub(super) struct Ground {
    /// Whether the caller can create user namespaces, which the isolation layer
    /// and the network namespace both need.
    pub(super) userns: bool,
    /// Whether this process is inside a sandbox. The namespaces of that one are
    /// still in force: they are properties of the process, inherited and
    /// impossible to drop.
    pub(super) nested: bool,
    /// The network the outer sandbox built.
    pub(super) inherited: network::Inherited,
}

impl Ground {
    /// Look at the host once, for every layer that asks.
    ///
    /// A run whose private network namespace exists skips the probe. The
    /// namespace is proof enough, and the probe would spend the guard's single
    /// slot for the moment between the probe child's exit and the run's own
    /// namespace, where the kernel's count can still read one.
    pub(super) fn probe(guard_in_place: bool) -> Self {
        Self {
            userns: guard_in_place || isolation::available(),
            nested: world::inside_sandbox(),
            inherited: network::Inherited::detect(),
        }
    }
}

/// The project a workspace overlay covers.
pub(super) struct Project {
    pub(super) path: PathBuf,
    /// The grant without write that the overlay makes writable.
    overridden: Option<PathBuf>,
}

/// The policy with its workspace overlay granted, and the project it covers.
pub(super) fn overlay(policy: &Policy) -> Result<(Policy, Option<Project>), BackendError> {
    let Some(project) = &policy.workspace.overlay else {
        return Ok((policy.clone(), None));
    };
    let path = project.canonicalize().map_err(|error| {
        BackendError::Command(format!(
            "the workspace overlay on `{}`: {error}",
            project.display()
        ))
    })?;
    let overridden = workspace::overridden(policy, &path);
    let policy = workspace::with_implied_grant(policy, &path);
    Ok((policy, Some(Project { path, overridden })))
}

/// How an environment's project is mounted, and where writes to it go.
pub(super) fn environment_layer(
    policy: &Policy,
    project: &Project,
    place: &environment::Place,
) -> isolation::Overlay {
    isolation::Overlay {
        project: project.path.clone(),
        visible: workspace::visible(policy, &project.path),
        identity: place.identity,
        layer: match &place.layer {
            Some((upper, work)) => isolation::Layer::Disk {
                upper: upper.clone(),
                work: work.clone(),
            },
            None => isolation::Layer::Project,
        },
    }
}

/// Begin the session whose changes to the project are settled as the run ends.
pub(super) fn begin_session(
    policy: &Policy,
    project: &Project,
    target: &Target,
    world: &World,
    host: workspace::Host,
    report: &mut RunReport,
) -> Result<workspace::Session, BackendError> {
    let denied: Vec<PathBuf> = policy
        .denied
        .iter()
        .chain(&policy.read_only)
        .map(|path| to_host_path(policy, path))
        .collect();
    let session =
        workspace::Session::begin(policy, &project.path, &target.program, &denied, world, host)?;
    if let Some(note) = workspace::group_note(&project.path) {
        report.note(note);
    }
    if let Some(granted) = &project.overridden {
        report.note(format!(
            "warning: {}",
            workspace::override_note(&project.path, granted)
        ));
    }
    Ok(session)
}

/// Hold the shared caches of `policy`, and take out the grants on the same place,
/// whose rights go to the cache.
///
/// Nothing else of the policy may be mounted in a cache. What it would be mounted
/// on is a directory that the other sandboxes can delete, and it goes with that.
pub(super) fn hold_caches(
    policy: &mut Policy,
    world: &World,
    isolated: bool,
    nested: bool,
    report: &mut RunReport,
) -> Result<Vec<caches::Shown>, BackendError> {
    if policy.caches.is_empty() {
        return Ok(Vec::new());
    }
    if nested && !isolated {
        report.note("the shared caches are left out, since this run is inside a sandbox");
        return Ok(Vec::new());
    }
    let refused = |reason: String| Err(BackendError::Command(reason));
    if !isolated {
        return refused(
            "the policy names shared caches, which need namespace isolation to be placed; run \
             without --no-isolate, or drop them from `[caches]`"
                .into(),
        );
    }
    if world.home_host.is_none() {
        return refused(
            "the policy grants your home, and a shared cache would cover a part of it; drop \
             the grant, or the caches from `[caches]`"
                .into(),
        );
    }
    let is_same = |rule: &FsRule, at: &Path| rule.at.is_none() && rule.path == at;
    let grants = policy.filesystem.iter();
    let grants = grants.filter(|rule| rule.path.exists());
    let sockets = policy.sockets.iter().map(|socket| &socket.at);
    let placed: Vec<&PathBuf> = grants.map(FsRule::visible).chain(sockets).collect();
    let read_only = policy.read_only.iter().filter(|path| path.exists());
    let beneath: Vec<&PathBuf> = placed.iter().copied().chain(read_only).collect();
    for cache in &policy.caches {
        let at = &cache.at;
        let is_replaced = policy.filesystem.iter().any(|rule| is_same(rule, at));
        let above = placed.iter().find(|path| at.starts_with(path));
        let above = above.filter(|path| **path != at || !is_replaced);
        let within = beneath
            .iter()
            .find(|path| path.starts_with(at) && **path != at);
        let (how, other) = match (above, within) {
            (Some(path), _) => ("lies in", path),
            (_, Some(path)) => ("holds", path),
            _ => continue,
        };
        return refused(format!(
            "the shared cache `{}` at `{}` {how} `{}`, which the policy places there as well; \
             give the cache a place of its own, and set the variable that tells its tool",
            cache.name,
            at.display(),
            other.display()
        ));
    }
    let mut held =
        caches::hold(policy).map_err(|error| BackendError::Command(format!("{error:#}")))?;
    for cache in &mut held {
        for rule in policy
            .filesystem
            .extract_if(.., |rule| is_same(rule, &cache.at))
        {
            cache.access |= rule.access;
        }
    }
    if let Some(shared) = caches::announcement(policy) {
        report.detail(shared);
    }
    Ok(held)
}

/// Mount what the `[[fuse]]` entries name, as the caller and before any
/// confinement exists, unless the caller `mounted` them already.
///
/// The mounts ride into the sandbox as relocated grants of the returned policy,
/// so they are bound, placed and covered by Landlock like any other grant. A
/// policy naming a mount without the isolation that places it is refused, the
/// way a nested denial is.
pub(super) fn mount_fuse(
    policy: Policy,
    mounted: &[fuse::Mounted],
    isolated: bool,
    report: &mut RunReport,
) -> Result<(Policy, fuse::FuseGuard), BackendError> {
    if policy.fuse.is_empty() && mounted.is_empty() {
        return Ok((policy, fuse::FuseGuard::default()));
    }
    if !isolated {
        return Err(BackendError::Command(
            "the policy names fuse mounts, which need namespace \
             isolation to be placed; run without --no-isolate, or \
             remove the [[fuse]] entries"
                .into(),
        ));
    }
    let guard = match policy.fuse.as_slice() {
        [] => fuse::FuseGuard::default(),
        mounts => {
            fuse::sweep_stale();
            fuse::FuseGuard::mount(mounts, fuse::run_dir())?
        }
    };
    let mounted = [mounted, guard.mounts()].concat();
    for mount in &mounted {
        report.applied(&format!("fuse mount at {}", mount.at().display()));
    }
    Ok((policy_with_fuse(&policy, &mounted), guard))
}

/// Listen on what the `[[socket]]` entries name, as the caller.
///
/// Like the FUSE mounts they need isolation to be placed, and they refuse to
/// share a path with a grant: the relay exists to keep the directory holding
/// the real socket ungranted. A relay that opens URLs needs the helper it opens
/// them with, and says so here rather than answering every request with ERR.
pub(super) fn serve_relays(
    policy: Policy,
    isolated: bool,
    report: &mut RunReport,
) -> Result<(Policy, Option<relay::RelayGuard>), BackendError> {
    if policy.sockets.is_empty() {
        return Ok((policy, None));
    }
    if !isolated {
        return Err(BackendError::Command(
            "the policy relays sockets, which need namespace isolation \
             to be placed; run without --no-isolate, or remove the \
             [[socket]] entries"
                .into(),
        ));
    }
    for socket in &policy.sockets {
        for rule in &policy.filesystem {
            let visible = rule.at.as_ref().unwrap_or(&rule.path);
            if visible.starts_with(&socket.at) || socket.at.starts_with(visible) {
                return Err(BackendError::Command(format!(
                    "a socket relay at `{}` overlaps the grant on `{}`; \
                     the relay exists to keep that directory ungranted, \
                     so grant the directory or drop the relay",
                    socket.at.display(),
                    visible.display()
                )));
            }
        }
    }
    relay::sweep_stale();
    let opens_urls =
        |socket: &crate::policy::SocketRelay| socket.service.as_deref() == Some("url-open");
    if policy.sockets.iter().any(opens_urls) {
        crate::launch::helpers::resolve_helper("xdg-open")
            .map_err(|err| BackendError::Command(format!("the url-open relay: {err}")))?;
    }
    let ats: Vec<PathBuf> = policy.sockets.iter().map(|s| s.at.clone()).collect();
    let guard = relay::listen_all(&ats, &relay::run_dir()).map_err(BackendError::Io)?;
    for (relay, socket) in guard.relays().iter().zip(&policy.sockets) {
        relay.serve(if opens_urls(socket) {
            relay::Destination::OpenUrl
        } else {
            relay::Destination::Socket(socket.host.clone())
        });
        report.applied(&format!("socket relay at {}", socket.at.display()));
    }
    Ok((policy_with_relays(&policy, guard.relays()), Some(guard)))
}

/// The `[[forward]]` entries of a run, and the pair their listeners cross on.
pub(super) struct Forwards {
    /// The end the parent receives the listeners from.
    pub(super) announce: UnixStream,
    /// The end the child sends them to.
    pub(super) child_end: UnixStream,
    pub(super) ports: Vec<PortForward>,
}

/// Arrange the forwards of a policy, for a target on a loopback of its own.
///
/// Without that namespace the sandbox side would listen on the host's loopback,
/// and the parent would dial the same stack it already sits on. The two
/// refusals differ because the reader can change the one in the policy, and the
/// other is about the host or the invocation.
pub(super) fn forwards(
    policy: &Policy,
    mode: NetworkMode,
) -> Result<Option<Forwards>, BackendError> {
    if policy.forwards.is_empty() {
        return Ok(None);
    }
    if mode != NetworkMode::Isolated {
        let reason = if !matches!(policy.network.egress, Egress::DenyAll) {
            "the policy allows egress, which keeps the target in the \
             host's network namespace, and a forward needs the \
             sandbox's own loopback; deny egress and reach the \
             outside through what a forward carries, or remove the \
             [[forward]] entries"
        } else {
            "the policy forwards ports, which need the target in a \
             network namespace of its own; run with isolation on, or \
             remove the [[forward]] entries"
        };
        return Err(BackendError::Command(reason.into()));
    }
    let ports = forward::validate(&policy.forwards, &policy.network.bind_ports)
        .map_err(BackendError::Command)?;
    let (announce, child_end) = UnixStream::pair().map_err(BackendError::Io)?;
    Ok(Some(Forwards {
        announce,
        child_end,
        ports,
    }))
}
