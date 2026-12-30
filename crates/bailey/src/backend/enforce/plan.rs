//! How a policy becomes the mounts of a reconstructed root.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::backend::enforce::staging::{staging_dir, sweep_stale_staging};
use crate::backend::isolation::{self, BindMount, Conceal, IsolationPlan, ReadOnly};
use crate::backend::network::NetworkMode;
use crate::backend::world::{self, World};
use crate::backend::{BackendError, fuse, relay};
use crate::engines;
use crate::policy::{self, FsRule, Policy, behind_links};
use crate::{profiles, workspace};

/// Default size of the private `/tmp` when the policy does not set one.
const DEFAULT_TMP_BYTES: u64 = 64 * 1024 * 1024;

/// Default size of the private `/dev/shm`. Graphics and audio stacks use it for
/// buffers, so it is more generous than `/tmp`.
const DEFAULT_SHM_BYTES: u64 = 256 * 1024 * 1024;

/// A copy of `policy` with a grant for every FUSE mount, placed where the
/// target sees it.
pub(super) fn policy_with_fuse(policy: &Policy, mounted: &[fuse::Mounted]) -> Policy {
    let mut extended = policy.clone();
    extended
        .filesystem
        .extend(mounted.iter().map(|mount| mount.rule()));
    extended
}

/// A copy of `policy` with a bind for every relay socket, placed where the
/// target sees it.
pub(super) fn policy_with_relays(policy: &Policy, relays: &[relay::Relay]) -> Policy {
    let mut extended = policy.clone();
    extended
        .filesystem
        .extend(relays.iter().map(|relay| FsRule {
            path: relay.listener_path.clone(),
            // Connecting to the relay is what the relay exists for, and the
            // socket connect right is its own grant on a Landlock ABI 9
            // kernel, so read and write alone would refuse the handshake.
            access: policy::Access::READ
                | policy::Access::WRITE
                | policy::Access::EXECUTE
                | policy::Access::CONNECT,
            at: Some(relay.at.clone()),
        }));
    extended
}

/// A copy of `policy` with a read grant for each generated file, placed
/// where the target sees it, and each path held read-only.
pub(super) fn policy_with_generated(policy: &Policy, generated: &[(PathBuf, PathBuf)]) -> Policy {
    let mut extended = policy.clone();
    for (source, at) in generated {
        extended.filesystem.retain(|rule| rule.visible() != at);
        extended.filesystem.push(FsRule {
            path: source.clone(),
            access: policy::Access::READ,
            at: Some(at.clone()),
        });
        extended.read_only.push(at.clone());
    }
    extended
}

/// `policy` with the places read-only that a later run goes by without asking.
/// One that is not there yet is made when `isolated`, so that the target cannot
/// make it.
pub(super) fn policy_keeping_config(mut policy: Policy, isolated: bool) -> Policy {
    for place in own_config() {
        if policy.keep(&place) && isolated && !place.exists() {
            let _ = world::create_private_dir(&place);
        }
    }
    policy
}

/// The directory of the global config and the user's profiles, the links in it,
/// which may lead to files kept elsewhere, and the directory of what bailey
/// records, such as the trusted configs.
pub(super) fn own_config() -> Vec<PathBuf> {
    let profiles = profiles::user_dir();
    let config = profiles.as_deref().and_then(Path::parent);
    let dirs = config.into_iter().chain(profiles.as_deref());
    let entries = dirs.filter_map(|dir| dir.read_dir().ok()).flatten();
    let links = entries.flatten().map(|entry| entry.path());
    let links = links.filter(|path| path.is_symlink());
    let config = config.map(Path::to_path_buf);
    config
        .into_iter()
        .chain(links)
        .chain(workspace::store::state_dir())
        .collect()
}

/// Name the covered trust path in every variable a TLS client reads.
///
/// `SSL_CERT_FILE` alone would miss requests, which keeps its own bundle and
/// ignores the system path unless `REQUESTS_CA_BUNDLE` is set, so that
/// variable is load-bearing rather than convenient.
pub(super) fn policy_with_ca_variables(policy: &Policy, path: &Path) -> Policy {
    let mut extended = policy.clone();
    let value = path.display().to_string();
    for name in [
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "GIT_SSL_CAINFO",
        "PIP_CERT",
        "NODE_EXTRA_CA_CERTS",
        "DENO_CERT",
        "CARGO_HTTP_CAINFO",
        "AWS_CA_BUNDLE",
    ] {
        extended.env.set.insert(name.into(), value.clone());
    }
    extended
}

/// The host path behind one the target sees, following a relocated grant.
pub(crate) fn to_host_path(policy: &Policy, path: &Path) -> PathBuf {
    for rule in &policy.filesystem {
        if let Some(at) = &rule.at
            && let Ok(rest) = path.strip_prefix(at)
        {
            return rule.path.join(rest);
        }
    }
    path.to_path_buf()
}

/// Where the target sees a host path, following a relocated grant.
fn to_visible_path(policy: &Policy, path: &Path) -> PathBuf {
    for rule in &policy.filesystem {
        if let Some(at) = &rule.at
            && let Ok(rest) = path.strip_prefix(&rule.path)
        {
            return at.join(rest);
        }
    }
    path.to_path_buf()
}

/// The `statfs` magic of a FUSE filesystem.
const FUSE_MAGIC: i64 = 0x6573_5546;

/// Build the bind-mount and concealment set for isolation from the policy.
///
/// Nested paths under an already-included directory are skipped (they come
/// along with the parent bind), and `/proc` is omitted because a fresh `/proc`
/// is mounted in the new PID namespace.
///
/// A denied path is never bound. Where a denial sits beneath a path that is
/// bound, it arrives with its parent and is covered over instead, which is what
/// makes a nested denial enforceable: Landlock rules can only add access.
pub(super) fn build_isolation_plan(
    policy: &Policy,
    mode: NetworkMode,
    world: &World,
    implicit_write: &[PathBuf],
    workspace: Option<isolation::Overlay>,
    ca_bundle: Option<&Path>,
    reserved: &[PathBuf],
) -> Result<IsolationPlan, BackendError> {
    sweep_stale_staging();

    // A deny or a read-only island may be written either where the host keeps
    // the path or where the target will see it, and a relocated grant makes
    // those different. Each is put into the terms the step that uses it works
    // in, or it matches nothing and is silently dropped.
    let denied_paths: Vec<PathBuf> = policy
        .denied
        .iter()
        .map(|path| to_host_path(policy, path))
        .collect();
    let denied_places: Vec<PathBuf> = denied_paths
        .iter()
        .filter_map(|path| behind_links(path).ok())
        .collect();
    let denied = |path: &Path| {
        let within = |path: &Path, all: &[PathBuf]| all.iter().any(|deny| path.starts_with(deny));
        let real = path.canonicalize();
        within(path, &denied_paths) || real.is_ok_and(|real| within(&real, &denied_places))
    };

    let relocation: BTreeMap<PathBuf, PathBuf> = policy
        .filesystem
        .iter()
        .filter_map(|rule| rule.at.clone().map(|at| (rule.path.clone(), at)))
        .collect();

    let mut paths: Vec<PathBuf> = policy
        .filesystem
        .iter()
        .map(|rule| rule.path.clone())
        .chain(policy.devices.iter().map(|rule| rule.path.clone()))
        // The terminal has to exist inside the reconstructed root, or a program
        // that opens its own tty by name finds nothing there.
        .chain(world.terminal.clone())
        .filter(|path| !path.starts_with("/proc"))
        .filter(|path| !denied(path))
        .collect();
    paths.sort();
    paths.dedup();

    // What the policy names, before any of it is turned into mounts: a symlink
    // is only worth preserving when following it lands somewhere granted.
    let granted: Vec<PathBuf> = paths.clone();

    let mut binds = Vec::new();
    let mut links = Vec::new();
    let mut behind = BTreeMap::new();
    // Each bound directory as its host source and where it lands. A path
    // beneath one arrives through it, but only at the root's landing spot: a
    // grant relocated anywhere else, such as a generated `resolv.conf`
    // staged under a granted `/run`, still needs a bind of its own.
    //
    // The project of an overlay is such a directory that is never bound. What
    // the policy grants beneath it arrives through the overlay.
    let overlay = workspace.as_ref().map(|mount| BindMount {
        source: mount.project.clone(),
        at: mount.visible.clone(),
        is_dir: true,
    });
    let mut roots: Vec<(PathBuf, PathBuf)> = overlay
        .iter()
        .map(|overlay| (overlay.source.clone(), overlay.at.clone()))
        .collect();
    for path in paths {
        let at = relocation
            .get(&path)
            .cloned()
            .unwrap_or_else(|| path.clone());
        let arrives = roots.iter().any(|(source, landed)| {
            path.strip_prefix(source)
                .is_ok_and(|rest| landed.join(rest) == at)
        });
        if arrives {
            if path.is_symlink() {
                let real = behind_named_link(policy, &path, &granted, &relocation);
                binds.extend(real.iter().map(|real| BindMount {
                    source: real.clone(),
                    at: real.clone(),
                    is_dir: real.is_dir(),
                }));
                behind.insert(path, real);
            }
            continue;
        }
        let meta = match probe_grant(&path)? {
            GrantState::Missing => continue,
            GrantState::Live(meta) => meta,
        };
        // A symlink is recreated rather than bound when the policy already
        // provides what it points at. Binding through it would put a regular
        // file where the link was, and a program that resolves paths relative to
        // itself, an interpreter loading its own modules, then looks beside the
        // link rather than beside the file: node fails to find its own code that
        // way.
        //
        // Where the policy does *not* cover the destination, the link is bound
        // through as before. That is what makes a lone symlinked binary run
        // without granting the store it points into, which is the ordinary case
        // for anything installed by a version manager.
        if let Ok(to) = std::fs::read_link(&path) {
            let resolved = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            let provided = granted.iter().any(|grant| resolved.starts_with(grant));
            // Files only. A link to a directory is a mountpoint other paths are
            // placed under, and on a system where `/bin` is a link to `usr/bin`,
            // recreating it means the next path beneath it is created inside the
            // bound `/usr` rather than in the new root.
            let to_file = std::fs::metadata(&resolved)
                .map(|meta| meta.is_file())
                .unwrap_or(false);
            if provided && to_file {
                links.push(isolation::SymLink { at: path, to });
                continue;
            }
        }
        let is_dir = meta.is_dir();
        if is_dir {
            roots.push((path.clone(), at.clone()));
        }
        binds.push(BindMount {
            source: path,
            at,
            is_dir,
        });
    }
    // Mounted in this order, so a bind must follow any bind it lands inside.
    // Sorting by host source alone lets a relocated file land first and be
    // covered by its destination's directory.
    binds.sort_by(|a, b| a.at.cmp(&b.at));

    let resolved = |bind| {
        let bind: &BindMount = bind;
        let source = bind.source.canonicalize();
        (source.unwrap_or_else(|_| bind.source.clone()), bind)
    };
    let sources: Vec<(PathBuf, &BindMount)> = binds.iter().chain(&overlay).map(resolved).collect();
    let shown = |path: &Path| {
        let mut all = binds.iter().chain(&overlay);
        all.any(|bind| path.starts_with(&bind.source))
    };
    let mut conceal = Vec::new();
    for path in &denied_paths {
        // Concealment covers a denied path where it ends up, which is not
        // where the host keeps it once its parent has been relocated.
        // Covering the host path would leave the denied one reachable at
        // its new location, which is the grant leaking exactly what the
        // deny was written to withhold. A relocated grant beneath a bound
        // directory shows the same host path in both places, so every bind
        // that carries it gets a cover.
        //
        // A cover does not follow a link, so it goes where the path really is.
        // What a denied link leads to is covered as well where it arrives through
        // the same grant. Elsewhere it is there on its own account.
        let place = match behind_links(path) {
            Ok(place) => place,
            Err(error) if is_absent(&error) => continue,
            Err(error) if shown(path) => return Err(unreadable_denial(path, &error)),
            Err(_) => continue,
        };
        let carriers: Vec<&(PathBuf, &BindMount)> = sources
            .iter()
            .filter(|(source, _)| place.starts_with(source))
            .collect();
        if carriers.is_empty() {
            continue;
        }
        // A denied path that does not exist needs no cover: there is nothing on
        // the host, so nothing can arrive inside the bind.
        let meta = match place.symlink_metadata() {
            Ok(meta) => meta,
            Err(error) if is_absent(&error) => continue,
            Err(error) => return Err(unreadable_denial(path, &error)),
        };
        let leads_to = meta.is_symlink().then(|| place.canonicalize().ok());
        let leads_to = leads_to.flatten().filter(|to| !is_device(to));
        for (source, bind) in carriers {
            for hidden in [Some(&place), leads_to.as_ref()].into_iter().flatten() {
                let Ok(relative) = hidden.strip_prefix(source) else {
                    continue;
                };
                let path = bind.at.join(relative).components().collect();
                if !conceal.iter().any(|cover: &Conceal| cover.path == path) {
                    let is_dir = !hidden.is_symlink() && hidden.is_dir();
                    conceal.push(Conceal { path, is_dir });
                }
            }
        }
    }
    let temporary = policy.resources.tmp_dir.iter().map(|dir| BindMount {
        source: dir.clone(),
        at: "/tmp".into(),
        is_dir: true,
    });
    let shown: Vec<BindMount> = binds
        .iter()
        .cloned()
        .chain(temporary.filter(|_| world.private_tmp))
        .chain(overlay.clone())
        .collect();
    conceal.extend(covers(&shown, &made(&shown, reserved)));
    conceal.extend(covers(&shown, &engines::present()));

    // The remount happens inside the reconstructed root, so an island is named
    // where the target sees it. The host spelling travels with it, because the
    // question of whether the sandbox lost the path can only be asked there.
    //
    // It holds under every name that shows the place, as a denial does. A name
    // that is withheld, or hidden by another bind, needs no entry.
    let mut islands = Vec::new();
    for path in &policy.read_only {
        let host = to_host_path(policy, path);
        let mut names = Vec::new();
        if !denied(&host) {
            names.push(to_visible_path(policy, path));
        }
        if let Some(real) = host.canonicalize().ok().filter(|real| !denied(real)) {
            for (source, bind) in &sources {
                let name: PathBuf = match real.strip_prefix(source) {
                    Ok(relative) => bind.at.join(relative).components().collect(),
                    Err(_) if source.starts_with(&real) => bind.at.clone(),
                    Err(_) => continue,
                };
                let above = sources.iter().map(|(_, bind)| &bind.at);
                let nearest = above.filter(|at| name.starts_with(at)).max();
                if nearest == Some(&bind.at) {
                    names.push(name);
                }
            }
        }
        names.retain(|name| !conceal.iter().any(|cover| name.starts_with(&cover.path)));
        islands.extend(names.into_iter().map(|visible| ReadOnly {
            host: host.clone(),
            visible,
        }));
    }
    let grants = unwritable_beneath_implicit(policy, world, implicit_write)
        .into_iter()
        .chain(metadata_read_only(policy, &behind))
        .filter(|entry| !denied(&entry.host));
    let mut read_only: Vec<ReadOnly> = islands.iter().cloned().chain(grants).collect();
    read_only.sort_by(|a, b| a.visible.cmp(&b.visible));
    read_only.dedup_by(|a, b| a.visible == b.visible);
    let writable = writable_beneath(policy, &islands, &read_only);

    let mounted = binds.iter().chain(&overlay).map(|bind| bind.at.clone());
    let kept = conceal.iter().map(|cover| &cover.path);
    let kept = kept.chain(read_only.iter().map(|entry| &entry.visible));
    let held = held_in_place(policy, implicit_write, &mounted.collect(), kept);

    // The interception bundle: bound read-only over every
    // system trust path the reconstructed root carries, and the host's own
    // bundle added as a bind of its own when the root carries none, so
    // there is always one to cover. A path a denial covers over is
    // skipped: the cover would hide the bundle again.
    let mut ca_bundle_source = None;
    let mut ca_bundle_overlays = Vec::new();
    let mut ca_bundle_visible = None;
    if !policy.http.intercept.is_empty() {
        let Some(bundle) = ca_bundle else {
            return Err(BackendError::Command(
                "the policy intercepts hosts, which needs the CA bundle \
                 directory this run did not create; the run is refused"
                    .into(),
            ));
        };
        ca_bundle_source = Some(bundle.to_path_buf());
        for listed in crate::broker::CA_BUNDLE_PATHS {
            let path = PathBuf::from(listed);
            if conceal.iter().any(|cover| path.starts_with(&cover.path)) {
                continue;
            }
            let present = binds
                .iter()
                .any(|bind| (bind.is_dir && path.starts_with(&bind.at)) || bind.at == path)
                || links.iter().any(|link| link.at == path);
            if present {
                if ca_bundle_visible.is_none() {
                    ca_bundle_visible = Some(path.clone());
                }
                ca_bundle_overlays.push(path);
            }
        }
        if ca_bundle_overlays.is_empty() {
            let host = crate::broker::system_ca_bundle().ok_or_else(|| {
                BackendError::Command(
                    "no system trust bundle exists on this host, and an \
                     intercepted run has nothing to bind its CA over; the \
                     run is refused"
                        .into(),
                )
            })?;
            binds.push(BindMount {
                source: host.clone(),
                at: host.clone(),
                is_dir: false,
            });
            ca_bundle_visible = Some(host.clone());
            ca_bundle_overlays.push(host);
        }
    }

    Ok(IsolationPlan {
        binds,
        links,
        conceal,
        read_only,
        writable,
        held,
        network: mode == NetworkMode::Isolated,
        home: world
            .home_host
            .as_ref()
            .map(|host| (host.clone(), world.home_inside.clone())),
        caches: Vec::new(),
        private_tmp: world.private_tmp,
        tmp_bytes: policy.resources.tmp_bytes.unwrap_or(DEFAULT_TMP_BYTES),
        tmp_dir: policy.resources.tmp_dir.clone(),
        devpts: world.devpts,
        private_shm: world.private_shm,
        shm_bytes: policy.resources.shm_bytes.unwrap_or(DEFAULT_SHM_BYTES),
        runtime_dir: world::runtime_dir_inside(policy),
        run_files: Vec::new(),
        cwd: world.cwd.clone(),
        staging: staging_dir()?,
        ca_bundle_source,
        ca_bundle_overlays,
        ca_bundle_visible,
        overlay: workspace,
        read_only_binds: false,
    })
}

/// What `path` leads to, where it is a link and no grant shows that. A link that
/// arrives through the directory above it would lead nowhere otherwise. One that
/// an earlier run may have put there is left so.
fn behind_named_link(
    policy: &Policy,
    path: &Path,
    granted: &[PathBuf],
    relocation: &BTreeMap<PathBuf, PathBuf>,
) -> Option<PathBuf> {
    let real = path.canonicalize().ok()?;
    let is_shown = granted.iter().any(|grant| real.starts_with(grant))
        || relocation.contains_key(path)
        || relocation.values().any(|at| *at == real);
    (!is_shown && policy.replaceable_link(path).is_none()).then_some(real)
}

/// The `reserved` directories, made where a bind would show them, since a later
/// run may put something there.
fn made(binds: &[BindMount], reserved: &[PathBuf]) -> Vec<PathBuf> {
    use std::os::unix::fs::DirBuilderExt;

    let shown = |dir: &Path| {
        let sources = binds
            .iter()
            .filter_map(|bind| bind.source.canonicalize().ok());
        sources.into_iter().any(|source| dir.starts_with(source))
    };
    let made = reserved.iter().filter_map(|dir| {
        let nearest = dir
            .ancestors()
            .skip(1)
            .find_map(|dir| dir.canonicalize().ok());
        if nearest.is_some_and(|dir| shown(&dir)) {
            let _ = std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir);
        }
        dir.canonicalize().ok().filter(|dir| dir.is_dir())
    });
    made.collect()
}

/// Covers for what no grant may show, such as the registry of runs, the store of
/// kept layers or the socket of a container engine.
///
/// Compared by resolved path, because a grant may reach the place through an
/// alias such as `/var/run`. A directory is covered whole, since a target could
/// move it aside with a cover further down.
fn covers(binds: &[BindMount], places: &[PathBuf]) -> Vec<Conceal> {
    let mut covers = Vec::new();
    for bind in binds {
        let Ok(source) = bind.source.canonicalize() else {
            continue;
        };
        for place in places {
            if source.starts_with(place) {
                covers.push(Conceal {
                    path: bind.at.clone(),
                    is_dir: bind.is_dir,
                });
            } else if let Ok(relative) = place.strip_prefix(&source) {
                covers.push(Conceal {
                    path: bind.at.join(relative),
                    is_dir: place.is_dir(),
                });
            }
        }
    }
    covers
}

/// Granted paths that sit beneath something bailey granted for writing on the
/// user's behalf, and that the user did not grant for writing.
///
/// Bailey adds grants nobody wrote, because a policy that cannot reach the thing
/// it is about is not a policy: the private home, private temporary storage, and
/// a confined shell's launch directory. Landlock rights only add, so a writable
/// implicit grant covers every narrower grant beneath it and the narrower one
/// cannot take the right back. A user who wrote `read` would get write, and the
/// write would reach the host file through the bind mount.
///
/// Remounting those paths read-only is what holds the grant the user actually
/// wrote. It is the same mechanism a `read_only` island uses, and the VFS
/// enforces it whatever Landlock says.
///
/// This deliberately does not apply to two grants the *user* wrote. Granting
/// write on a directory and read on something beneath it resolves to a writable
/// path, which is the documented merge rule and is what they asked for.
fn unwritable_beneath_implicit(
    policy: &Policy,
    world: &World,
    implicit: &[PathBuf],
) -> Vec<ReadOnly> {
    // The remount that consumes this vector strips the leading `/` and resolves
    // what is left beneath the reconstructed root, so every entry has to be
    // spelled where the target sees it. The roots are translated into the same
    // spelling before they are compared against the rules, or a relocated grant
    // is never recognised as sitting beneath its own root and is skipped in
    // silence.
    let mut roots: Vec<PathBuf> = implicit
        .iter()
        .map(|path| to_visible_path(policy, path))
        .collect();
    if world.home_host.is_some() {
        roots.push(world.home_inside.clone());
    }
    if roots.is_empty() {
        return Vec::new();
    }

    policy
        .filesystem
        .iter()
        .filter(|rule| !rule.access.contains(policy::Access::WRITE))
        .map(|rule| ReadOnly {
            host: rule.path.clone(),
            visible: rule.visible().clone(),
        })
        .filter(|entry| {
            roots.iter().any(|root| {
                entry.visible.as_path() != root.as_path() && entry.visible.starts_with(root)
            })
        })
        .collect()
}

/// Writable grants beneath a path in `read_only` that the policy does not name
/// as an island, as the target sees them. An island holds for all beneath it.
fn writable_beneath(policy: &Policy, islands: &[ReadOnly], read_only: &[ReadOnly]) -> Vec<PathBuf> {
    let mut writable: Vec<PathBuf> = policy
        .filesystem
        .iter()
        .filter(|rule| rule.access.contains(policy::Access::WRITE))
        .map(|rule| rule.visible().clone())
        .filter(|path| {
            !islands
                .iter()
                .any(|island| path.starts_with(&island.visible))
        })
        .filter(|path| {
            read_only
                .iter()
                .any(|entry| path.starts_with(&entry.visible))
        })
        .collect();
    writable.sort();
    writable.dedup();
    writable
}

/// The directories above `kept` that the target could rename, since they lie in
/// one it can write. What is `mounted` cannot be renamed.
fn held_in_place<'a>(
    policy: &Policy,
    implicit: &[PathBuf],
    mounted: &BTreeSet<PathBuf>,
    kept: impl Iterator<Item = &'a PathBuf>,
) -> Vec<PathBuf> {
    let rules = policy.filesystem.iter();
    let rules = rules.filter(|rule| rule.access.contains(policy::Access::WRITE));
    let writable: Vec<PathBuf> = rules
        .map(|rule| rule.visible().clone())
        .chain(implicit.iter().map(|path| to_visible_path(policy, path)))
        .collect();
    let is_movable = |dir: &Path| {
        let above = dir.parent();
        above.is_some_and(|above| writable.iter().any(|root| above.starts_with(root)))
            && !mounted.contains(dir)
    };
    let held: BTreeSet<PathBuf> = kept
        .flat_map(|path| path.ancestors().skip(1))
        .filter(|dir| is_movable(dir))
        .map(Path::to_path_buf)
        .collect();
    held.into_iter().collect()
}

/// Read-only grants that no writable grant overlaps, so the path is read-only
/// in effect and can be mounted read-only.
///
/// Landlock does not mediate chmod, chown, utimes or xattr, so without the
/// mount those still succeed on a path the policy only grants read. A grant a
/// writable grant overlaps in either direction is left alone: a writable
/// ancestor keeps the path writable, which is the documented merge rule, and a
/// writable descendant would be broken by remounting its parent.
///
/// A mount is not placed on a link, so what the links in `behind` lead to is
/// taken in their place, and one that is not followed is left out.
fn metadata_read_only(
    policy: &Policy,
    behind: &BTreeMap<PathBuf, Option<PathBuf>>,
) -> Vec<ReadOnly> {
    policy
        .filesystem
        .iter()
        .filter(|rule| !rule.access.contains(policy::Access::WRITE))
        // A kernel filesystem cannot be remounted read-only from a user
        // namespace: it is inherited with its flags locked, and the attempt
        // fails the whole run. There is nothing to close there either, since
        // its attributes are the kernel's rather than a file's.
        .filter(|rule| !is_kernel_filesystem(&rule.path))
        .filter_map(|rule| {
            let (host, visible) = match behind.get(&rule.path) {
                Some(real) => (real.as_ref()?, real.as_ref()?),
                None => (&rule.path, rule.visible()),
            };
            Some(ReadOnly {
                host: host.clone(),
                visible: visible.clone(),
            })
        })
        .filter(|entry| {
            !policy.filesystem.iter().any(|other| {
                other.access.contains(policy::Access::WRITE)
                    && (entry.host.starts_with(other.path.as_path())
                        || other.path.starts_with(entry.host.as_path()))
            })
        })
        .collect()
}

/// Whether a path sits on a filesystem the kernel synthesises.
///
/// Read with `statfs`, so a path is judged by what it is really on rather than
/// by matching its name.
fn is_kernel_filesystem(path: &Path) -> bool {
    // sysfs, proc, cgroup v1 and v2, devpts, debugfs, securityfs, tracefs, bpf.
    const KERNEL_MAGIC: [i64; 9] = [
        0x6265_6572,
        0x9fa0,
        0x0027_e0eb,
        0x6367_7270,
        0x1cd1,
        0x6462_6720,
        0x7363_6673,
        0x7472_6163,
        -0x3501_b5ef,
    ];
    statfs_magic(path).is_some_and(|magic| KERNEL_MAGIC.contains(&magic))
}

/// Whether a path sits on a FUSE filesystem.
fn is_fuse(path: &Path) -> bool {
    statfs_magic(path) == Some(FUSE_MAGIC)
}

/// The `statfs` magic of the filesystem a path sits on.
fn statfs_magic(path: &Path) -> Option<i64> {
    let Ok(raw) = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()) else {
        return None;
    };
    let mut buf: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(raw.as_ptr(), &mut buf) } != 0 {
        return None;
    }
    Some(buf.f_type as i64)
}

/// What a failed read of a granted path usually means.
///
/// A mount whose server has gone away answers reads with EIO or ESTALE once
/// the connection is torn down, and hangs before that. FUSE is where this
/// happens most, so the note names it when `statfs` can still see the mount.
fn stale_mount_note(path: &Path) -> String {
    if is_fuse(path) {
        "The path sits on a FUSE filesystem; check that the mount is alive.".to_string()
    } else {
        "A stale FUSE or network mount is the usual cause; check that the \
         mounts this path depends on are alive."
            .to_string()
    }
}

/// The state of a path the policy names.
enum GrantState {
    /// The path does not exist. Grants may name optional paths, so this is a
    /// normal skip.
    Missing,
    /// The path exists.
    Live(std::fs::Metadata),
}

fn is_device(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    let kind = path.metadata().map(|meta| meta.file_type());
    kind.is_ok_and(|kind| kind.is_char_device() || kind.is_block_device())
}

fn is_absent(error: &std::io::Error) -> bool {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    matches!(error.kind(), NotFound | NotADirectory)
}

fn unreadable_denial(path: &Path, error: &std::io::Error) -> BackendError {
    BackendError::UnreadablePath(format!(
        "the policy denies `{}`, but it could not be read: {error}. The run is refused, \
         because it cannot be withheld.",
        path.display()
    ))
}

/// Read the state of a path the policy names.
///
/// A missing path is skipped, and any other failure refuses the run: a grant
/// that cannot be read would leave the target narrower than the policy says,
/// which is a silence this tool exists to refuse.
fn probe_grant(path: &Path) -> Result<GrantState, BackendError> {
    match std::fs::metadata(path) {
        Ok(meta) => Ok(GrantState::Live(meta)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(GrantState::Missing),
        Err(err) => Err(BackendError::UnreadablePath(format!(
            "the policy grants `{}`, but it could not be read: {}. {} The run is \
             refused rather than started narrower than the policy says.",
            path.display(),
            err,
            stale_mount_note(path),
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::enforce::staging::generated_destination;
    use crate::policy::Access;

    /// Builds a plan for a test and removes the staging directory it created,
    /// since only a run holds the guard that removes it.
    fn plan_for(policy: &Policy, implicit: &[PathBuf]) -> IsolationPlan {
        let world = World::derive(Path::new("/bin/true"), policy, true);
        let plan = build_isolation_plan(
            policy,
            NetworkMode::Isolated,
            &world,
            implicit,
            None,
            None,
            &[],
        )
        .unwrap();
        let _ = std::fs::remove_dir(&plan.staging);
        plan
    }

    #[test]
    fn read_only_grants_with_no_writable_overlap_are_remounted() {
        let mut policy = Policy::default();
        policy.filesystem.push(FsRule {
            path: PathBuf::from("/data"),
            access: Access::READ,
            at: None,
        });
        assert_eq!(
            metadata_read_only(&policy, &BTreeMap::new())
                .iter()
                .map(|entry| entry.visible.clone())
                .collect::<Vec<_>>(),
            vec![PathBuf::from("/data")]
        );

        policy.filesystem.push(FsRule {
            path: PathBuf::from("/data/logs"),
            access: Access::WRITE,
            at: None,
        });
        assert!(metadata_read_only(&policy, &BTreeMap::new()).is_empty());
    }

    #[test]
    fn a_relocated_read_only_grant_is_remounted_where_it_lands() {
        let mut policy = Policy::default();
        policy.filesystem.push(FsRule {
            path: PathBuf::from("/host/project"),
            access: Access::READ,
            at: Some(PathBuf::from("/workspace")),
        });
        assert_eq!(
            metadata_read_only(&policy, &BTreeMap::new())
                .iter()
                .map(|entry| entry.visible.clone())
                .collect::<Vec<_>>(),
            vec![PathBuf::from("/workspace")]
        );
    }

    /// A relocated grant beneath an implicit-write root is the case where the two
    /// producers disagreed: one answered with the host spelling, the other with
    /// the spelling the target sees, and the remount consumer resolves under the
    /// new root, so only the second one can ever match. The whole vector has to
    /// be in that spelling, or the entry is skipped in silence and the path stays
    /// writable against the host file.
    #[test]
    fn a_relocated_read_grant_beneath_an_implicit_root_is_remounted() {
        let mut policy = Policy::default();
        policy.filesystem.push(FsRule {
            path: PathBuf::from("/var/tmp/proj/src"),
            access: Access::READ | Access::WRITE,
            at: Some(PathBuf::from("/workspace")),
        });
        policy.filesystem.push(FsRule {
            path: PathBuf::from("/var/tmp/proj/src/versions"),
            access: Access::READ,
            at: Some(PathBuf::from("/workspace/versions")),
        });
        let implicit = [PathBuf::from("/var/tmp/proj/src")];

        let plan = plan_for(&policy, &implicit);
        assert!(
            plan.read_only
                .iter()
                .any(|entry| entry.visible == Path::new("/workspace/versions")),
            "the read-only entry must be spelled where the target sees it: {:?}",
            plan.read_only
        );
        assert!(
            !plan
                .read_only
                .iter()
                .any(|entry| entry.visible.starts_with("/var/tmp")),
            "no entry may keep the host spelling, which the remount cannot \
             resolve: {:?}",
            plan.read_only
        );
    }

    #[test]
    fn the_isolation_plan_remounts_a_read_only_grant() {
        let mut policy = Policy::default();
        policy.filesystem.push(FsRule {
            path: PathBuf::from("/data"),
            access: Access::READ,
            at: None,
        });
        let plan = plan_for(&policy, &[]);
        assert!(
            plan.read_only
                .iter()
                .any(|entry| entry.visible == Path::new("/data"))
        );
    }

    /// A grant whose state cannot be read would start the target narrower
    /// than the policy says, which is the silence this run refuses. A dead
    /// FUSE or network mount answers exactly this way, with an error that is
    /// not `NotFound`.
    #[test]
    fn an_unreadable_grant_refuses_the_plan() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            // Root reads through every mode bit, so there is no way to stage
            // the failure this test is about.
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let jail = dir.path().join("jail");
        let secret = jail.join("secret");
        std::fs::create_dir_all(&secret).unwrap();
        std::fs::set_permissions(&jail, std::fs::Permissions::from_mode(0o000)).unwrap();
        struct Restore(PathBuf);
        impl Drop for Restore {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
            }
        }
        let _restore = Restore(jail.clone());

        let mut policy = Policy::default();
        policy.filesystem.push(FsRule {
            path: secret.clone(),
            access: Access::READ,
            at: None,
        });
        let world = World::derive(Path::new("/bin/true"), &policy, true);
        let err = match build_isolation_plan(
            &policy,
            NetworkMode::Isolated,
            &world,
            &[],
            None,
            None,
            &[],
        ) {
            Err(err) => err,
            Ok(_) => {
                if unsafe { libc::geteuid() } == 0 {
                    return;
                }
                panic!("an unreadable grant must refuse the run");
            }
        };
        let message = err.to_string();
        assert!(message.contains("could not be read"), "{message}");
        assert!(message.contains(&secret.display().to_string()), "{message}");
    }

    /// A grant naming a path that does not exist is a normal skip: policies
    /// name optional paths, and that behavior predates the refusal.
    #[test]
    fn a_missing_grant_is_still_skipped() {
        let mut policy = Policy::default();
        policy.filesystem.push(FsRule {
            path: PathBuf::from("/nonexistent/grant/target"),
            access: Access::READ,
            at: None,
        });
        let plan = plan_for(&policy, &[]);
        assert!(plan.binds.is_empty(), "a missing path is not bound");
    }

    fn read_rule(path: PathBuf, at: Option<PathBuf>) -> FsRule {
        FsRule {
            path,
            access: Access::READ,
            at,
        }
    }

    fn bind_pairs(plan: &IsolationPlan) -> Vec<(&Path, &Path)> {
        plan.binds
            .iter()
            .map(|bind| (bind.source.as_path(), bind.at.as_path()))
            .collect()
    }

    fn bind_index(plan: &IsolationPlan, source: &Path, at: &Path) -> usize {
        bind_pairs(plan)
            .iter()
            .position(|pair| *pair == (source, at))
            .unwrap_or_else(|| {
                panic!(
                    "no bind of {} at {}: {:?}",
                    source.display(),
                    at.display(),
                    bind_pairs(plan)
                )
            })
    }

    /// The generated `resolv.conf` is staged under the runtime directory. A
    /// policy granting `/run` must not swallow it: the file has to land over
    /// `/etc/resolv.conf`, after `/etc` itself, or every lookup asks the
    /// host's resolver from inside the private namespace and fails.
    #[test]
    fn a_relocated_file_beneath_a_bound_directory_lands_where_it_is_placed() {
        let dir = tempfile::tempdir().unwrap();
        let run = dir.path().join("run");
        let etc = dir.path().join("etc");
        std::fs::create_dir_all(&run).unwrap();
        std::fs::create_dir_all(&etc).unwrap();
        let staged = run.join("resolv.conf");
        std::fs::write(&staged, "nameserver 10.0.2.3\n").unwrap();
        std::fs::write(etc.join("resolv.conf"), "nameserver 127.0.0.1\n").unwrap();
        let landing = etc.join("resolv.conf");

        let mut policy = Policy::default();
        policy.filesystem.push(read_rule(run.clone(), None));
        policy.filesystem.push(read_rule(etc.clone(), None));
        policy
            .filesystem
            .push(read_rule(staged.clone(), Some(landing.clone())));

        let plan = plan_for(&policy, &[]);
        bind_index(&plan, &run, &run);
        assert!(
            bind_index(&plan, &etc, &etc) < bind_index(&plan, &staged, &landing),
            "the file must be mounted after the directory it lands in: {:?}",
            bind_pairs(&plan)
        );
    }

    /// Binds mount in plan order, so a relocated file whose host path sorts
    /// before its destination's directory must still follow that directory.
    #[test]
    fn a_relocated_file_mounts_after_the_directory_it_lands_in() {
        let dir = tempfile::tempdir().unwrap();
        let early = dir.path().join("a");
        let late = dir.path().join("z");
        std::fs::create_dir_all(&early).unwrap();
        std::fs::create_dir_all(&late).unwrap();
        let source = early.join("file");
        std::fs::write(&source, "").unwrap();
        let landing = late.join("file");

        let mut policy = Policy::default();
        policy.filesystem.push(read_rule(late.clone(), None));
        policy
            .filesystem
            .push(read_rule(source.clone(), Some(landing.clone())));

        let plan = plan_for(&policy, &[]);
        assert!(
            bind_index(&plan, &late, &late) < bind_index(&plan, &source, &landing),
            "{:?}",
            bind_pairs(&plan)
        );
    }

    /// A project relocated out of a granted home shows the same host files in
    /// two places. A denied file inside it must be covered in both, or the
    /// deny holds at one spelling and leaks at the other.
    #[test]
    fn a_deny_is_covered_everywhere_a_relocated_grant_shows_it() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let project = home.join("proj");
        std::fs::create_dir_all(&project).unwrap();
        let secret = project.join(".env");
        std::fs::write(&secret, "TOKEN=x\n").unwrap();

        let mut policy = Policy::default();
        policy.filesystem.push(read_rule(home.clone(), None));
        policy.filesystem.push(read_rule(
            project.clone(),
            Some(PathBuf::from("/workspace")),
        ));
        policy.denied.push(secret.clone());

        let plan = plan_for(&policy, &[]);
        let covered: Vec<&Path> = plan.conceal.iter().map(|c| c.path.as_path()).collect();
        assert!(covered.contains(&secret.as_path()), "{covered:?}");
        assert!(
            covered.contains(&Path::new("/workspace/.env")),
            "{covered:?}"
        );
    }

    /// A grant that reaches the registry, by its own path, relocated, through
    /// an alias, or from inside it, shows an empty directory in its place.
    #[test]
    fn the_registry_is_covered_everywhere_a_grant_shows_it() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let runtime = root.join("runtime");
        let registry = runtime.join("bailey/runs");
        std::fs::create_dir_all(&registry).unwrap();
        let record = registry.join("one.json");
        std::fs::write(&record, "").unwrap();
        let alias = root.join("alias");
        std::os::unix::fs::symlink(&runtime, &alias).unwrap();
        let bailey = runtime.join("bailey");

        let mut policy = Policy::default();
        policy.filesystem.push(read_rule(runtime.clone(), None));
        policy.filesystem.push(read_rule(alias.clone(), None));
        policy
            .filesystem
            .push(read_rule(bailey, Some(PathBuf::from("/shown"))));
        policy
            .filesystem
            .push(read_rule(record, Some(PathBuf::from("/record"))));

        let world = World::derive(Path::new("/bin/true"), &policy, true);
        let missing = root.join("missing/bailey/runs");
        let plan = build_isolation_plan(
            &policy,
            NetworkMode::Isolated,
            &world,
            &[],
            None,
            None,
            &[registry.clone(), missing],
        )
        .unwrap();
        let _ = std::fs::remove_dir(&plan.staging);
        let mut covered: Vec<(&Path, bool)> = plan
            .conceal
            .iter()
            .map(|cover| (cover.path.as_path(), cover.is_dir))
            .collect();
        covered.sort();
        let through_alias = alias.join("bailey/runs");
        let mut expected = vec![
            (registry.as_path(), true),
            (through_alias.as_path(), true),
            (Path::new("/shown/runs"), true),
            (Path::new("/record"), false),
        ];
        expected.sort();
        assert_eq!(covered, expected);
    }

    /// The staging directory a plan names exists the moment the plan is built,
    /// is private, and is not named by the run's pid alone.
    ///
    /// `build_isolation_plan` is the entry runs and tests share, so these hold
    /// wherever the run stages: under the session runtime directory when one
    /// qualifies, in the temp directory otherwise.
    #[test]
    fn a_generated_file_lands_where_a_link_leads() {
        let dir = tempfile::tempdir().unwrap();
        let etc = dir.path().join("etc");
        let stub = dir.path().join("run/resolve/stub.conf");
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::create_dir_all(stub.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink("../run/resolve/stub.conf", etc.join("resolv.conf")).unwrap();
        assert_eq!(generated_destination(&etc.join("resolv.conf")), stub);

        // An absolute link, and a chain of two, land at the last destination.
        std::os::unix::fs::symlink(etc.join("resolv.conf"), etc.join("chained")).unwrap();
        assert_eq!(generated_destination(&etc.join("chained")), stub);

        // A destination the host lacks is still a path to create in the root.
        std::os::unix::fs::symlink("../missing/file", etc.join("dangling")).unwrap();
        assert_eq!(
            generated_destination(&etc.join("dangling")),
            dir.path().join("missing/file")
        );

        // A plain file, or nothing at all, stays where it is named.
        assert_eq!(generated_destination(&etc.join("hosts")), etc.join("hosts"));
    }

    /// The classifier reads what a path is really on, so a plain directory is
    /// never mistaken for FUSE.
    #[test]
    fn a_plain_directory_is_not_fuse() {
        let dir = tempfile::tempdir().unwrap();
        assert!(statfs_magic(dir.path()).is_some(), "statfs answers");
        assert!(!is_fuse(dir.path()), "a tmpfs directory is not FUSE");
    }

    #[test]
    fn a_deny_under_a_relocated_grant_is_concealed() {
        let mut policy = Policy::default();
        policy.filesystem.push(FsRule {
            path: PathBuf::from("/host/data"),
            access: Access::READ | Access::WRITE,
            at: Some(PathBuf::from("/workspace")),
        });
        // Written where the target sees it, which is the only path an operator
        // reading the policy could name.
        policy.denied.push(PathBuf::from("/workspace/secret"));

        assert_eq!(
            to_host_path(&policy, Path::new("/workspace/secret")),
            PathBuf::from("/host/data/secret")
        );
        // And back the other way, for an island that is remounted inside the
        // reconstructed root.
        assert_eq!(
            to_visible_path(&policy, Path::new("/host/data/logs")),
            PathBuf::from("/workspace/logs")
        );
        // A path under no relocation is left as it was written.
        assert_eq!(
            to_host_path(&policy, Path::new("/etc/passwd")),
            PathBuf::from("/etc/passwd")
        );
    }
}
