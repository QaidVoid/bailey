//! The container engines of the host, which no sandbox may reach.
//!
//! Whoever can talk to one can have it mount any file of the host into a new
//! container, so a grant of its socket is a grant of everything.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};

use crate::policy::{Access, Policy, behind_links};
use crate::registry::runtime_dirs;

/// What belongs to an engine of the system: its socket, or the directory that
/// holds nothing but its own.
const SYSTEM: [&str; 10] = [
    "/run/docker.sock",
    "/run/docker",
    "/run/podman",
    "/run/containerd",
    "/run/crio",
    "/run/buildkit",
    "/run/k3s",
    "/run/incus",
    "/var/lib/incus/unix.socket",
    "/var/snap/lxd/common/lxd/unix.socket",
];

/// The same for an engine of the user, beneath the runtime directory.
const SESSION: [&str; 5] = ["docker.sock", "docker", "podman", "containerd", "buildkit"];

/// The same for Docker Desktop, beneath the home.
const HOME: [&str; 2] = [".docker/run", ".docker/desktop"];

/// What engines call the socket in a directory of theirs.
const SOCKETS: [&str; 7] = [
    "docker.sock",
    "podman.sock",
    "containerd.sock",
    "containerd/containerd.sock",
    "buildkitd.sock",
    "crio.sock",
    "unix.socket",
];

fn places() -> Vec<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let system = SYSTEM.iter().map(PathBuf::from);
    let session = runtime_dirs().flat_map(|dir| SESSION.map(|name| dir.join(name)));
    let desktop = home
        .iter()
        .flat_map(|home| HOME.map(|name| home.join(name)));
    system
        .chain(session)
        .chain(desktop)
        .map(|place| real(&place))
        .collect()
}

/// `path` with its links resolved, as far as it exists.
fn real(path: &Path) -> PathBuf {
    path.canonicalize()
        .or_else(|_| behind_links(path))
        .unwrap_or_else(|_| path.to_path_buf())
}

/// Whether the user could connect to the engine at `place`, now or once it made
/// its socket there. Of a directory that cannot be listed, the usual names count.
fn connectable(place: &Path) -> bool {
    let name = CString::new(place.as_os_str().as_bytes());
    if name.is_ok_and(|name| unsafe { libc::access(name.as_ptr(), libc::W_OK) } == 0) {
        return true;
    }
    if !place.is_dir() {
        return false;
    }
    match place.read_dir() {
        Ok(entries) => entries.flatten().any(|entry| {
            let kind = entry.file_type();
            kind.is_ok_and(|kind| kind.is_dir() || kind.is_socket()) && connectable(&entry.path())
        }),
        Err(_) => SOCKETS.iter().any(|name| connectable(&place.join(name))),
    }
}

/// The places of engines that are on this host, with links resolved.
pub(crate) fn present() -> Vec<PathBuf> {
    let mut places = places();
    places.retain(|place| place.exists());
    places
}

/// Say why `policy` is refused if it grants an engine by its own path.
pub(crate) fn granted(policy: &Policy) -> Option<String> {
    let places = places();
    let grants = policy.filesystem.iter().map(|rule| &rule.path);
    let relays = policy.sockets.iter().map(|relay| &relay.host);
    grants.chain(relays).find_map(|path| {
        let resolved = real(path);
        let engine = places.iter().any(|place| resolved.starts_with(place));
        engine.then(|| {
            format!(
                "`{}` belongs to a container engine of this host. A program that reaches it can \
                 have any file of the host mounted into a container, so it cannot be granted. An \
                 environment made with `bailey env create --containers` can run an engine of its \
                 own",
                path.display()
            )
        })
    })
}

/// Say why `policy` is refused if a directory it grants holds an engine that a
/// program could connect to, in a run that cannot cover it. `mediated` is
/// whether the kernel asks for a grant to connect.
pub(crate) fn exposed(policy: &Policy, mediated: bool) -> Option<String> {
    let mut places = present();
    places.retain(|place| connectable(place));
    let grants = policy.filesystem.iter();
    let mut open = grants.filter(|rule| !mediated || rule.access.contains(Access::CONNECT));
    open.find_map(|rule| {
        let resolved = real(&rule.path);
        let place = places.iter().find(|place| place.starts_with(&resolved))?;
        Some(format!(
            "`{}` is granted and holds `{}`, which belongs to a container engine of this host. A \
             program that reaches it can have any file of the host mounted into a container, and \
             this run has no way to cover it",
            rule.path.display(),
            place.display()
        ))
    })
}
