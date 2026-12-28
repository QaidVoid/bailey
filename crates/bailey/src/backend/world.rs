//! The world a target is placed in.
//!
//! Access control decides what a program may reach. This module decides what it
//! is handed before it starts: which environment variables cross the boundary,
//! where its home directory is, and which directory it starts in. Those are not
//! access-control questions, and getting them wrong leaks just as much: an
//! inherited `SSH_AUTH_SOCK` is a live credential no filesystem rule can take
//! back.

use std::collections::BTreeMap;
use std::ffi::{CStr, OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::backend::report::RunReport;
use crate::policy::Policy;

/// The `PATH` handed to a target, rather than the caller's, which commonly
/// includes directories the sandbox does not grant.
pub const SANDBOX_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// Caller variables that carry locale and terminal settings. These are not
/// credentials, and a program without them behaves oddly enough to look broken.
const BASE_PASSTHROUGH: &[&str] = &[
    "TERM",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LC_TIME",
    "LC_NUMERIC",
    "LC_COLLATE",
    "LC_MESSAGES",
    "USER",
    "LOGNAME",
    "SHELL",
    "TZ",
];

/// Variables that only make sense when the session's runtime directory is
/// granted, which is what the compositor and audio sockets live in.
const RUNTIME_DIR_VARS: &[&str] = &[
    "XDG_RUNTIME_DIR",
    "WAYLAND_DISPLAY",
    "PULSE_SERVER",
    "XDG_SESSION_TYPE",
];

/// Variables that only make sense when the X11 socket directory is granted.
const X11_VARS: &[&str] = &["DISPLAY", "XAUTHORITY"];

/// Set in every confined environment, so a bailey run from inside a sandbox can
/// tell that one is already in force.
pub(crate) const SANDBOX_MARKER: &str = "BAILEY_SANDBOX";

/// The variable that says a run built the root its target sees.
const SANDBOX_ROOT: &str = "BAILEY_SANDBOX_ROOT";

/// Where the target's home, temporary storage, and working directory are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct World {
    /// The private home on the host, or `None` when the policy grants the real
    /// home and the target should use that instead.
    pub home_host: Option<PathBuf>,
    /// The path the home has from inside the sandbox.
    pub home_inside: PathBuf,
    /// Whether the target gets a private `/tmp`.
    pub private_tmp: bool,
    /// Whether the target gets a devpts instance of its own. The terminal of
    /// the caller has no name there, so a target that is given that has none
    /// unless the policy asks for it.
    pub devpts: bool,
    /// Whether the target gets a private `/dev/shm`.
    pub private_shm: bool,
    /// The directory the target starts in.
    pub cwd: PathBuf,
    /// Whether the invocation directory was granted and so kept as the working
    /// directory.
    pub kept_invocation_dir: bool,
    /// The terminal this run is attached to, when it has one.
    ///
    /// A pseudo-terminal is named after the session that owns it, so a policy
    /// cannot name one usefully: `/dev/pts/9` today is `/dev/pts/14` tomorrow.
    /// It is part of what the sandbox hands the target, like the home.
    pub terminal: Option<PathBuf>,
    /// Whether the target sees a root built for it, by this run or by the one
    /// this run is inside.
    pub private_root: bool,
}

impl World {
    /// Work out the world for `target` under `policy`.
    ///
    /// `isolated` says whether the mount namespace will be built, which decides
    /// whether the private home can appear at the real home's path and whether
    /// temporary storage can be private.
    pub fn derive(target: &Path, policy: &Policy, isolated: bool) -> Self {
        let real_home = real_home();
        // Only a grant on the home itself, or on an ancestor of it, counts as
        // asking for the real home. A grant on something *inside* it does not:
        // the target executable is granted implicitly, and most programs live
        // under the home, so treating that as an opt-out would silently disable
        // the private home for nearly every run.
        let asked_for_real_home = real_home
            .as_deref()
            .is_some_and(|home| covered_by_grant(policy, home));

        let configured_home = policy
            .home
            .clone()
            .filter(|home| home.is_absolute() && home.as_path() != Path::new("/"));
        let home_host = if asked_for_real_home {
            None
        } else {
            Some(configured_home.unwrap_or_else(|| default_home(target)))
        };
        // Mounted where the real home would be, so a program that hard-codes its
        // own home path still lands inside the sandbox. Without a usable real
        // home there is nowhere else to put it, so it stays at its own path.
        let home_inside = match (&home_host, isolated, real_home.as_deref()) {
            (Some(_), true, Some(real)) => real.to_path_buf(),
            (Some(host), _, _) => host.clone(),
            (None, true, Some(real)) => {
                relocated_dir(policy, real).unwrap_or_else(|| real.to_path_buf())
            }
            (None, false, Some(real)) => real.to_path_buf(),
            // Unreachable: home_host is None only when a grant covers the real
            // home. The fallback is deliberately not the root, so a future
            // change here cannot turn the world grant into read-write on `/`.
            (None, _, None) => default_home(target),
        };

        // The target keeps the directory it was invoked from. Outside isolation
        // that costs nothing: an ungranted directory is unreadable wherever the
        // program stands. Inside isolation the directory only exists if it was
        // granted or holds something that is, so any other falls back to the
        // home.
        let invocation_dir = std::env::current_dir().unwrap_or_else(|_| home_inside.clone());
        let kept_invocation_dir = covered_by_grant(policy, &invocation_dir);
        let cwd = if !isolated {
            invocation_dir
        } else if kept_invocation_dir {
            // A relocated grant does not exist at its host path inside the
            // sandbox, so the directory to enter is where the grant was placed.
            // Entering the host path would fail and drop the target into its
            // home, which reads as the grant not having worked at all.
            relocated_dir(policy, &invocation_dir).unwrap_or(invocation_dir)
        } else if grants_within(policy, &invocation_dir, target) {
            invocation_dir
        } else {
            home_inside.clone()
        };

        let terminal = controlling_terminal();

        // A private /tmp has to be granted read-write for the target to use it,
        // and Landlock rights only add, so that grant would widen any narrower
        // grant on a path that happens to live under /tmp. Where the policy says
        // anything about /tmp, in either direction, bailey leaves it alone.
        Self {
            home_host,
            home_inside,
            private_tmp: isolated && !policy_touches(policy, Path::new("/tmp")),
            devpts: isolated
                && (terminal.is_none() || policy_touches(policy, Path::new("/dev/pts"))),
            private_shm: isolated && !policy_touches(policy, Path::new("/dev/shm")),
            cwd,
            kept_invocation_dir,
            terminal,
            private_root: isolated || (inside_sandbox() && root_is_private()),
        }
    }

    /// Have the target get a terminal of its own in place of the caller's.
    pub(crate) fn keep_terminal(&mut self) {
        self.terminal = None;
        self.devpts = true;
    }

    /// Create the private home on the host if it is not there yet, reporting the
    /// path the first time so the user can find what the target writes.
    ///
    /// `nested` says this run is itself inside a sandbox, in which case the path
    /// is one inside that sandbox rather than one on the host, and saying so
    /// keeps it from reading as though the real home was touched.
    pub(crate) fn prepare(&self, nested: bool, report: &mut RunReport) -> std::io::Result<()> {
        let Some(home) = &self.home_host else {
            return Ok(());
        };
        if !home.exists() {
            // The private home is where a program keeps what the real home was
            // withheld to protect, so it is not left at the caller's umask for
            // every other local user to walk into.
            create_private_dir(home)?;
            let where_ = if nested {
                " (inside the sandbox this run is in)"
            } else {
                ""
            };
            report.note(format!(
                "created private home at {}{where_}",
                home.display()
            ));
        }
        Ok(())
    }
}

/// The terminal this process is attached to, if any.
///
/// Found through the standard descriptors rather than by asking for a name, so
/// that a run with its output redirected reports nothing rather than the
/// terminal it inherited on another descriptor.
fn controlling_terminal() -> Option<PathBuf> {
    for fd in 0..3 {
        let Ok(path) = std::fs::read_link(format!("/proc/self/fd/{fd}")) else {
            continue;
        };
        if path.starts_with("/dev/pts/") || path.starts_with("/dev/tty") {
            return Some(path);
        }
    }
    None
}

/// Where the per-run session runtime directory appears to the target, when the
/// policy relays service sockets.
///
/// The path mirrors the host's, so a relayed socket keeps its usual name and
/// the display variables mean what they meant outside. Without a caller
/// runtime directory to mirror, the conventional per-user path under `/run`
/// stands in.
pub(crate) fn runtime_dir_inside(policy: &Policy) -> Option<PathBuf> {
    if policy.sockets.is_empty() {
        return None;
    }
    match std::env::var_os("XDG_RUNTIME_DIR") {
        Some(dir) if Path::new(&dir).is_absolute() => Some(PathBuf::from(dir)),
        _ => Some(PathBuf::from(format!("/run/user/{}", unsafe {
            libc::geteuid()
        }))),
    }
}

/// Whether this process is already confined by an outer bailey run.
///
/// There is no way to ask the kernel "am I restricted by Landlock", and a
/// seccomp filter in `/proc/self/status` does not say whose it is, so the marker
/// bailey puts in every confined environment is what answers this.
pub fn inside_sandbox() -> bool {
    std::env::var_os(SANDBOX_MARKER).is_some()
}

/// Whether the run this process is inside of built a root of its own. Without
/// one that run has no namespace isolation for this process to have inherited.
pub(crate) fn root_is_private() -> bool {
    std::env::var_os(SANDBOX_ROOT).is_some_and(|root| root == "private")
}

/// The value of `PATH`: the directories the policy adds, then `usual`.
pub(crate) fn search_path(policy: &Policy, usual: &str) -> String {
    policy
        .env
        .path
        .iter()
        .filter_map(|dir| search_dir(policy, dir).ok())
        .map(|dir| dir.display().to_string())
        .chain([usual.to_owned()])
        .collect::<Vec<_>>()
        .join(":")
}

/// Where the target finds `dir`, which the policy adds to `PATH`, or why it can
/// run nothing from there.
pub(crate) fn search_dir(policy: &Policy, dir: &Path) -> Result<PathBuf, &'static str> {
    if dir.to_string_lossy().contains(':') {
        return Err("it holds a colon, which separates directories");
    }
    if !dir.is_dir() {
        return Err("there is no such directory");
    }
    if policy.denied.iter().any(|denied| dir.starts_with(denied)) {
        return Err("it is denied");
    }
    let mut granted = policy
        .filesystem
        .iter()
        .filter(|rule| rule.access.contains(crate::policy::Access::EXECUTE));
    let reached = granted.find_map(|rule| match &rule.at {
        None => {
            (dir.starts_with(&rule.path) || rule.path.starts_with(dir)).then(|| dir.to_path_buf())
        }
        Some(at) => {
            let within = dir.strip_prefix(&rule.path).ok()?;
            Some(at.join(within).components().collect())
        }
    });
    reached.ok_or("it is not granted for execution")
}

/// Build the environment the target will receive.
///
/// The result is the whole environment: it is applied to a cleared environment,
/// so anything absent here does not reach the target.
///
/// `network` is the value published for nested runs to read, `None` when there
/// is nothing to say. A run that established a namespace publishes what it
/// built; a nested run publishes what it inherited, since its target sits in
/// the same network and the outer run's restrictions are not this one's to
/// restate.
pub fn environment(
    policy: &Policy,
    world: &World,
    network: Option<&str>,
) -> Vec<(OsString, OsString)> {
    let mut env: BTreeMap<OsString, OsString> = BTreeMap::new();

    env.insert("PATH".into(), search_path(policy, SANDBOX_PATH).into());
    env.insert("HOME".into(), world.home_inside.clone().into());
    // So that a bailey run from inside a sandbox knows one is already in force,
    // and can report what it inherited rather than what it could not build. A
    // program can tell it is confined by the shape of the world around it
    // anyway, so saying it plainly gives nothing away.
    env.insert(SANDBOX_MARKER.into(), "1".into());
    if world.private_root {
        env.insert(SANDBOX_ROOT.into(), "private".into());
    }
    // Which network the inner run will inherit. A nested run cannot build its
    // own, so this is the difference between correctly saying nothing and
    // wrongly warning that UDP is unrestricted.
    if let Some(network) = network {
        env.insert("BAILEY_SANDBOX_NET".into(), network.into());
    }
    if world.private_tmp {
        env.insert("TMPDIR".into(), "/tmp".into());
    }
    for name in BASE_PASSTHROUGH {
        if let Some(value) = std::env::var_os(name) {
            env.insert((*name).into(), value);
        }
    }

    // Display and audio variables follow the grants they depend on: the variable
    // without the socket is useless, and the socket without the variable is a
    // program that cannot find its display. A `connect` entry beneath one of
    // the service directories carries the same weight: the run was given a
    // socket there, so the variables that point programs at it must follow.
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    if let Some(dir) = &runtime_dir
        && (covered_by_grant(policy, dir) || connect_beneath(policy, dir))
    {
        insert_from_caller(&mut env, RUNTIME_DIR_VARS);
    }
    if covered_by_grant(policy, Path::new("/tmp/.X11-unix"))
        || connect_beneath(policy, Path::new("/tmp/.X11-unix"))
    {
        insert_from_caller(&mut env, X11_VARS);
    }

    // Relayed services set the same variables by a different road: the socket
    // exists at its usual path because bailey put it there, not because the
    // directory was granted. The runtime directory is the per-run tmpfs the
    // relays live in, and each named service gets the variables that point a
    // program at it.
    if let Some(inside) = runtime_dir_inside(policy) {
        env.insert("XDG_RUNTIME_DIR".into(), inside.into());
        for socket in &policy.sockets {
            match socket.service.as_deref() {
                Some("wayland") => {
                    for name in ["WAYLAND_DISPLAY", "XDG_SESSION_TYPE"] {
                        if let Some(value) = std::env::var_os(name) {
                            env.insert(name.into(), value);
                        }
                    }
                }
                Some("x11") => {
                    for name in ["DISPLAY", "XAUTHORITY"] {
                        if let Some(value) = std::env::var_os(name) {
                            env.insert(name.into(), value);
                        }
                    }
                }
                Some("pulse") => {
                    if let Some(value) = std::env::var_os("PULSE_SERVER") {
                        env.insert("PULSE_SERVER".into(), value);
                    }
                    // Without the variable, a Pulse client defaults to
                    // `$XDG_RUNTIME_DIR/pulse/native`, which is where the
                    // relay sits.
                }
                Some("dbus") => {
                    env.insert(
                        "DBUS_SESSION_BUS_ADDRESS".into(),
                        format!("unix:path={}", socket.at.display()).into(),
                    );
                }
                // A custom relay carries no variables of its own; the config
                // sets what it wants through `[env]`.
                _ => {}
            }
        }
    }

    for (name, value) in std::env::vars_os() {
        if name.to_str().is_some_and(|name| policy.env.passes(name)) {
            env.insert(name, value);
        }
    }
    for (name, value) in &policy.env.set {
        env.insert(name.into(), value.into());
    }

    env.retain(|name, _| !name.to_str().is_some_and(|name| policy.env.denies(name)));
    env.into_iter().collect()
}

fn insert_from_caller(env: &mut BTreeMap<OsString, OsString>, names: &[&str]) {
    for name in names {
        if let Some(value) = std::env::var_os(name) {
            env.insert((*name).into(), value);
        }
    }
}

/// Whether the policy grants anything that overlaps `path`, in either direction.
///
/// A grant on the home itself and a grant on something inside it both count as
/// the user having opinions about that hierarchy, so bailey stays out of it.
fn policy_touches(policy: &Policy, path: &Path) -> bool {
    policy
        .filesystem
        .iter()
        // Where the grant is placed elsewhere, that is where it lands for the
        // target, and its own path is nowhere the target can reach. A session
        // bus socket bound out of /tmp and into /run is not a reason to hand
        // the target the host's /tmp.
        .map(|rule| rule.at.as_ref().unwrap_or(&rule.path))
        .chain(policy.devices.iter().map(|rule| &rule.path))
        .any(|granted| granted.starts_with(path) || path.starts_with(granted))
}

/// Where `path` ends up when the grant covering it was placed elsewhere.
///
/// Returns `None` when nothing covering it was moved, which is the ordinary
/// case and leaves the path exactly as the caller gave it.
fn relocated_dir(policy: &Policy, path: &Path) -> Option<PathBuf> {
    policy.filesystem.iter().find_map(|rule| {
        let at = rule.at.as_ref()?;
        let relative = path.strip_prefix(&rule.path).ok()?;
        Some(at.join(relative).components().collect())
    })
}

/// Whether a grant covers the host `path` itself.
///
/// Callers pass host paths, the real home, the invocation directory, the
/// runtime dir. A grant covers such a path through its own source, and a
/// relocated grant also occupies its placement, so both are matched: the source
/// answers "did the operator grant this", the placement answers "does something
/// already sit here". Matching only the placement, as `policy_touches` does for
/// its sandbox-side question, drops the source and loses the grant on the host
/// path the caller asked about.
pub(crate) fn covered_by_grant(policy: &Policy, path: &Path) -> bool {
    policy
        .filesystem
        .iter()
        .flat_map(|rule| [Some(rule.path.as_path()), rule.at.as_deref()])
        .flatten()
        .chain(policy.devices.iter().map(|rule| rule.path.as_path()))
        .any(|granted| path.starts_with(granted))
}

/// Whether a grant places something other than `target` beneath the host path
/// `dir`, which then exists in the sandbox too.
///
/// The target is granted without being asked for. A program that is only
/// started from its own directory keeps its files in its home. So does one
/// started from `/`, since the system directories of every run lie there.
fn grants_within(policy: &Policy, dir: &Path, target: &Path) -> bool {
    dir != Path::new("/")
        && policy.filesystem.iter().any(|rule| {
            rule.at.is_none()
                && rule.path.starts_with(dir)
                && rule.path != target
                && rule.path.exists()
        })
}

/// Whether a `connect` entry names a socket beneath `dir`.
///
/// A connect entry is not a grant on the directory itself: it names a socket,
/// and only the variables that point programs at sockets in `dir` follow from
/// it.
fn connect_beneath(policy: &Policy, dir: &Path) -> bool {
    policy.filesystem.iter().any(|rule| {
        rule.access.contains(crate::policy::Access::CONNECT) && rule.path.starts_with(dir)
    })
}

/// The user's home directory, when there is one a sandbox can use.
///
/// A home of `/` is not usable: the private home would be mounted at the sandbox
/// root and the world grant on it would make the whole hierarchy writable. An
/// unset or relative `HOME` falls back to the password database.
pub(crate) fn real_home() -> Option<PathBuf> {
    if let Some(home) = std::env::var_os("HOME")
        && let Some(path) = home_from(Some(home.as_os_str()))
    {
        return Some(path);
    }
    passwd_home()
}

fn home_from(value: Option<&OsStr>) -> Option<PathBuf> {
    let path = PathBuf::from(value?);
    (path.is_absolute() && path.as_path() != Path::new("/")).then_some(path)
}

fn passwd_home() -> Option<PathBuf> {
    // SAFETY: getpwuid returns a pointer to storage owned by libc, read and
    // copied here before anything else can call into it.
    let entry = unsafe { libc::getpwuid(libc::geteuid()) };
    if entry.is_null() || unsafe { (*entry).pw_dir }.is_null() {
        return None;
    }
    let dir = unsafe { CStr::from_ptr((*entry).pw_dir) };
    home_from(Some(OsStr::from_bytes(dir.to_bytes())))
}

/// Create a directory and its parents, readable only by its owner.
pub(crate) fn create_private_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}

/// `$XDG_DATA_HOME/bailey/<target>/home`, named after the target so the
/// directory is something a person can navigate to.
fn default_home(target: &Path) -> PathBuf {
    let name = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "target".into());
    data_home().join("bailey").join(name).join("home")
}

/// The private home for a shell confined to `dir`.
///
/// Keyed on the directory rather than on the shell's file name, which would
/// collapse every project into one home called `bash`. The name is kept
/// navigable and disambiguated with a digest of the full path, since two
/// projects are often both called `app`.
pub fn directory_home(dir: &Path) -> PathBuf {
    let name = dir
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "root".into());
    let digest = short_digest(dir);
    data_home()
        .join("bailey")
        .join("shell")
        .join(format!("{name}-{digest}"))
        .join("home")
}

fn short_digest(path: &Path) -> String {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(path.as_os_str().as_encoded_bytes());
    hasher
        .finalize()
        .iter()
        .take(16)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn data_home() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_DATA_HOME") {
        let path = PathBuf::from(&dir);
        if !dir.is_empty() && path.is_absolute() {
            return path;
        }
    }
    match real_home() {
        Some(home) => home.join(".local").join("share"),
        None => PathBuf::from("/tmp"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::network::{Inherited, NetworkMode};
    use crate::policy::{Access, FsRule};

    fn policy_granting(paths: &[&str]) -> Policy {
        Policy {
            filesystem: paths
                .iter()
                .map(|path| FsRule {
                    path: PathBuf::from(path),
                    access: Access::READ,
                    at: None,
                })
                .collect(),
            ..Policy::default()
        }
    }

    #[test]
    fn private_home_is_used_when_the_policy_says_nothing_about_home() {
        let policy = policy_granting(&["/usr"]);
        let world = World::derive(Path::new("/opt/game/game"), &policy, false);
        let home = world.home_host.expect("a private home");
        assert!(home.ends_with("bailey/game/home"), "{}", home.display());
        assert_eq!(world.home_inside, home);
    }

    #[test]
    fn isolation_puts_the_private_home_at_the_real_home_path() {
        let policy = policy_granting(&["/usr"]);
        let world = World::derive(Path::new("/opt/game/game"), &policy, true);
        assert!(world.home_host.is_some());
        if let Some(home) = real_home() {
            assert_eq!(world.home_inside, home);
        }
    }

    #[test]
    fn a_policy_home_of_root_is_ignored() {
        let mut policy = policy_granting(&["/usr"]);
        policy.home = Some(PathBuf::from("/"));
        let world = World::derive(Path::new("/opt/game/game"), &policy, true);
        let host = world.home_host.expect("a private home");
        assert_ne!(host, PathBuf::from("/"));
        assert_ne!(world.home_inside, PathBuf::from("/"));
    }

    #[test]
    fn an_unusable_home_is_rejected() {
        assert_eq!(home_from(Some(OsStr::new("/"))), None);
        assert_eq!(home_from(Some(OsStr::new("relative"))), None);
        assert_eq!(home_from(None), None);
        assert_eq!(
            home_from(Some(OsStr::new("/home/you"))),
            Some(PathBuf::from("/home/you"))
        );
    }

    #[test]
    fn two_directories_of_the_same_name_get_different_homes() {
        let one = directory_home(Path::new("/home/you/work/one/app"));
        let two = directory_home(Path::new("/home/you/work/two/app"));
        assert_ne!(
            one, two,
            "a shared home would leak one project into another"
        );
        assert!(
            one.to_string_lossy().contains("app-"),
            "and the name stays navigable: {}",
            one.display()
        );
    }

    #[test]
    fn granting_the_real_home_opts_out() {
        let Some(home) = real_home() else {
            return;
        };
        let policy = policy_granting(&[home.to_str().unwrap()]);
        let world = World::derive(Path::new("/opt/game/game"), &policy, true);
        assert!(world.home_host.is_none());
        assert_eq!(world.home_inside, home);
    }

    #[test]
    fn a_relocated_grant_still_covers_its_source() {
        // The invocation directory is a host path; a grant that relocates it to
        // another path must still register as covering it, or the cwd is
        // dropped and the target starts in the private home. Both the source
        // and the placement count, and an unrelated path counts as neither.
        let policy = Policy {
            filesystem: vec![FsRule {
                path: PathBuf::from("/home/you/project"),
                access: Access::READ,
                at: Some(PathBuf::from("/workspace")),
            }],
            ..Policy::default()
        };
        assert!(covered_by_grant(&policy, Path::new("/home/you/project")));
        assert!(covered_by_grant(
            &policy,
            Path::new("/home/you/project/src")
        ));
        assert!(covered_by_grant(&policy, Path::new("/workspace")));
        assert!(!covered_by_grant(&policy, Path::new("/home/you/other")));
    }

    fn as_text(env: Vec<(OsString, OsString)>) -> BTreeMap<String, String> {
        let text = |value: OsString| value.into_string().unwrap();
        env.into_iter()
            .map(|(name, value)| (text(name), text(value)))
            .collect()
    }

    #[test]
    fn a_value_that_is_not_text_is_passed_as_it_is() {
        let _env = crate::test_support::env_lock();
        use std::os::unix::ffi::OsStringExt;

        let value = OsString::from_vec(b"\xff".to_vec());
        unsafe { std::env::set_var("BAILEY_TEST_BYTES", &value) };
        let mut policy = policy_granting(&["/usr"]);
        let world = World::derive(Path::new("/opt/game/game"), &policy, false);
        let named = |policy: &Policy| {
            environment(policy, &world, None)
                .into_iter()
                .find(|(name, _)| name == "BAILEY_TEST_BYTES")
                .map(|(_, value)| value)
        };
        assert_eq!(named(&policy), None);
        policy.env.pass = vec!["BAILEY_TEST_BYTES".into()];
        assert_eq!(named(&policy), Some(value));
    }

    #[test]
    fn caller_secrets_do_not_reach_the_target() {
        let _env = crate::test_support::env_lock();
        unsafe { std::env::set_var("BAILEY_TEST_SECRET", "hunter2") };
        let policy = policy_granting(&["/usr"]);
        let world = World::derive(Path::new("/opt/game/game"), &policy, false);
        let env = environment(
            &policy,
            &world,
            Some(Inherited::publish(NetworkMode::Isolated)),
        );
        assert!(!env.iter().any(|(name, _)| name == "BAILEY_TEST_SECRET"));
        assert!(env.iter().any(|(name, _)| name == "PATH"));
        assert!(env.iter().any(|(name, _)| name == "HOME"));
    }

    #[test]
    fn named_variables_are_passed_and_denied() {
        let _env = crate::test_support::env_lock();
        unsafe { std::env::set_var("BAILEY_TEST_PASSED", "yes") };
        unsafe { std::env::set_var("BAILEY_TEST_PREFIXED", "yes") };
        let mut policy = policy_granting(&["/usr"]);
        policy.env.pass = vec!["BAILEY_TEST_PASSED".into(), "BAILEY_TEST_PRE*".into()];
        policy.env.set.insert("EXPLICIT".into(), "value".into());
        policy.env.deny = vec!["TERM".into()];

        let world = World::derive(Path::new("/opt/game/game"), &policy, false);
        let env = as_text(environment(
            &policy,
            &world,
            Some(Inherited::publish(NetworkMode::Isolated)),
        ));

        assert_eq!(
            env.get("BAILEY_TEST_PASSED").map(String::as_str),
            Some("yes")
        );
        assert_eq!(
            env.get("BAILEY_TEST_PREFIXED").map(String::as_str),
            Some("yes")
        );
        assert_eq!(env.get("EXPLICIT").map(String::as_str), Some("value"));
        assert!(!env.contains_key("TERM"));
    }

    /// A credential's `env:` name is denied however it is passed or set:
    /// the value travels to the broker alone.
    #[test]
    fn a_credential_env_name_is_denied_when_passed_and_set() {
        let _env = crate::test_support::env_lock();
        unsafe { std::env::set_var("BAILEY_CRED_SOURCE", "secret-value") };
        let mut policy = policy_granting(&["/usr"]);
        policy.env.pass = vec!["BAILEY_CRED_*".into()];
        policy.env.deny = vec!["BAILEY_CRED_SOURCE".into()];

        let world = World::derive(Path::new("/opt/game/game"), &policy, false);
        let env = as_text(environment(
            &policy,
            &world,
            Some(Inherited::publish(NetworkMode::Isolated)),
        ));

        assert_eq!(env.get("BAILEY_CRED_SOURCE"), None);
    }

    #[test]
    fn the_sandbox_marker_is_in_the_base_set_and_can_be_denied() {
        let policy = policy_granting(&["/usr"]);
        let world = World::derive(Path::new("/opt/game/game"), &policy, false);

        let env = as_text(environment(
            &policy,
            &world,
            Some(Inherited::publish(NetworkMode::Isolated)),
        ));
        assert_eq!(env.get(SANDBOX_MARKER).map(String::as_str), Some("1"));
        assert_eq!(
            env.get("BAILEY_SANDBOX_NET").map(String::as_str),
            Some("isolated"),
            "a nested run reads this rather than guessing what it inherited"
        );

        let host = as_text(environment(
            &policy,
            &world,
            Some(Inherited::publish(NetworkMode::LandlockOnly)),
        ));
        assert_eq!(
            host.get("BAILEY_SANDBOX_NET").map(String::as_str),
            Some("host")
        );

        let mut denied = policy.clone();
        denied.env.deny = vec![SANDBOX_MARKER.into()];
        let env = as_text(environment(
            &denied,
            &world,
            Some(Inherited::publish(NetworkMode::Isolated)),
        ));
        assert!(
            !env.contains_key(SANDBOX_MARKER),
            "it is an ordinary variable, removable like any other"
        );
    }

    #[test]
    fn display_variables_follow_their_grant() {
        let _env = crate::test_support::env_lock();
        unsafe { std::env::set_var("XDG_RUNTIME_DIR", "/run/user/4242") };
        unsafe { std::env::set_var("WAYLAND_DISPLAY", "wayland-0") };

        let without = policy_granting(&["/usr"]);
        let world = World::derive(Path::new("/opt/game/game"), &without, false);
        let env = as_text(environment(
            &without,
            &world,
            Some(Inherited::publish(NetworkMode::Isolated)),
        ));
        assert!(!env.contains_key("WAYLAND_DISPLAY"));

        let with = policy_granting(&["/usr", "/run/user/4242"]);
        let world = World::derive(Path::new("/opt/game/game"), &with, false);
        let env = as_text(environment(
            &with,
            &world,
            Some(Inherited::publish(NetworkMode::Isolated)),
        ));
        assert_eq!(
            env.get("WAYLAND_DISPLAY").map(String::as_str),
            Some("wayland-0")
        );
    }
}
