//! Profile reconciliation.
//!
//! Diffs a recorded access trace against a [`Policy`], classifies the accesses
//! the policy does not already grant by risk, and generates a deny-by-default
//! profile from a chosen subset. High-risk access (network egress, credential
//! reads, access outside the target directory) is flagged and never included in
//! a generated profile unless the caller explicitly selects it, so auditing an
//! untrusted target never silently blesses its behavior.
//!
//! One tier sits above even that: paths a profile should never name whatever
//! the flags say (`/`, the home and its ancestors, credential paths), so no
//! flag combination can bless the whole home. And where the trace carries the
//! run's measured peaks, a commented-out resource block suggests limits from
//! them, since a profile that applies nothing is free and a live one derived
//! from a single run is a gamble.

use std::collections::{BTreeSet, VecDeque};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};

use crate::backend::world;
use crate::event::{AccessEvent, AccessKind, Resolution, Resource, Usage};
use crate::policy::{Access, DenyRule, Destination, Egress, Policy, ResourceLimits};
use crate::proposal::{Grants, Host, Proposal, Withheld};

/// The risk assigned to an ungranted access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Risk {
    /// Routine access that is safe to grant.
    Low,
    /// Sensitive access that must be reviewed before granting. The string is a
    /// human-readable reason.
    High(String),
}

impl Risk {
    /// Whether this risk is high.
    pub fn is_high(&self) -> bool {
        matches!(self, Risk::High(_))
    }
}

/// An access observed in the trace that the current policy does not grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The kind of access.
    pub kind: AccessKind,
    /// The resource accessed.
    pub resource: Resource,
    /// The assessed risk.
    pub risk: Risk,
    /// Whether the path could not be resolved to an absolute one, in which case
    /// it cannot be compared against policy paths or granted.
    pub unresolved: bool,
    /// Whether a denial or a read-only path in the policy refuses it, which no
    /// further grant changes.
    pub denied: bool,
    /// The directory to grant where the run made the path itself, since a grant
    /// of what was not there is skipped.
    pub made_in: Option<PathBuf>,
}

/// Diff `trace` against `policy` and return the ungranted accesses, classified
/// by risk, for which the directories in `own` are the user's to grant. Findings
/// are deduplicated and sorted for a stable presentation.
pub(crate) fn reconcile(
    trace: &[AccessEvent],
    policy: &Policy,
    pins: &[crate::launch::firewall::Pin],
    own: &[PathBuf],
) -> Vec<Finding> {
    let mut seen = BTreeSet::new();
    let mut findings = Vec::new();

    for event in trace {
        if is_granted(event, policy, pins) {
            continue;
        }
        let key = (event.kind, format!("{:?}", event.resource));
        if !seen.insert(key) {
            continue;
        }
        findings.push(Finding {
            kind: event.kind,
            resource: event.resource.clone(),
            risk: classify(event.kind, &event.resource, own),
            unresolved: event.resolution == Resolution::Unresolved,
            denied: fs_denied(event, policy),
            made_in: None,
        });
    }

    findings.sort_by(|a, b| format!("{a:?}").cmp(&format!("{b:?}")));
    findings
}

/// Generate a deny-by-default TOML profile granting exactly `findings`.
///
/// The caller decides which findings to include; nothing here is implicit. To
/// honor the never-auto-trust rule, callers should exclude high-risk findings
/// unless the user explicitly confirmed them. On top of that choice, paths
/// [`never_generated`] matches are left out whatever their risk; they come
/// back alongside the profile text so the caller can name them. Callers
/// should also offer the resource block from [`suggest_resources`] where the
/// trace carries measured peaks.
pub fn generate_profile(findings: &[Finding]) -> (String, Vec<String>) {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    generate_profile_under_home(findings, home.as_deref())
}

fn generate_profile_under_home(findings: &[Finding], home: Option<&Path>) -> (String, Vec<String>) {
    let exists = &|path: &Path| path.symlink_metadata().is_ok();
    let host = Host {
        home,
        exists,
        secret_in: &secret_in,
        judged: BTreeSet::new(),
    };
    generate_profile_on(findings, &host)
}

fn generate_profile_on(findings: &[Finding], host: &Host) -> (String, Vec<String>) {
    let Proposal {
        read,
        write,
        execute,
        connects,
        bind_ports,
        withheld,
        uses_terminal,
    } = Proposal::of(findings, host);
    let withheld = withheld
        .into_iter()
        .map(|(path, reason)| match reason {
            Withheld::Never => display(&path),
            reason => format!("{} ({reason})", path.display()),
        })
        .collect();

    // A program that was executed from outside the sandbox `PATH` cannot be found
    // by name, and the environment is not otherwise generated: nothing in a trace
    // implies a variable. An execution is the exception, because the trace says
    // exactly where the thing that ran was.
    let interpreter_dirs: BTreeSet<String> = execute
        .paths
        .values()
        .flatten()
        .filter_map(|path| path.parent())
        .filter(|dir| {
            !world::SANDBOX_PATH
                .split(':')
                .any(|known| Path::new(known) == *dir)
        })
        .map(|dir| dir.display().to_string())
        .filter(|dir| !dir.contains(':'))
        .collect();

    let mut out = String::new();
    if [&read, &write, &execute]
        .iter()
        .any(|grants| grants.is_merged)
    {
        out.push_str("# Directories, where many files under one were used: a grant per file\n");
        out.push_str("# is unreadable, and these are hierarchies. Narrow any that are wider\n");
        out.push_str("# than you want.\n");
    }
    if uses_terminal {
        out.push_str("# The terminal is not granted: a pty is named per session, and the\n");
        out.push_str("# sandbox provides the one it was started from.\n");
    }
    let created = write.created(host.exists);
    if !created.is_empty() {
        out.push_str("# Directories to write to, since these files did not exist to be granted:\n");
        for path in created {
            out.push_str(&format!("#   {}\n", crate::strings::quoted(&display(path))));
        }
    }
    let list = |grants: &Grants| grants.paths.keys().map(|path| display(path)).collect();
    out.push_str("[filesystem]\n");
    out.push_str(&toml_string_array("read", &list(&read)));
    out.push_str(&toml_string_array("write", &list(&write)));
    out.push_str(&toml_string_array("execute", &list(&execute)));

    if !connects.is_empty() || !bind_ports.is_empty() {
        out.push_str("\n[network]\n");
        if !connects.is_empty() {
            out.push_str("egress = \"allow\"\n");
            out.push_str("# A name or wildcard rule matches by port alone. A trace records the\n");
            out.push_str("# dialled address, not the name it came from. An address rule needs\n");
            out.push_str("# the private network namespace, so a run without one is refused.\n");
            out.push_str(&toml_egress_allow(&connects));
        }
        if !bind_ports.is_empty() {
            out.push_str(&toml_port_array("bind_ports", &bind_ports));
        }
    }

    if !interpreter_dirs.is_empty() {
        out.push_str("\n# Where the programs this ran were found. Without this they are not\n");
        out.push_str("# on PATH inside the sandbox, and a `#!/usr/bin/env` line finds\n");
        out.push_str("# nothing. The rest of the environment is never generated.\n");
        out.push_str("[env]\n");
        out.push_str(&toml_string_array("path", &interpreter_dirs));
    }

    (out, withheld)
}

/// A MiB in bytes, the unit the suggestion speaks in.
const MIB: u64 = 1_048_576;

/// The floor under a suggested memory limit, in whole MiB.
const MEMORY_FLOOR_MIB: u64 = 64;

/// The floor under a suggested `pids_max`.
///
/// A peak of one or two tasks says almost nothing: the floors cover the short
/// run whose peak would otherwise suggest a `pids_max = 2` that breaks the
/// first shell the program spawns.
const TASKS_FLOOR: u64 = 32;

/// The resource limits the run's peaks suggest, as a block of TOML comments.
///
/// Memory is twice the peak with a [`MEMORY_FLOOR_MIB`] floor, rounded up to a
/// whole MiB and written the way `parse_size` reads it; `pids_max` is twice
/// the tasks peak with a [`TASKS_FLOOR`] floor. A limit the base policy
/// already sets is not suggested: the generated profile supplements that
/// policy, and doubling a limit the run already pushed against would quietly
/// widen it.
///
/// Every line is a comment, headed with the measured peaks and the rule. The
/// block applies nothing as written; uncommenting it is a choice a person
/// makes after reading it. `None` when there is nothing to suggest, either
/// because no peak was measured or because the base policy already limits
/// everything that was.
pub fn suggest_resources(usage: &Usage, base: &ResourceLimits) -> Option<String> {
    let memory_peak = usage
        .memory_peak_bytes
        .filter(|_| base.memory_bytes.is_none());
    let tasks_peak = usage.tasks_peak.filter(|_| base.pids_max.is_none());
    if memory_peak.is_none() && tasks_peak.is_none() {
        return None;
    }

    let memory_mib =
        memory_peak.map(|peak| peak.saturating_mul(2).div_ceil(MIB).max(MEMORY_FLOOR_MIB));
    let tasks = tasks_peak.map(|peak| peak.saturating_mul(2).max(TASKS_FLOOR));

    let mut out = String::new();
    out.push_str("# Resource limits, suggested from this run: one run is one sample, and a\n");
    out.push_str("# larger input routinely needs more. The rule is twice each measured\n");
    out.push_str("# peak, floored at 64 MiB of memory and 32 tasks. Uncomment to apply.\n");
    match (usage.memory_peak_bytes, base.memory_bytes.is_some()) {
        (Some(peak), true) => out.push_str(&format!(
            "#   memory peak: {} (not suggested: the base policy sets a limit)\n",
            mib_text(peak)
        )),
        (Some(peak), false) => out.push_str(&format!("#   memory peak: {}\n", mib_text(peak))),
        (None, _) => {
            out.push_str("#   memory peak: none recorded\n");
            for reason in &usage.unmeasured {
                if reason.starts_with("memory:") {
                    out.push_str(&format!("#   {reason}\n"));
                }
            }
        }
    }
    match (usage.tasks_peak, base.pids_max.is_some()) {
        (Some(peak), true) => out.push_str(&format!(
            "#   tasks peak: {peak} (not suggested: the base policy sets a limit)\n"
        )),
        (Some(peak), false) => out.push_str(&format!("#   tasks peak: {peak}\n")),
        (None, _) => {
            out.push_str("#   tasks peak: none recorded\n");
            for reason in &usage.unmeasured {
                if reason.starts_with("tasks:") {
                    out.push_str(&format!("#   {reason}\n"));
                }
            }
        }
    }
    if let Some(mib) = memory_mib {
        out.push_str("#[resources]\n");
        out.push_str(&format!("#memory = \"{mib}MiB\"\n"));
    }
    if let Some(tasks) = tasks {
        if memory_mib.is_none() {
            out.push_str("#[resources]\n");
        }
        out.push_str(&format!("#pids_max = {tasks}\n"));
    }
    Some(out)
}

/// A byte count as whole MiB, one decimal where it is not exact.
fn mib_text(bytes: u64) -> String {
    let whole = bytes / MIB;
    let rem = bytes % MIB;
    if rem == 0 {
        format!("{whole} MiB")
    } else {
        format!("{whole}.{}", rem * 10 / MIB)
    }
}

/// Whether the policy refuses a filesystem access whatever it grants.
fn fs_denied(event: &AccessEvent, policy: &Policy) -> bool {
    let Resource::Path(path) = &event.resource else {
        return false;
    };
    let within = |roots: &[PathBuf]| roots.iter().any(|root| path.starts_with(root));
    within(&policy.denied) || (event.kind == AccessKind::Write && within(&policy.read_only))
}

fn is_granted(event: &AccessEvent, policy: &Policy, pins: &[crate::launch::firewall::Pin]) -> bool {
    if fs_denied(event, policy) {
        return false;
    }
    match (&event.kind, &event.resource) {
        (AccessKind::Read, Resource::Path(path)) => fs_granted(policy, path, Access::READ),
        (AccessKind::Write, Resource::Path(path)) => fs_granted(policy, path, Access::WRITE),
        (AccessKind::Execute, Resource::Path(path)) => fs_granted(policy, path, Access::EXECUTE),
        (AccessKind::Connect, Resource::Net { host, port }) => {
            let host = host.as_deref();
            if policy
                .network
                .deny
                .iter()
                .any(|rule| deny_matches(rule, host, *port, pins))
            {
                return false;
            }
            match &policy.network.egress {
                Egress::AllowAll => true,
                Egress::DenyAll => false,
                Egress::Allow(rules) => rules
                    .iter()
                    .any(|rule| rule.port == Some(*port) && rule.host.matches_host(host)),
            }
        }
        (AccessKind::Bind, Resource::Net { port, .. }) => policy.network.bind_ports.contains(port),
        _ => false,
    }
}

/// Whether a deny rule refuses a connect to `host` on `port`.
///
/// A name deny matches the addresses its pin resolved to, never every host on
/// the port. A name with no pin refuses nothing. A portless wildcard is not
/// emitted by the enforcement layer and refuses nothing here either.
fn deny_matches(
    rule: &DenyRule,
    host: Option<&str>,
    port: u16,
    pins: &[crate::launch::firewall::Pin],
) -> bool {
    if rule.port.is_some_and(|bound| bound != port) {
        return false;
    }
    match &rule.host {
        Destination::Any => rule.port.is_some(),
        Destination::Name(name) => {
            let Some(host) = host.and_then(|host| host.parse::<IpAddr>().ok()) else {
                return false;
            };
            let host = host.to_canonical();
            pins.iter()
                .filter(|pin| &pin.name == name)
                .flat_map(|pin| &pin.addresses)
                .any(|address| address.to_canonical() == host)
        }
        Destination::Address(_) | Destination::Block(_, _) => rule.host.matches_host(host),
    }
}

fn fs_granted(policy: &Policy, path: &Path, access: Access) -> bool {
    // Device grants share filesystem grant semantics, so both are considered.
    policy
        .filesystem
        .iter()
        .map(|rule| (&rule.path, rule.access))
        .chain(policy.devices.iter().map(|rule| (&rule.path, rule.access)))
        .any(|(rule_path, rule_access)| rule_access.contains(access) && path.starts_with(rule_path))
}

/// Where `path` leads, which is what a grant of it covers. A file that does not
/// exist is one in the directory it would be created in.
pub(crate) fn followed(path: &Path) -> PathBuf {
    let is_of_a_process = ["/proc", "/dev"].iter().any(|root| path.starts_with(root));
    if path.is_relative() || is_of_a_process {
        return path.to_path_buf();
    }
    let created = || {
        let dir = path.parent()?.canonicalize().ok()?;
        Some(dir.join(path.file_name()?))
    };
    let real = path.canonicalize().ok().or_else(created);
    real.unwrap_or_else(|| path.to_path_buf())
}

fn classify(kind: AccessKind, resource: &Resource, own: &[PathBuf]) -> Risk {
    let path = match resource {
        Resource::Net { .. } if kind == AccessKind::Bind => {
            return Risk::High("listens on a port".into());
        }
        Resource::Net { .. } => return Risk::High("network egress".into()),
        Resource::Path(path) => path,
    };
    let real = followed(path);
    match (classify_path(kind, path, own), &real != path) {
        (Risk::Low, true) => match classify_path(kind, &real, own) {
            Risk::High(reason) => Risk::High(format!("leads to `{}`, {reason}", real.display())),
            Risk::Low => Risk::Low,
        },
        (risk, _) => risk,
    }
}

fn classify_path(kind: AccessKind, path: &Path, own: &[PathBuf]) -> Risk {
    let high = |reason: &str| Risk::High(reason.into());
    if is_credential_path(path) {
        high("credential or secret path")
    } else if own.iter().any(|dir| path.starts_with(dir)) {
        match secret_in(path) {
            Some(secret) => high(&format!("holds `{secret}`")),
            None => Risk::Low,
        }
    } else if !is_system_path(path) {
        high("outside the program's directory and the current one")
    } else if kind == AccessKind::Write && !path.starts_with("/dev") {
        high("changes the system")
    } else {
        Risk::Low
    }
}

/// The directories whose content is the user's to grant to `target`: the one it
/// is in, and the current one, unless they are far wider than that.
pub(crate) fn own_directories(target: &Path) -> Vec<PathBuf> {
    const SHARED: &[&str] = &["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc"];
    let program = crate::launch::target::target_dir(target);
    let is_shared = SHARED.iter().any(|root| program.starts_with(root));
    let program = (!is_shared).then_some(program);
    let own = program.into_iter().chain(std::env::current_dir().ok());
    let mut own: Vec<PathBuf> = own
        .filter(|dir| dir.components().count() >= 3 && !never_generated(dir))
        .flat_map(|dir| [followed(&dir), dir])
        .collect();
    own.sort();
    own.dedup();
    own
}

pub(crate) fn is_system_path(path: &Path) -> bool {
    const SYSTEM_ROOTS: &[&str] = &[
        "/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/proc", "/sys", "/dev", "/run", "/opt",
        "/var",
    ];
    SYSTEM_ROOTS.iter().any(|root| path.starts_with(root))
}

/// Credential locations the same substring rule [`is_credential_path`] and the
/// never tier match, shared so the two cannot drift apart.
const SECRET_COMPONENTS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".config/gcloud",
    ".password-store",
    ".mozilla",
];

const SECRET_NAMES: &[&str] = &[
    ".netrc",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
    "credentials.toml",
    ".env",
    ".env.local",
    "id_rsa",
    "id_ed25519",
];

/// Whether a path is never written into a generated profile, whatever the
/// flags say.
///
/// This is `/`; the home directory and every ancestor of it; every ancestor of
/// a credential location under the home, which is where `~/.config` comes from
/// (`is_credential_path` matches `.config/gcloud` inside it, so the directory
/// itself never matched); and anything `is_credential_path` matches.
///
/// The rule holds whatever was accessed, because these are the grants a
/// generator has no business writing: `read = ["~"]` defeats the purpose of
/// auditing, and arriving at it by coalescing is only a slower way there. A
/// user who really wants one writes it by hand.
pub fn never_generated(path: &Path) -> bool {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    never_generated_under_home(path, home.as_deref())
}

pub(crate) fn never_generated_under_home(path: &Path, home: Option<&Path>) -> bool {
    // The tier judges the path the way the kernel resolves it, so a
    // lexical `..` cannot name a longer spelling to dodge the rule with.
    let path = &normalise(path);
    if path == Path::new("/") {
        return true;
    }
    if is_credential_path(path) {
        return true;
    }
    let Some(home) = home else {
        return false;
    };
    if path == home || home.starts_with(path) {
        return true;
    }
    SECRET_COMPONENTS
        .iter()
        .map(|component| home.join(component))
        .any(|location| location.starts_with(path))
}

/// A path without `.` or `..` components, resolved lexically. A `..` at the
/// root clamps the way the kernel resolves one; a relative path stays
/// relative.
fn normalise(path: &Path) -> PathBuf {
    let mut kept = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if let Some(Component::Normal(_)) = kept.last() {
                    kept.pop();
                }
            }
            other => kept.push(other),
        }
    }
    kept.into_iter().collect()
}

fn is_credential_path(path: &Path) -> bool {
    let text = path.to_string_lossy();
    if SECRET_COMPONENTS.iter().any(|needle| text.contains(needle)) {
        return true;
    }
    path.file_name()
        .map(|name| SECRET_NAMES.contains(&name.to_string_lossy().as_ref()))
        .unwrap_or(false)
}

/// How many entries of a directory are looked at for a secret.
const SEARCHED: usize = 2000;

/// A secret in the directory `dir`, named from there. The search is by depth
/// and ends after [`SEARCHED`] entries.
pub(crate) fn secret_in(dir: &Path) -> Option<String> {
    let mut names = SECRET_COMPONENTS.iter().chain(SECRET_NAMES);
    if let Some(name) = names.find(|name| dir.join(name).symlink_metadata().is_ok()) {
        return Some((*name).to_owned());
    }
    let mut searched = 0;
    let mut waiting = VecDeque::from([dir.to_path_buf()]);
    while let Some(next) = waiting.pop_front() {
        for entry in std::fs::read_dir(next).into_iter().flatten().flatten() {
            let path = entry.path();
            if is_credential_path(&path) {
                return path.strip_prefix(dir).ok().map(display);
            }
            searched += 1;
            if searched == SEARCHED {
                return None;
            }
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                waiting.push_back(path);
            }
        }
    }
    None
}

fn display(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn toml_string_array(key: &str, values: &BTreeSet<String>) -> String {
    if values.is_empty() {
        return String::new();
    }
    // Quoted, not pasted: a filename may hold a quote or a newline, and an
    // unescaped one would end the array and let the rest of the line stand
    // as whatever TOML it spelled.
    let items = values
        .iter()
        .map(|value| crate::strings::quoted(value))
        .collect::<Vec<_>>()
        .join(", ");
    format!("{key} = [{items}]\n")
}

fn toml_port_array(key: &str, values: &BTreeSet<u16>) -> String {
    let items = values
        .iter()
        .map(|value| value.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    format!("{key} = [{items}]\n")
}

/// The `egress_allow` line for recorded connects, keyed by address and port.
///
/// A connect with no address, or with a host that is not an IP literal, is a
/// wildcard on its port, so a recorded string never reaches the profile.
fn toml_egress_allow(connects: &BTreeSet<(Option<IpAddr>, u16)>) -> String {
    let items = connects
        .iter()
        .map(|(host, port)| {
            let host = match host {
                Some(addr) => crate::strings::quoted(&addr.to_string()),
                None => "\"*\"".to_owned(),
            };
            format!("{{ host = {host}, port = {port} }}")
        })
        .collect::<Vec<_>>()
        .join(", ");
    format!("egress_allow = [{items}]\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::launch::firewall::Pin;
    use crate::policy::{DenyRule, Destination, EgressRule, FsRule, Protocol};
    use std::path::PathBuf;

    /// The profile for `findings` where everything they name exists, and no
    /// directory holds a secret.
    fn profile_of(findings: &[Finding], home: Option<&Path>) -> (String, Vec<String>) {
        let host = Host {
            home,
            exists: &|_| true,
            secret_in: &|_| None,
            judged: BTreeSet::new(),
        };
        generate_profile_on(findings, &host)
    }

    fn event(kind: AccessKind, path: &str) -> AccessEvent {
        AccessEvent {
            kind,
            resource: Resource::Path(PathBuf::from(path)),
            pid: 1,
            timestamp_ns: 0,
            resolution: Resolution::Absolute,
        }
    }

    fn net_event(kind: AccessKind, port: u16) -> AccessEvent {
        AccessEvent {
            kind,
            resource: Resource::Net { host: None, port },
            pid: 1,
            timestamp_ns: 0,
            resolution: Resolution::NotApplicable,
        }
    }

    #[test]
    fn a_denied_access_is_found_and_not_granted() {
        let policy = Policy {
            filesystem: vec![FsRule {
                path: PathBuf::from("/srv/data"),
                access: Access::READ | Access::WRITE,
                at: None,
            }],
            denied: vec![PathBuf::from("/srv/data/secret")],
            read_only: vec![PathBuf::from("/srv/data/keep")],
            ..Policy::default()
        };
        let trace = [
            event(AccessKind::Read, "/srv/data/secret/key"),
            event(AccessKind::Read, "/srv/data/keep/file"),
            event(AccessKind::Write, "/srv/data/keep/file"),
        ];
        let findings = reconcile(&trace, &policy, &[], &["/usr/bin".into()]);
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert!(findings.iter().all(|finding| finding.denied));
        let (profile, _) = profile_of(&findings, None);
        assert!(!profile.contains("/srv"), "{profile}");
    }

    #[test]
    fn a_generated_path_is_quoted() {
        let findings = [Finding {
            kind: AccessKind::Execute,
            resource: Resource::Path(PathBuf::from("/srv/the \"local\" tools/formatter")),
            risk: Risk::Low,
            unresolved: false,
            denied: false,
            made_in: None,
        }];
        let (profile, _) = profile_of(&findings, None);
        let parsed: toml::Table = profile.parse().expect(&profile);
        let path = parsed["env"]["path"][0].as_str().unwrap();
        assert!(path.contains("/srv/the \"local\" tools"), "{path}");
    }

    /// The tier reads the path the way the kernel resolves it, so a lexical
    /// `..` cannot hide the home behind a longer spelling.
    #[test]
    fn a_dotdot_spelling_is_judged_after_normalisation() {
        let home = Path::new("/home/user");
        assert!(
            never_generated_under_home(Path::new("/home/user/proj/.."), Some(home)),
            "/home/user/proj/.. is the home once the `..` resolves"
        );
        assert!(
            never_generated_under_home(Path::new("/home/user/proj/../.ssh"), Some(home)),
            "the credential path behind the `..` is still a credential path"
        );
    }

    /// A finding whose path carries `..` is granted nowhere: the tier judges
    /// the normalised path, so `/home/user/proj/..` comes back withheld
    /// rather than becoming a home-wide read in a generated profile.
    #[test]
    fn a_dotdot_path_is_withheld_like_the_path_it_names() {
        let home = Path::new("/home/user");
        let findings = vec![Finding {
            kind: AccessKind::Read,
            resource: Resource::Path(PathBuf::from("/home/user/proj/..")),
            risk: Risk::Low,
            unresolved: false,
            denied: false,
            made_in: None,
        }];
        let (profile, withheld) = profile_of(&findings, Some(home));
        assert!(
            !profile.contains("/home/user"),
            "the path normalises to the home, which is never granted: {profile}"
        );
        assert_eq!(withheld, vec!["/home/user/proj/..".to_owned()]);
    }

    #[test]
    fn granted_access_produces_no_finding() {
        let mut policy = Policy::default();
        policy.filesystem.push(FsRule {
            path: PathBuf::from("/game"),
            access: Access::READ,
            at: None,
        });
        let trace = [event(AccessKind::Read, "/game/data.pak")];
        let findings = reconcile(&trace, &policy, &[], &["/game".into()]);
        assert!(findings.is_empty());
    }

    #[test]
    fn ungranted_access_is_reported_once() {
        let policy = Policy::default();
        let trace = [
            event(AccessKind::Read, "/game/data.pak"),
            event(AccessKind::Read, "/game/data.pak"),
        ];
        let findings = reconcile(&trace, &policy, &[], &["/game".into()]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].risk, Risk::Low);
    }

    #[test]
    fn credential_read_is_high_risk() {
        let policy = Policy::default();
        let trace = [event(AccessKind::Read, "/home/user/.ssh/id_rsa")];
        let findings = reconcile(&trace, &policy, &[], &["/game".into()]);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].risk.is_high());
    }

    #[test]
    fn egress_is_high_risk() {
        let policy = Policy::default();
        let trace = [net_event(AccessKind::Connect, 443)];
        let findings = reconcile(&trace, &policy, &[], &["/game".into()]);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].risk.is_high());
    }

    #[test]
    fn generated_profile_grants_only_given_findings() {
        let findings = vec![Finding {
            kind: AccessKind::Read,
            resource: Resource::Path(PathBuf::from("/game/data.pak")),
            risk: Risk::Low,
            unresolved: false,
            denied: false,
            made_in: None,
        }];
        let (profile, withheld) = profile_of(&findings, None);
        assert!(profile.contains("read = [\"/game/data.pak\"]"));
        assert!(!profile.contains("egress"));
        assert!(withheld.is_empty());
    }

    /// A filename may hold anything but `/` and NUL. One carrying a quote and
    /// a newline would have ended the array and stood as TOML of its own
    /// choosing, so the value is quoted in full and reads back as one path.
    #[test]
    fn a_finding_with_quotes_and_a_newline_round_trips_through_toml() {
        let hostile = "/dev/shm/x\";\n[hooks]\npre_launch = [\"id\"]\n#";
        let findings = vec![Finding {
            kind: AccessKind::Read,
            resource: Resource::Path(PathBuf::from(hostile)),
            risk: Risk::Low,
            unresolved: false,
            denied: false,
            made_in: None,
        }];
        let (profile, _) = profile_of(&findings, None);
        let parsed: toml::Table =
            toml::from_str(&profile).expect("a generated profile always parses as TOML");
        let granted = parsed
            .get("filesystem")
            .and_then(|filesystem| filesystem.get("read"))
            .and_then(toml::Value::as_array)
            .expect("a read array");
        assert_eq!(granted.len(), 1, "the hostile text must stay one entry");
        assert_eq!(granted[0].as_str(), Some(hostile));
    }

    /// The never tier, passed as direct findings: `/`, the home, and the
    /// ancestor of a credential location all stay out whatever their risk,
    /// and the caller is told what was left out.
    #[test]
    fn the_root_the_home_and_its_credential_ancestors_are_never_generated() {
        let home = Path::new("/users/tester");
        let paths = [
            "/",
            "/users",
            "/users/tester",
            "/users/tester/.config",
            "/users/tester/.ssh",
            "/users/tester/.ssh/id_ed25519",
        ];
        let findings: Vec<Finding> = paths
            .iter()
            .map(|path| Finding {
                kind: AccessKind::Read,
                resource: Resource::Path(PathBuf::from(path)),
                risk: Risk::Low,
                unresolved: false,
                denied: false,
                made_in: None,
            })
            .collect();
        let (profile, withheld) = profile_of(&findings, Some(home));
        for path in paths {
            assert!(
                !profile.contains(path),
                "{path} must never be generated: {profile}"
            );
        }
        assert_eq!(withheld, paths, "every withheld path is named");
    }

    /// An ordinary path inside the target still generates, next to the never
    /// tier: the filter is narrow, not a general suspicion of everything.
    #[test]
    fn an_ordinary_path_still_generates() {
        let home = Path::new("/users/tester");
        let findings = vec![Finding {
            kind: AccessKind::Read,
            resource: Resource::Path(PathBuf::from("/game/data.pak")),
            risk: Risk::Low,
            unresolved: false,
            denied: false,
            made_in: None,
        }];
        let (profile, withheld) = profile_of(&findings, Some(home));
        assert!(profile.contains("/game/data.pak"));
        assert!(withheld.is_empty());
    }

    /// Coalescing may not arrive at a never tier directory by merging its
    /// children: three reads under `~/.config` stay three entries, and the
    /// directory itself is never named.
    #[test]
    fn coalescing_never_arrives_at_a_never_generated_directory() {
        let home = Path::new("/users/tester");
        let findings: Vec<Finding> = ["a", "b", "c"]
            .iter()
            .map(|leaf| Finding {
                kind: AccessKind::Read,
                resource: Resource::Path(PathBuf::from(format!(
                    "/users/tester/.config/{leaf}/one"
                ))),
                risk: Risk::Low,
                unresolved: false,
                denied: false,
                made_in: None,
            })
            .collect();
        let (profile, _) = profile_of(&findings, Some(home));
        for leaf in ["a", "b", "c"] {
            assert!(
                profile.contains(&format!("/users/tester/.config/{leaf}")),
                "each leaf stays a grant: {profile}"
            );
        }
        assert!(
            !profile.contains("\"/users/tester/.config\""),
            "the coalesced directory must never be named: {profile}"
        );
    }

    fn usage(memory: Option<u64>, tasks: Option<u64>) -> Usage {
        Usage {
            memory_peak_bytes: memory,
            tasks_peak: tasks,
            unmeasured: Vec::new(),
        }
    }

    /// The rule on a real measurement: twice the peak, written commented out
    /// with the peaks and the rule above it.
    #[test]
    fn a_suggestion_is_twice_the_peaks_commented_out() {
        let base = ResourceLimits::default();
        let block =
            suggest_resources(&usage(Some(300 * MIB), Some(40)), &base).expect("peaks to suggest");
        assert!(block.contains("one run is one sample"), "{block}");
        assert!(block.contains("Uncomment to apply"), "{block}");
        assert!(block.contains("#   memory peak: 300 MiB"), "{block}");
        assert!(block.contains("#   tasks peak: 40"), "{block}");
        assert!(block.contains("#[resources]"), "{block}");
        assert!(block.contains("#memory = \"600MiB\""), "{block}");
        assert!(block.contains("#pids_max = 80"), "{block}");
        // Applies nothing as written: every line is a comment.
        let parsed: toml::Table =
            toml::from_str(&block).expect("a suggestion is valid TOML as comments");
        assert!(parsed.get("resources").is_none());
    }

    /// A short run whose peaks say little gets the floors, not a `pids_max`
    /// of 2 that breaks the first shell the program spawns.
    #[test]
    fn small_peaks_get_the_floors() {
        let base = ResourceLimits::default();
        let block = suggest_resources(&usage(Some(10 * MIB), Some(2)), &base).unwrap();
        assert!(block.contains("#memory = \"64MiB\""), "{block}");
        assert!(block.contains("#pids_max = 32"), "{block}");
    }

    /// A limit the base policy already sets is not suggested: doubling a
    /// limit the run already pushed against would quietly widen it.
    #[test]
    fn a_base_limit_is_not_suggested() {
        let base = ResourceLimits {
            memory_bytes: Some(256 * MIB),
            ..ResourceLimits::default()
        };
        let block = suggest_resources(&usage(Some(300 * MIB), Some(40)), &base).unwrap();
        assert!(!block.contains("#memory"), "{block}");
        assert!(
            block.contains("the base policy sets a limit"),
            "the header says why memory is missing: {block}"
        );
        assert!(block.contains("#pids_max = 80"), "{block}");
    }

    /// Twice a peak that is not a whole MiB is rounded up to one, so the
    /// suggestion parses and rounds the way `parse_size` reads it.
    #[test]
    fn a_suggestion_rounds_up_to_a_whole_mib() {
        let base = ResourceLimits::default();
        let block = suggest_resources(&usage(Some(100 * MIB + 1), None), &base).unwrap();
        assert!(block.contains("#memory = \"201MiB\""), "{block}");
    }

    /// No peak, no suggestion: the caller explains instead.
    #[test]
    fn no_peaks_gives_no_suggestion() {
        let base = ResourceLimits::default();
        assert!(suggest_resources(&usage(None, None), &base).is_none());
    }

    fn connect(host: Option<&str>, port: u16) -> AccessEvent {
        AccessEvent {
            kind: AccessKind::Connect,
            resource: Resource::Net {
                host: host.map(str::to_owned),
                port,
            },
            pid: 1,
            timestamp_ns: 0,
            resolution: Resolution::NotApplicable,
        }
    }

    fn rule(host: Destination, port: u16) -> EgressRule {
        EgressRule {
            host,
            port: Some(port),
            protocol: Protocol::Tcp,
        }
    }

    fn policy_allowing(rules: Vec<EgressRule>) -> Policy {
        let mut policy = Policy::default();
        policy.network.egress = Egress::Allow(rules);
        policy
    }

    fn deny_rule(host: Destination, port: Option<u16>) -> DenyRule {
        DenyRule { host, port }
    }

    fn pin(name: &str, addresses: &[&str]) -> Pin {
        Pin {
            name: name.to_owned(),
            addresses: addresses
                .iter()
                .map(|address| address.parse().unwrap())
                .collect(),
        }
    }

    fn findings_for(events: &[AccessEvent], policy: &Policy, pins: &[Pin]) -> Vec<Finding> {
        reconcile(events, policy, pins, &["/game".into()])
    }

    /// An address rule is bounded by the address it names, not just the port.
    #[test]
    fn an_address_rule_refuses_a_different_host() {
        let policy = policy_allowing(vec![rule(
            Destination::Address("1.2.3.4".parse().unwrap()),
            443,
        )]);
        assert!(
            is_granted(&connect(Some("1.2.3.4"), 443), &policy, &[]),
            "the named address on the named port is granted"
        );
        assert_eq!(
            findings_for(&[connect(Some("5.6.7.8"), 443)], &policy, &[]).len(),
            1,
            "the other host is a finding"
        );
    }

    #[test]
    fn an_address_rule_refuses_a_port_mismatch() {
        let policy = policy_allowing(vec![rule(
            Destination::Address("1.2.3.4".parse().unwrap()),
            443,
        )]);
        assert!(!is_granted(&connect(Some("1.2.3.4"), 80), &policy, &[]));
    }

    #[test]
    fn an_address_rule_matches_an_ipv6_literal() {
        let policy = policy_allowing(vec![rule(
            Destination::Address("2001:db8::1".parse().unwrap()),
            443,
        )]);
        assert!(is_granted(&connect(Some("2001:db8::1"), 443), &policy, &[]));
        assert!(!is_granted(
            &connect(Some("2001:db8::2"), 443),
            &policy,
            &[]
        ));
    }

    #[test]
    fn a_block_rule_grants_only_addresses_inside_the_prefix() {
        let policy = policy_allowing(vec![rule(
            Destination::Block("10.0.0.0".parse().unwrap(), 8),
            443,
        )]);
        assert!(is_granted(&connect(Some("10.9.9.9"), 443), &policy, &[]));
        assert_eq!(
            findings_for(&[connect(Some("11.0.0.1"), 443)], &policy, &[]).len(),
            1,
            "an address outside the prefix is a finding"
        );
    }

    /// The base is masked before comparison, so a CIDR written with host bits
    /// set still names the prefix it spells.
    #[test]
    fn a_block_rule_masks_its_base_before_matching() {
        let policy = policy_allowing(vec![rule(
            Destination::Block("10.1.2.3".parse().unwrap(), 8),
            443,
        )]);
        assert!(is_granted(&connect(Some("10.9.9.9"), 443), &policy, &[]));
        assert!(is_granted(&connect(Some("10.1.2.3"), 443), &policy, &[]));
        assert!(!is_granted(&connect(Some("11.0.0.1"), 443), &policy, &[]));
    }

    /// A zero prefix keeps no bits, so it covers its whole family and nothing
    /// from the other one.
    #[test]
    fn a_zero_length_block_matches_every_host_of_its_family() {
        let v4 = policy_allowing(vec![rule(
            Destination::Block("0.0.0.0".parse().unwrap(), 0),
            443,
        )]);
        assert!(is_granted(&connect(Some("203.0.113.7"), 443), &v4, &[]));
        assert_eq!(
            findings_for(&[connect(Some("2001:db8::1"), 443)], &v4, &[]).len(),
            1,
            "an IPv4 zero prefix does not match an IPv6 host"
        );

        let v6 = policy_allowing(vec![rule(
            Destination::Block("::".parse().unwrap(), 0),
            443,
        )]);
        assert!(is_granted(&connect(Some("2001:db8::1"), 443), &v6, &[]));
        assert_eq!(
            findings_for(&[connect(Some("203.0.113.7"), 443)], &v6, &[]).len(),
            1,
            "an IPv6 zero prefix does not match an IPv4 host"
        );
    }

    #[test]
    fn an_ipv4_block_does_not_match_an_ipv6_host() {
        let policy = policy_allowing(vec![rule(
            Destination::Block("10.0.0.0".parse().unwrap(), 8),
            443,
        )]);
        assert!(!is_granted(
            &connect(Some("2001:db8::1"), 443),
            &policy,
            &[]
        ));
    }

    #[test]
    fn allow_all_grants_every_connect_and_deny_all_grants_none() {
        let mut allow_all = Policy::default();
        allow_all.network.egress = Egress::AllowAll;
        assert!(is_granted(&connect(Some("1.2.3.4"), 443), &allow_all, &[]));
        assert!(is_granted(&connect(None, 443), &allow_all, &[]));
        assert!(is_granted(
            &connect(Some("example.com"), 443),
            &allow_all,
            &[]
        ));

        let mut deny_all = Policy::default();
        deny_all.network.egress = Egress::DenyAll;
        assert!(!is_granted(&connect(Some("1.2.3.4"), 443), &deny_all, &[]));
        assert!(!is_granted(&connect(None, 443), &deny_all, &[]));
    }

    #[test]
    fn only_the_matching_entry_of_a_rule_list_grants_the_connect() {
        let policy = policy_allowing(vec![
            rule(Destination::Address("1.2.3.4".parse().unwrap()), 443),
            rule(Destination::Address("5.6.7.8".parse().unwrap()), 443),
        ]);
        assert!(is_granted(&connect(Some("1.2.3.4"), 443), &policy, &[]));
        assert!(is_granted(&connect(Some("5.6.7.8"), 443), &policy, &[]));
        assert_eq!(
            findings_for(&[connect(Some("9.9.9.9"), 443)], &policy, &[]).len(),
            1,
            "an address no entry names is a finding"
        );
    }

    /// A name rule pins resolution, but reconciliation has only the recorded
    /// host, so the rule keeps the port fallback whatever the host says.
    #[test]
    fn a_name_rule_matches_any_host_on_its_port() {
        let policy = policy_allowing(vec![rule(Destination::Name("example.com".to_owned()), 443)]);
        for host in [
            Some("1.2.3.4"),
            Some("example.com"),
            Some("example.org"),
            None,
        ] {
            assert!(
                is_granted(&connect(host, 443), &policy, &[]),
                "a name rule grants by port alone, host {host:?}"
            );
        }
        assert_eq!(
            findings_for(&[connect(Some("example.com"), 80)], &policy, &[]).len(),
            1,
            "the name rule does not grant another port"
        );
    }

    #[test]
    fn an_any_rule_matches_any_host_on_its_port() {
        let policy = policy_allowing(vec![rule(Destination::Any, 443)]);
        for host in [Some("1.2.3.4"), Some("example.com"), None] {
            assert!(
                is_granted(&connect(host, 443), &policy, &[]),
                "a wildcard rule grants by port alone, host {host:?}"
            );
        }
        assert_eq!(
            findings_for(&[connect(Some("1.2.3.4"), 80)], &policy, &[]).len(),
            1,
            "the wildcard rule does not grant another port"
        );
    }

    #[test]
    fn an_address_rule_refuses_a_connect_with_no_host() {
        let policy = policy_allowing(vec![rule(
            Destination::Address("1.2.3.4".parse().unwrap()),
            443,
        )]);
        assert!(!is_granted(&connect(None, 443), &policy, &[]));
    }

    #[test]
    fn an_address_rule_refuses_a_host_that_is_not_an_ip_literal() {
        let policy = policy_allowing(vec![rule(
            Destination::Address("1.2.3.4".parse().unwrap()),
            443,
        )]);
        assert!(!is_granted(
            &connect(Some("example.com"), 443),
            &policy,
            &[]
        ));
    }

    #[test]
    fn a_block_rule_refuses_a_connect_with_no_host() {
        let policy = policy_allowing(vec![rule(
            Destination::Block("10.0.0.0".parse().unwrap(), 8),
            443,
        )]);
        assert_eq!(
            findings_for(&[connect(None, 443)], &policy, &[]).len(),
            1,
            "the block rule cannot grant a host that was not recorded"
        );
    }

    #[test]
    fn a_block_rule_refuses_a_host_that_is_not_an_ip_literal() {
        let policy = policy_allowing(vec![rule(
            Destination::Block("10.0.0.0".parse().unwrap(), 8),
            443,
        )]);
        assert_eq!(
            findings_for(&[connect(Some("example.com"), 443)], &policy, &[]).len(),
            1,
            "the block rule cannot grant a name recorded as the host"
        );
    }

    /// A connect to an address the policy does not name is a finding that
    /// still carries the recorded destination, so the report can name it.
    #[test]
    fn the_review_reproduction_reports_both_connects_with_host_and_port() {
        let policy = policy_allowing(vec![rule(
            Destination::Address("1.2.3.4".parse().unwrap()),
            443,
        )]);
        let trace = [connect(Some("5.6.7.8"), 443), connect(Some("5.6.7.8"), 80)];
        let findings = findings_for(&trace, &policy, &[]);
        assert_eq!(
            findings.len(),
            2,
            "both connects are ungranted: {findings:?}"
        );
        assert!(findings.iter().all(|finding| finding.risk.is_high()));
        let mut seen: Vec<(String, u16)> = findings
            .iter()
            .map(|finding| match &finding.resource {
                Resource::Net { host, port } => {
                    (host.clone().expect("the connect names a host"), *port)
                }
                other => panic!("expected a network finding, got {other:?}"),
            })
            .collect();
        seen.sort();
        assert_eq!(
            seen,
            [("5.6.7.8".to_owned(), 80), ("5.6.7.8".to_owned(), 443)]
        );
    }

    /// The host is canonicalised before a rule sees it: a mapped dial is an
    /// IPv4 packet, so a V4 rule grants it and a V6 rule does not.
    #[test]
    fn a_mapped_host_matches_an_ipv4_address_rule_but_not_an_ipv6_one() {
        let v4 = policy_allowing(vec![rule(
            Destination::Address("1.2.3.4".parse().unwrap()),
            443,
        )]);
        assert!(is_granted(&connect(Some("::ffff:1.2.3.4"), 443), &v4, &[]));
        assert_eq!(
            findings_for(&[connect(Some("::ffff:5.6.7.8"), 443)], &v4, &[]).len(),
            1,
            "a different mapped address is not granted"
        );

        let v6 = policy_allowing(vec![rule(
            Destination::Address("::ffff:1.2.3.4".parse().unwrap()),
            443,
        )]);
        assert!(!is_granted(&connect(Some("::ffff:1.2.3.4"), 443), &v6, &[]));
    }

    #[test]
    fn a_mapped_block_rule_does_not_match_a_mapped_host() {
        let policy = policy_allowing(vec![rule(
            Destination::Block("::ffff:10.0.0.0".parse().unwrap(), 104),
            443,
        )]);
        assert!(!is_granted(
            &connect(Some("::ffff:10.9.9.9"), 443),
            &policy,
            &[]
        ));
    }

    #[test]
    fn a_plain_ipv4_host_does_not_match_an_ipv6_address_rule() {
        let policy = policy_allowing(vec![rule(
            Destination::Address("::ffff:1.2.3.4".parse().unwrap()),
            443,
        )]);
        assert!(!is_granted(&connect(Some("1.2.3.4"), 443), &policy, &[]));
    }

    #[test]
    fn a_zero_length_ipv6_block_does_not_match_a_mapped_host() {
        let policy = policy_allowing(vec![rule(
            Destination::Block("::".parse().unwrap(), 0),
            443,
        )]);
        assert!(!is_granted(&connect(Some("1.2.3.4"), 443), &policy, &[]));
        assert!(!is_granted(
            &connect(Some("::ffff:1.2.3.4"), 443),
            &policy,
            &[]
        ));
    }

    #[test]
    fn a_zero_length_ipv6_block_does_not_match_a_plain_ipv4_host() {
        let policy = policy_allowing(vec![rule(
            Destination::Block("::".parse().unwrap(), 0),
            443,
        )]);
        assert_eq!(
            findings_for(&[connect(Some("203.0.113.7"), 443)], &policy, &[]).len(),
            1,
            "the V6 block does not grant a V4 host"
        );
    }

    fn deny_policy(host: Destination, port: Option<u16>, egress: Egress) -> Policy {
        let mut policy = Policy::default();
        policy.network.egress = egress;
        policy.network.deny.push(deny_rule(host, port));
        policy
    }

    #[test]
    fn a_portless_address_deny_refuses_a_connect_under_allow() {
        let policy = deny_policy(
            Destination::Address("5.6.7.8".parse().unwrap()),
            None,
            Egress::Allow(vec![rule(Destination::Any, 443)]),
        );
        assert_eq!(
            findings_for(&[connect(Some("5.6.7.8"), 443)], &policy, &[]).len(),
            1,
            "the deny retracts the wildcard allowance"
        );
        assert!(is_granted(&connect(Some("1.2.3.4"), 443), &policy, &[]));
    }

    #[test]
    fn a_portless_address_deny_refuses_a_connect_under_allow_all() {
        let policy = deny_policy(
            Destination::Address("5.6.7.8".parse().unwrap()),
            None,
            Egress::AllowAll,
        );
        assert_eq!(
            findings_for(&[connect(Some("5.6.7.8"), 443)], &policy, &[]).len(),
            1,
            "the deny retracts allow all"
        );
        assert!(is_granted(&connect(Some("1.2.3.4"), 443), &policy, &[]));
    }

    #[test]
    fn a_portless_any_deny_does_not_refuse_a_connect() {
        let policy = deny_policy(Destination::Any, None, Egress::AllowAll);
        assert!(is_granted(&connect(Some("1.2.3.4"), 443), &policy, &[]));
    }

    /// A name deny names addresses, not every host on the port. Each pinned
    /// address is refused and an unpinned one is granted.
    #[test]
    fn a_name_deny_refuses_a_pinned_host_and_allows_another() {
        let policy = deny_policy(
            Destination::Name("blocked.example".to_owned()),
            Some(443),
            Egress::AllowAll,
        );
        let pins = [
            pin("blocked.example", &["93.184.216.34", "::ffff:203.0.113.7"]),
            pin("other.example", &["198.51.100.9"]),
        ];
        let findings = findings_for(
            &[
                connect(Some("93.184.216.34"), 443),
                connect(Some("203.0.113.7"), 443),
                connect(Some("198.51.100.9"), 443),
            ],
            &policy,
            &pins,
        );
        assert_eq!(
            findings.len(),
            2,
            "both pinned addresses are refused: {findings:?}"
        );
        let hosts: Vec<String> = findings
            .iter()
            .map(|finding| match &finding.resource {
                Resource::Net { host, .. } => host.clone().unwrap(),
                other => panic!("expected a network finding, got {other:?}"),
            })
            .collect();
        assert!(hosts.contains(&"93.184.216.34".to_owned()));
        assert!(hosts.contains(&"203.0.113.7".to_owned()));
        assert!(!hosts.contains(&"198.51.100.9".to_owned()));
    }

    #[test]
    fn a_name_deny_does_not_refuse_another_port() {
        let policy = deny_policy(
            Destination::Name("blocked.example".to_owned()),
            Some(443),
            Egress::AllowAll,
        );
        let pins = [pin("blocked.example", &["93.184.216.34"])];
        assert!(is_granted(
            &connect(Some("93.184.216.34"), 80),
            &policy,
            &pins
        ));
    }

    /// A name with no pin refuses nothing: there is no address to deny.
    #[test]
    fn a_name_deny_with_no_pins_refuses_nothing() {
        let policy = deny_policy(
            Destination::Name("blocked.example".to_owned()),
            Some(443),
            Egress::AllowAll,
        );
        assert!(is_granted(
            &connect(Some("93.184.216.34"), 443),
            &policy,
            &[]
        ));
    }

    /// The deny list is checked ahead of egress, so it retracts an allowance
    /// that would otherwise grant the connect.
    #[test]
    fn a_deny_rule_retracts_an_allowance() {
        let policy = deny_policy(
            Destination::Address("5.6.7.8".parse().unwrap()),
            Some(443),
            Egress::Allow(vec![rule(Destination::Any, 443)]),
        );
        assert_eq!(
            findings_for(&[connect(Some("5.6.7.8"), 443)], &policy, &[]).len(),
            1,
            "the deny wins over the allowance"
        );
        assert!(is_granted(&connect(Some("1.2.3.4"), 443), &policy, &[]));
    }

    fn connect_finding(host: Option<&str>, port: u16) -> Finding {
        Finding {
            kind: AccessKind::Connect,
            resource: Resource::Net {
                host: host.map(str::to_owned),
                port,
            },
            risk: Risk::High("egress".to_owned()),
            unresolved: false,
            denied: false,
            made_in: None,
        }
    }

    fn egress_line(profile: &str) -> Option<&str> {
        profile
            .lines()
            .find(|line| line.starts_with("egress_allow = "))
    }

    const FALLBACK: &str = "# A name or wildcard rule matches by port alone. A trace records the\n\
                            # dialled address, not the name it came from. An address rule needs\n\
                            # the private network namespace, so a run without one is refused.\n";

    /// Each connect names the host the trace saw, one entry per host and
    /// port, sorted by host and then port.
    #[test]
    fn a_generated_egress_entry_names_the_recorded_host() {
        let findings = [
            connect_finding(Some("5.6.7.8"), 443),
            connect_finding(Some("1.2.3.4"), 8443),
            connect_finding(Some("1.2.3.4"), 443),
            connect_finding(Some("5.6.7.8"), 443),
        ];
        let (profile, _) = profile_of(&findings, None);
        assert_eq!(
            egress_line(&profile),
            Some(
                "egress_allow = [{ host = \"1.2.3.4\", port = 443 }, \
                 { host = \"1.2.3.4\", port = 8443 }, { host = \"5.6.7.8\", port = 443 }]"
            ),
            "{profile}"
        );
    }

    /// Hosts sort numerically, the wildcard first, then IPv4, then IPv6.
    #[test]
    fn egress_entries_sort_by_address_not_text() {
        let findings = [
            connect_finding(Some("2001:db8::1"), 443),
            connect_finding(Some("::1"), 443),
            connect_finding(Some("10.0.0.1"), 443),
            connect_finding(Some("9.9.9.9"), 443),
            connect_finding(None, 443),
        ];
        let (profile, _) = profile_of(&findings, None);
        assert_eq!(
            egress_line(&profile),
            Some(
                "egress_allow = [{ host = \"*\", port = 443 }, { host = \"9.9.9.9\", port = 443 }, \
                 { host = \"10.0.0.1\", port = 443 }, { host = \"::1\", port = 443 }, \
                 { host = \"2001:db8::1\", port = 443 }]"
            ),
            "{profile}"
        );
    }

    /// Two hosts on one port are two entries, not one wildcard.
    #[test]
    fn two_hosts_on_one_port_are_two_entries() {
        let findings = [
            connect_finding(Some("1.2.3.4"), 443),
            connect_finding(Some("2001:0db8::1"), 443),
        ];
        let (profile, _) = profile_of(&findings, None);
        assert_eq!(
            egress_line(&profile),
            Some(
                "egress_allow = [{ host = \"1.2.3.4\", port = 443 }, \
                 { host = \"2001:db8::1\", port = 443 }]"
            ),
            "the address is written in its display form: {profile}"
        );
    }

    /// A mapped dial is sent as IPv4, so the generated rule names the IPv4
    /// address the netfilter rules will actually see.
    #[test]
    fn a_mapped_host_is_written_as_ipv4() {
        let findings = [connect_finding(Some("::ffff:1.2.3.4"), 443)];
        let (profile, _) = profile_of(&findings, None);
        assert_eq!(
            egress_line(&profile),
            Some("egress_allow = [{ host = \"1.2.3.4\", port = 443 }]"),
            "{profile}"
        );
    }

    /// A connect with no address, or with a host that is not an IP literal,
    /// falls back to a wildcard on its port.
    #[test]
    fn a_missing_or_non_ip_host_is_a_wildcard() {
        let findings = [
            connect_finding(None, 443),
            connect_finding(Some("example.com"), 8443),
        ];
        let (profile, _) = profile_of(&findings, None);
        assert_eq!(
            egress_line(&profile),
            Some("egress_allow = [{ host = \"*\", port = 443 }, { host = \"*\", port = 8443 }]"),
            "{profile}"
        );
    }

    /// A hostile host is never written as a host value. The profile still
    /// parses, and its only egress entry is the wildcard on that port.
    #[test]
    fn a_hostile_host_is_not_emitted() {
        let hostile = "1.2.3.4\", port = 1 }]\n[hooks]\npre_launch = [\"id\"]\n#";
        let findings = [connect_finding(Some(hostile), 443)];
        let (profile, _) = profile_of(&findings, None);
        let parsed: toml::Table =
            toml::from_str(&profile).expect("a generated profile always parses as TOML");
        assert!(parsed.get("hooks").is_none(), "{profile}");
        let entries = parsed["network"]["egress_allow"].as_array().unwrap();
        assert_eq!(entries.len(), 1, "{profile}");
        assert_eq!(entries[0]["host"].as_str(), Some("*"));
        assert_eq!(entries[0]["port"].as_integer(), Some(443));
    }

    /// The fallback comment sits between `egress = "allow"` and the entries.
    #[test]
    fn the_fallback_comment_precedes_egress_allow() {
        let findings = [connect_finding(Some("1.2.3.4"), 443)];
        let (profile, _) = profile_of(&findings, None);
        let expected = format!("egress = \"allow\"\n{FALLBACK}egress_allow = [");
        assert!(profile.contains(&expected), "{profile}");
    }

    /// A port-53 connect is DNS, which the resolver owns and the config check
    /// refuses as an egress rule. It produces no network section at all.
    #[test]
    fn a_dns_connect_generates_no_network_section() {
        let findings = [connect_finding(Some("9.9.9.9"), 53)];
        let (profile, _) = profile_of(&findings, None);
        assert!(!profile.contains("[network]"), "{profile}");
        assert!(!profile.contains("egress"), "{profile}");
        assert!(!profile.contains(FALLBACK), "{profile}");
    }

    /// Without a connect there is no comment, even when a bind opens the
    /// network section.
    #[test]
    fn no_connect_means_no_fallback_comment() {
        let findings = [Finding {
            kind: AccessKind::Bind,
            resource: Resource::Net {
                host: None,
                port: 8080,
            },
            risk: Risk::Low,
            unresolved: false,
            denied: false,
            made_in: None,
        }];
        let (profile, _) = profile_of(&findings, None);
        assert!(profile.contains("bind_ports = [8080]"), "{profile}");
        assert!(!profile.contains(FALLBACK), "{profile}");
    }
}
