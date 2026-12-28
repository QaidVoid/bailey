//! What a policy did not grant a run, and the command that would.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fmt::Write;
use std::path::{Path, PathBuf};

use crate::backend::enforce::{Exit, describe_duration};
use crate::backend::isolation;
use crate::backend::world::{SANDBOX_PATH, World};
use crate::cli::flags::PolicyArgs;
use crate::event::{AccessEvent, AccessKind, Resolution, Resource, Trace};
use crate::launch::firewall::Pin;
use crate::policy::{Access, Egress, FsRule, NetworkMode, Policy};
use crate::proposal::{Host, Proposal};
use crate::reconcile::{Finding, Risk, followed, own_directories, reconcile, secret_in};
use crate::strings::shell_quoted;

/// How many flags are still easier to read than a profile.
const FEW_GRANTS: usize = 8;

/// How many of the accesses of one group are listed.
const LISTED: usize = 20;

/// What was observed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Observation {
    /// An audit, whose paths are those of the host.
    Audit,
    /// A run, whose paths are those inside its sandbox if it was isolated.
    Run { is_isolated: bool },
}

/// What a policy did not grant.
pub(crate) struct Ungranted {
    pub findings: Vec<Finding>,
    /// The files an audit was to write that only a run has a place for.
    provided: Vec<Finding>,
    /// The current directory, where the target could not see it and there are
    /// no findings.
    hidden: Option<Finding>,
}

/// The accesses in `trace`, of a run of `program`, that `policy` does not grant
/// and a run does not provide itself.
pub(crate) fn ungranted(
    trace: &Trace,
    policy: &Policy,
    program: &Path,
    pins: &[Pin],
    observation: Observation,
) -> Ungranted {
    let is_isolated = observation == Observation::Run { is_isolated: true };
    let mut provided = policy.clone();
    let rules = &mut provided.filesystem;
    rules.retain(|rule| made_in(trace, &rule.path).is_none());
    let world = World::derive(program, policy, is_isolated);
    let storage = world.home_host.iter().filter(|_| !is_isolated);
    let project = policy.workspace.overlay.iter();
    for path in storage.chain(&world.terminal).chain(project) {
        provided.filesystem.push(FsRule {
            path: path.clone(),
            access: Access::READ | Access::WRITE,
            at: None,
        });
    }
    for rule in provided.filesystem.iter_mut().filter(|_| is_isolated) {
        rule.path = rule.visible().clone();
    }
    let published = &policy.network.publish_ports;
    provided.network.bind_ports.extend(published);

    let events: Vec<AccessEvent> = match is_isolated {
        true => {
            let events = trace.events.iter();
            events.map(|event| meant(event, &world)).collect()
        }
        false => trace.events.clone(),
    };
    let own = own_directories(program);
    let mut findings = reconcile(&events, &provided, pins, &own);
    for finding in &mut findings {
        if let Resource::Path(path) = &finding.resource {
            finding.made_in = made_in(trace, path);
        }
    }
    let hidden = hidden_directory(&world).filter(|_| is_isolated);
    let is_private = is_isolated && policy.network.mode != NetworkMode::Host;
    let has_egress = policy.network.egress != Egress::DenyAll;
    let inside = match observation {
        Observation::Audit if isolation::available() => World::derive(program, policy, true),
        _ => world,
    };
    let is_own = |path: &Path| own.iter().any(|dir| path.starts_with(dir));
    let mut left_to_a_run = Vec::new();
    findings.retain_mut(|finding| match &finding.resource {
        Resource::Path(path) if is_isolated && is_held(&inside, finding.kind, path) => false,
        Resource::Path(path) if is_own(path) || !serves(&inside, finding.kind, path) => true,
        Resource::Path(_) => {
            if observation == Observation::Audit && finding.kind == AccessKind::Write {
                left_to_a_run.push(finding.clone());
            }
            false
        }
        Resource::Net { port: 53, .. } if is_private && !has_egress => {
            finding.risk = Risk::High("the lookup of a name, which needs network egress".into());
            true
        }
        Resource::Net { host, port } => !(is_private && is_provided(host.as_deref(), *port)),
    });
    let hidden = hidden.filter(|_| !findings.iter().any(is_refused));
    let hidden = hidden.and_then(|dir| {
        let event = AccessEvent {
            kind: AccessKind::Read,
            resource: Resource::Path(dir.clone()),
            pid: 0,
            timestamp_ns: 0,
            resolution: Resolution::Absolute,
        };
        let mut finding = reconcile(&[event], &provided, pins, &own).pop()?;
        if !is_own(&dir) {
            finding.risk = Risk::High("too wide to grant as a whole".into());
        }
        Some(finding)
    });
    Ungranted {
        findings,
        provided: left_to_a_run,
        hidden,
    }
}

/// The directory that the run in `trace` made `path` in, if it did. That is the
/// nearest one above that was there when the run began.
fn made_in(trace: &Trace, path: &Path) -> Option<PathBuf> {
    let began = trace.began?;
    let is_made = |path: &Path| match path.symlink_metadata() {
        Ok(meta) => meta.created().is_ok_and(|created| created >= began),
        Err(_) => trace.events.iter().any(|event| {
            event.kind == AccessKind::Write
                && matches!(&event.resource, Resource::Path(it) if it.starts_with(path))
        }),
    };
    let mut above = path.ancestors().skip(1);
    is_made(path)
        .then(|| above.find(|dir| !is_made(dir)))?
        .map(Path::to_path_buf)
}

/// Whether `finding` is more than a look for something that does not exist.
fn is_refused(finding: &Finding) -> bool {
    match &finding.resource {
        Resource::Path(path) => {
            finding.denied
                || finding.unresolved
                || finding.kind == AccessKind::Write
                || path.symlink_metadata().is_ok()
        }
        Resource::Net { .. } => true,
    }
}

/// The current directory, where a target in `world` cannot see it and begins in
/// its private home.
fn hidden_directory(world: &World) -> Option<PathBuf> {
    let current = std::env::current_dir().ok()?;
    (world.cwd == world.home_inside && current != world.cwd).then_some(current)
}

/// `event` as it was meant where the target could not see the current
/// directory: a path that its private home does not have names one there.
fn meant(event: &AccessEvent, world: &World) -> AccessEvent {
    let mut event = event.clone();
    if let (Some(dir), Resource::Path(path)) = (hidden_directory(world), &event.resource)
        && let Ok(rest) = path.strip_prefix(&world.home_inside)
        && !is_held(world, event.kind, path)
        && (event.resolution == Resolution::Userspace || !is_there(event.kind, path))
        && is_there(event.kind, &dir.join(rest))
    {
        event.resource = Resource::Path(dir.join(rest));
    }
    event
}

/// Whether the private home of a run that was isolated has what an access of
/// `path` needs.
fn is_held(world: &World, kind: AccessKind, path: &Path) -> bool {
    let rest = path.strip_prefix(&world.home_inside).ok();
    let held = world.home_host.as_ref().zip(rest);
    held.is_some_and(|(home, rest)| is_there(kind, &home.join(rest)))
}

/// Whether `path` exists, or the directory to create it in where that is enough.
fn is_there(kind: AccessKind, path: &Path) -> bool {
    let exists = |path: &Path| path.symlink_metadata().is_ok();
    exists(path) || kind == AccessKind::Write && path.parent().is_some_and(exists)
}

/// Whether a run in `world` has something of its own at `path`, and the host
/// has nothing there that it could want.
fn serves(world: &World, kind: AccessKind, path: &Path) -> bool {
    let home = world.home_host.is_some().then_some(&*world.home_inside);
    if home.is_some_and(|home| path.starts_with(home) && path != home) {
        return !is_there(kind, path);
    }
    let tmp = world.private_tmp.then_some(Path::new("/tmp"));
    let shm = world.private_shm.then_some(Path::new("/dev/shm"));
    [home, tmp, shm].into_iter().flatten().any(|root| {
        root.starts_with(path) || path.starts_with(root) && path.symlink_metadata().is_err()
    })
}

/// Whether a connection stays in the private network of a run, or is to the
/// resolver there.
fn is_provided(host: Option<&str>, port: u16) -> bool {
    let address = host.and_then(|host| host.parse::<std::net::IpAddr>().ok());
    port == 53 || address.is_some_and(|address| address.to_canonical().is_loopback())
}

/// A command that was run, as the words that repeat it.
pub(crate) struct Invocation {
    policy: Option<Vec<String>>,
    /// The flags that only `bailey run` has.
    run: Vec<String>,
    command: Option<Vec<String>>,
}

impl Invocation {
    pub(crate) fn new(policy: &PolicyArgs, run: Vec<String>, command: &[OsString]) -> Self {
        let words = command.iter().map(|word| word.to_str().map(str::to_owned));
        Self {
            policy: policy.words(),
            run,
            command: words.collect(),
        }
    }

    /// The command line that runs it again with `more` before the target.
    pub(crate) fn again(&self, more: &str) -> Option<String> {
        let flags = self.policy.as_ref()?.iter().chain(&self.run);
        self.line("bailey run", flags, more)
    }

    fn line<'a>(
        &'a self,
        start: &str,
        flags: impl Iterator<Item = &'a String>,
        more: &str,
    ) -> Option<String> {
        let mut line = start.to_owned();
        for word in flags {
            line = format!("{line} {}", shell_quoted(word));
        }
        line.push_str(more);
        for word in self.command.as_ref()? {
            line = format!("{line} {}", shell_quoted(word));
        }
        Some(line)
    }

    /// The commands that record it and make a profile of the record, which is
    /// in `trace` where it was made already.
    fn profile(&self, trace: Option<&Path>) -> Option<String> {
        let policy = self.policy.as_ref()?;
        let record = match trace {
            Some(_) => String::new(),
            None => self.line("bailey audit", policy.iter(), " --save-trace trace.json")? + "\n  ",
        };
        let trace = trace.unwrap_or(Path::new("trace.json")).to_str()?;
        let flags: String = policy
            .iter()
            .map(|word| format!(" {}", shell_quoted(word)))
            .collect();
        let target = self.command.as_ref()?.first()?;
        Some(format!(
            "{record}bailey profile generate{flags} --trace {} --target {}",
            shell_quoted(trace),
            shell_quoted(target)
        ))
    }
}

/// What a policy did not grant, for a person to act on.
pub(crate) struct Explanation {
    proposal: Proposal,
    /// The accesses that a person has to judge, with the reason.
    judged: Vec<(Finding, String)>,
    refused: Vec<(Finding, String)>,
    unplaced: Vec<(Finding, String)>,
    /// The paths that were looked for and do not exist.
    missing: usize,
    provided: Vec<(Finding, String)>,
    /// Whether the target did not see the current directory, and nothing else
    /// was refused.
    is_hidden: bool,
}

impl Explanation {
    pub(crate) fn of(ungranted: Ungranted) -> Self {
        let Ungranted {
            mut findings,
            provided,
            hidden,
        } = ungranted;
        let is_hidden = hidden.is_some();
        findings.extend(hidden);
        let exists = |path: &Path| path.symlink_metadata().is_ok();
        let created: BTreeSet<Resource> = findings
            .iter()
            .filter(|finding| finding.kind == AccessKind::Write)
            .map(|finding| finding.resource.clone())
            .collect();
        let mut missing = BTreeSet::new();
        let mut open = Vec::new();
        let mut judged = Vec::new();
        let mut refused = Vec::new();
        let mut unplaced = Vec::new();
        for finding in findings {
            let absent = match &finding.resource {
                Resource::Path(path) if !finding.unresolved && !exists(path) => Some(path),
                _ => None,
            };
            if finding.denied {
                refused.push((finding, String::new()));
            } else if finding.unresolved {
                unplaced.push((finding, String::new()));
            } else if let Some(path) = absent
                && !created.contains(&finding.resource)
            {
                missing.insert(path.clone());
            } else if let Risk::High(reason) = &finding.risk {
                let reason = reason.clone();
                judged.push((finding, reason));
            } else if let Resource::Path(path) = &finding.resource
                && path.to_str().is_none()
            {
                let reason = "its name is not UTF-8, so no flag can name it".to_owned();
                judged.push((finding, reason));
            } else {
                open.push(finding);
            }
        }
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let host = Host {
            home: home.as_deref(),
            exists: &exists,
            secret_in: &secret_in,
            judged: judged
                .iter()
                .filter_map(|(finding, _)| match &finding.resource {
                    Resource::Path(path) => Some(followed(path)),
                    Resource::Net { .. } => None,
                })
                .collect(),
        };
        let mut proposal = Proposal::of(&open, &host);
        for (path, reason) in std::mem::take(&mut proposal.withheld) {
            let resource = Resource::Path(path);
            let withheld = open.iter().filter(|finding| finding.resource == resource);
            judged.extend(withheld.map(|finding| (finding.clone(), reason.to_string())));
        }
        Self {
            proposal,
            judged,
            refused,
            unplaced,
            missing: missing.len(),
            provided: provided
                .into_iter()
                .map(|finding| (finding, String::new()))
                .collect(),
            is_hidden,
        }
    }

    /// Whether nothing that exists was refused.
    fn is_empty(&self) -> bool {
        self.grants().is_empty()
            && self.judged.is_empty()
            && self.refused.is_empty()
            && self.unplaced.is_empty()
    }

    /// Each path to grant, with its access, its flag, and what it stands for.
    fn grants(&self) -> Vec<(&'static str, &'static str, &Path, &BTreeSet<PathBuf>)> {
        let Proposal {
            read,
            write,
            execute,
            ..
        } = &self.proposal;
        let kinds = [
            ("read", "--allow-read", read),
            ("write", "--allow-write", write),
            ("execute", "--allow-exec", execute),
        ];
        kinds
            .into_iter()
            .flat_map(|(verb, flag, grants)| {
                let paths = grants.paths.iter();
                paths.map(move |(path, observed)| (verb, flag, path.as_path(), observed))
            })
            .collect()
    }

    /// What happened in a run that ended with `exit`, the command that would
    /// have worked, and what is left out of it, said by `who`. `trace` is where
    /// a record of the run was saved.
    pub(crate) fn told(
        &self,
        who: &str,
        exit: Exit,
        run: &Invocation,
        trace: Option<&Path>,
    ) -> String {
        let hint = command_not_found(exit).map_or(String::new(), |hint| format!("{hint}\n"));
        let is_failure = exit.code != 0;
        let said = if self.is_hidden {
            format!(
                "{}. It began in its home, because the policy does not grant the current \
                 directory.",
                ending(exit)
            )
        } else if self.is_empty() && is_failure && !self.provided.is_empty() {
            format!("{}, and it tried what only a run provides.", ending(exit))
        } else if self.is_empty() {
            all_granted(exit)
        } else {
            let limit = match exit.code {
                0 => "",
                _ => " It may need more once it gets further.",
            };
            let ending = ending(exit);
            format!("{ending}, and the policy did not grant all that it tried.{limit}")
        };
        let mut text = format!("{who}: {said}\n{hint}{}", self.commands(run, trace));
        if is_failure && !self.provided.is_empty() {
            text.push_str(&listed(
                "Provided by a run, which has a home and a /tmp of its own, and not by an audit",
                &self.provided,
            ));
            if self.grants().is_empty()
                && let Some(command) = run.again(" --explain")
            {
                let _ = write!(
                    text,
                    "\nThis shows what a run needs beyond it:\n  {command}\n"
                );
            }
        }
        text
    }

    fn commands(&self, run: &Invocation, trace: Option<&Path>) -> String {
        let mut text = String::new();
        let grants = self.grants();
        if !grants.is_empty() {
            let flags: String = grants
                .iter()
                .map(|(_, flag, path, _)| format!(" {flag} {}", spelled(path)))
                .collect();
            let (what, commands) = match grants.len() > FEW_GRANTS {
                true => ("These commands make a profile of it", run.profile(trace)),
                false => ("This command grants it", run.again(&flags)),
            };
            let is_listed = grants.len() > FEW_GRANTS || commands.is_none();
            text.push_str(&match &commands {
                Some(commands) => format!("\n{what}:\n  {commands}\n"),
                None => "\nNo command can be printed, because this one has a word that is not \
                         UTF-8.\n"
                    .to_owned(),
            });
            let lines: Vec<String> = grants
                .iter()
                .map(|(verb, _, path, observed)| (verb, path, stands_for(path, observed)))
                .filter(|(_, _, stands_for)| is_listed || !stands_for.is_empty())
                .map(|(verb, path, stands_for)| {
                    format!("  {verb:<8} {}{stands_for}\n", spelled(path))
                })
                .collect();
            if !lines.is_empty() {
                let title = match commands {
                    Some(_) => "What it grants",
                    None => "What the policy would have to grant",
                };
                let _ = write!(text, "\n{title}:\n{}", lines.concat());
            }
        }
        let groups = [
            ("Left out, for you to judge", &self.judged),
            (
                "Refused by a denial or a read-only path in the policy, whatever it grants",
                &self.refused,
            ),
            (
                "Relative paths whose directory could not be read",
                &self.unplaced,
            ),
        ];
        for (title, group) in groups {
            if !group.is_empty() {
                text.push_str(&listed(title, group));
            }
        }
        if self.missing > 0 {
            let paths = match self.missing {
                1 => "1 path that does not exist, which needs no grant".to_owned(),
                more => format!("{more} paths that do not exist, which need no grant"),
            };
            let _ = write!(text, "\nIt also looked for {paths}.\n");
        }
        text
    }
}

fn listed(title: &str, group: &[(Finding, String)]) -> String {
    let mut text = format!("\n{title}:\n");
    for (finding, reason) in group.iter().take(LISTED) {
        let _ = writeln!(text, "{}", described(finding, reason));
    }
    if group.len() > LISTED {
        let _ = writeln!(text, "  and {} more", group.len() - LISTED);
    }
    text
}

/// What a grant of `path` covers, where that is not the access itself.
fn stands_for(path: &Path, observed: &BTreeSet<PathBuf>) -> String {
    let mut created = observed
        .iter()
        .filter(|path| path.symlink_metadata().is_err());
    if let Some(first) = created.next() {
        let first = spelled(first);
        return match created.count() {
            0 => format!("  to create {first}"),
            more => format!("  to create {first} and {more} more"),
        };
    }
    match observed.len() {
        1 if observed.contains(path) => String::new(),
        1 => "  for 1 path in it".to_owned(),
        paths => format!("  for {paths} paths in it"),
    }
}

fn described(finding: &Finding, reason: &str) -> String {
    let kind = match finding.kind {
        AccessKind::Read => "read",
        AccessKind::Write => "write",
        AccessKind::Execute => "execute",
        AccessKind::Connect => "connect",
        AccessKind::Bind => "bind",
    };
    let what = match &finding.resource {
        Resource::Path(path) if finding.unresolved => path.display().to_string(),
        Resource::Path(path) => spelled(path),
        Resource::Net { host: None, port } => format!("port {port}"),
        Resource::Net {
            host: Some(host),
            port,
        } if host.contains(':') => format!("[{host}]:{port}"),
        Resource::Net {
            host: Some(host),
            port,
        } => format!("{host}:{port}"),
    };
    match reason.is_empty() {
        true => format!("  {kind:<8} {what}"),
        false => format!("  {kind:<8} {what}  ({reason})"),
    }
}

/// The shortest way to write `path` for a shell in the current directory.
fn spelled(path: &Path) -> String {
    let text = |path: &Path| shell_quoted(&path.to_string_lossy());
    let beneath = |dir: Option<PathBuf>, prefix: &str| {
        let rest = path.strip_prefix(dir?).ok()?;
        match rest.as_os_str().is_empty() {
            true => Some(prefix.to_owned()),
            false => Some(format!("{prefix}/{}", text(rest))),
        }
    };
    beneath(std::env::current_dir().ok(), ".")
        .or_else(|| beneath(std::env::var_os("HOME").map(PathBuf::from), "~"))
        .unwrap_or_else(|| text(path))
}

/// How a run ended, as the start of a sentence about its accesses.
fn ending(exit: Exit) -> String {
    match (exit.timed_out, exit.signal) {
        (Some(timeout), _) => format!(
            "the run was ended by its timeout of {}",
            describe_duration(timeout)
        ),
        (None, Some(signal)) => format!("the program was ended by signal {signal}"),
        (None, None) => format!("the program exited {}", exit.code),
    }
}

/// What the accesses of a run that ended so say about its policy, where
/// everything was granted.
///
/// From a run that worked, that is the answer everyone wants. From one that
/// failed it reads like a clean bill of health, which is the worst way for
/// this to be wrong.
fn all_granted(exit: Exit) -> String {
    if exit.code == 0 {
        return "every access was granted, so the policy did not get in the way".into();
    }
    format!(
        "{}, and every access that was recorded before that was granted. This does not say that \
         the policy is sufficient, since the run did not do its work. Making, moving, linking \
         and removing files is not recorded, and needs --allow-write for their directory.",
        ending(exit)
    )
}

/// Explain the status a shell returns for a program it could not find.
///
/// The way to get it here is an interpreter: a `#!/usr/bin/env foo` script whose
/// `foo` lives under the home, which the built `PATH` does not name. Nothing is
/// recorded for it either, because a program that never looks somewhere never
/// opens anything there.
fn command_not_found(exit: Exit) -> Option<String> {
    (exit.code == 127 && exit.signal.is_none()).then(|| {
        format!(
            "127 is what a shell returns for a program it could not find, and nothing is \
             recorded for a path that was never looked at. The sandbox PATH is \
             `{SANDBOX_PATH}`, so an interpreter installed under your home is not on it. Grant \
             its directory and pass PATH through, or name it by absolute path."
        )
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn told_of_nothing(code: i32, timed_out: Option<Duration>) -> String {
        let exit = Exit {
            code,
            signal: None,
            timed_out,
        };
        let run = Invocation::new(&PolicyArgs::default(), Vec::new(), &["true".into()]);
        let nothing = Ungranted {
            findings: Vec::new(),
            provided: Vec::new(),
            hidden: None,
        };
        Explanation::of(nothing).told("audit", exit, &run, None)
    }

    #[test]
    fn a_timeout_does_not_read_as_the_failure_of_the_target() {
        let said = told_of_nothing(124, Some(Duration::from_secs(5)));
        assert!(said.contains("timeout of 5s"), "{said}");
        assert!(!said.contains("exited 124"), "{said}");
    }

    #[test]
    fn a_clean_trace_from_a_failed_run_is_not_a_clean_bill_of_health() {
        assert_eq!(
            told_of_nothing(0, None),
            "audit: every access was granted, so the policy did not get in the way\n"
        );
        let failed = told_of_nothing(1, None);
        assert!(failed.contains("did not do its work"), "{failed}");
        assert!(!failed.contains("127 is what"), "{failed}");
        let missing = told_of_nothing(127, None);
        assert!(missing.contains("did not do its work"), "{missing}");
        assert!(missing.contains(SANDBOX_PATH), "{missing}");
    }
}
