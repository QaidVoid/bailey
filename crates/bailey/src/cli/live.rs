//! Runs that are alive: their registration, `bailey ps` and `bailey kill`.

use std::ffi::OsString;
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use nix::sys::signal::Signal;

use crate::backend::enforce::Reach;
use crate::backend::world;
use crate::registry::{self, Claim, Live};
use crate::{environment, workspace};

/// Register a run of `program` under `name`, or under a name derived from the
/// program.
///
/// A run that was not given a name goes on without one, with a note, where it
/// cannot be registered.
pub(crate) fn register(
    name: Option<&str>,
    program: &Path,
    command: &[OsString],
) -> anyhow::Result<Option<Arc<Claim>>> {
    let reason = if world::inside_sandbox() {
        "it runs inside a sandbox".to_owned()
    } else {
        let claimed = registry::directory().and_then(|dir| match name {
            Some(name) => Claim::named(&dir, name, command),
            None => Claim::derived(&dir, program, command),
        });
        match (claimed, name) {
            (Ok(Some(claim)), _) => return Ok(Some(Arc::new(claim))),
            (Ok(None), Some(name)) if registry::find(name).is_some() => anyhow::bail!(
                "a live run is already named `{name}`; `bailey ps` lists it, and \
                 `bailey kill {name}` ends it"
            ),
            (Ok(None), Some(name)) => anyhow::bail!(
                "the name `{name}` is still held by a run that cannot be listed, \
                 because its bailey process was killed or was started from a \
                 program of another name, until its target exits"
            ),
            (Ok(None), None) => "every name derived from its target is taken".to_owned(),
            (Err(error), _) => format!("no private registry directory could be used: {error}"),
        }
    };
    if let Some(name) = name {
        anyhow::bail!("the run cannot be named `{name}`: {reason}");
    }
    unregistered(&reason);
    Ok(None)
}

pub(crate) fn unregistered(reason: &str) {
    eprintln!(
        "bailey: note: this run is not registered, so `bailey ps` does not list it: {reason}"
    );
}

/// A live run or environment as `bailey ps` reports it.
#[derive(serde::Serialize)]
pub(crate) struct Listed {
    pub kind: Kind,
    pub name: String,
    /// The process that started a run, or the first one of an environment.
    pub pid: u32,
    pub target_pid: Option<u32>,
    pub started: u64,
    pub deadline: Option<u64>,
    pub isolated: Option<bool>,
    pub command: Vec<String>,
    pub cwd: String,
}

/// What a [`Listed`] is.
#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Kind {
    Run,
    Environment,
}

impl From<Live> for Listed {
    fn from(live: Live) -> Self {
        let record = live.record;
        let running = record.running.as_ref();
        Self {
            kind: Kind::Run,
            name: live.name,
            pid: record.owner.pid,
            target_pid: running.map(|running| running.target.pid),
            started: record.started,
            deadline: running.and_then(|running| running.deadline),
            isolated: running.map(|running| running.init.is_some()),
            command: record.command,
            cwd: record.cwd,
        }
    }
}

pub(crate) fn cmd_ps(json: bool) -> anyhow::Result<i32> {
    let mut runs: Vec<Listed> = registry::list()?.into_iter().map(Listed::from).collect();
    if environment::refuse_caller().is_ok() {
        match environment::running() {
            Ok(running) => runs.extend(running),
            Err(error) => {
                eprintln!("bailey: warning: the environments cannot be listed: {error}");
            }
        }
    }
    if json {
        println!("{}", serde_json::to_string(&runs)?);
        return Ok(0);
    }
    let now = registry::unix_time(SystemTime::now());
    println!(
        "{:<20} {:>8} {:>8} {:>8} {:>8} {:<8} COMMAND",
        "NAME", "PID", "TARGET", "UPTIME", "LEFT", "ISOLATED"
    );
    for run in &runs {
        let environment = run.kind == Kind::Environment;
        let target = match run.target_pid {
            Some(pid) => pid.to_string(),
            None if environment => "-".into(),
            None => "starting".into(),
        };
        let command = if environment {
            format!(
                "(environment for {})",
                workspace::layer::shown(Path::new(&run.cwd))
            )
        } else {
            printable(&run.command)
        };
        let left = run
            .deadline
            .map_or("-".into(), |at| rough_duration(at.saturating_sub(now)));
        let isolated = match run.isolated {
            Some(true) => "yes",
            Some(false) => "no",
            None => "-",
        };
        println!(
            "{:<20} {:>8} {target:>8} {:>8} {left:>8} {isolated:<8} {}",
            run.name,
            run.pid,
            rough_duration(now.saturating_sub(run.started)),
            command
        );
    }
    Ok(0)
}

/// A number of seconds in its two largest units.
pub(crate) fn rough_duration(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs}s"),
        60..3600 => format!("{}m{:02}s", secs / 60, secs % 60),
        3600..86400 => format!("{}h{:02}m", secs / 3600, secs % 3600 / 60),
        _ => format!("{}d{:02}h", secs / 86400, secs % 86400 / 3600),
    }
}

/// A command on one line, with every argument a terminal could act on escaped.
fn printable(command: &[String]) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_./=:,@%+".contains(c);
    let shown: Vec<String> = command
        .iter()
        .map(|argument| match argument {
            argument if !argument.is_empty() && argument.chars().all(plain) => argument.clone(),
            argument => format!("{argument:?}"),
        })
        .collect();
    shown.join(" ")
}

pub(crate) fn cmd_kill(name: &str, signal: Option<Signal>) -> anyhow::Result<i32> {
    let Some(run) = registry::find(name) else {
        if !environment::exists(name) {
            anyhow::bail!("no live run or environment is named {name:?}");
        }
        if signal.is_some() {
            anyhow::bail!(
                "{name:?} is an environment, whose processes cannot be signalled by its name; \
                 end them all with `bailey env stop {name}`"
            );
        }
        if !environment::stop(name)? {
            anyhow::bail!("the environment {name:?} is not running");
        }
        return Ok(0);
    };
    let refused = |refusal| anyhow::anyhow!("{name:?} was not signalled: {refusal}");
    if let Some(signal) = signal {
        run.signal(signal as i32).map_err(refused)?;
    } else if let Reach::Target(reason) = run.kill().map_err(refused)? {
        eprintln!(
            "bailey: warning: only the target process of `{name}` was killed, so \
             processes it started may survive: {reason}"
        );
    }
    Ok(0)
}
