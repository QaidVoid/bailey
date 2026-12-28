//! The start of a run, and the wait for its end.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::backend::Target;
use crate::backend::audit::{ObserverChoice, record};
use crate::backend::enforce::{EnforceBackend, Outcome, Summary};
use crate::backend::isolation;
use crate::backend::report::RunReport;
use crate::event::Trace;
use crate::hooks::Lifecycle;
use crate::launch::Launch;
use crate::launch::firewall::Pin;
use crate::launch::network::{Prepared, prepare_network, proxy_guard_limit};
use crate::launch::status;
use crate::policy::Policy;
use crate::registry::Claim;

/// How a run is started, beside what its policy says.
#[derive(Debug, Default)]
pub(crate) struct Options {
    pub no_isolate: bool,
    pub summary: Summary,
    pub verbose: bool,
    pub timeout: Option<Duration>,
    /// Writable paths granted on the caller's behalf.
    pub implicit_write: Vec<PathBuf>,
    pub claim: Option<Arc<Claim>>,
    /// Give the target the user's terminal itself.
    pub no_terminal: bool,
    /// Whether what the target accesses is recorded.
    pub is_observed: bool,
}

/// How a run ended.
pub(crate) enum Ended {
    /// The process that made the network of the run saw it end, and reports it.
    /// This one only passes the status on.
    Elsewhere(i32),
    Here {
        outcome: Outcome,
        report: Box<RunReport>,
        /// What the target accessed, where it was observed.
        observed: Option<Box<Observed>>,
    },
}

/// What was recorded of a run, and the addresses its policy names stood for.
pub(crate) struct Observed {
    pub trace: Trace,
    pub pins: Vec<Pin>,
}

impl Ended {
    /// The status bailey exits with.
    pub(crate) fn code(&self) -> i32 {
        match self {
            Self::Elsewhere(code) => *code,
            Self::Here { outcome, .. } => outcome.code(),
        }
    }
}

/// Start `launch` as `options` say, and wait for it to end.
pub(crate) fn start(launch: &mut Launch, options: Options) -> anyhow::Result<Ended> {
    let mounts = std::mem::take(&mut launch.policy.fuse);
    if !mounts.is_empty() && (options.no_isolate || !isolation::available()) {
        anyhow::bail!(
            "the policy names fuse mounts, which need namespace isolation to be placed; \
             run without --no-isolate, or remove the [[fuse]] entries"
        );
    }
    let hooks = Lifecycle::of(&launch.hooks)?.mounting(mounts);
    let ended = within(&hooks, &mut launch.policy, &launch.target, options);
    match &ended {
        Ok(Ended::Here { outcome, .. }) => hooks.exited(outcome.exit.code),
        Ok(Ended::Elsewhere(_)) => {}
        Err(error) => hooks.exited(status::of(error)),
    }
    ended
}

/// Start `target` between the hooks that belong to the run.
fn within(
    hooks: &Lifecycle,
    policy: &mut Policy,
    target: &Target,
    options: Options,
) -> anyhow::Result<Ended> {
    let announce = matches!(options.summary, Summary::Text | Summary::Established);
    let prepared = prepare_network(
        policy,
        proxy_guard_limit(options.no_isolate),
        announce,
        hooks,
    )?;
    let ground = match prepared {
        Prepared::Elsewhere(code) => return Ok(Ended::Elsewhere(code)),
        Prepared::Here(ground) => ground,
    };
    hooks.leave_signals()?;
    let backend = EnforceBackend {
        mounted: hooks.places(),
        isolate: !options.no_isolate,
        summary: options.summary,
        verbose: options.verbose,
        timeout: options.timeout,
        implicit_write: options.implicit_write,
        claim: options.claim,
        own_terminal: !options.no_terminal,
        ..ground.backend
    };
    if options.is_observed {
        let pins = backend.pins.clone();
        let recorded = record(ObserverChoice::Auto, backend, policy, target, |_| {})?;
        return Ok(Ended::Here {
            outcome: recorded.outcome,
            report: Box::new(recorded.report),
            observed: Some(Box::new(Observed {
                trace: recorded.trace,
                pins,
            })),
        });
    }
    let mut run = backend.spawn(policy, target)?;
    Ok(Ended::Here {
        outcome: run.wait()?,
        report: Box::new(run.report().clone()),
        observed: None,
    })
}
