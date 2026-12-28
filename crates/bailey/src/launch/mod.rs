//! What happens between a command and its target: the policy is resolved, the
//! network is prepared, and the helpers of a run are started.

pub(crate) mod broker;
pub(crate) mod firewall;
pub(crate) mod helpers;
pub(crate) mod namespace;
pub(crate) mod network;
pub(crate) mod pipes;
pub(crate) mod report;
pub(crate) mod root;
pub(crate) mod signals;
pub(crate) mod start;
pub(crate) mod status;
pub(crate) mod target;

use std::path::{Path, PathBuf};

use crate::backend::Target;
use crate::cli::flags::{PolicyArgs, WorkspaceArgs};
use crate::config::{self, Origin, Resolved, Source};
use crate::hooks::Hooks;
use crate::launch::target::{implicit_dir_layer, implicit_target_layer, select_profiles};
use crate::policy::{Policy, behind_links};
use crate::profiles;
use crate::workspace::resolved;

/// What a command starts, and what it is started under.
#[derive(Debug)]
pub(crate) struct Launch {
    pub target: Target,
    /// The profiles above the floor, lowest precedence first.
    pub profiles: Vec<String>,
    /// The config files that were found, whether or not they apply.
    pub sources: Vec<Source>,
    pub policy: Policy,
    pub hooks: Hooks,
}

/// What a [`Launch`] is resolved from, beside its target.
pub(crate) struct Request<'a> {
    /// The profiles the caller named, lowest precedence first.
    pub profiles: &'a [String],
    /// The config file the caller named.
    pub config: Option<&'a Path>,
    /// What that file held when it was recorded, which then applies instead of
    /// what it holds now.
    pub recorded: Option<&'a str>,
    /// The layers the flags of the caller describe.
    pub flags: &'a [(&'static str, String)],
    /// A directory granted on the caller's behalf.
    pub dir: Option<&'a Path>,
}

impl Launch {
    /// Resolve what `flags` ask for `target`, granting `dir` on the caller's
    /// behalf.
    pub(crate) fn of(
        target: Target,
        flags: &PolicyArgs,
        dir: Option<&Path>,
    ) -> anyhow::Result<Self> {
        let profiles = select_profiles(&flags.profile, &target.program)?;
        let request = Request {
            profiles: &profiles,
            config: flags.config.as_deref(),
            recorded: None,
            flags: &flags.layers()?,
            dir,
        };
        Self::resolve(target, &request)
    }

    /// Work on the project as `flags` say, and have the target change none of the
    /// files its policy came from. In an overlay the user is asked about a change.
    pub(crate) fn work_in(&mut self, flags: &WorkspaceArgs) -> anyhow::Result<()> {
        flags.apply(&mut self.policy.workspace)?;
        let project = self.policy.workspace.overlay.as_deref().map(resolved);
        let mut policy = self.policy.clone();
        policy.grant_real_home();
        for source in self.sources.iter().filter(|source| source.applies()) {
            let file = resolved(&source.path);
            warn_if_replaceable(&policy, source);
            if !project.as_ref().is_some_and(|dir| file.starts_with(dir)) {
                policy.keep(&file);
            }
        }
        self.policy.read_only = policy.read_only;
        Ok(())
    }

    /// Resolve the policy for `target`.
    ///
    /// The implicit grants are the lowest layer, so that any other can retract
    /// them. Above them are the profiles, the config files and the flags, and
    /// what they add up to is validated last.
    pub(crate) fn resolve(target: Target, request: &Request) -> anyhow::Result<Self> {
        let program = &target.program;
        let implicit = implicit_target_layer(program);
        let implicit_dir = request.dir.map(implicit_dir_layer);
        let floor = profiles::floor();
        let mut bases = vec![("implicit:target", implicit.as_str(), Origin::Explicit)];
        bases.extend(
            implicit_dir
                .iter()
                .map(|layer| ("implicit:cwd", layer.as_str(), Origin::Explicit)),
        );
        bases.push((&floor.label, &floor.toml, Origin::Profile));
        let flags: Vec<_> = request
            .flags
            .iter()
            .map(|(label, toml)| (*label, toml.as_str()))
            .collect();
        let mut sources = config::sources(program, request.config);
        if let (Some(text), Some(named)) = (request.recorded, sources.last_mut()) {
            named.recorded(text);
        }
        let Resolved {
            mut policy,
            hooks,
            profiles,
        } = config::resolve_layers(&bases, request.profiles, program, &sources, &flags)?;
        policy.follow(Path::new("/etc/resolv.conf"));
        Ok(Self {
            target,
            profiles,
            sources,
            policy,
            hooks,
        })
    }

    /// Report every config that was found but does not apply.
    ///
    /// A run proceeds with the narrower policy rather than failing, so this
    /// report is the only thing that connects "the program cannot read its own
    /// directory" to the file that would have granted it.
    pub(crate) fn report_rejected(&self) {
        for source in &self.sources {
            let Some(rejected) = &source.rejected else {
                continue;
            };
            eprintln!(
                "bailey: not applying `{}`: {}",
                source.path.display(),
                rejected.reason()
            );
            if let Some(remedy) = rejected.remedy(&source.path) {
                eprintln!("bailey:   {remedy}");
            }
        }
    }

    /// Warn when the policy denies the target itself, which would otherwise
    /// surface only as an opaque permission error when it is executed.
    pub(crate) fn warn_if_denied(&self) {
        let program = target::absolute(&self.target.program);
        let real = program.canonicalize();
        let withheld = |path: &PathBuf| {
            let place = behind_links(path);
            let behind =
                place.is_ok_and(|place| real.as_ref().is_ok_and(|it| it.starts_with(place)));
            program.starts_with(path) || behind
        };
        if self.policy.denied.iter().any(withheld) {
            eprintln!(
                "bailey: warning: the policy denies the target `{}`; it will not start",
                program.display()
            );
        }
    }
}

/// A target without arguments, in the working directory.
pub(crate) fn bare(program: PathBuf) -> Target {
    Target {
        program,
        args: Vec::new(),
        cwd: None,
    }
}

/// Warn when a named config is reached through a link that a target under `policy`
/// can replace. One that was found has to be trusted again once it leads elsewhere.
fn warn_if_replaceable(policy: &Policy, source: &Source) {
    let named = (source.origin == Origin::Explicit).then_some(&source.path);
    if let Some(link) = named.and_then(|path| policy.replaceable_link(path)) {
        eprintln!(
            "bailey: warning: the target can replace the link `{}`, so a later run with \
             `--config {}` may go by a file of its making",
            link.display(),
            source.path.display()
        );
    }
}

/// Report that a grant on `dir`, where the run is started, covers the whole home
/// directory.
///
/// Inherent to granting "wherever I am": launched from the home, it grants the
/// home. Refusing would mean overruling a directory the user chose, so this
/// says what happened and leaves the choice alone.
pub(crate) fn warn_if_home_granted(dir: &Path) {
    let Some(home) = std::env::var_os("HOME") else {
        return;
    };
    let really = |path: &Path| path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if really(Path::new(&home)).starts_with(really(dir)) {
        eprintln!(
            "bailey: warning: this was started from `{}`, so the grant on that \
             directory covers your whole home directory. Start it from the \
             directory you meant to confine it to, or retract the grant in config.",
            dir.display()
        );
    }
}
