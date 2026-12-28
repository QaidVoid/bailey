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
use crate::cli::flags::PolicyArgs;
use crate::config::{self, Origin, Resolved, Source};
use crate::hooks::Hooks;
use crate::launch::target::{implicit_dir_layer, implicit_target_layer, select_profile};
use crate::policy::Policy;
use crate::profiles;

/// What a command starts, and what it is started under.
#[derive(Debug)]
pub(crate) struct Launch {
    pub target: Target,
    /// The profile the policy is based on.
    pub profile: String,
    /// The config files that were found, whether or not they apply.
    pub sources: Vec<Source>,
    pub policy: Policy,
    pub hooks: Hooks,
}

/// What a [`Launch`] is resolved from, beside its target.
pub(crate) struct Request<'a> {
    pub profile: &'a str,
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
        let profile = select_profile(flags.profile.as_deref(), &target.program)?;
        let request = Request {
            profile: &profile,
            config: flags.config.as_deref(),
            recorded: None,
            flags: &flags.layers()?,
            dir,
        };
        Self::resolve(target, &request)
    }

    /// Resolve the policy for `target`.
    ///
    /// The implicit grants are the lowest layer, so that any other can retract
    /// them. Above them are the profile, the config files and the flags, and
    /// what they add up to is validated last.
    pub(crate) fn resolve(target: Target, request: &Request) -> anyhow::Result<Self> {
        let program = &target.program;
        let implicit = implicit_target_layer(program);
        let implicit_dir = request.dir.map(implicit_dir_layer);
        let profile = profiles::base_layers(request.profile).map_err(|err| anyhow::anyhow!(err))?;
        let mut bases = vec![("implicit:target", implicit.as_str(), Origin::Explicit)];
        bases.extend(
            implicit_dir
                .iter()
                .map(|layer| ("implicit:cwd", layer.as_str(), Origin::Explicit)),
        );
        bases.extend(
            profile
                .iter()
                .map(|layer| (layer.label.as_str(), layer.toml.as_str(), Origin::Profile)),
        );
        let flags: Vec<_> = request
            .flags
            .iter()
            .map(|(label, toml)| (*label, toml.as_str()))
            .collect();
        let mut sources = config::sources(program, request.config);
        if let (Some(text), Some(named)) = (request.recorded, sources.last_mut()) {
            named.recorded(text);
        }
        let Resolved { policy, hooks } = config::resolve_layers(&bases, program, &sources, &flags)?;
        Ok(Self {
            target,
            profile: request.profile.to_owned(),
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
        if self
            .policy
            .denied
            .iter()
            .any(|path| program.starts_with(path))
        {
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
