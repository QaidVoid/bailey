//! `bailey changes`.

use std::path::{Path, PathBuf};

use clap::Subcommand;

use crate::cli::end_with_the_reader;
use crate::launch::helpers::resolve_helper;
use crate::workspace::part::{Parts, within_project};
use crate::workspace::{self, review, store};

#[derive(Debug, clap::Args)]
pub(crate) struct ChangesArgs {
    #[command(subcommand)]
    command: ChangesCommand,
}

#[derive(Debug, Subcommand)]
enum ChangesCommand {
    /// List the kept layers.
    List,
    /// Show every path a layer changes, and where it is stored.
    Show(LayerArg),
    /// Show how the files of a layer differ from the project.
    Diff(LayerArg),
    /// Write a layer's changes to the project, unless it changed there too.
    Commit {
        #[command(flatten)]
        layer: LayerArg,
        #[command(flatten)]
        parts: PartArgs,
        #[command(flatten)]
        theirs: TheirsArg,
    },
    /// Delete a layer, or what it changes at some paths.
    Discard {
        #[command(flatten)]
        layer: LayerArg,
        #[command(flatten)]
        parts: PartArgs,
    },
}

#[derive(Debug, clap::Args)]
struct LayerArg {
    /// The layer, as `bailey changes list` names it. Defaults to the newest
    /// one of the current directory.
    id: Option<String>,
}

impl LayerArg {
    fn find(self) -> anyhow::Result<store::Layer> {
        if let Some(id) = self.id {
            return Ok(store::find(&id)?);
        }
        let here = std::env::current_dir()?;
        let mut layers = store::list()?;
        let newest = layers
            .iter()
            .position(|layer| layer.record.baseline.project == here);
        if let Some(newest) = newest {
            return Ok(layers.swap_remove(newest));
        }
        review::list(&layers);
        anyhow::bail!("no kept layer is for this directory; name one")
    }
}

/// Which changes a command is about.
#[derive(Debug, clap::Args)]
pub(crate) struct PartArgs {
    /// Only the changes at or beneath these paths, which follow `--`.
    #[arg(last = true, value_name = "PATH")]
    paths: Vec<PathBuf>,
    /// Not the changes at or beneath this path. Repeatable.
    #[arg(long, value_name = "PATH")]
    except: Vec<PathBuf>,
}

#[derive(Debug, clap::Args)]
pub(crate) struct TheirsArg {
    /// Take the layer's version of this path although the project changed there
    /// too. What the project had is kept, and the command says where. Repeatable.
    #[arg(long, value_name = "PATH")]
    pub(crate) theirs: Vec<PathBuf>,
}

impl PartArgs {
    /// The parts these name in `project`.
    pub(crate) fn within(self, project: &Path, theirs: Vec<PathBuf>) -> anyhow::Result<Parts> {
        let here = std::env::current_dir().unwrap_or_default();
        let within = |paths: Vec<PathBuf>| {
            let paths = paths.iter();
            paths
                .map(|path| within_project(project, &here, path).map_err(anyhow::Error::msg))
                .collect::<anyhow::Result<Vec<_>>>()
        };
        Ok(Parts {
            only: within(self.paths)?,
            except: within(self.except)?,
            theirs: within(theirs)?,
            ..Parts::default()
        })
    }
}

pub(crate) fn cmd_changes(args: ChangesArgs) -> anyhow::Result<i32> {
    if !matches!(
        args.command,
        ChangesCommand::Commit { .. } | ChangesCommand::Discard { .. }
    ) {
        end_with_the_reader();
    }
    match args.command {
        ChangesCommand::List => review::list(&store::list()?),
        ChangesCommand::Show(layer) => review::show(&layer.find()?),
        ChangesCommand::Diff(layer) => review::diff(&layer.find()?, &resolve_helper("diff")?)?,
        ChangesCommand::Commit {
            layer,
            parts,
            theirs,
        } => {
            let layer = layer.find()?;
            let project = &layer.record.baseline.project;
            let parts = parts.within(project, theirs.theirs)?;
            let changes = workspace::select(&layer.record.changes, &parts)?;
            eprint!("{}", changes.automatic());
            let (changes, left) =
                workspace::commit_kept(&layer.id, &parts).map_err(workspace::Refused::explained)?;
            for entry in changes.refused() {
                eprintln!("bailey: left out: {entry}");
            }
            let project = workspace::layer::shown(project);
            match left {
                Some(left) => eprintln!(
                    "bailey: committed a part of `{id}` to {project}: {}\n\
                     bailey: still in `{id}`: {left}",
                    changes.written_counts(),
                    id = layer.id,
                ),
                None => eprintln!("bailey: committed `{}` to {project}", layer.id),
            }
        }
        ChangesCommand::Discard { layer, parts } => {
            let layer = layer.find()?;
            let parts = parts.within(&layer.record.baseline.project, Vec::new())?;
            match workspace::discard_kept(&layer.id, &parts)? {
                Some(left) => eprintln!("bailey: still in `{}`: {left}", layer.id),
                None => eprintln!("bailey: discarded `{}`", layer.id),
            }
        }
    }
    Ok(0)
}
