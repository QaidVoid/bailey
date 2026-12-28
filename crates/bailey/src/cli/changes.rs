//! `bailey changes`.

use clap::Subcommand;

use crate::cli::end_with_the_reader;
use crate::launch::helpers::resolve_helper;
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
    /// Write a layer's changes to the project, unless it changed too.
    Commit(LayerArg),
    /// Delete a layer.
    Discard(LayerArg),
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

pub(crate) fn cmd_changes(args: ChangesArgs) -> anyhow::Result<i32> {
    if !matches!(
        args.command,
        ChangesCommand::Commit(_) | ChangesCommand::Discard(_)
    ) {
        end_with_the_reader();
    }
    match args.command {
        ChangesCommand::List => review::list(&store::list()?),
        ChangesCommand::Show(layer) => review::show(&layer.find()?),
        ChangesCommand::Diff(layer) => review::diff(&layer.find()?, &resolve_helper("diff")?)?,
        ChangesCommand::Commit(layer) => {
            let layer = layer.find()?;
            eprint!("{}", layer.record.changes.automatic());
            workspace::commit_kept(&layer.id).map_err(|refused| anyhow::anyhow!("{refused}"))?;
            for entry in layer.record.changes.refused() {
                eprintln!("bailey: left out: {entry}");
            }
            eprintln!(
                "bailey: committed `{}` to {}",
                layer.id,
                workspace::layer::shown(&layer.record.baseline.project)
            );
        }
        ChangesCommand::Discard(layer) => {
            let layer = layer.find()?;
            workspace::discard_kept(&layer.id)?;
            eprintln!("bailey: discarded `{}`", layer.id);
        }
    }
    Ok(0)
}
