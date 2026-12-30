//! `bailey cache`.

use clap::Subcommand;

use crate::caches::{self, Cache};
use crate::environment;
use crate::workspace::layer::size;

#[derive(Debug, clap::Args)]
pub(crate) struct CacheArgs {
    #[command(subcommand)]
    command: CacheCommand,
}

#[derive(Debug, Subcommand)]
enum CacheCommand {
    /// List the shared caches, with their size and the environments that use them.
    List,
    /// Delete what a shared cache holds, unless a sandbox uses it.
    Clear {
        /// The cache, as `bailey cache list` names it. Every cache without one.
        name: Option<String>,
    },
}

pub(crate) fn cmd_cache(args: CacheArgs) -> anyhow::Result<i32> {
    match args.command {
        CacheCommand::List => list(),
        CacheCommand::Clear { name: Some(name) } => clear(&[Cache::find(&name)?]),
        CacheCommand::Clear { name: None } => clear(&caches::all()?),
    }
}

fn list() -> anyhow::Result<i32> {
    let caches = caches::all()?;
    if caches.is_empty() {
        println!("there are no shared caches");
        return Ok(0);
    }
    let width = caches.iter().map(|cache| cache.name.len()).max();
    let width = width.unwrap_or(0).max(4);
    println!("{:<width$}  {:<10}  ENVIRONMENTS", "NAME", "SIZE");
    for cache in caches {
        let users = environment::using_cache(&cache.name)?;
        let users: Vec<_> = users.into_iter().map(|(name, _)| name).collect();
        let users = match users.is_empty() {
            true => "-".to_owned(),
            false => users.join(", "),
        };
        println!(
            "{:<width$}  {:<10}  {users}",
            cache.name,
            size(cache.measure()?)
        );
    }
    Ok(0)
}

fn clear(caches: &[Cache]) -> anyhow::Result<i32> {
    let mut code = 0;
    for cache in caches {
        let name = &cache.name;
        if cache.clear()? {
            eprintln!("bailey: cleared `{name}`");
            continue;
        }
        let running = environment::using_cache(name)?.into_iter();
        let running: Vec<_> = running
            .filter(|(_, runs)| *runs)
            .map(|(name, _)| format!("the environment `{name}`"))
            .collect();
        let runs = cache.runs()?.into_iter();
        let runs = runs.map(|name| format!("the run `{name}`"));
        let users: Vec<_> = running.into_iter().chain(runs).collect();
        let by = match users.is_empty() {
            true => "a sandbox that runs".to_owned(),
            false => users.join(", "),
        };
        eprintln!("bailey: `{name}` is in use by {by}, so it was not cleared");
        code = 1;
    }
    Ok(code)
}
