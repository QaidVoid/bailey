//! The processes that keep a running environment.
//!
//! The owner is detached from the terminal that started the environment and
//! lives as long as it does. It measures the storage, and records why the
//! environment ended. Beneath it, a second process makes the network, and
//! whichever process ends up in that network holds the sandbox itself.

use std::fs::File;
use std::io::{self, PipeWriter, Read, Write};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::store::{Environment, Holder, Lock, Reason, Record, Run};
use super::{NAMESPACES, Place, keep_only, live, silence, usage};
use crate::backend::enforce::{EnforceBackend, Summary, reap};
use crate::backend::idmap::{OWNER, READER, Range, lend};
use crate::backend::network::Inherited;
use crate::hooks::{Hooks, Lifecycle};
use crate::launch::bare;
use crate::launch::network::{Prepared, prepare_network};
use crate::registry::Process;

/// How often the storage is measured, at most.
const INTERVAL: Duration = Duration::from_secs(30);

/// The share of the time that measuring may take: one part in this many.
const SPARING: u32 = 10;

/// Start `environment` as `record` describes, and return once it can be
/// joined.
///
/// `life` is held shared and `start` for this process alone. Both go to the
/// owner, and are let go of here without being unlocked.
pub(super) fn start(
    environment: &Environment,
    record: Record,
    life: File,
    start: File,
    quiet: bool,
) -> anyhow::Result<()> {
    let log = File::create(environment.log())?;
    let (mut answer, status) = io::pipe()?;
    match unsafe { libc::fork() } {
        -1 => return Err(io::Error::last_os_error().into()),
        0 => {
            drop(answer);
            let kept = own(environment, record, life, start, status, &log);
            std::process::exit(i32::from(kept.is_err()));
        }
        _ => drop((life, start, status)),
    }
    let ready = answer.read_exact(&mut [0]).is_ok();
    let said = std::fs::read(environment.log()).unwrap_or_default();
    if !(ready && quiet) {
        let _ = io::stderr().write_all(&said);
    }
    if !ready {
        anyhow::bail!(
            "the environment `{}` could not be started",
            environment.name
        );
    }
    Ok(())
}

/// Keep the environment until it ends, and record why it did.
fn own(
    environment: &Environment,
    record: Record,
    life: File,
    start: File,
    mut status: PipeWriter,
    log: &File,
) -> anyhow::Result<()> {
    unsafe { libc::setsid() };
    silence()?;
    if unsafe { libc::dup2(log.as_raw_fd(), 2) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    keep_only(&[life.as_raw_fd(), start.as_raw_fd(), status.as_raw_fd()])?;

    let (mut answer, ready) = io::pipe()?;
    let keeper = match unsafe { libc::fork() } {
        -1 => return Err(io::Error::last_os_error().into()),
        0 => {
            drop((answer, status, start));
            let code = keep(environment, record, &life, ready).unwrap_or_else(|error| {
                eprintln!("bailey: {error:#}");
                1
            });
            std::process::exit(code);
        }
        keeper => keeper as u32,
    };
    drop(ready);
    let reason = if answer.read_exact(&mut [0]).is_ok() {
        silence()?;
        let _ = status.write_all(&[0]);
        drop((status, start));
        let over = watch(environment)?;
        match reap(keeper)?.success() {
            _ if over => Reason::OverCap,
            true => Reason::Ended,
            false => Reason::Stopped,
        }
    } else {
        reap(keeper)?;
        Reason::Failed
    };
    let mut record = environment.read()?;
    record.run = Run::Stopped(reason);
    live::settle(environment, &mut record);
    let emptied = lend(record.range, &OWNER, || {
        environment.empty_tmp()?;
        Ok(0)
    });
    environment.write(&record)?;
    emptied?;
    Ok(())
}

/// Measure the storage until the holder is gone. Returns whether the
/// environment was ended for using too much. A measurement that cannot be taken
/// or recorded, as on a full disk, is left to the next one.
fn watch(environment: &Environment) -> anyhow::Result<bool> {
    let mut record = environment.read()?;
    let Run::Running(holder) = &record.run else {
        return Ok(false);
    };
    let Some(init) = holder.open() else {
        return Ok(false);
    };
    loop {
        let began = Instant::now();
        let measured = measure(environment, record.range);
        let rest = INTERVAL.max(began.elapsed() * SPARING);
        if let Ok(bytes) = measured {
            let over = bytes > record.cap();
            if over {
                let _ = init.signal(libc::SIGKILL);
                init.wait_exit(None)?;
            }
            record.measured(bytes);
            let _ = environment.write(&record);
            if over {
                return Ok(true);
            }
        }
        if init.wait_exit(Some(Instant::now() + rest))? {
            return Ok(false);
        }
    }
}

/// The storage `environment` uses, in bytes, with what belongs to the ids of
/// `range`.
pub(super) fn measure(environment: &Environment, range: Option<Range>) -> anyhow::Result<u64> {
    lend(range, &READER, || {
        let dirs = [environment.upper(), environment.home(), environment.tmp()];
        Ok(usage::measure(&dirs.each_ref().map(PathBuf::as_path))?)
    })
}

/// Make the network, and hold the sandbox in it until it ends. Returns how it
/// ended.
fn keep(
    environment: &Environment,
    mut record: Record,
    life: &File,
    mut ready: PipeWriter,
) -> anyhow::Result<i32> {
    if let Some(range) = record.range.filter(|_| record.flags.containers) {
        let entered = range.enter();
        entered.map_err(|error| anyhow::anyhow!("the ids of its containers: {error}"))?;
    }
    let Some(launch) = &mut record.launch else {
        anyhow::bail!("the record says nothing to start");
    };
    let policy = &mut launch.policy;
    let project = record.baseline.project.clone();
    std::env::set_current_dir(&project)?;
    let none = Hooks::default();
    let ground = match prepare_network(policy, NAMESPACES, false, &Lifecycle::of(&none)?)? {
        Prepared::Elsewhere(code) => return Ok(code),
        Prepared::Here(ground) => ground,
    };

    let entry = environment.open(Lock::Entry)?;
    let published = ground
        .backend
        .network
        .as_ref()
        .map_or("isolated", |network| Inherited::publish(network.mode));
    let backend = EnforceBackend {
        isolate: true,
        summary: Summary::Quiet,
        implicit_write: vec![project],
        ..ground.backend
    };
    let target = bare(launch.shell.clone());
    let place = Place {
        layer: (!record.flags.live).then(|| (environment.upper(), environment.work())),
        tmp: policy
            .resources
            .tmp_bytes
            .is_none()
            .then(|| environment.tmp()),
        identity: (record.baseline.device, record.baseline.inode),
        lock: life.as_raw_fd(),
        entry: entry.as_raw_fd(),
    };
    let mut held = backend.hold(policy, &target, &place)?;
    for (layer, reason) in held.report().degraded_layers() {
        eprintln!("bailey: not enforced: {layer}: {reason}");
    }
    let init = held
        .init()
        .ok_or_else(|| anyhow::anyhow!("the sandbox has no first process"))?;
    record.run = Run::Running(Holder {
        init: Process::of(init)?,
        cgroup: held.cgroup_procs(),
        network: published.to_owned(),
    });
    policy.env = held.variables().clone();
    environment.write(&record)?;
    silence()?;
    ready.write_all(&[0])?;
    drop((ready, entry));
    Ok(held.wait()?.exit.code)
}
