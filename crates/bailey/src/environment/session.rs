//! Entering an environment.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

use anyhow::Context as _;

use super::store::{Environment, Holder, Launch, Lock, Record, Run, try_flock};
use super::{RECHECK, accept, join, keep_only, owner, usage};
use crate::backend::BackendError;
use crate::backend::enforce::{
    Exit, address_space_fallback, drop_capabilities, environment_seccomp_program, reap,
    send_setup_error, set_address_space_limit, set_file_size_limit, set_no_core_dumps,
    set_no_new_privs, set_open_files_limit, set_process_limit, setup_failure,
};
use crate::backend::network::NetworkMode;
use crate::backend::pidfd::PidFd;
use crate::backend::world::{self, World};
use crate::launch::{Request, bare};
use crate::policy::{Access, FsRule, Policy, ResourceLimits};
use crate::workspace;
use crate::workspace::layer::size;

/// How long to wait for an environment to end with its last session.
const LEAVING: Duration = Duration::from_millis(100);

/// How long the holder may take to answer before it is asked again, since it may
/// have looked just before the session was gone.
const ASKING: Duration = Duration::from_millis(10);

/// How long the processes that kept an ended environment may take to go.
const CLEARING: Duration = Duration::from_secs(2);

/// Run `command` in `environment`, or its shell when that is empty, starting
/// the environment when it is stopped. Returns the exit code.
pub(super) fn enter(
    environment: &Environment,
    command: &[String],
    quiet: bool,
) -> anyhow::Result<i32> {
    let caller = std::env::current_dir()?;
    let project = environment.read()?.baseline.project;
    std::env::set_current_dir(&project)
        .map_err(|error| anyhow::anyhow!("`{}`: {error}", project.display()))?;
    let running = loop {
        if let Some(running) = attempt(environment, &project, quiet)? {
            break running;
        }
    };
    let Running {
        entry,
        record,
        holder,
        init,
    } = running;
    let Some(launch) = &record.launch else {
        anyhow::bail!("the record of `{}` has no policy", environment.name);
    };
    if !quiet {
        announce(environment, &record, &holder);
    }
    let ended = launch
        .hooks
        .run_pre_launch()
        .map_err(anyhow::Error::from)
        .and_then(|()| run(&project, &caller, command, launch, &holder, &init, entry));
    let _ = leave(environment, &init);
    let code = ended?;
    if let Err(error) = launch.hooks.run_post_exit(code) {
        eprintln!("bailey: post-exit hook failed: {error}");
    }
    Ok(code)
}

/// Tell the holder that a session ended, and wait for the environment to stop
/// if it was the last one, so that a command after this finds it stopped.
fn leave(environment: &Environment, init: &PidFd) -> anyhow::Result<()> {
    let patience = Instant::now() + LEAVING;
    while init.signal(libc::SIGCHLD).is_ok() && !init.wait_exit(Some(Instant::now() + ASKING))? {
        if Instant::now() > patience {
            return Ok(());
        }
    }
    let deadline = Instant::now() + CLEARING;
    while environment.hold_stopped()?.is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

/// An environment that cannot end before `entry` is let go of.
struct Running {
    entry: File,
    record: Record,
    holder: Holder,
    init: PidFd,
}

/// Start or find the running environment. Returns `None` when it changed
/// meanwhile, and the caller is to try again.
fn attempt(
    environment: &Environment,
    project: &Path,
    quiet: bool,
) -> anyhow::Result<Option<Running>> {
    let stopped = environment.hold_stopped()?.map(|(_life, record)| record);
    let launch = stopped
        .as_ref()
        .map(|record| resolve(environment, project, record))
        .transpose()?;

    let entry = environment.share(Lock::Entry)?;
    let start = match environment.try_take(Lock::Start)? {
        Some(start) => start,
        None => {
            if !quiet && !matches!(environment.read()?.run, Run::Running(_)) {
                eprintln!("bailey: the environment `{}` is starting", environment.name);
            }
            environment.take(Lock::Start)?
        }
    };
    if let Some(life) = environment.try_take(Lock::Life)? {
        let (Some(launch), Some(stopped)) = (launch, stopped) else {
            return Ok(None);
        };
        if !try_flock(&life, libc::LOCK_SH)? {
            return Ok(None);
        }
        let mut record = environment.read()?;
        if record.baseline.project != project
            || record.profile != stopped.profile
            || record.flags != stopped.flags
        {
            anyhow::bail!(
                "`{}` was changed meanwhile; enter it again",
                environment.name
            );
        }
        environment.empty_tmp()?;
        environment.renew_layer(&mut record)?;
        let earlier = record.launch.replace(launch);
        if let Err(full) = refuse_full(environment, &mut record) {
            record.launch = earlier;
            let _ = environment.write(&record);
            return Err(full);
        }
        record.run = Run::Starting;
        environment.write(&record)?;
        owner::start(environment, record, life, start, quiet)?;
    } else {
        drop(start);
    }

    let record = environment.read()?;
    if let Run::Running(holder) = &record.run
        && let Some(init) = holder.open()
    {
        let holder = holder.clone();
        return Ok(Some(Running {
            entry,
            record,
            holder,
            init,
        }));
    }
    drop(entry);
    std::thread::sleep(RECHECK);
    Ok(None)
}

/// Resolve what the environment is to be started with, and refuse what it
/// could not hold.
pub(super) fn resolve(
    environment: &Environment,
    project: &Path,
    record: &Record,
) -> anyhow::Result<Launch> {
    let shell = crate::launch::target::resolve_shell(None)?;
    let flags = &record.flags;
    let config = flags.config.as_ref();
    let request = Request {
        profile: &record.profile,
        config: config.map(|config| config.path.as_path()),
        recorded: config.map(|config| config.text.as_str()),
        flags: &flags.layers(),
        dir: Some(project),
    };
    let mut launch = crate::launch::Launch::resolve(bare(shell.clone()), &request)?;
    launch.report_rejected();
    let policy = &mut launch.policy;
    policy.home = Some(environment.home());
    policy.workspace.overlay = Some(project.to_path_buf());
    policy
        .env
        .set
        .insert("BAILEY_SANDBOX_DIR".into(), project.display().to_string());
    let refused = |reason| anyhow::anyhow!("`{}` cannot be entered: {reason}", environment.name);
    accept::check(policy, project, &shell).map_err(refused)?;
    furnish(policy, &shell);
    let network = crate::cli::show::network_decision_for_show(policy)?;
    if network.mode == NetworkMode::LandlockOnly {
        return Err(refused(format!(
            "its network would be the host's ({}: {}), and an environment needs one of its own",
            network.source, network.reason
        )));
    }
    Ok(Launch {
        policy: launch.policy,
        hooks: launch.hooks,
        shell,
    })
}

/// Give `policy` what an environment has beyond an ordinary run: terminals of
/// its own, and the programs installed in its home.
fn furnish(policy: &mut Policy, shell: &Path) {
    policy.filesystem.push(FsRule {
        path: "/dev/pts".into(),
        access: Access::READ | Access::WRITE,
        at: None,
    });
    if !policy.env.passes("PATH") {
        let home = World::derive(shell, policy, true).home_inside;
        let path = format!("{}/.local/bin:{}", home.display(), world::SANDBOX_PATH);
        policy.env.set.entry("PATH".into()).or_insert(path);
    }
}

/// Measure the storage, and refuse to start over the cap.
fn refuse_full(environment: &Environment, record: &mut Record) -> anyhow::Result<()> {
    let bytes = [environment.upper(), environment.home()]
        .iter()
        .try_for_each(|dir| usage::open_own(dir).map(drop))
        .and_then(|()| owner::measure(environment))
        .with_context(|| format!("the storage of `{}` cannot be measured", environment.name))?;
    record.measured(bytes);
    let cap = record.cap();
    if bytes > cap {
        anyhow::bail!(
            "`{name}` uses {}, which is over its disk cap of {}. Free space in its home, `{}`, \
             drop its project changes with `bailey env reset {name}`, or raise `[resources] disk`",
            size(bytes),
            size(cap),
            environment.home().display(),
            name = environment.name,
        );
    }
    Ok(())
}

fn announce(environment: &Environment, record: &Record, holder: &Holder) {
    let network = match holder.network.as_str() {
        "private" => "private, with the egress the policy allows",
        "broker" => "its own, with egress through a broker only",
        _ => "its own, with no egress",
    };
    let used = record.usage.map_or(0, |usage| usage.bytes);
    let _ = writeln!(
        io::stderr(),
        "bailey: environment `{}` for {}\n\
         bailey: programs may create user namespaces here, which opens kernel code that an \
         ordinary run keeps closed\n\
         bailey: network: {network}\n\
         bailey: not enforced here: execute rights, rules on ports to bind, read against write \
         on devices, and connecting to a socket in a granted directory\n\
         bailey: storage: {} of {} (a soft cap)",
        environment.name,
        workspace::layer::shown(&record.baseline.project),
        size(used),
        size(record.cap()),
    );
}

/// What a session's process needs once it is in the environment.
struct Joining {
    init: PidFd,
    procs: Option<PathBuf>,
    limits: ResourceLimits,
    filter: seccompiler::BpfProgram,
    directories: [PathBuf; 2],
    before: Signals,
}

fn run(
    project: &Path,
    caller: &Path,
    command: &[String],
    launch: &Launch,
    holder: &Holder,
    init: &PidFd,
    entry: File,
) -> anyhow::Result<i32> {
    let policy = &launch.policy;
    let shell = launch.shell.as_os_str();
    let (program, arguments) = match command.split_first() {
        Some((program, arguments)) => (OsStr::new(program), arguments),
        None => (shell, command),
    };
    let mut world = World::derive(&launch.shell, policy, true);
    world.private_tmp = true;
    let visible = workspace::visible(policy, project);
    let started_in = caller.canonicalize().ok().and_then(|caller| {
        caller
            .strip_prefix(project)
            .map(|rest| visible.join(rest))
            .ok()
    });

    let (sent, tell) = io::pipe()?;
    let before = Signals::forward()?;
    let joining = Joining {
        init: init.try_clone()?,
        procs: holder.cgroup.clone(),
        limits: policy.resources.clone(),
        filter: environment_seccomp_program()?,
        directories: [started_in.unwrap_or_else(|| visible.clone()), visible],
        before: before.clone(),
    };
    let errors = tell.as_raw_fd();
    let mut session = Command::new(program);
    session.args(arguments).env_clear().envs(world::environment(
        policy,
        &world,
        Some(&holder.network),
    ));
    unsafe {
        session.pre_exec(move || {
            join_and_confine(&joining).inspect_err(|error| send_setup_error(errors, error))
        });
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            return Err(io::Error::last_os_error().into());
        }
    }
    let spawned = session.spawn();
    drop((tell, entry));
    let mut joiner = match spawned {
        Ok(joiner) => joiner,
        Err(error) => {
            before.restore();
            let failure = match setup_failure(sent.into(), error) {
                BackendError::Io(error) => error.to_string(),
                other => other.to_string(),
            };
            anyhow::bail!("`{}`: {failure}", program.display());
        }
    };
    follow(joiner.id() as i32);
    let ended = joiner.wait();
    before.restore();
    Ok(Exit::of(ended?).code)
}

/// Join the environment from a child of the entering process. Returns in the
/// session's process, confined and ready to execute. The process that joined
/// stays outside, and exits as the session does.
fn join_and_confine(joining: &Joining) -> io::Result<()> {
    let step = |what: &'static str| move |error| io::Error::other(format!("{what}: {error}"));
    set_no_new_privs()?;
    let cgroup = joining
        .procs
        .as_ref()
        .map(|procs| {
            let opened = File::options().write(true).open(procs);
            opened.map_err(|error| cgroup_refused(procs, &error))
        })
        .transpose()?;
    join::join(&joining.init).map_err(step("joining the environment"))?;
    match unsafe { libc::fork() } {
        -1 => return Err(io::Error::last_os_error()),
        0 => {}
        session => {
            follow(session);
            let _ = keep_only(&[]);
            let _ = drop_capabilities(false);
            let code = reap(session as u32).map_or(1, |status| Exit::of(status).code);
            unsafe { libc::_exit(code) }
        }
    }
    joining.before.restore();
    if let (Some(mut cgroup), Some(procs)) = (cgroup, &joining.procs) {
        cgroup
            .write_all(b"0")
            .map_err(|error| cgroup_refused(procs, &error))?;
    }
    let limits = &joining.limits;
    let bounded = joining.procs.is_some();
    set_no_core_dumps()?;
    if let Some(bytes) = limits.file_bytes {
        set_file_size_limit(bytes)?;
    }
    if let Some(max) = limits.pids_max.filter(|_| !bounded) {
        set_process_limit(max)?;
    }
    if let Some(count) = limits.open_files {
        set_open_files_limit(count)?;
    }
    if let Some(bytes) = address_space_fallback(limits, bounded) {
        set_address_space_limit(bytes)?;
    }
    seccompiler::apply_filter(&joining.filter).map_err(io::Error::other)?;
    drop_capabilities(false)?;
    let mut directories = joining.directories.iter();
    if !directories.any(|dir| std::env::set_current_dir(dir).is_ok()) {
        return Err(io::Error::other("the project is not there to start in"));
    }
    crate::embed::close_from_at_exec(3)
}

fn cgroup_refused(procs: &Path, error: &io::Error) -> io::Error {
    io::Error::other(format!(
        "the session cannot be moved into the environment's cgroup, `{}`, so its limits would \
         not hold: {error}",
        procs.parent().unwrap_or(procs).display()
    ))
}

/// The process that [`forward`] passes signals on to.
static SESSION: AtomicI32 = AtomicI32::new(0);

/// A signal that arrived before there was one, or 0.
static EARLY: AtomicI32 = AtomicI32::new(0);

extern "C" fn forward(signal: libc::c_int) {
    EARLY.store(signal, Ordering::SeqCst);
    pass_on();
}

/// Pass signals on to `session` from now on, and the one that came before.
fn follow(session: libc::pid_t) {
    SESSION.store(session, Ordering::SeqCst);
    pass_on();
}

fn pass_on() {
    let session = SESSION.load(Ordering::SeqCst);
    if session != 0 {
        match EARLY.swap(0, Ordering::SeqCst) {
            0 => {}
            signal => unsafe {
                libc::kill(session, signal);
            },
        }
    }
}

/// What this process did with the signals a terminal or a user ends a session
/// with, before it left them to the session.
#[derive(Clone)]
struct Signals(Vec<(libc::c_int, libc::sigaction)>);

impl Signals {
    /// Ignore what a terminal sends the session too, and pass on the rest.
    fn forward() -> io::Result<Self> {
        let passed = forward as extern "C" fn(libc::c_int) as usize;
        let actions = [
            (libc::SIGINT, libc::SIG_IGN),
            (libc::SIGQUIT, libc::SIG_IGN),
            (libc::SIGTERM, passed),
            (libc::SIGHUP, passed),
        ];
        let mut before = Self(Vec::new());
        for (signal, handler) in actions {
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = handler;
            action.sa_flags = libc::SA_RESTART;
            let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
            if unsafe { libc::sigaction(signal, &action, &mut old) } != 0 {
                return Err(io::Error::last_os_error());
            }
            before.0.push((signal, old));
        }
        Ok(before)
    }

    fn restore(&self) {
        for (signal, action) in &self.0 {
            unsafe { libc::sigaction(*signal, action, std::ptr::null_mut()) };
        }
    }
}
