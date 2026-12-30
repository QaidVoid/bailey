//! Entering an environment.

use crate::launch::status::{FAILED, NOT_EXECUTED, NOT_FOUND, Unusable};
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::time::{Duration, Instant};

use anyhow::Context as _;

use super::store::{Environment, Holder, Launch, Lock, Record, Run};
use super::{RECHECK, accept, engine, join, keep_only, live, owner, usage};
use crate::backend::BackendError;
use crate::backend::enforce::{
    Exit, address_space_fallback, drop_capabilities, environment_seccomp_program, send_setup_error,
    set_address_space_limit, set_file_size_limit, set_no_core_dumps, set_no_new_privs,
    set_open_files_limit, set_process_limit, setup_failure,
};
use crate::backend::idmap::{OWNER, Range, lend};
use crate::backend::isolation::supervise;
use crate::backend::network::NetworkMode;
use crate::backend::pidfd::PidFd;
use crate::backend::terminal::{Opening, Relay, Users};
use crate::backend::world::{self, World};
use crate::caches;
use crate::launch::signals::{Signals, follow};
use crate::launch::{Request, bare};
use crate::policy::{Access, FsRule, Policy, ResourceLimits};
use crate::registry::try_flock;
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
    command: &[OsString],
    quiet: bool,
    own_terminal: bool,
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
        .and_then(|()| {
            let terminal = match own_terminal {
                true => Users::find()?
                    .map(|users| Ok::<_, io::Error>((users, UnixStream::pair()?)))
                    .transpose()?,
                false => None,
            };
            let session = Session {
                project: &project,
                caller: &caller,
                command,
                launch,
                terminal,
                is_live: record.flags.live,
            };
            run(session, &holder, &init, entry)
        });
    let _ = leave(environment, &init);
    if let Err(error) = live::tell(environment) {
        eprintln!("bailey: warning: {error:#}");
    }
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
            || record.profiles != stopped.profiles
            || record.flags != stopped.flags
        {
            anyhow::bail!(
                "`{}` was changed meanwhile; enter it again",
                environment.name
            );
        }
        record = super::finish(environment, record)?;
        super::refuse_stopped(&environment.name, &record)?;
        live::settle(environment, &mut record);
        live::tell_settled(&mut record);
        give_range(environment, &mut record)?;
        lend(record.range, &OWNER, || {
            environment.empty_tmp()?;
            environment.renew_layer(&mut record)?;
            environment.begin_period(&mut record)?;
            environment.write(&record)?;
            Ok(0)
        })?;
        let mut record = environment.read()?;
        let earlier = record.launch.replace(launch);
        if let Err(full) = refuse_full(environment, &mut record) {
            record.launch = earlier;
            let _ = environment.write(&record);
            return Err(full);
        }
        live::begin(environment, &mut record)?;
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

/// Have `record` name the ids its containers get. It keeps the ones it had while
/// files in the storage may belong to them.
fn give_range(environment: &Environment, record: &mut Record) -> anyhow::Result<()> {
    record.range = environment.borrowed(record);
    if let Some(Err(error)) = record.range.map(Range::probe) {
        anyhow::bail!(
            "files in `{}` may belong to the ids its containers had, which you cannot have \
             now: {error}",
            environment.name
        );
    }
    if record.flags.containers && record.range.is_none() {
        record.range = Some(super::range()?);
    }
    Ok(())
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
        profiles: &record.profiles,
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
    if flags.containers {
        engine::furnish(policy);
    }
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
        let usual = format!("{}/.local/bin:{}", home.display(), world::SANDBOX_PATH);
        let path = world::search_path(policy, &usual);
        policy.env.set.entry("PATH".into()).or_insert(path);
    }
}

/// Measure the storage, and refuse to start over the cap.
fn refuse_full(environment: &Environment, record: &mut Record) -> anyhow::Result<()> {
    let bytes = lend(record.range, &OWNER, || {
        for dir in [environment.upper(), environment.home()] {
            usage::open_own(&dir)?;
        }
        owner::measure(environment, None)
    });
    let bytes = bytes
        .with_context(|| format!("the storage of `{}` cannot be measured", environment.name))?;
    record.measured(bytes);
    let cap = record.cap();
    if bytes > cap {
        let name = &environment.name;
        let layer = match record.flags.live {
            true => String::new(),
            false => format!(", drop its project changes with `bailey env reset {name}`"),
        };
        anyhow::bail!(
            "`{name}` uses {}, which is over its disk cap of {}. Free space in its home, `{}`\
             {layer}, or raise `[resources] disk`",
            size(bytes),
            size(cap),
            environment.home().display(),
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
    let containers = match record.flags.containers {
        true => "bailey: programs may use the ids the host assigns to you, for containers\n",
        false => "",
    };
    let live = match record.flags.live {
        true => {
            "bailey: the project is the real directory, and what is written there is not reviewed\n"
        }
        false => "",
    };
    let shared = record.launch.as_ref();
    let shared = shared.and_then(|launch| caches::announcement(&launch.policy));
    let shared = shared.map_or(String::new(), |shared| format!("bailey: {shared}\n"));
    let used = record.usage.map_or(0, |usage| usage.bytes);
    let _ = writeln!(
        io::stderr(),
        "bailey: environment `{}` for {}\n\
         bailey: programs may create user namespaces here, which opens kernel code that an \
         ordinary run keeps closed\n\
         bailey: network: {network}\n\
         bailey: not enforced here: execute rights, rules on ports to bind, read against write \
         on devices, and connecting to a socket in a granted directory\n\
         {containers}{live}{shared}\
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
    terminal: Option<Opening>,
    /// What becomes of a project that a container took over.
    remedy: &'static str,
}

/// The user's terminal, and the two ends of what hands the session's over.
type Terminal = (Users, (UnixStream, UnixStream));

/// A command that was asked for in an environment.
struct Session<'a> {
    project: &'a Path,
    /// Where the user is.
    caller: &'a Path,
    command: &'a [OsString],
    launch: &'a Launch,
    terminal: Option<Terminal>,
    is_live: bool,
}

fn run(session: Session, holder: &Holder, init: &PidFd, entry: File) -> anyhow::Result<i32> {
    let Session {
        project,
        caller,
        command,
        launch,
        terminal,
        is_live,
    } = session;
    let policy = &launch.policy;
    let shell = launch.shell.as_os_str();
    let (program, arguments) = match command.split_first() {
        Some((program, arguments)) => (program.as_os_str(), arguments),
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
    let before = Signals::hold()?;
    let joining = Joining {
        init: init.try_clone()?,
        procs: holder.cgroup.clone(),
        limits: policy.resources.clone(),
        filter: environment_seccomp_program()?,
        directories: [started_in.unwrap_or_else(|| visible.clone()), visible],
        before: before.clone(),
        terminal: terminal
            .as_ref()
            .map(|(users, (_, sessions))| users.opening(sessions.as_raw_fd())),
        remedy: match is_live {
            true => "it is yours again once the environment stops",
            false => "`bailey env apply` still writes its files",
        },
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
            let (failure, status) = match setup_failure(sent.into(), BackendError::starting(error))
            {
                BackendError::NotExecuted(error) if error.kind() == io::ErrorKind::NotFound => {
                    (error.to_string(), NOT_FOUND)
                }
                BackendError::NotExecuted(error) => (error.to_string(), NOT_EXECUTED),
                BackendError::Io(error) => (error.to_string(), FAILED),
                other => (other.to_string(), FAILED),
            };
            let reason = format!("`{}`: {failure}", program.display());
            return Err(Unusable { reason, status }.into());
        }
    };
    let process = PidFd::open(joiner.id());
    let following = process.as_ref().ok().map(follow);
    let relay = terminal
        .map(|(users, (ours, sessions))| {
            drop(sessions);
            Relay::start(users, ours, None)
        })
        .transpose();
    if relay.is_err() {
        let _ = joiner.kill();
    }
    let ended = joiner.wait();
    drop((relay?, following));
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
    if let Some(terminal) = &joining.terminal {
        terminal
            .open()
            .map_err(step("opening a terminal for the session"))?;
    }
    match unsafe { libc::fork() } {
        -1 => return Err(io::Error::last_os_error()),
        0 => {}
        session => {
            let process = PidFd::open(session as u32)?;
            let _following = follow(&process);
            let mut kept = vec![process.as_fd().as_raw_fd()];
            if let Some(terminal) = &joining.terminal {
                terminal.led_by(session as u32)?;
                kept.extend(terminal.kept());
            }
            let _ = keep_only(&kept);
            let _ = drop_capabilities(false);
            let status = supervise(session as u32, joining.terminal);
            unsafe { libc::_exit(Exit::of(ExitStatus::from_raw(status)).code) }
        }
    }
    joining.before.restore();
    if let Some(terminal) = &joining.terminal {
        terminal.enter()?;
    }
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
    let mut start = Err(io::ErrorKind::NotFound.into());
    for dir in &joining.directories {
        start = start.or_else(|_| std::env::set_current_dir(dir));
    }
    match start {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            eprintln!(
                "bailey: the project is closed to you here, so this starts in `/`; a container may \
                 have taken it over, and {}",
                joining.remedy
            );
            std::env::set_current_dir("/")?;
        }
        start => start.map_err(|_| io::Error::other("the project is not there to start in"))?,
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
