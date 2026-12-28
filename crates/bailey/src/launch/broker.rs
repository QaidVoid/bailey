//! The built-in egress broker beside a run.

use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::backend::network;
use crate::backend::pidfd::{Bounded, PidFd, SETUP_LIMIT, wait_readable};
use crate::hooks::Lifecycle;
use crate::launch::helpers::resolve_broker_helper;
use crate::launch::namespace::{Creator, Wrapped};
use crate::launch::pipes::Relay;
use crate::policy::Policy;

/// Everything the parent needs to spawn the built-in broker once the
/// namespace's listener arrives.
pub(crate) struct BuiltinSpawn {
    /// The broker's configuration, credential values included. Built before
    /// the namespace is made, so a secret that cannot be read refuses the
    /// run before anything starts.
    pub(crate) config: crate::broker::BrokerConfig,
    /// The audit log to open as the broker's descriptor 4.
    pub(crate) log_path: Option<PathBuf>,
}

/// The built-in broker's wrap: the same fork and namespace as the pasta
/// path, with the listener handed to this process over a socket pair
/// instead of pasta configuring the namespace from its pid.
///
/// The child binds `127.0.0.1:0` inside the namespace and sends the
/// listening socket out; this process spawns the broker on it, and only
/// when the broker has answered its ready line does the child proceed into
/// confinement. The namespace has no route, so nothing but the listener
/// answers.
pub(crate) fn wrap_builtin_broker(
    spawn: BuiltinSpawn,
    announce: bool,
    guard_limit: u32,
    bundle: Option<&std::path::Path>,
    hooks: &Lifecycle,
) -> anyhow::Result<(Wrapped, Option<u16>)> {
    if announce {
        eprintln!("bailey: egress runs through the built-in egress broker");
    }
    let (child_side, parent_side) = std::os::unix::net::UnixStream::pair()?;
    let ready = Relay::new()?;
    let release = Relay::new()?;

    // Safety: the child runs after `fork` in a process that is single threaded
    // at this point, so the heap and every lock it inherits are consistent and
    // it may go on running ordinary code rather than only what is
    // async-signal-safe.
    match unsafe { libc::fork() } {
        -1 => Err(io::Error::last_os_error().into()),
        0 => {
            let ready = ready.into_writer();
            let release = release.into_reader();
            drop(parent_side);
            if let Err(error) = network::enter_proxy_namespace(guard_limit) {
                eprintln!("bailey: could not create the private namespace: {error}");
                std::process::exit(1);
            }
            if let Err(error) = hooks.leave_signals().and_then(|()| ready.send()) {
                eprintln!("bailey: could not hand over the private namespace: {error}");
                std::process::exit(1);
            }
            drop(ready);

            // The listener belongs to this namespace, so a process in the
            // host's cannot reach it whatever it dials. The port is
            // ephemeral, chosen here, and reported to the parent with the
            // socket.
            let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).or_else(
                |_| -> std::io::Result<std::net::TcpListener> {
                    network::bring_loopback_up()?;
                    std::net::TcpListener::bind(("127.0.0.1", 0))
                },
            );
            let listener = match listener {
                Ok(listener) => listener,
                Err(error) => {
                    eprintln!("bailey: the broker listener could not bind: {error}");
                    std::process::exit(1);
                }
            };
            let port = listener
                .local_addr()
                .expect("a bound listener has an address")
                .port();
            if send_fd_and_port(&child_side, listener.as_raw_fd(), port).is_err() {
                eprintln!("bailey: the broker listener could not be handed over");
                std::process::exit(1);
            }
            // The socket now lives with the parent; the namespace keeps no
            // copy, so only the broker can accept on it.
            drop(listener);
            drop(child_side);

            // A closed pipe means this process gave up, which is the failure
            // case: the broker never started, so nothing in the namespace
            // has a route and the run must not continue into it.
            if release.wait().is_err() {
                eprintln!(
                    "bailey: the built-in egress broker did not start; the \
                     run is refused"
                );
                std::process::exit(1);
            }
            Ok((Wrapped::Creator, Some(port)))
        }
        child => {
            let ready = ready.into_reader();
            let release = release.into_writer();
            drop(child_side);
            let creator = Creator::wait_ready(child, ready, release)?;
            let (listener, port) = wait_readable(
                parent_side.as_fd(),
                &creator.process,
                Instant::now() + SETUP_LIMIT,
            )
            .and_then(|()| recv_fd_and_port(&parent_side))
            .map_err(|error| {
                anyhow::anyhow!(
                    "the broker listener could not be received from the \
                     namespace: {error}"
                )
            })?;
            drop(parent_side);
            let log_path = spawn.log_path.clone();
            let (broker, ca_pem) =
                RunningBroker::start(spawn, listener, port).map_err(|error| {
                    anyhow::anyhow!("the built-in egress broker could not start: {error}")
                })?;
            if let Some(pem) = ca_pem {
                let bundle = bundle.ok_or_else(|| {
                    anyhow::anyhow!(
                        "the broker generated an interception CA, but this run \
                         has no bundle directory to hold it"
                    )
                })?;
                write_ca_bundle(bundle, &pem).map_err(|error| {
                    anyhow::anyhow!("the CA bundle could not be written: {error}")
                })?;
            }
            hooks.begin()?;
            let code = creator.release()?;
            let ended = broker.stop();
            if let Some(bundle) = bundle
                && let Some(dir) = bundle.parent()
            {
                let _ = std::fs::remove_dir_all(dir);
            }
            if let Some(status) = &ended.early
                && announce
            {
                eprintln!(
                    "bailey: the egress broker exited early ({}); egress was \
                     unavailable from then on",
                    describe_exit(status)
                );
            }
            if announce && let Some((allowed, refused)) = ended.counts {
                let suffix = match &log_path {
                    Some(path) => format!(" (log: {})", path.display()),
                    None => String::new(),
                };
                eprintln!("bailey: http broker: {allowed} allowed, {refused} refused{suffix}");
            }
            Ok((Wrapped::Parent(code), None))
        }
    }
}

/// How long the broker may take to stop once asked.
const BROKER_STOP_LIMIT: Duration = Duration::from_secs(5);

/// The built-in broker of one run, held until it is stopped.
///
/// Dropping it kills and reaps the broker, so a setup step that fails after
/// the broker started leaves none running.
struct RunningBroker {
    child: std::process::Child,
    process: PidFd,
    stdout: std::process::ChildStdout,
}

/// What a stopped broker left behind.
struct BrokerEnd {
    /// How the broker exited, when it did so before it was asked to stop.
    early: Option<std::process::ExitStatus>,
    /// The allowed and refused decisions it counted.
    counts: Option<(u64, u64)>,
}

impl RunningBroker {
    /// Ask the broker to stop, kill it if it does not, and read its counts.
    fn stop(mut self) -> BrokerEnd {
        use std::io::Read;

        let early = self.process.has_exited().unwrap_or(false);
        let deadline = Instant::now() + BROKER_STOP_LIMIT;
        if !early {
            let _ = self.process.signal(libc::SIGTERM);
            if !self.process.wait_exit(Some(deadline)).unwrap_or(false) {
                let _ = self.process.signal(libc::SIGKILL);
            }
        }
        let status = self.child.wait().ok();
        let mut text = String::new();
        let _ = Bounded::new(&mut self.stdout, &self.process, deadline)
            .and_then(|mut stdout| stdout.read_to_string(&mut text));
        BrokerEnd {
            early: status.filter(|_| early),
            counts: broker_counts(&text),
        }
    }
}

impl Drop for RunningBroker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Write the combined trust bundle the target will see.
///
/// The host's own system bundle comes first, so every certificate the run's
/// host trusted stays trusted, and the run's CA certificate follows. Both are
/// public material; the CA's key stays in the broker. The file is the
/// caller's alone, in a directory only the caller can enter.
fn write_ca_bundle(bundle: &std::path::Path, ca_pem: &str) -> anyhow::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let host = crate::broker::system_ca_bundle().ok_or_else(|| {
        anyhow::anyhow!(
            "no system trust bundle was found, and an intercepted run needs \
             one to combine its CA with; the run is refused"
        )
    })?;
    let host_pem = std::fs::read_to_string(&host).map_err(|error| {
        anyhow::anyhow!("the system trust bundle `{}`: {error}", host.display())
    })?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(bundle)
        .map_err(|error| anyhow::anyhow!("`{}`: {error}", bundle.display()))?;
    file.write_all(host_pem.as_bytes())
        .and_then(|_| file.write_all(ca_pem.as_bytes()))
        .and_then(|_| file.flush())
        .map_err(|error| anyhow::anyhow!("`{}`: {error}", bundle.display()))
}

/// The per-run private directory the combined CA bundle is written into.
///
/// Made before the fork, so the creator inherits its path and the plan that
/// mounts the bundle needs no other channel. The name carries the pid and a
/// random suffix the way the staging directories do, so a sweep can tell
/// whose a leftover was and another user cannot claim the name in advance.
fn create_ca_bundle_dir() -> anyhow::Result<std::path::PathBuf> {
    let path = std::env::temp_dir().join(format!(
        ".bailey-ca.{}.{}",
        std::process::id(),
        crate::backend::random_suffix()
    ));
    std::fs::create_dir(&path).map_err(|error| anyhow::anyhow!("`{}`: {error}", path.display()))?;
    Ok(path)
}

/// How a broker's exit reads to a user.
fn describe_exit(status: &std::process::ExitStatus) -> String {
    use std::os::unix::process::ExitStatusExt;

    if let Some(code) = status.code() {
        format!("exit code {code}")
    } else {
        format!("killed by signal {}", status.signal().unwrap_or(0))
    }
}

/// The broker's counts: the allowed and refused decisions it logged, from
/// the last line it wrote, or `None` when it wrote none.
fn broker_counts(text: &str) -> Option<(u64, u64)> {
    let line = text.lines().next_back()?;
    let value = serde_json::from_str::<serde_json::Value>(line).ok()?;
    let allowed = value.get("allowed")?.as_u64()?;
    let refused = value.get("refused")?.as_u64()?;
    Some((allowed, refused))
}

/// Send a listening socket and its port to the parent over a socket pair.
///
/// The port travels as data because `local_addr` is only meaningful in the
/// namespace that bound the socket; the parent needs it to write the proxy
/// variables the target reads.
fn send_fd_and_port(
    stream: &std::os::unix::net::UnixStream,
    fd: std::os::unix::io::RawFd,
    port: u16,
) -> io::Result<()> {
    use std::io::IoSlice;
    use std::os::unix::io::AsRawFd;

    let payload = port.to_ne_bytes();
    let iov = [IoSlice::new(&payload)];
    let mut cmsg = [0u8; unsafe { libc::CMSG_SPACE(4) } as usize];
    // Zeroed rather than built as a literal: musl's `msghdr` carries private
    // padding fields that must stay zero, and its sizes are `socklen_t` where
    // glibc's are `usize`.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = iov.as_ptr() as *mut libc::iovec;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(4) } as _;
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&msg);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = libc::CMSG_LEN(4) as _;
        std::ptr::copy_nonoverlapping(
            &fd as *const std::os::unix::io::RawFd as *const u8,
            libc::CMSG_DATA(header),
            4,
        );
        if libc::sendmsg(stream.as_raw_fd(), &msg, 0) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Receive a listening socket and its port from the namespace's child.
fn recv_fd_and_port(
    stream: &std::os::unix::net::UnixStream,
) -> io::Result<(std::os::unix::io::OwnedFd, u16)> {
    use std::io::IoSliceMut;
    use std::os::unix::io::{FromRawFd, OwnedFd};

    let mut payload = [0u8; 2];
    let iov = [IoSliceMut::new(&mut payload)];
    let mut cmsg = [0u8; unsafe { libc::CMSG_SPACE(4) } as usize];
    // Zeroed rather than built as a literal, for the same musl reasons as
    // the send side above.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = iov.as_ptr() as *mut libc::iovec;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(4) } as _;
    let received = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, 0) };
    if received < 2 {
        // Zero bytes means the child died before sending anything.
        return Err(io::Error::last_os_error());
    }
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&msg);
        if header.is_null()
            || (*header).cmsg_level != libc::SOL_SOCKET
            || (*header).cmsg_type != libc::SCM_RIGHTS
        {
            return Err(io::Error::other("no descriptor arrived"));
        }
        let mut fd = 0 as std::os::unix::io::RawFd;
        std::ptr::copy_nonoverlapping(
            libc::CMSG_DATA(header) as *const std::os::unix::io::RawFd,
            &mut fd,
            1,
        );
        Ok((OwnedFd::from_raw_fd(fd), u16::from_ne_bytes(payload)))
    }
}

impl RunningBroker {
    /// Spawn the broker binary on the namespace's listener, returning it with
    /// the interception CA it generated, if any.
    ///
    /// The listener becomes its descriptor 3, the log its descriptor 4, its
    /// configuration arrives as one JSON document on stdin, and its only
    /// argument is this process's pid, which it pins its parent check to.
    /// Secrets travel in the stdin document alone.
    fn start(
        spawn: BuiltinSpawn,
        listener: std::os::unix::io::OwnedFd,
        port: u16,
    ) -> anyhow::Result<(Self, Option<String>)> {
        use std::os::unix::io::AsRawFd;
        use std::process::Stdio;

        let helper = resolve_broker_helper().map_err(|error| {
            anyhow::anyhow!(
                "the built-in broker helper was not found in a trusted location: {error}"
            )
        })?;
        let log = spawn
            .log_path
            .as_ref()
            .map(|path| open_broker_log(path))
            .transpose()?;

        let mut command = std::process::Command::new(&helper);
        command
            .arg(std::process::id().to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            // A target that a terminal interrupts may need its network to end.
            .process_group(0);
        let listener_fd = listener.as_raw_fd();
        let log_fd = log.as_ref().map(|file| file.as_raw_fd());
        // Safety: runs in the forked child before exec, where only
        // async-signal-safe calls are made. Each descriptor is first copied
        // above the fixed targets, so the dup2 calls cannot read a descriptor
        // the other has overwritten, nor hit the identity call that clears no
        // close-on-exec flag.
        unsafe {
            command.pre_exec(move || {
                let listener_copy = libc::fcntl(listener_fd, libc::F_DUPFD_CLOEXEC, 5);
                if listener_copy < 0 {
                    return Err(io::Error::last_os_error());
                }
                let log_copy = log_fd.map(|fd| libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 5));
                if log_copy == Some(-1) {
                    return Err(io::Error::last_os_error());
                }
                if libc::dup2(listener_copy, 3) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if let Some(copy) = log_copy
                    && libc::dup2(copy, 4) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command
            .spawn()
            .map_err(|error| anyhow::anyhow!("{} could not be run: {error}", helper.display()))?;
        drop(listener);
        drop(log);

        let process = PidFd::of_child(&mut child)?;
        let stdin = child.stdin.take().expect("the broker's stdin is piped");
        let stdout = child.stdout.take().expect("the broker's stdout is piped");
        let mut broker = Self {
            child,
            process,
            stdout,
        };
        let deadline = Instant::now() + SETUP_LIMIT;
        use std::io::Write as _;
        Bounded::new(stdin, &broker.process, deadline)?.write_all(&spawn.config.encode()?)?;
        drop(spawn.config);

        let ready = Bounded::new(&mut broker.stdout, &broker.process, deadline)
            .map_err(crate::broker::WireError::from)
            .and_then(|mut stdout| crate::broker::BrokerReady::decode(&mut stdout))
            .map_err(|error| {
                anyhow::anyhow!(
                    "the broker on 127.0.0.1:{port} did not answer a ready line: {error}"
                )
            })?;
        if ready.version != crate::broker::BROKER_PROTOCOL_VERSION {
            anyhow::bail!(
                "the broker speaks protocol version {}, this bailey speaks {}",
                ready.version,
                crate::broker::BROKER_PROTOCOL_VERSION
            );
        }
        Ok((broker, ready.ca_pem))
    }
}

/// Open the broker's audit log.
///
/// Append-only, created for the caller alone, never through a symbolic link,
/// and only onto a regular file the caller owns. Anything else is refused
/// rather than written to.
fn open_broker_log(path: &Path) -> anyhow::Result<std::os::unix::io::OwnedFd> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.is_file() {
            anyhow::bail!(
                "the http log `{}` exists and is not a regular file",
                path.display()
            );
        }
        if meta.uid() != unsafe { libc::geteuid() } {
            anyhow::bail!(
                "the http log `{}` exists and is not owned by you",
                path.display()
            );
        }
    }
    let file = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .read(false)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(path)
        .map_err(|error| anyhow::anyhow!("the http log `{}`: {error}", path.display()))?;
    // What was checked before the open could have been swapped for what was
    // opened, so the descriptor itself is asked.
    let meta = file
        .metadata()
        .map_err(|error| anyhow::anyhow!("the http log `{}`: {error}", path.display()))?;
    if !meta.is_file() {
        anyhow::bail!(
            "the http log `{}` opened as something that is not a regular file",
            path.display()
        );
    }
    if meta.uid() != unsafe { libc::geteuid() } {
        anyhow::bail!(
            "the http log `{}` opened as a file you do not own",
            path.display()
        );
    }
    let fd = file.into();
    Ok(fd)
}

/// Read every credential's value, once, before anything forks.
///
/// A missing or empty source, or one holding a newline or NUL, refuses the
/// run before it starts, because a half-read secret would surface later as a
/// garbled header rather than as an error. A descriptor source
/// is consumed: checked open, made close-on-exec, read to the end, and
/// closed, so a target that inherited it cannot seek back and read it too.
pub(crate) fn resolve_credential_values(
    policy: &crate::policy::Policy,
) -> anyhow::Result<Vec<crate::broker::BrokerCredential>> {
    use std::collections::BTreeSet;

    let mut seen_fds: BTreeSet<u32> = BTreeSet::new();
    let mut values = Vec::new();
    let mut consumed: Vec<String> = Vec::new();
    for binding in &policy.http.credentials {
        let mut env_name = None;
        let value = match &binding.source {
            crate::policy::CredentialSource::Env(name) => {
                env_name = Some(name.clone());
                std::env::var(name).map_err(|_| {
                    anyhow::anyhow!(
                        "the credential for {} names ${name}, which is not set; \
                         set it or drop the binding",
                        binding.host
                    )
                })?
            }
            crate::policy::CredentialSource::File(path) => {
                std::fs::read_to_string(path).map_err(|error| {
                    anyhow::anyhow!(
                        "the credential for {} reads {}: {error}",
                        binding.host,
                        path.display()
                    )
                })?
            }
            crate::policy::CredentialSource::Fd(number) => {
                if number <= &2 {
                    anyhow::bail!(
                        "the credential for {} names descriptor {number}, \
                         which is one of the target's own streams",
                        binding.host
                    );
                }
                if !seen_fds.insert(*number) {
                    anyhow::bail!(
                        "the credential for {} names descriptor {number}, \
                         which another binding already named",
                        binding.host
                    );
                }
                read_credential_fd(*number, binding.host.to_string())?
            }
        };
        let secret = value.trim_end_matches(['\n', '\r']);
        if secret.is_empty() {
            anyhow::bail!("the credential for {} reads an empty value", binding.host);
        }
        if secret.contains(['\n', '\r', '\0']) {
            anyhow::bail!(
                "the credential for {} reads a value with a line break in it, \
                 which no header can carry",
                binding.host
            );
        }
        values.push(crate::broker::BrokerCredential {
            host: binding.host.clone(),
            auth: binding.auth.clone(),
            value: secret.to_owned(),
        });
        if let Some(name) = env_name {
            consumed.push(name);
        }
    }
    // Every source resolved, so the variables leave bailey's own
    // environment: hooks and the target run with this environment, and the
    // value travels to the broker alone.
    for name in consumed {
        unsafe { std::env::remove_var(&name) };
    }
    Ok(values)
}

/// Read one descriptor source to EOF and close it.
fn read_credential_fd(number: u32, host: String) -> anyhow::Result<String> {
    use std::io::Read;

    let fd = number as libc::c_int;
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        anyhow::bail!(
            "the credential for {host} names descriptor {number}, which is \
             not open"
        );
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        anyhow::bail!(
            "the credential for {host} could not make descriptor {number} \
             close-on-exec: {}",
            io::Error::last_os_error()
        );
    }
    let mut value = String::new();
    // Safety: the descriptor is read to EOF and then closed; the type is
    // named so the ownership is plain.
    let mut file: std::fs::File = unsafe { std::os::unix::io::FromRawFd::from_raw_fd(fd) };
    file.read_to_string(&mut value).map_err(|error| {
        anyhow::anyhow!("the credential for {host} could not read descriptor {number}: {error}")
    })?;
    // Read once; dropping the file closes the descriptor with it.
    drop(file);
    Ok(value)
}

/// Aim every proxy-aware client at the broker's listener.
///
/// The variable set is the proxy in every spelling a client
/// looks for, `NO_PROXY` emptied so an inherited exclusion cannot route
/// around the broker, and Node's opt-in, without which Node ignores proxy
/// variables outright.
pub(crate) fn set_proxy_variables(policy: &mut crate::policy::Policy, port: u16) {
    let proxy = format!("http://127.0.0.1:{port}");
    for name in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        policy.env.set.insert(name.into(), proxy.clone());
    }
    for name in ["NO_PROXY", "no_proxy"] {
        policy.env.set.insert(name.into(), String::new());
    }
    policy
        .env
        .set
        .insert("NODE_USE_ENV_PROXY".into(), "1".into());
}

/// The directory for the combined CA bundle, when this run intercepts.
///
/// `None` when no host is intercepted: no CA is generated, and nothing is
/// mounted. Made here, before any fork, so both the parent that writes the
/// bundle and the creator that mounts it can name the path.
pub(crate) fn ca_bundle_for(policy: &Policy) -> anyhow::Result<Option<CaBundleDir>> {
    if policy.network.broker == Some(crate::policy::Broker::Builtin)
        && !policy.http.intercept.is_empty()
    {
        Ok(Some(CaBundleDir(create_ca_bundle_dir()?)))
    } else {
        Ok(None)
    }
}

/// The directory of a run's combined CA bundle, removed when dropped, so a run
/// that is refused before it reaches the backend leaves none behind.
#[derive(Debug)]
pub(crate) struct CaBundleDir(pub(crate) PathBuf);

impl Drop for CaBundleDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
