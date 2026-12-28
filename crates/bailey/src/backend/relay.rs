//! Host-side relays that carry named UNIX sockets into the sandbox.
//!
//! A desktop service keeps its socket in the session runtime directory beside
//! sockets that must never cross: ssh-agent, gpg-agent, PipeWire. Granting the
//! directory hands over all of them, and Landlock on this kernel cannot
//! separate one pathname socket from another. A relay separates them in
//! userspace instead: bailey listens on a socket of its own, the sandbox sees
//! that socket at the service's usual path, and every connection is carried to
//! the real socket by bailey, which is on the host and holds no policy. The
//! directory itself is never granted, so the sockets beside the service stay
//! out of reach.

use std::io;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::thread;

use super::fdpass;

/// How many connections one relay carries at a time. A desktop program opens a
/// handful, and each takes threads of the process outside the sandbox.
const CONNECTIONS: usize = 64;

/// The prefix of the per-run directories holding staged relay sockets.
const PREFIX: &str = ".bailey-sock.";

/// One relayed socket: listened for on the host, presented to the target at
/// its usual path.
pub(crate) struct Relay {
    /// Where the target sees the socket.
    pub(crate) at: PathBuf,
    /// The host path of the listening socket, which is what gets bound into
    /// the sandbox.
    pub(crate) listener_path: PathBuf,
    listener: UnixListener,
}

/// Where a relayed connection goes.
pub(crate) enum Destination {
    /// Carry the bytes to a host socket.
    Socket(PathBuf),
    /// Read one line naming a URL, open it on the host with `xdg-open`, and
    /// answer `OK` or `ERR`. This is how a sandboxed agent opens a link in
    /// the host's browser without holding any authority over the browser.
    OpenUrl,
}

impl Relay {
    /// Serve connections until the process ends.
    ///
    /// Each accepted connection is handled in its own thread, up to
    /// [`CONNECTIONS`] at a time, and one beyond that is closed. The threads
    /// are detached; they end when their sockets do, and the sockets end with
    /// the run.
    pub(crate) fn serve(&self, destination: Destination) {
        let listener = match self.listener.try_clone() {
            Ok(listener) => listener,
            Err(err) => {
                eprintln!(
                    "bailey: warning: the relay for {} stopped: {err}",
                    self.at.display()
                );
                return;
            }
        };
        let carried = Arc::new(());
        thread::spawn(move || {
            while let Ok((client, _addr)) = listener.accept() {
                if Arc::strong_count(&carried) > CONNECTIONS {
                    continue;
                }
                let held = Arc::clone(&carried);
                let destination = match &destination {
                    Destination::Socket(host) => Destination::Socket(host.clone()),
                    Destination::OpenUrl => Destination::OpenUrl,
                };
                thread::spawn(move || {
                    match destination {
                        Destination::Socket(host) => forward(client, host),
                        Destination::OpenUrl => open_url(client),
                    }
                    drop(held);
                });
            }
        });
    }
}

/// Carry bytes and file descriptors in both directions between two sockets.
///
/// Each direction propagates the end it sees: when one side stops writing, the
/// other learns the request is complete. Without the shutdown, the pipe's own
/// held descriptors would keep both sides waiting forever.
fn pipe(client: UnixStream, service: UnixStream) {
    let (Ok(from_client), Ok(to_service)) = (client.try_clone(), service.try_clone()) else {
        return;
    };
    let up = thread::spawn(move || carry(&from_client, &to_service));
    carry(&service, &client);
    let _ = up.join();
}

/// Carry one direction to its end.
///
/// Descriptors travel with the bytes they arrived with. A display server gets
/// the memory a window is drawn in this way, and a relay of bytes alone would
/// leave it without.
fn carry(from: &UnixStream, to: &UnixStream) {
    let mut buffer = [0u8; 16 * 1024];
    while let Ok((count, fds)) = fdpass::recv_with_fds(from, &mut buffer) {
        if count == 0 || fdpass::send_all_with_fds(to, &buffer[..count], &fds).is_err() {
            break;
        }
    }
    let _ = to.shutdown(std::net::Shutdown::Write);
}

/// Carry one connection between the sandbox side and the host socket.
fn forward(client: UnixStream, host: PathBuf) {
    let Ok(service) = UnixStream::connect(&host) else {
        // The service is down or its socket moved. Closing the client is the
        // honest answer; a desktop program retries.
        return;
    };
    pipe(client, service)
}

/// The most one URL may be, longer being a protocol error rather than a
/// request.
const URL_MAX: usize = 2048;

/// Answer one URL-opening request, opening with the real host helper.
fn open_url(client: UnixStream) {
    open_url_with(client, open_on_host)
}

/// The same protocol with the opener injected, which is what the tests hold.
fn open_url_with(client: UnixStream, opener: impl Fn(&str) -> bool) {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    let mut reader = &client;
    loop {
        match reader.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                line.push(byte[0]);
                if line.len() > URL_MAX {
                    answer(&client, false);
                    return;
                }
            }
            Err(_) => return,
        }
    }
    let url = String::from_utf8_lossy(&line);
    let acceptable = (url.starts_with("http://") || url.starts_with("https://"))
        && url.chars().all(|ch| ch.is_ascii_graphic());
    answer(&client, acceptable && opener(url.trim_end_matches('\r')));
}

/// Reply and close.
fn answer(client: &UnixStream, ok: bool) {
    let _ = (&*client).write_all(if ok { b"OK\n" as &[u8] } else { b"ERR\n" });
}

/// Open a URL on the host, the way the user opening a browser would.
///
/// `xdg-open` is taken from a trusted location and refused if someone other
/// than its owner can write it, the same standard every helper bailey runs
/// with the caller's authority is held to.
fn open_on_host(url: &str) -> bool {
    let program = match crate::launch::helpers::resolve_helper("xdg-open") {
        Ok(program) => program,
        Err(err) => {
            eprintln!("bailey: url-open: {err}");
            return false;
        }
    };
    std::process::Command::new(program)
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

/// The relays of one run, torn down when the guard drops.
pub(crate) struct RelayGuard {
    dir: PathBuf,
    relays: Vec<Relay>,
}

impl RelayGuard {
    /// The relays, in the order they were created.
    pub(crate) fn relays(&self) -> &[Relay] {
        &self.relays
    }
}

impl Drop for RelayGuard {
    fn drop(&mut self) {
        for relay in &self.relays {
            let _ = std::fs::remove_file(&relay.listener_path);
        }
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// Listen for a relay at every path in `at_paths`, staging the sockets under
/// `dir`, in order.
pub(crate) fn listen_all(at_paths: &[PathBuf], dir: &Path) -> io::Result<RelayGuard> {
    std::fs::create_dir_all(dir)?;
    let mut guard = RelayGuard {
        dir: dir.to_path_buf(),
        relays: Vec::new(),
    };
    for (index, at) in at_paths.iter().enumerate() {
        let listener_path = dir.join(index.to_string());
        let listener = UnixListener::bind(&listener_path)?;
        guard.relays.push(Relay {
            at: at.clone(),
            listener_path,
            listener,
        });
    }
    Ok(guard)
}

/// The per-run directory holding this run's staged relay sockets.
pub(crate) fn run_dir() -> PathBuf {
    PathBuf::from(format!("/tmp/{PREFIX}{}", std::process::id()))
}

/// Remove the run directory of runs that are over.
///
/// A leftover from a crashed run holds a socket
/// no one listens on, which connecting to reports as refused.
pub(crate) fn sweep_stale() {
    let Ok(entries) = std::fs::read_dir("/tmp") else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(owner) = name
            .to_str()
            .and_then(|name| name.strip_prefix(PREFIX))
            .and_then(|owner| owner.parse::<u32>().ok())
        else {
            continue;
        };
        if Path::new("/proc").join(owner.to_string()).exists() {
            continue;
        }
        remove_staged(&entry.path());
    }
}

/// Remove the staging directory `dir` with its sockets. One that holds anything
/// else is not a run's, whatever its name, and is left as it is.
fn remove_staged(dir: &Path) {
    use std::os::unix::fs::FileTypeExt;

    let Ok(entries) = std::fs::read_dir(dir).and_then(Iterator::collect::<io::Result<Vec<_>>>)
    else {
        return;
    };
    let staged = |entry: &std::fs::DirEntry| {
        let numbered = entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.parse::<usize>().is_ok());
        numbered && entry.file_type().is_ok_and(|kind| kind.is_socket())
    };
    if !entries.iter().all(staged) {
        return;
    }
    for entry in entries {
        let _ = std::fs::remove_file(entry.path());
    }
    let _ = std::fs::remove_dir(dir);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn only_the_sockets_of_a_run_are_removed() {
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("staged");
        let at = [PathBuf::from("/run/one")];
        let guard = listen_all(&at, &staged).unwrap();
        let _other = UnixListener::bind(staged.join("editor.sock")).unwrap();
        drop(guard);
        assert!(!staged.join("0").exists() && staged.join("editor.sock").exists());

        let _numbered = UnixListener::bind(staged.join("0")).unwrap();
        remove_staged(&staged);
        assert!(staged.join("0").exists() && staged.join("editor.sock").exists());

        std::fs::remove_file(staged.join("editor.sock")).unwrap();
        remove_staged(&staged);
        assert!(!staged.exists());
    }

    /// A service listening on the host, a relay in front of it, and a client
    /// that only knows the relay: the bytes must make the round trip. This is
    /// the whole protocol; everything else is placement.
    #[test]
    fn a_client_through_the_relay_reaches_the_service() {
        let dir = tempfile::tempdir().unwrap();
        let service_path = dir.path().join("real.sock");
        let service = UnixListener::bind(&service_path).unwrap();

        // The service echoes one line, the way a display or bus answers.
        thread::spawn(move || {
            let (mut conn, _) = service.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = conn.read(&mut buf).unwrap();
            conn.write_all(&buf[..n]).unwrap();
        });

        let staged = dir.path().join("staged");
        let guard = listen_all(&[PathBuf::from("/run/user/1000/wayland-0")], &staged).unwrap();
        assert_eq!(guard.relays().len(), 1);
        guard.relays()[0].serve(Destination::Socket(service_path));

        let mut client = UnixStream::connect(&guard.relays()[0].listener_path).unwrap();
        client.write_all(b"ping").unwrap();
        let mut buf = Vec::new();
        client.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"ping");
    }

    /// A client that connects to the relay when the service is down is
    /// dropped, not hung: the relay never blocks the sandbox on the host.
    #[test]
    fn a_relay_with_no_service_closes_the_client() {
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("staged");
        let guard = listen_all(&[PathBuf::from("/run/user/1000/bus")], &staged).unwrap();
        guard.relays()[0].serve(Destination::Socket(dir.path().join("missing.sock")));

        let mut client = UnixStream::connect(&guard.relays()[0].listener_path).unwrap();
        // The relay may close before this write lands, so the write itself
        // can be reset. What the contract rules out is a reply or a hang: the
        // read ends, one way or the other, and carries nothing.
        let _ = client.write_all(b"hello");
        let mut buf = Vec::new();
        let ended = client.read_to_end(&mut buf);
        assert!(
            ended
                .map(|n| n == 0)
                .unwrap_or_else(|err| err.kind() == io::ErrorKind::ConnectionReset),
            "the relay must not answer for a missing service"
        );
    }

    #[test]
    fn a_descriptor_travels_with_its_bytes() {
        use std::os::fd::{AsFd, AsRawFd};

        let (client, relay_client) = UnixStream::pair().unwrap();
        let (relay_service, service) = UnixStream::pair().unwrap();
        let carried = thread::spawn(move || pipe(relay_client, relay_service));

        let (mut read, write) = io::pipe().unwrap();
        for (from, to) in [(&client, &service), (&service, &client)] {
            let sent = write.as_fd().try_clone_to_owned().unwrap();
            fdpass::send_all_with_fds(from, b"take this", &[sent]).unwrap();
            let mut buffer = [0u8; 64];
            let (count, fds) = fdpass::recv_with_fds(to, &mut buffer).unwrap();
            assert_eq!(&buffer[..count], b"take this");
            assert_eq!(fds.len(), 1);
            assert_ne!(fds[0].as_raw_fd(), write.as_raw_fd());
            std::fs::File::from(fds.into_iter().next().unwrap())
                .write_all(b"through")
                .unwrap();
        }
        drop((client, service, write));
        carried.join().unwrap();
        let mut said = String::new();
        read.read_to_string(&mut said).unwrap();
        assert_eq!(said, "throughthrough");
    }

    #[test]
    fn a_directory_that_holds_something_else_is_left() {
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("staged");
        let guard = listen_all(&[PathBuf::from("/run/user/1000/bus")], &staged).unwrap();
        std::fs::write(staged.join("notes"), "mine").unwrap();
        drop(guard);
        assert_eq!(
            std::fs::read_to_string(staged.join("notes")).unwrap(),
            "mine"
        );
    }

    /// Dropping the guard removes the staged sockets, so a run leaves nothing
    /// behind in /tmp.
    #[test]
    fn a_guard_removes_its_staged_sockets() {
        let dir = tempfile::tempdir().unwrap();
        let staged = dir.path().join("staged");
        let guard = listen_all(&[PathBuf::from("/run/user/1000/pulse")], &staged).unwrap();
        let socket = guard.relays()[0].listener_path.clone();
        assert!(socket.exists());
        drop(guard);
        assert!(
            !socket.exists(),
            "the staged socket must not outlive the run"
        );
    }

    /// The URL broker's contract, against a stand-in opener that records what
    /// it was asked to open: a web URL opens, anything else is refused, and
    /// the opener never sees anything but the URL itself.
    #[test]
    fn the_url_broker_opens_only_web_schemes() {
        use std::sync::{Arc, Mutex};

        let asked: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let ask = |url: &str, asked: &Arc<Mutex<Vec<String>>>| -> String {
            let (client, server) = UnixStream::pair().unwrap();
            let asked = Arc::clone(asked);
            let handler = thread::spawn(move || {
                open_url_with(server, |url| {
                    asked.lock().unwrap().push(url.to_string());
                    true
                })
            });
            (&client)
                .write_all(url.as_bytes())
                .and_then(|_| client.shutdown(std::net::Shutdown::Write))
                .unwrap();
            let mut reply = String::new();
            let mut reader = client;
            let _ = reader.read_to_string(&mut reply);
            handler.join().unwrap();
            reply
        };

        assert_eq!(ask("https://example.com/page\n", &asked), "OK\n");
        assert_eq!(ask("http://example.com\n", &asked), "OK\n");
        assert_eq!(ask("file:///etc/passwd\n", &asked), "ERR\n");
        assert_eq!(
            ask("https://example.com; rm -rf /tmp/x\n", &asked),
            "ERR\n",
            "a URL with spaces is not a web URL and never reaches a shell"
        );
        assert_eq!(
            ask("https://x\nrm -rf /\n", &asked),
            "OK\n",
            "only the first line is the request"
        );
        assert_eq!(
            asked.lock().unwrap().last().unwrap(),
            "https://x",
            "the opener sees one argument, and nothing after the newline"
        );
        assert_eq!(ask("", &asked), "ERR\n");
    }

    /// A URL beyond the size cap is refused unread, so a client cannot make
    /// the broker buffer without bound.
    #[test]
    fn an_oversized_url_is_refused() {
        let (client, server) = UnixStream::pair().unwrap();
        let handler = thread::spawn(move || open_url_with(server, |_| true));
        let _ = (&client).write_all(&[b'a'; URL_MAX + 1]);
        let mut reply = String::new();
        let mut reader = client;
        let _ = reader.read_to_string(&mut reply);
        handler.join().unwrap();
        assert_eq!(reply, "ERR\n");
    }
}
