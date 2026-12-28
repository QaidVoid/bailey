//! Mapping ids for the container engines in an environment.
//!
//! An engine runs `newuidmap` and `newgidmap`, which gain nothing from their
//! setuid bit here. In an environment for containers they are bailey by those
//! names, and ask a process that kept the capabilities for it. That process maps
//! the user's own id and the range the host assigns to them, and nothing else.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, PipeWriter, Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::Path;
use std::time::{Duration, Instant};

use nix::sys::signal::SigSet;

use super::keep_only;
use crate::backend::cgroup::peer_uid;
use crate::backend::idmap::{Ids, Range};
use crate::backend::privileges::{Capability, hold_here};
use crate::workspace::tree::open_within;

/// The name of the service's socket, which only the environment's own network
/// namespace has.
const SOCKET: &str = "bailey-idmap";

/// How long a caller may keep others waiting.
const PATIENCE: Duration = Duration::from_secs(2);

/// The most a request may hold, in bytes. The kernel takes 340 lines.
const LONGEST: usize = 16 << 10;

/// Which ids a request is for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Users,
    Groups,
}

impl Kind {
    fn program(self) -> &'static str {
        match self {
            Self::Users => "newuidmap",
            Self::Groups => "newgidmap",
        }
    }

    fn file(self) -> &'static str {
        match self {
            Self::Users => "uid_map",
            Self::Groups => "gid_map",
        }
    }

    fn by_program(name: &str) -> Option<Self> {
        [Self::Users, Self::Groups]
            .into_iter()
            .find(|kind| kind.program() == name)
    }
}

/// A line of a map: `count` ids from `outside` on are `inside` and up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Line {
    inside: u32,
    outside: u32,
    count: u32,
}

/// Start the service and return its process. The caller still has the
/// capabilities for it, and one thread.
pub(super) fn start(range: Range) -> io::Result<libc::pid_t> {
    let listener = UnixListener::bind_addr(&address()?)?;
    let (mut answer, ready) = io::pipe()?;
    match unsafe { libc::fork() } {
        -1 => Err(io::Error::last_os_error()),
        0 => {
            let _ = confine(&listener, ready).map(|()| serve(&listener, range));
            unsafe { libc::_exit(1) }
        }
        service => {
            drop(ready);
            let started = answer.read_exact(&mut [0]);
            started.map_err(|_| io::Error::other("the service ended early"))?;
            Ok(service)
        }
    }
}

fn address() -> io::Result<SocketAddr> {
    SocketAddr::from_abstract_name(SOCKET)
}

/// Hold no more than the service needs, and say so on `ready`.
fn confine(listener: &UnixListener, mut ready: PipeWriter) -> io::Result<()> {
    keep_only(&[listener.as_raw_fd(), ready.as_raw_fd()])?;
    SigSet::all().thread_block()?;
    hold_here(&[Capability::Setuid, Capability::Setgid])?;
    ready.write_all(&[0])
}

fn serve(listener: &UnixListener, range: Range) -> ! {
    loop {
        let Ok((mut caller, _)) = listener.accept() else {
            continue;
        };
        let said = answer(&caller, range).err().unwrap_or_default();
        let _ = caller.write_all(said.as_bytes());
    }
}

/// Do what `caller` asks for, or say why not.
fn answer(caller: &UnixStream, range: Range) -> Result<(), String> {
    let failed = |error: io::Error| error.to_string();
    caller.set_write_timeout(Some(PATIENCE)).map_err(failed)?;
    let request = listen(caller).map_err(failed)?;
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    if peer_uid(caller).map_err(failed)? != uid {
        return Err("only the user of the environment can have ids mapped".to_owned());
    }
    let (kind, process, lines) = parse(&request).ok_or("the request makes no sense")?;
    let (own, ids) = match kind {
        Kind::Users => (uid, range.uids),
        Kind::Groups => (gid, range.gids),
    };
    if let Some(line) = lines.iter().find(|line| !allowed(line, own, ids)) {
        let Line {
            inside,
            outside,
            count,
        } = line;
        return Err(format!(
            "range [{inside}-{}) -> [{outside}-{}) not allowed",
            u64::from(*inside) + u64::from(*count),
            u64::from(*outside) + u64::from(*count)
        ));
    }
    write_map(kind, process, uid, own, &lines)
        .map_err(|error| format!("write to {} failed: {error}", kind.file()))
}

/// What `caller` has to say, if it is done within [`PATIENCE`].
fn listen(mut caller: &UnixStream) -> io::Result<String> {
    let deadline = Instant::now() + PATIENCE;
    let mut request = Vec::new();
    let mut part = [0; 1 << 10];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || request.len() > LONGEST {
            return Err(io::Error::other(
                "the request took too long or is too large",
            ));
        }
        caller.set_read_timeout(Some(left))?;
        match caller.read(&mut part)? {
            0 => return String::from_utf8(request).map_err(io::Error::other),
            read => request.extend_from_slice(&part[..read]),
        }
    }
}

/// Write `lines` as the map of the user namespace `process` is in, if a program
/// of the user `uid` created that directly beneath the environment's own.
///
/// The map is opened before the namespace is looked at: what it belongs to is
/// settled then, and a process can only move further in.
fn write_map(kind: Kind, process: u32, uid: u32, own: u32, lines: &[Line]) -> io::Result<()> {
    let dir = File::options()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
        .open(format!("/proc/{process}"))?;
    let within = |name: &str, flags| open_within(&dir, Path::new(name), flags).map(File::from);
    let mut map = within(kind.file(), libc::O_WRONLY)?;
    if !created_here(&dir, uid)? {
        return Err(io::Error::from_raw_os_error(libc::EPERM));
    }
    if kind == Kind::Groups && lines.iter().all(|line| line.outside == own) {
        within("setgroups", libc::O_WRONLY)?.write_all(b"deny")?;
    }
    let text: String = lines
        .iter()
        .map(|line| format!("{} {} {}\n", line.inside, line.outside, line.count))
        .collect();
    map.write_all(text.as_bytes())
}

/// Whether the user `uid` created the user namespace of the process whose
/// directory in `/proc` this is, directly beneath the one of this process.
fn created_here(process: &File, uid: u32) -> io::Result<bool> {
    const NS_GET_PARENT: libc::Ioctl = 0xb702;
    const NS_GET_OWNER_UID: libc::Ioctl = 0xb704;

    let inner = File::open(format!("/proc/self/fd/{}/ns/user", process.as_raw_fd()))?;
    let parent = unsafe { libc::ioctl(inner.as_raw_fd(), NS_GET_PARENT) };
    if parent < 0 {
        return Ok(false);
    }
    let parent = unsafe { File::from_raw_fd(parent) }.metadata()?;
    let here = fs::metadata("/proc/self/ns/user")?;
    let mut owner: libc::uid_t = 0;
    if unsafe { libc::ioctl(inner.as_raw_fd(), NS_GET_OWNER_UID, &mut owner) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((parent.dev(), parent.ino()) == (here.dev(), here.ino()) && owner == uid)
}

/// Whether `line` maps the user's `own` id alone, or ids within `ids`.
fn allowed(line: &Line, own: u32, ids: Ids) -> bool {
    let Line {
        inside,
        outside,
        count,
    } = *line;
    let (Some(_), Some(end)) = (inside.checked_add(count), outside.checked_add(count)) else {
        return false;
    };
    count > 0
        && ((outside == own && count == 1)
            || (outside >= ids.first && end <= ids.first + ids.count))
}

fn parse(request: &str) -> Option<(Kind, u32, Vec<Line>)> {
    let mut words = request.split(' ');
    let kind = Kind::by_program(words.next()?)?;
    let numbers = words.map(|word| word.parse().ok());
    let numbers = numbers.collect::<Option<Vec<u32>>>()?;
    let (process, rest) = numbers.split_first()?;
    let (lines, left) = rest.as_chunks::<3>();
    let lines = lines.iter().map(|&[inside, outside, count]| Line {
        inside,
        outside,
        count,
    });
    (!rest.is_empty() && left.is_empty()).then(|| (kind, *process, lines.collect()))
}

/// Run as `newuidmap` or `newgidmap` if this process was executed by that name.
pub(crate) fn run_if_named() {
    let mut words = std::env::args_os();
    let name = words.next().unwrap_or_default();
    let name = Path::new(&name).file_name().unwrap_or_default();
    let Some(kind) = name.to_str().and_then(Kind::by_program) else {
        return;
    };
    let program = kind.program();
    let code = match ask(program, words) {
        Ok(()) => 0,
        Err(reason) => {
            eprintln!("{program}: {reason}");
            1
        }
    };
    std::process::exit(code);
}

fn ask(program: &str, words: impl Iterator<Item = OsString>) -> Result<(), String> {
    let words: Vec<String> = words
        .map(|word| word.to_string_lossy().into_owned())
        .collect();
    let request = format!("{program} {}", words.join(" "));
    if parse(&request).is_none() {
        return Err(
            "usage: <pid> <id> <lowerid> <count> [ <id> <lowerid> <count> ] ...".to_owned(),
        );
    }
    let answered = address().and_then(|address| {
        let mut service = UnixStream::connect_addr(&address)?;
        service.write_all(request.as_bytes())?;
        service.shutdown(Shutdown::Write)?;
        let mut said = String::new();
        service.read_to_string(&mut said).map(|_| said)
    });
    match answered {
        Ok(said) if said.is_empty() => Ok(()),
        Ok(said) => Err(said),
        Err(error) => Err(format!(
            "bailey maps no ids here ({error}); this works in a session of an environment made \
             with `bailey env create --containers`"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_own_id_and_the_range_are_mapped() {
        let ids = Ids {
            first: 5000,
            count: 100,
        };
        let line = |inside, outside, count| Line {
            inside,
            outside,
            count,
        };
        for (line, wanted) in [
            (line(0, 1000, 1), true),
            (line(0, 1000, 2), false),
            (line(1, 5000, 100), true),
            (line(1, 5099, 1), true),
            (line(1, 5000, 101), false),
            (line(1, 4999, 2), false),
            (line(1, 5000, 0), false),
            (line(0, 0, 1), false),
            (line(u32::MAX, 5000, 2), false),
            (line(0, u32::MAX, 2), false),
        ] {
            assert_eq!(allowed(&line, 1000, ids), wanted, "{line:?}");
        }
    }

    #[test]
    fn a_request_is_whole_lines_of_numbers() {
        assert!(parse("newuidmap 7 0 1000 1").is_some());
        assert!(parse("newgidmap 7 0 1000 1 1 5000 10").is_some());
        for request in [
            "",
            "newuidmap",
            "newuidmap 7",
            "newuidmap 7 0 1000",
            "newuidmap 7 0 1000 1 1",
            "newuidmap -7 0 1000 1",
            "newuidmap fd:7 0 1000 1",
            "su 7 0 1000 1",
        ] {
            assert!(parse(request).is_none(), "{request}");
        }
    }
}
