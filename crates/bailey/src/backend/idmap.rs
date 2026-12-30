//! The ids a user has beside their own, for the containers of an environment.
//!
//! The host assigns them in `/etc/subuid` and `/etc/subgid`, and its programs
//! `newuidmap` and `newgidmap` map them for the user. They reach only a user
//! namespace created from the host, so bailey enters one first, and passes the
//! ids on to those beneath it itself.

use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;

use nix::sched::{CloneFlags, unshare};
use nix::unistd::User;
use serde::{Deserialize, Serialize};

use crate::backend::isolation::{attempt, capture_host_identity};
use crate::backend::privileges::{Capability, hold_only};
use crate::launch::helpers::resolve_helper;

/// The range this process has, once it entered a namespace with one.
static ENTERED: OnceLock<Range> = OnceLock::new();

/// Consecutive ids, which have the same numbers in every namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Ids {
    pub first: u32,
    pub count: u32,
}

impl Ids {
    /// Whether `id` is one of them.
    pub(crate) fn has(self, id: u32) -> bool {
        self.holds(Self {
            first: id,
            count: 1,
        })
    }

    fn holds(self, other: Self) -> bool {
        let end = |ids: Self| u64::from(ids.first) + u64::from(ids.count);
        self.first <= other.first && end(other) <= end(self)
    }
}

impl fmt::Display for Ids {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.first, self.count)
    }
}

/// The ids beside their own that a user may map.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Range {
    pub uids: Ids,
    pub gids: Ids,
}

impl Range {
    /// What the host assigns to the caller, or why that cannot be used.
    pub(crate) fn of_caller() -> Result<Self, String> {
        helpers()?;
        let user = caller()?;
        let read = |file: &str, own: u32| {
            let text = fs::read_to_string(file).unwrap_or_default();
            assigned(&text, &user.name, user.uid.as_raw(), own).ok_or_else(|| {
                format!(
                    "`{file}` assigns no ids to {name}; it needs a line such as \
                     `{name}:100000:65536`",
                    name = user.name
                )
            })
        };
        Ok(Self {
            uids: read("/etc/subuid", user.uid.as_raw())?,
            gids: read("/etc/subgid", user.gid.as_raw())?,
        })
    }

    /// Whether the host still assigns the range to the caller.
    pub(crate) fn is_assigned(self) -> bool {
        user().is_ok_and(|user| {
            [("/etc/subuid", self.uids), ("/etc/subgid", self.gids)]
                .into_iter()
                .all(|(file, wanted)| {
                    let text = fs::read_to_string(file).unwrap_or_default();
                    lines(&text, &user.name, user.uid.as_raw()).any(|ids| ids.holds(wanted))
                })
        })
    }

    /// Whether this host lets the caller have the range, or why not and what
    /// to do about it.
    pub(crate) fn probe(self) -> Result<(), String> {
        attempt(|| self.enter().map_err(|error| error.to_string()))
    }

    /// Enter a user namespace that has the range beside the caller's own ids.
    /// Every one that is created beneath it by bailey has it too.
    pub(crate) fn enter(self) -> io::Result<()> {
        let [uids, gids] = helpers().map_err(io::Error::other)?;
        caller().map_err(io::Error::other)?;
        capture_host_identity();
        let own = (unsafe { libc::getuid() }, unsafe { libc::getgid() });
        create_mapped(CloneFlags::CLONE_NEWUSER, |process| {
            for (helper, own, ids) in [(uids, own.0, self.uids), (gids, own.1, self.gids)] {
                let mut command = Command::new(&helper);
                command.arg(process.to_string());
                for number in [own, own, 1, ids.first, ids.first, ids.count] {
                    command.arg(number.to_string());
                }
                let output = command.output()?;
                if !output.status.success() {
                    let said = String::from_utf8_lossy(&output.stderr);
                    let said = format!("`{}`: {}", helper.display(), said.trim());
                    return Err(io::Error::other(said));
                }
            }
            Ok(())
        })
        .map_err(|error| match self.is_assigned() {
            true => error,
            false => io::Error::other(format!(
                "{error}. Have `/etc/subuid` assign {} and `/etc/subgid` assign {} to you again",
                self.uids, self.gids
            )),
        })?;
        let _ = ENTERED.set(self);
        Ok(())
    }

    /// The range of this process, if it entered a namespace with one.
    pub(crate) fn entered() -> Option<Self> {
        ENTERED.get().copied()
    }

    /// Create the namespaces of `flags` with the range in them, and this
    /// process, which is `outside` now, as `inside`.
    pub(crate) fn pass_on(
        self,
        flags: CloneFlags,
        inside: (u32, u32),
        outside: (u32, u32),
    ) -> io::Result<()> {
        create_mapped(flags, |process| {
            for (file, inside, outside, Ids { first, count }) in [
                ("uid_map", inside.0, outside.0, self.uids),
                ("gid_map", inside.1, outside.1, self.gids),
            ] {
                let map = format!("{inside} {outside} 1\n{first} {first} {count}\n");
                fs::write(format!("/proc/{process}/{file}"), map)?;
            }
            Ok(())
        })
    }
}

/// What reading files of any id of a range takes.
pub(crate) const READER: [Capability; 1] = [Capability::DacReadSearch];

/// What changing and deleting them takes.
pub(crate) const OWNER: [Capability; 3] = [
    Capability::DacOverride,
    Capability::DacReadSearch,
    Capability::Fowner,
];

/// What giving them to the user takes.
pub(crate) const GIVER: [Capability; 4] = [
    Capability::Chown,
    Capability::DacOverride,
    Capability::DacReadSearch,
    Capability::Fowner,
];

/// Run `body` in a child that holds `kept` over the files of every id in
/// `range`, or here where there is none. This process must have one thread.
pub(crate) fn lend(
    range: Option<Range>,
    kept: &[Capability],
    body: impl FnOnce() -> anyhow::Result<u64>,
) -> anyhow::Result<u64> {
    let Some(range) = range else {
        return body();
    };
    let _ = io::stdout().flush();
    let (mut answer, mut tell) = io::pipe()?;
    let parent = std::process::id();
    let child = match unsafe { libc::fork() } {
        -1 => return Err(io::Error::last_os_error().into()),
        0 => {
            drop(answer);
            let entered = range
                .enter()
                .and_then(|()| hold_only(kept, false))
                .and_then(|()| end_with(parent));
            let entered = entered.map_err(|error| {
                anyhow::anyhow!("files here may belong to ids that containers had: {error}")
            });
            let _ = match entered.and_then(|()| body()) {
                Ok(number) => tell.write_all(&[&[0], &number.to_ne_bytes()[..]].concat()),
                Err(error) => tell.write_all(format!("{error:#}").as_bytes()),
            };
            let _ = io::stdout().flush();
            unsafe { libc::_exit(0) }
        }
        child => child,
    };
    drop(tell);
    let mut said = Vec::new();
    let heard = answer.read_to_end(&mut said);
    let mut status = 0;
    unsafe { libc::waitpid(child, &mut status, 0) };
    if libc::WIFSIGNALED(status) {
        unsafe { libc::raise(libc::WTERMSIG(status)) };
    }
    heard?;
    match said.as_slice() {
        [0, number @ ..] if number.len() == size_of::<u64>() => {
            Ok(u64::from_ne_bytes(number.try_into()?))
        }
        [] => anyhow::bail!("a step that needed the ids of containers ended early"),
        reason => anyhow::bail!("{}", String::from_utf8_lossy(reason)),
    }
}

/// Have this process told to end once `parent` is gone.
fn end_with(parent: u32) -> io::Result<()> {
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) } != 0 {
        return Err(io::Error::last_os_error());
    }
    match std::os::unix::process::parent_id() == parent {
        true => Ok(()),
        false => Err(io::Error::other("bailey was ended")),
    }
}

fn user() -> Result<User, String> {
    let user = User::from_uid(nix::unistd::getuid()).ok().flatten();
    user.ok_or_else(|| "the user running bailey has no name".into())
}

/// The user running bailey, if with their own group: the host maps ids only
/// for that.
fn caller() -> Result<User, String> {
    let user = user()?;
    let group = nix::unistd::getgid();
    if group != user.gid {
        return Err(format!(
            "bailey runs with the group {group}, and the host maps ids only for your own, {}. \
             Leave the shell that `newgrp` or `sg` started",
            user.gid
        ));
    }
    Ok(user)
}

/// The programs of the host that map ids, for users and for groups.
pub(crate) fn helpers() -> Result<[PathBuf; 2], String> {
    let find = |name| {
        resolve_helper(name)
            .map_err(|error| format!("{error}; the package `shadow` or `uidmap` has it"))
    };
    Ok([find("newuidmap")?, find("newgidmap")?])
}

/// The most ids that a line of `text` assigns to the user, where the number of
/// their own is `own`. Ids that hold it, or root's, cannot be mapped beside it.
fn assigned(text: &str, name: &str, uid: u32, own: u32) -> Option<Ids> {
    let usable = |ids: &Ids| {
        let end = ids.first.checked_add(ids.count);
        ids.first > 0 && ids.count > 0 && end.is_some_and(|end| !(ids.first..end).contains(&own))
    };
    lines(text, name, uid)
        .filter(usable)
        .max_by_key(|ids| ids.count)
}

/// What each line of `text` assigns to the user.
fn lines(text: &str, name: &str, uid: u32) -> impl Iterator<Item = Ids> {
    text.lines().filter_map(move |line| {
        let mut fields = line.trim().split(':');
        let whose = fields.next()?;
        let ids = Ids {
            first: fields.next()?.parse().ok()?,
            count: fields.next()?.parse().ok()?,
        };
        (whose == name || whose == uid.to_string()).then_some(ids)
    })
}

/// Create the namespaces of `flags`, one of them for users, with the maps that
/// `write` gives this process from outside of it.
///
/// This process must have one thread.
fn create_mapped(flags: CloneFlags, write: impl FnOnce(u32) -> io::Result<()>) -> io::Result<()> {
    let this = std::process::id();
    let (mut asked, mut ask) = io::pipe()?;
    let (mut answer, mut tell) = io::pipe()?;
    let writer = match unsafe { libc::fork() } {
        -1 => return Err(io::Error::last_os_error()),
        0 => {
            drop((ask, answer));
            if asked.read_exact(&mut [0]).is_ok() {
                let written = write(this);
                let _ = match &written {
                    Ok(()) => tell.write_all(&[0]),
                    Err(error) => tell.write_all(error.to_string().as_bytes()),
                };
            }
            unsafe { libc::_exit(0) }
        }
        writer => writer,
    };
    drop((asked, tell));
    let created = unshare(flags).map_err(io::Error::from);
    let created = created.and_then(|()| ask.write_all(&[0]));
    drop(ask);
    let mut said = Vec::new();
    let heard = answer.read_to_end(&mut said);
    unsafe { libc::waitpid(writer, std::ptr::null_mut(), 0) };
    created?;
    heard?;
    match said.as_slice() {
        [0] => Ok(()),
        [] => Err(io::Error::other("the ids were not mapped")),
        reason => Err(io::Error::other(String::from_utf8_lossy(reason))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_largest_usable_line_of_the_user_counts() {
        let of = |text: &str| assigned(text, "me", 1000, 1000).map(|ids| (ids.first, ids.count));
        assert_eq!(of("me:100000:65536\n"), Some((100_000, 65536)));
        assert_eq!(of("1000:100000:65536"), Some((100_000, 65536)));
        assert_eq!(of("me:5000:10\nme:9000:20\n"), Some((9000, 20)));
        assert_eq!(of("you:100000:65536\n# me\n\n"), None);
        assert_eq!(of("me:100000:0\nme:x:5\nme:7\n"), None);
        assert_eq!(of("me:900:200\nme:0:5\nme:4294967295:2\n"), None);
    }

    #[test]
    fn a_line_holds_the_ranges_within_it() {
        let holds = |text: &str, first, count| {
            lines(text, "me", 1000).any(|ids| ids.holds(Ids { first, count }))
        };
        assert!(holds("me:100000:65536\n", 100_000, 65536));
        assert!(holds("me:5:5\nme:100000:131072\n", 165_536, 65536));
        assert!(!holds("me:100000:65536\n", 100_001, 65536));
        assert!(!holds(
            "me:200000:65536\nyou:100000:65536\n",
            100_000,
            65536
        ));
    }
}
