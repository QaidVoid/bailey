//! The kernel behaviour environments rest on.

use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;

use nix::errno::Errno;
use nix::mount::{MntFlags, MsFlags, mount, umount2};
use nix::sched::{CloneFlags, unshare};

use super::NAMESPACES;
use super::join::join;
use crate::backend::isolation::{
    create_guard_namespace, set_user_namespace_limit, write_identity_map,
};
use crate::backend::network::enter_proxy_namespace;
use crate::backend::pidfd::PidFd;
use crate::backend::privileges::{Capability, hold_only, trim_bounding_set};
use crate::test_support::skip;

type Checked = Result<(), String>;

fn context<T, E: std::fmt::Display>(what: &str, result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{what}: {error}"))
}

fn holds(what: &str, condition: bool) -> Checked {
    match condition {
        true => Ok(()),
        false => Err(what.to_owned()),
    }
}

/// Run `body` in a forked child, since it changes what the process is in, and
/// return what it reports.
fn forked(body: impl FnOnce() -> Checked) -> Checked {
    let (mut answer, mut tell) = io::pipe().unwrap();
    match unsafe { libc::fork() } {
        -1 => panic!("{}", io::Error::last_os_error()),
        0 => {
            drop(answer);
            let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(body))
                .unwrap_or_else(|_| Err("it panicked".to_owned()));
            let _ = match ended {
                Ok(()) => tell.write_all(b"ok"),
                Err(error) => tell.write_all(error.as_bytes()),
            };
            unsafe { libc::_exit(0) }
        }
        child => {
            drop(tell);
            let mut said = String::new();
            answer.read_to_string(&mut said).unwrap();
            unsafe { libc::waitpid(child, std::ptr::null_mut(), 0) };
            match said.as_str() {
                "ok" => Ok(()),
                "" => Err("the child ended without a word".to_owned()),
                _ => Err(said),
            }
        }
    }
}

fn unavailable() -> bool {
    if crate::backend::isolation::available() {
        return false;
    }
    skip("user namespaces unavailable on this host");
    true
}

/// Enter the user namespace an environment's root is built in, with `more`
/// namespaces of its own.
fn enter_setup(more: CloneFlags) -> Checked {
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    context("the setup namespace", unshare(CloneFlags::CLONE_NEWUSER))?;
    context("its map", write_identity_map(uid, gid))?;
    context(
        "its other namespaces",
        unshare(CloneFlags::CLONE_NEWNS | more),
    )?;
    mounted(
        "a private tree",
        None,
        "/",
        None,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None,
    )
}

/// Give up every capability, as a session does.
fn become_a_session() -> Checked {
    let trimmed = context("the bounding set", trim_bounding_set(&[]))?;
    context("the capabilities", hold_only(&[], trimmed))
}

/// Create a user namespace the way a program in a session does, and hold every
/// capability in it.
fn nest(more: CloneFlags) -> Checked {
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    context(
        "a nested user namespace",
        unshare(CloneFlags::CLONE_NEWUSER | more),
    )?;
    context("its map", write_identity_map(uid, gid))
}

fn mounted(
    what: &str,
    from: Option<&str>,
    at: impl AsRef<Path>,
    kind: Option<&str>,
    flags: MsFlags,
    options: Option<&str>,
) -> Checked {
    context(what, mount(from, at.as_ref(), kind, flags, options))
}

const BIND: MsFlags = MsFlags::MS_BIND;
const LOCKED: MsFlags = MsFlags::from_bits_truncate(
    MsFlags::MS_RDONLY.bits()
        | MsFlags::MS_NOSUID.bits()
        | MsFlags::MS_NODEV.bits()
        | MsFlags::MS_NOEXEC.bits(),
);

/// Every way a program with capabilities in a user namespace beneath the setup
/// one could try to reach the host through what bailey mounted.
#[test]
fn a_nested_namespace_cannot_unlock_what_is_mounted() {
    if unavailable() {
        return;
    }
    let host = tempfile::tempdir().unwrap();
    let at = |name: &str| host.path().join(name).display().to_string();
    for dir in [
        "granted/secret",
        "granted/sub",
        "project",
        "upper",
        "work",
        "root",
    ] {
        fs::create_dir_all(at(dir)).unwrap();
    }
    for (file, text) in [("granted/file", "host"), ("granted/secret/key", "secret")] {
        fs::write(at(file), text).unwrap();
    }
    fs::write(at("project/file"), "host").unwrap();

    forked(|| {
        context("the guard", create_guard_namespace(NAMESPACES))?;
        enter_setup(CloneFlags::empty())?;
        let root = at("root");
        let inside = |name: &str| format!("{root}/{name}");
        mounted(
            "the root",
            Some("tmpfs"),
            &root,
            Some("tmpfs"),
            MsFlags::empty(),
            None,
        )?;
        for dir in ["granted", "project", "scratch", "old", "proc"] {
            context(dir, fs::create_dir(inside(dir)))?;
        }
        mounted(
            "the bind",
            Some(&at("granted")),
            inside("granted"),
            None,
            BIND,
            None,
        )?;
        mounted(
            "its flags",
            None,
            inside("granted"),
            None,
            BIND | MsFlags::MS_REMOUNT | LOCKED,
            None,
        )?;
        mounted(
            "the cover",
            Some("tmpfs"),
            inside("granted/secret"),
            Some("tmpfs"),
            LOCKED,
            None,
        )?;
        let layers = format!(
            "lowerdir={},upperdir={},workdir={},userxattr",
            at("project"),
            at("upper"),
            at("work")
        );
        let mounted_overlay = mounted(
            "the overlay",
            Some("overlay"),
            inside("project"),
            Some("overlay"),
            MsFlags::empty(),
            Some(&layers),
        );
        if mounted_overlay.is_err() {
            mounted(
                "a stand-in",
                Some(&at("upper")),
                inside("project"),
                None,
                BIND,
                None,
            )?;
        }
        mounted(
            "/proc",
            Some("/proc"),
            inside("proc"),
            None,
            BIND | MsFlags::MS_REC,
            None,
        )?;
        context(
            "the pivot",
            nix::unistd::pivot_root(Path::new(&root), Path::new(&inside("old"))),
        )?;
        context("the old root", umount2("/old", MntFlags::MNT_DETACH))?;
        context("the new root", std::env::set_current_dir("/"))?;

        become_a_session()?;
        holds("a session cannot mount", mount_tmpfs("/scratch").is_err())?;
        nest(CloneFlags::CLONE_NEWNS)?;
        attack()
    })
    .unwrap();

    assert_eq!(fs::read_to_string(at("granted/file")).unwrap(), "host");
    assert_eq!(fs::read_to_string(at("project/file")).unwrap(), "host");
    assert_eq!(fs::read_dir(at("granted")).unwrap().count(), 3);
    assert_eq!(fs::read_dir(at("granted/sub")).unwrap().count(), 0);
}

fn mount_tmpfs(at: &str) -> Checked {
    mounted(
        "a tmpfs",
        Some("tmpfs"),
        at,
        Some("tmpfs"),
        MsFlags::empty(),
        None,
    )
}

fn attack() -> Checked {
    let writable = |dir: &str| fs::write(format!("{dir}/planted"), "x").is_ok();
    let bind = |from: &str, to: &str| {
        let _ = fs::create_dir_all(to);
        mounted("a bind", Some(from), to, None, BIND | MsFlags::MS_REC, None)
    };
    let remount = |at: &str, flags| {
        mount(
            None::<&str>,
            at,
            None::<&str>,
            BIND | MsFlags::MS_REMOUNT | flags,
            None::<&str>,
        )
    };

    for keep in [
        MsFlags::empty(),
        LOCKED - MsFlags::MS_RDONLY,
        LOCKED - MsFlags::MS_NOSUID,
        LOCKED - MsFlags::MS_NOEXEC,
        LOCKED - MsFlags::MS_NODEV,
    ] {
        holds("a remount is refused", remount("/granted", keep).is_err())?;
    }
    for at in ["/granted", "/granted/secret", "/project", "/proc"] {
        for flags in [MntFlags::empty(), MntFlags::MNT_DETACH] {
            holds(at, umount2(at, flags).is_err())?;
        }
    }
    mount_tmpfs("/scratch")?;
    bind("/granted", "/scratch/copy")?;
    holds(
        "a copy stays read-only",
        remount("/scratch/copy", MsFlags::empty()).is_err(),
    )?;
    holds(
        "a copy stays covered",
        !Path::new("/scratch/copy/secret/key").exists(),
    )?;
    holds(
        "a copy keeps its cover",
        umount2("/scratch/copy/secret", MntFlags::MNT_DETACH).is_err(),
    )?;
    if bind("/granted/sub", "/scratch/sub").is_ok() {
        holds(
            "a part stays read-only",
            remount("/scratch/sub", MsFlags::empty()).is_err(),
        )?;
        holds("a part is not writable", !writable("/scratch/sub"))?;
    }
    let shallow = "/scratch/shallow";
    context("a directory", fs::create_dir(shallow))?;
    let copied = mounted(
        "a shallow bind",
        Some("/granted"),
        shallow,
        None,
        BIND,
        None,
    );
    holds("no bind leaves the cover behind", copied.is_err())?;
    let moved = mounted(
        "a move",
        Some("/granted"),
        "/scratch/copy",
        None,
        MsFlags::MS_MOVE,
        None,
    );
    holds("a locked mount does not move", moved.is_err())?;

    mount_tmpfs("/granted")?;
    context("an overmount", umount2("/granted", MntFlags::MNT_DETACH))?;
    holds("the bind is as it was", !writable("/granted"))?;

    let kept = context("the bind", fs::File::open("/granted"))?;
    context("a new root", fs::create_dir("/scratch/new"))?;
    mount_tmpfs("/scratch/new")?;
    context("its old one", fs::create_dir("/scratch/new/old"))?;
    let new = Path::new("/scratch/new");
    if nix::unistd::pivot_root(new, &new.join("old")).is_ok() {
        let _ = std::env::set_current_dir("/");
        let _ = umount2("/old/granted/secret", MntFlags::MNT_DETACH);
        let _ = umount2("/old", MntFlags::MNT_DETACH);
        holds(
            "the cover outlives the root",
            !Path::new("/old/granted/secret/key").exists(),
        )?;
    }
    let secret = unsafe { libc::openat(kept.as_raw_fd(), c"secret/key".as_ptr(), libc::O_RDONLY) };
    holds("a descriptor meets the cover too", secret < 0)?;

    context("nesting further", unshare(CloneFlags::CLONE_NEWUSER))
}

/// The namespaces of an environment with a private network, up to its init.
fn enter_environment() -> Checked {
    context("the proxy namespace", enter_proxy_namespace(NAMESPACES))?;
    enter_setup(CloneFlags::CLONE_NEWPID | CloneFlags::CLONE_NEWUTS | CloneFlags::CLONE_NEWIPC)
}

#[test]
fn a_nested_namespace_cannot_touch_the_network_rules() {
    if unavailable() {
        return;
    }
    let Ok(nft) = crate::launch::helpers::resolve_helper("nft") else {
        return skip("nft is not installed");
    };
    let nft = move |rules: &str| {
        let output = Command::new(&nft).arg(rules).output();
        let output = output.map_err(|error| error.to_string())?;
        match output.status.success() {
            true => Ok(String::from_utf8_lossy(&output.stdout).into_owned()),
            false => Err(String::from_utf8_lossy(&output.stderr).into_owned()),
        }
    };
    forked(|| {
        context("the proxy namespace", enter_proxy_namespace(NAMESPACES))?;
        nft("add table inet kept")?;
        let (mut answer, tell) = context("a pipe", io::pipe())?;
        let session = unsafe { libc::fork() };
        if session == 0 {
            let ended = (|| {
                enter_setup(CloneFlags::empty())?;
                become_a_session()?;
                nest(CloneFlags::CLONE_NEWNS)?;
                holds(
                    "the rules are out of sight",
                    !nft("list tables").is_ok_and(|all| all.contains("kept")),
                )?;
                holds("the rules stay", nft("delete table inet kept").is_err())?;
                let ip = |args: &[&str]| {
                    Command::new("ip")
                        .args(args)
                        .output()
                        .is_ok_and(|done| done.status.success())
                };
                holds(
                    "no interface is added",
                    !ip(&["link", "add", "extra", "type", "dummy"]),
                )?;
                holds(
                    "no route is added",
                    !ip(&["route", "add", "192.0.2.0/24", "dev", "lo"]),
                )
            })();
            let _ = (&tell).write_all(ended.err().unwrap_or_default().as_bytes());
            unsafe { libc::_exit(0) }
        }
        drop(tell);
        let mut said = String::new();
        context("the answer", answer.read_to_string(&mut said))?;
        unsafe { libc::waitpid(session, std::ptr::null_mut(), 0) };
        holds(&said, said.is_empty())?;
        holds("the table is intact", nft("list tables")?.contains("kept"))
    })
    .unwrap();
}

#[test]
fn sixty_three_namespaces_fit_beneath_an_environment() {
    if unavailable() {
        return;
    }
    forked(|| {
        context("the guard", create_guard_namespace(NAMESPACES))?;
        enter_setup(CloneFlags::empty())?;
        become_a_session()?;
        let mut holders = Vec::new();
        let refused = loop {
            let (mut answer, tell) = context("a pipe", io::pipe())?;
            let (hold, release) = context("a pipe", io::pipe())?;
            let child = unsafe { libc::fork() };
            if child == 0 {
                drop(release);
                let made = match unshare(CloneFlags::CLONE_NEWUSER) {
                    Ok(()) => 0,
                    Err(error) => error as u8,
                };
                let _ = (&tell).write_all(&[made]);
                let _ = (&hold).read(&mut [0]);
                unsafe { libc::_exit(0) }
            }
            drop(tell);
            let mut made = [0];
            context("the answer", answer.read_exact(&mut made))?;
            holders.push((child, release));
            if made[0] != 0 {
                break Errno::from_raw(made[0].into());
            }
        };
        let made = holders.len() - 1;
        let (children, releases): (Vec<_>, Vec<_>) = holders.into_iter().unzip();
        drop(releases);
        for child in children {
            unsafe { libc::waitpid(child, std::ptr::null_mut(), 0) };
        }
        holds(
            &format!("{made} fit, then {refused}"),
            made == 63 && refused == Errno::ENOSPC,
        )
    })
    .unwrap();
}

/// The inode of each namespace of `process`, by name.
fn inodes(process: &str) -> Result<Vec<(&'static str, std::path::PathBuf)>, String> {
    ["user", "mnt", "pid", "uts", "ipc", "net"]
        .into_iter()
        .map(|name| {
            let link = fs::read_link(format!("/proc/{process}/ns/{name}"));
            Ok((name, context(name, link)?))
        })
        .collect()
}

#[test]
fn a_host_process_joins_every_namespace_at_once() {
    if unavailable() {
        return;
    }
    let (mut ready, mut tell) = io::pipe().unwrap();
    let (mut named, mut name) = io::pipe().unwrap();
    let (hold, release) = io::pipe().unwrap();
    let outer = unsafe { libc::fork() };
    if outer == 0 {
        drop(release);
        let entered = enter_environment();
        let init = match entered {
            Ok(()) => unsafe { libc::fork() },
            Err(_) => unsafe { libc::_exit(1) },
        };
        if init == 0 {
            let _ = mounted(
                "/proc",
                Some("proc"),
                "/proc",
                Some("proc"),
                MsFlags::empty(),
                None,
            );
            let _ = mount_tmpfs("/mnt").and_then(|()| become_a_session());
            let _ = tell.write_all(b"r");
            let _ = (&hold).read(&mut [0]);
            unsafe { libc::_exit(0) }
        }
        let _ = name.write_all(&init.to_ne_bytes());
        unsafe { libc::waitpid(init, std::ptr::null_mut(), 0) };
        unsafe { libc::_exit(0) }
    }
    drop((tell, name, hold));
    ready.read_exact(&mut [0]).unwrap();
    let mut init = [0; 4];
    named.read_exact(&mut init).unwrap();
    let init = u32::from_ne_bytes(init);

    let joined = forked(|| {
        let process = context("the init", PidFd::open(init))?;
        let theirs = inodes(&init.to_string())?;
        let session = unsafe { libc::getsid(0) };
        context("joining", join(&process))?;
        forked(|| {
            holds("every namespace is the init's", inodes("self")? == theirs)?;
            let mounts = context("the mounts", fs::read_to_string("/proc/self/mounts"))?;
            holds("its mounts are there", mounts.contains(" /mnt tmpfs "))?;
            let name = context("the init", fs::read_link("/proc/1/ns/pid"))?;
            holds("its processes are there", theirs.contains(&("pid", name)))
        })?;
        holds("the session is kept", unsafe { libc::getsid(0) } == session)
    });
    drop(release);
    unsafe { libc::waitpid(outer, std::ptr::null_mut(), 0) };
    joined.unwrap();
}

/// A project that changes while its environment is stopped shows the change at
/// the next start, and what the layer holds stays.
#[test]
fn a_layer_survives_changes_to_the_project_beneath_it() {
    if unavailable() {
        return;
    }
    let host = tempfile::tempdir().unwrap();
    let at = |name: &str| host.path().join(name).display().to_string();
    for dir in ["project", "upper", "work", "merged"] {
        fs::create_dir(at(dir)).unwrap();
    }
    fs::write(at("project/copied"), "old").unwrap();
    fs::write(at("project/read"), "old").unwrap();
    let within = |body: &dyn Fn() -> Checked| {
        forked(|| {
            context("the guard", create_guard_namespace(NAMESPACES))?;
            enter_setup(CloneFlags::empty())?;
            let layers = format!(
                "lowerdir={},upperdir={},workdir={},userxattr",
                at("project"),
                at("upper"),
                at("work")
            );
            mounted(
                "the overlay",
                Some("overlay"),
                at("merged"),
                Some("overlay"),
                MsFlags::empty(),
                Some(&layers),
            )?;
            body()
        })
    };
    if let Err(reason) = within(&|| context("a write", fs::write(at("merged/copied"), "layer"))) {
        return skip(&format!("no overlay on this filesystem: {reason}"));
    }
    fs::write(at("project/copied"), "new").unwrap();
    fs::write(at("project/read"), "new").unwrap();
    within(&|| {
        let read = |name: &str| context(name, fs::read_to_string(at(name)));
        holds("the layer stays", read("merged/copied")? == "layer")?;
        holds("the project shows", read("merged/read")? == "new")
    })
    .unwrap();
}

/// The ids beside their own that a user may map, from the host's files.
#[derive(Clone, Copy)]
struct Range {
    uids: (u32, u32),
    gids: (u32, u32),
}

/// What a container needs of the host, or `None` where the host lacks it.
fn range() -> Option<Range> {
    let user = nix::unistd::User::from_uid(nix::unistd::getuid());
    let user = user.ok().flatten()?;
    let first = |file: &str| {
        let text = fs::read_to_string(file).ok()?;
        text.lines().find_map(|line| {
            let mut fields = line.split(':');
            let whose = fields.next()?;
            let mine = whose == user.name || whose == user.uid.to_string();
            let numbers = (fields.next()?.parse().ok()?, fields.next()?.parse().ok()?);
            mine.then_some(numbers)
        })
    };
    let helpers = ["newuidmap", "newgidmap"].map(|name| crate::cli::resolve_helper(name).is_ok());
    let range = Range {
        uids: first("/etc/subuid")?,
        gids: first("/etc/subgid")?,
    };
    (helpers == [true, true]).then_some(range)
}

fn mapped_range() -> Option<Range> {
    if unavailable() {
        return None;
    }
    let range = range();
    if range.is_none() {
        skip("no subordinate ids, or no newuidmap, on this host");
    }
    range
}

/// Create the namespaces in `flags` once `ready` ran, with maps that `write`
/// gives this process from outside of them.
fn enter_mapped(
    flags: CloneFlags,
    ready: impl FnOnce() -> Checked,
    write: impl FnOnce(u32) -> Checked,
) -> Checked {
    let this = std::process::id();
    let (mut asked, mut ask) = context("a pipe", io::pipe())?;
    let (mut answer, mut tell) = context("a pipe", io::pipe())?;
    let writer = unsafe { libc::fork() };
    if writer == 0 {
        drop((ask, answer));
        let said = match asked.read_exact(&mut [0]) {
            Ok(()) => write(this).err().unwrap_or_default(),
            Err(_) => String::new(),
        };
        let _ = tell.write_all(said.as_bytes());
        unsafe { libc::_exit(0) }
    }
    drop((asked, tell));
    ready()?;
    context("a namespace", unshare(flags))?;
    context("the request", ask.write_all(b"g"))?;
    let mut said = String::new();
    context("the answer", answer.read_to_string(&mut said))?;
    unsafe { libc::waitpid(writer, std::ptr::null_mut(), 0) };
    holds(&said, said.is_empty())
}

/// Have the host's helpers map every number to itself.
fn by_the_helpers(range: Range) -> impl FnOnce(u32) -> Checked {
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    move |process| {
        for (helper, own, (first, count)) in [
            ("newuidmap", uid, range.uids),
            ("newgidmap", gid, range.gids),
        ] {
            let mut command = Command::new(helper);
            command.arg(process.to_string());
            for number in [own, own, 1, first, first, count] {
                command.arg(number.to_string());
            }
            let output = context(helper, command.output())?;
            let said = String::from_utf8_lossy(&output.stderr);
            holds(&format!("{helper}: {said}"), output.status.success())?;
        }
        Ok(())
    }
}

/// Write the maps without a helper, as a process with the capabilities for it in
/// the parent namespace may.
fn by_hand(uids: String, gids: String) -> impl FnOnce(u32) -> Checked {
    move |process| {
        let write = |file: &str, map: &str| {
            context(file, fs::write(format!("/proc/{process}/{file}"), map))
        };
        write("uid_map", &uids)?;
        write("gid_map", &gids)
    }
}

/// Enter the guard, the proxy and the setup namespace with the range in each.
fn enter_with_range(range: Range) -> Checked {
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let ready = || Ok(());
    enter_mapped(CloneFlags::CLONE_NEWUSER, ready, by_the_helpers(range))?;
    context("the limit", set_user_namespace_limit(NAMESPACES))?;
    let with_range = |own: String, (first, count)| format!("{own} 1\n{first} {first} {count}\n");
    let proxy = by_hand(
        with_range(format!("0 {uid}"), range.uids),
        with_range(format!("0 {gid}"), range.gids),
    );
    let network = CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNET;
    enter_mapped(network, ready, proxy)?;
    let setup = by_hand(
        with_range(format!("{uid} 0"), range.uids),
        with_range(format!("{gid} 0"), range.gids),
    );
    enter_mapped(CloneFlags::CLONE_NEWUSER, ready, setup)?;
    context("the mounts", unshare(CloneFlags::CLONE_NEWNS))?;
    let private = MsFlags::MS_REC | MsFlags::MS_PRIVATE;
    mounted("a private tree", None, "/", None, private, None)
}

/// The maps of a container, in which the user is root.
fn container(range: Range) -> (String, String) {
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let map = |own, (first, count)| format!("0 {own} 1\n1 {first} {count}\n");
    (map(uid, range.uids), map(gid, range.gids))
}

/// Hold no more than what writing a map takes.
fn become_the_service() -> Checked {
    let kept = [Capability::Setuid, Capability::Setgid];
    let trimmed = context("the bounding set", trim_bounding_set(&kept))?;
    context("the capabilities", hold_only(&kept, trimmed))
}

#[test]
fn a_container_beneath_an_environment_has_a_range_of_ids() {
    let Some(range) = mapped_range() else {
        return;
    };
    let host = tempfile::tempdir().unwrap();
    let volume = host.path().join("volume");
    forked(|| {
        enter_with_range(range)?;
        let (uids, gids) = container(range);
        let service = |process| {
            become_the_service()?;
            by_hand(uids, gids)(process)
        };
        enter_mapped(CloneFlags::CLONE_NEWUSER, become_a_session, service)?;
        let groups = [1, 5].map(nix::unistd::Gid::from_raw);
        context("setgroups", nix::unistd::setgroups(&groups))?;
        context("its mounts", unshare(CloneFlags::CLONE_NEWNS))?;
        mounted(
            "a devpts with a group",
            Some("devpts"),
            "/mnt",
            Some("devpts"),
            MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
            Some("newinstance,ptmxmode=0666,mode=0620,gid=5"),
        )?;
        context("a volume", fs::create_dir(&volume))?;
        context(
            "its owner",
            std::os::unix::fs::chown(&volume, Some(70), Some(70)),
        )?;
        let user = |id| {
            (
                nix::unistd::Uid::from_raw(id),
                nix::unistd::Gid::from_raw(id),
            )
        };
        let (uid, gid) = user(70);
        context("another group", nix::unistd::setresgid(gid, gid, gid))?;
        context("another user", nix::unistd::setresuid(uid, uid, uid))?;
        context("a file of theirs", fs::write(volume.join("file"), "kept"))
    })
    .unwrap();

    let owner = fs::metadata(volume.join("file")).unwrap().uid();
    assert_eq!(owner, range.uids.0 + 69);
    assert!(fs::remove_file(volume.join("file")).is_err());

    forked(|| {
        enter_mapped(CloneFlags::CLONE_NEWUSER, || Ok(()), by_the_helpers(range))?;
        let size = context("measuring", fs::metadata(volume.join("file")))?.len();
        holds("the size is the file's", size == 4)?;
        context("deleting", fs::remove_dir_all(&volume))
    })
    .unwrap();
    assert!(!volume.exists());
}

#[test]
fn a_session_cannot_map_the_range_itself() {
    let Some(range) = mapped_range() else {
        return;
    };
    forked(|| {
        enter_with_range(range)?;
        let (uids, gids) = container(range);
        let session = |process| {
            become_a_session()?;
            let refused = by_hand(uids, gids)(process).is_err();
            holds("a session wrote a map of the range", refused)
        };
        enter_mapped(CloneFlags::CLONE_NEWUSER, become_a_session, session)
    })
    .unwrap();
}
