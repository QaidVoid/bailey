//! A command that has a terminal of its own.

use std::fs;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};

/// How long to wait for more to be printed, in milliseconds.
const PATIENCE: libc::c_int = 20_000;

/// A run whose standard streams are a terminal of its own.
pub struct Terminal {
    pub child: Child,
    controller: fs::File,
    /// Everything printed so far.
    pub seen: String,
}

impl Terminal {
    /// Start `command` with a new terminal as its own.
    pub fn start(mut command: Command) -> Self {
        let (mut controller, mut terminal) = (-1, -1);
        let none = std::ptr::null_mut();
        let default = std::ptr::null();
        let opened = unsafe {
            libc::openpty(
                &mut controller,
                &mut terminal,
                none,
                default,
                std::ptr::null(),
            )
        };
        assert_eq!(opened, 0);
        let (controller, terminal) = unsafe {
            (
                fs::File::from_raw_fd(controller),
                OwnedFd::from_raw_fd(terminal),
            )
        };
        unsafe { libc::fcntl(controller.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
        let end = || Stdio::from(terminal.try_clone().unwrap());
        command.stdin(end()).stdout(end()).stderr(end());
        unsafe {
            command.pre_exec(|| {
                libc::setsid();
                match libc::ioctl(0, libc::TIOCSCTTY, 0) {
                    0 => Ok(()),
                    _ => Err(std::io::Error::last_os_error()),
                }
            });
        }
        let child = command.spawn().unwrap();
        Self {
            child,
            controller,
            seen: String::new(),
        }
    }

    /// Read until `text` was printed.
    pub fn expect(&mut self, text: &str) -> &mut Self {
        let mut buffer = [0; 4096];
        let mut waited = libc::pollfd {
            fd: self.controller.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        while !self.seen.contains(text) {
            let ready = unsafe { libc::poll(&mut waited, 1, PATIENCE) };
            assert_eq!(ready, 1, "no `{text}` in time in: {}", self.seen);
            let read = self.controller.read(&mut buffer).unwrap_or(0);
            assert_ne!(read, 0, "no `{text}` in: {}", self.seen);
            self.seen
                .push_str(&String::from_utf8_lossy(&buffer[..read]));
        }
        self
    }

    /// Type `text`.
    pub fn send(&mut self, text: &str) -> &mut Self {
        self.controller.write_all(text.as_bytes()).unwrap();
        self
    }

    /// Read to the end, and return the exit code and everything printed.
    pub fn finish(mut self) -> (Option<i32>, String) {
        let mut buffer = [0; 4096];
        while let Ok(read @ 1..) = self.controller.read(&mut buffer) {
            self.seen
                .push_str(&String::from_utf8_lossy(&buffer[..read]));
        }
        (self.child.wait().unwrap().code(), self.seen)
    }
}
