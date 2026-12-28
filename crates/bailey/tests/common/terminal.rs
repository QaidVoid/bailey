//! A command that has a terminal of its own.

use std::fs;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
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

// Each binary that has this module uses only what it needs of it.
#[allow(dead_code)]
impl Terminal {
    /// Start `command` with a new terminal as its own.
    pub fn start(mut command: Command) -> Self {
        let controller = fs::File::options()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY)
            .open("/dev/ptmx")
            .unwrap();
        let unlocked: libc::c_int = 0;
        let flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
        let terminal = unsafe {
            libc::ioctl(controller.as_raw_fd(), libc::TIOCSPTLCK, &unlocked);
            libc::ioctl(controller.as_raw_fd(), libc::TIOCGPTPEER, flags)
        };
        assert!(terminal >= 0, "{}", std::io::Error::last_os_error());
        let terminal = unsafe { OwnedFd::from_raw_fd(terminal) };
        let end = || Stdio::from(terminal.try_clone().unwrap());
        command.stdin(end()).stdout(end()).stderr(end());
        unsafe {
            command.pre_exec(|| {
                for signal in [libc::SIGINT, libc::SIGQUIT] {
                    libc::signal(signal, libc::SIG_DFL);
                }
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

    /// Type `text`, and return what is printed until `until` is.
    pub fn step(&mut self, text: &str, until: &str) -> String {
        self.seen.clear();
        self.send(text).expect(until);
        self.seen.clone()
    }

    /// Type `line` until something prints `text`. What is typed while a run ends
    /// may still be for that.
    pub fn insist(&mut self, line: &str, text: &str) -> &mut Self {
        for _ in 0..80 {
            self.send(line).read_for(250);
            if self.seen.contains(text) {
                return self;
            }
        }
        panic!("no `{text}` in time in: {}", self.seen);
    }

    /// Read what is printed until nothing is for `patience` milliseconds.
    fn read_for(&mut self, patience: libc::c_int) {
        let mut buffer = [0; 4096];
        let mut waited = libc::pollfd {
            fd: self.controller.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        while unsafe { libc::poll(&mut waited, 1, patience) } == 1 {
            match self.controller.read(&mut buffer) {
                Ok(read @ 1..) => self
                    .seen
                    .push_str(&String::from_utf8_lossy(&buffer[..read])),
                _ => return,
            }
        }
    }

    /// Close the window, as its user does.
    pub fn close(self) -> Child {
        self.child
    }

    /// Have the window be this large.
    pub fn resize(&mut self, rows: u16, columns: u16) {
        let mut size: libc::winsize = unsafe { std::mem::zeroed() };
        (size.ws_row, size.ws_col) = (rows, columns);
        let fd = self.controller.as_raw_fd();
        assert_eq!(unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &size) }, 0);
    }

    /// Read to the end, and return the exit code and everything printed.
    pub fn finish(mut self) -> (Option<i32>, String) {
        let mut buffer = [0; 4096];
        let mut waited = libc::pollfd {
            fd: self.controller.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            let ready = unsafe { libc::poll(&mut waited, 1, PATIENCE) };
            assert_eq!(ready, 1, "no end in time in: {}", self.seen);
            let Ok(read @ 1..) = self.controller.read(&mut buffer) else {
                break;
            };
            self.seen
                .push_str(&String::from_utf8_lossy(&buffer[..read]));
        }
        (self.child.wait().unwrap().code(), self.seen)
    }
}
