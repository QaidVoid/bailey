//! A terminal of the sandbox in the place of the user's.
//!
//! The first process of a run opens it and hands its outer end over. bailey
//! carries bytes between that and the user's terminal, which is raw meanwhile:
//! a key such as ^C is a byte there, and a signal in the sandbox.
//!
//! A run that shares the user's terminal, since it is in a pipeline, reads from
//! elsewhere or is in the background, leaves it as it is until the target wants to read it. The target
//! is in the background of its own terminal then, so the kernel stops it when it
//! tries, and bailey is told. A target that only waits for input does not try, so
//! bailey stops it as the kernel would once the user has brought it to the front.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::backend::fdpass::{recv_fds, send_fds};
use crate::launch::signals;

/// How much is read at once.
const CHUNK: usize = 64 * 1024;

/// The most that a terminal holds when the target is gone. What comes after is
/// from a process it left behind.
const HELD: usize = 4 * CHUNK;

/// How long to wait for the stop that a signal causes, which an orphaned process
/// group is not subject to.
const STOPPING: Duration = Duration::from_millis(100);

/// How often to look, in milliseconds, whether the user has brought a run to the
/// front. A shell does not say so where the run was going on already. It is also
/// how long a target has to notice that there is nothing to read.
const LOOKING: libc::c_int = 200;

/// The answers to a target that stopped: it goes on in the foreground of its
/// terminal, or in the background.
const FRONT: u8 = 1;
const BACK: u8 = 0;

/// What the first process of a run needs to open the terminal.
#[derive(Clone, Copy)]
pub(crate) struct Opening {
    control: RawFd,
    /// The user's terminal, whose place the inner end takes. The first process
    /// holds it, since the outer end reads as gone while nothing does.
    terminal: RawFd,
    /// Which of the three streams the terminal stands in for.
    streams: [bool; 3],
    modes: libc::termios,
    size: libc::winsize,
    is_front: bool,
}

impl Opening {
    /// What the first process keeps open.
    pub(crate) fn kept(&self) -> [RawFd; 2] {
        [self.control, self.terminal]
    }

    /// Open a terminal of the root this process is in, have it be the terminal
    /// of a session this process leads, and hand its outer end over.
    pub(crate) fn open(&self) -> io::Result<()> {
        checked(unsafe { libc::setsid() })?;
        let outer = File::options()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY)
            .open("/dev/ptmx")?;
        let unlocked: libc::c_int = 0;
        checked(unsafe { libc::ioctl(outer.as_raw_fd(), libc::TIOCSPTLCK, &unlocked) })?;
        let flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
        let inner = checked(unsafe { libc::ioctl(outer.as_raw_fd(), libc::TIOCGPTPEER, flags) })?;
        let inner = unsafe { OwnedFd::from_raw_fd(inner) };
        let fd = inner.as_raw_fd();
        checked(unsafe { libc::tcsetattr(fd, libc::TCSANOW, &self.modes) })?;
        checked(unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &self.size) })?;
        checked(unsafe { libc::ioctl(fd, libc::TIOCSCTTY, 0) })?;
        send_fds(self.control, &[outer.as_raw_fd()])?;
        for (stream, stands) in (0..).zip(self.streams) {
            if stands {
                checked(unsafe { libc::dup2(fd, stream) })?;
            }
        }
        checked(unsafe { libc::dup3(fd, self.terminal, libc::O_CLOEXEC) }).map(drop)
    }

    /// Have this process, and what it goes on to start, be a job of the
    /// terminal. It has to stop when it reads in the background, which bash has
    /// what is in a `$(...)` ignore.
    pub(crate) fn enter(&self) -> io::Result<()> {
        for signal in [libc::SIGTTIN, libc::SIGTTOU] {
            unsafe { libc::signal(signal, libc::SIG_DFL) };
        }
        checked(unsafe { libc::setpgid(0, 0) })?;
        if self.is_front {
            self.bring_to_front(unsafe { libc::getpgrp() })?;
        }
        Ok(())
    }

    /// Tell bailey that `leader` leads the job. It is its number outside.
    pub(crate) fn led_by(&self, leader: u32) -> io::Result<()> {
        self.with_control(|control| control.write_all(&leader.to_ne_bytes()))
    }

    /// Tell bailey that `signal` stopped `target`, and let it go on as it says.
    /// bailey passes no key on until it is told that this is done.
    pub(crate) fn stopped(&self, target: libc::pid_t, signal: libc::c_int) {
        let mut answer = [BACK];
        let _ = self.with_control(|control| {
            control.write_all(&[signal as u8])?;
            control.read_exact(&mut answer)
        });
        let job = unsafe { libc::getpgid(target) };
        let front = match answer {
            [BACK] => unsafe { libc::getpgrp() },
            _ => job,
        };
        let _ = self.bring_to_front(front);
        let _ = self.with_control(|control| control.write_all(&answer));
        unsafe { libc::kill(-job, libc::SIGCONT) };
    }

    fn with_control<T>(&self, act: impl FnOnce(&mut File) -> T) -> T {
        let mut control = std::mem::ManuallyDrop::new(unsafe { File::from_raw_fd(self.control) });
        act(&mut control)
    }

    fn bring_to_front(&self, group: libc::pid_t) -> io::Result<()> {
        without_stopping(|| checked(unsafe { libc::tcsetpgrp(self.terminal, group) })).map(drop)
    }
}

/// The user's terminal, as a run finds it.
pub(crate) struct Users {
    terminal: OwnedFd,
    input: Option<OwnedFd>,
    output: Option<File>,
    streams: [bool; 3],
    modes: libc::termios,
    size: libc::winsize,
    /// Whether others may be using it too, so that it is left as it is until the
    /// target needs it.
    is_shared: bool,
    /// Whether other programs may use it meanwhile, since the run is in a pipeline
    /// or its input is not the terminal.
    is_piped: bool,
    claim: Claim,
}

impl Users {
    /// The terminal that the standard streams of this process are, or else the one
    /// of its session, if there is any. Where the streams are several, it is the
    /// first, and the others are passed on.
    pub(crate) fn find() -> io::Result<Option<Self>> {
        let kinds = [0, 1, 2].map(|stream| std::fs::metadata(format!("/proc/self/fd/{stream}")));
        let device = |fd: RawFd| {
            let meta = kinds[fd as usize].as_ref().ok()?;
            (unsafe { libc::isatty(fd) } == 1).then(|| meta.rdev())
        };
        let devices = [0, 1, 2].map(device);
        let first = devices.iter().flatten().next().copied();
        let streams = devices.map(|device| device.is_some() && device == first);
        let any = (0..).zip(streams).find(|(_, is_first)| *is_first);
        let own = || sessions().map(OwnedFd::from).ok();
        let terminal = match any {
            Some((fd, _)) => copy(fd)?,
            None => match own() {
                Some(terminal) => terminal,
                None => return Ok(None),
            },
        };
        let any = terminal.as_raw_fd();
        let with = |order: [RawFd; 3], closed_to: libc::c_int| {
            let usable = |fd: &RawFd| {
                let flags = unsafe { libc::fcntl(*fd, libc::F_GETFL) };
                streams[*fd as usize] && flags & libc::O_ACCMODE != closed_to
            };
            match order.iter().find(|fd| usable(fd)) {
                Some(fd) => copy(*fd).map(Some),
                None => Ok(own().filter(|_| has_foreground(any))),
            }
        };
        let is_pipe = |meta: &std::fs::Metadata| {
            let kind = meta.file_type();
            kind.is_fifo() || kind.is_socket()
        };
        let is_piped = !streams[0] || kinds.iter().flatten().any(is_pipe);
        Ok(Some(Self {
            input: with([0, 1, 2], libc::O_WRONLY)?,
            output: with([1, 2, 0], libc::O_RDONLY)?.map(File::from),
            streams,
            modes: modes(any)?,
            size: size(any)?,
            is_shared: is_piped || !is_foreground(any),
            is_piped,
            terminal,
            claim: Claim::take()?,
        }))
    }

    /// What the first process of the run opens its own with. It is handed over
    /// through `control`.
    pub(crate) fn opening(&self, control: RawFd) -> Opening {
        Opening {
            control,
            terminal: self.terminal.as_raw_fd(),
            streams: self.streams,
            modes: self.modes,
            size: self.size,
            is_front: !self.is_shared,
        }
    }
}

/// Carries what is typed and printed between the user's terminal and the one of
/// a run, until it is dropped. The user's is as it was then.
pub(crate) struct Relay {
    printer: Option<Worker>,
    keeper: Option<Worker>,
    _handlers: Handlers,
    _claim: Claim,
}

impl Relay {
    /// Start to carry for the job that `leader` leads, or the process that is
    /// named through `control`. The outer end of its terminal comes through it
    /// too.
    pub(crate) fn start(
        users: Users,
        mut control: UnixStream,
        leader: Option<u32>,
    ) -> io::Result<Self> {
        let outer = recv_fds(&control, 1, "terminal")?;
        let outer = unsafe { File::from_raw_fd(outer[0]) };
        let flags = unsafe { libc::fcntl(outer.as_raw_fd(), libc::F_GETFL) };
        let flags = flags | libc::O_NONBLOCK;
        checked(unsafe { libc::fcntl(outer.as_raw_fd(), libc::F_SETFL, flags) })?;
        let leader = match leader {
            Some(leader) => leader,
            None => {
                let mut leader = [0; 4];
                control.read_exact(&mut leader)?;
                u32::from_ne_bytes(leader)
            }
        };
        let (signals, handlers) = Handlers::install(leader)?;
        let (hung_up, printing) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC)?;
        let mut printer = Printer {
            outer: outer.try_clone()?,
            output: users.output,
            hung_up,
        };
        let mut keeper = Keeper {
            is_front: !users.is_shared,
            is_piped: users.is_piped,
            is_asked: false,
            is_refused: false,
            leader: leader as libc::pid_t,
            interrupt: None,
            is_new: users.is_shared && !users.is_piped,
            terminal: users.terminal,
            input: users.input,
            outer: Some(outer),
            printing: Some(printing),
            control: Some(control),
            signals,
            pending: Vec::new(),
            raw: None,
        };
        keeper.follow_size();
        if keeper.is_front {
            keeper.take();
        }
        Ok(Self {
            printer: Some(Worker::start(move |ended| printer.print(ended))?),
            keeper: Some(Worker::start(move |ended| keeper.keep(ended))?),
            _handlers: handlers,
            _claim: users.claim,
        })
    }
}

impl Drop for Relay {
    /// Print what the run left in its terminal, and give the user's back.
    fn drop(&mut self) {
        self.printer = None;
        self.keeper = None;
    }
}

/// A thread that is told to end, and waited for, when this is dropped.
struct Worker {
    going: Option<OwnedFd>,
    thread: Option<JoinHandle<()>>,
}

impl Worker {
    /// Run `work`, which is over once the descriptor it gets is hung up.
    fn start(work: impl FnOnce(RawFd) + Send + 'static) -> io::Result<Self> {
        let (ended, going) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC)?;
        let thread = std::thread::Builder::new()
            .name("terminal".into())
            .spawn(move || work(ended.as_raw_fd()))?;
        Ok(Self {
            going: Some(going),
            thread: Some(thread),
        })
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.going = None;
        let _ = self.thread.take().map(JoinHandle::join);
    }
}

/// Carries what the run prints.
struct Printer {
    outer: File,
    /// Nothing is printed where the user's terminal is only read.
    output: Option<File>,
    /// Hung up when the user's terminal is gone.
    hung_up: OwnedFd,
}

impl Printer {
    fn print(&mut self, ended: RawFd) {
        let mut buffer = vec![0; CHUNK];
        let mut left = HELD;
        let mut is_over = false;
        while left > 0 {
            let mut waited = [
                waits(self.outer.as_raw_fd(), libc::POLLIN),
                waits(ended, 0),
                waits(self.hung_up.as_raw_fd(), 0),
            ];
            let patience = if is_over { 0 } else { -1 };
            poll(&mut waited, patience);
            if waited[0].revents == 0 {
                if is_over {
                    return;
                }
            } else {
                match self.outer.read(&mut buffer) {
                    Ok(0) => return,
                    Ok(read) => {
                        self.write(&buffer[..read]);
                        if is_over {
                            left = left.saturating_sub(read);
                        }
                    }
                    Err(error) if is_transient(&error) => {}
                    Err(_) => return,
                }
            }
            is_over |= waited[1].revents != 0 || waited[2].revents != 0;
        }
    }

    /// Print `bytes`. The user's terminal may be one that does not wait, since
    /// other programs have it too.
    fn write(&mut self, mut bytes: &[u8]) {
        let Some(output) = &mut self.output else {
            return;
        };
        while !bytes.is_empty() {
            match output.write(bytes) {
                Ok(written) => bytes = &bytes[written..],
                Err(error) if is_transient(&error) => {
                    poll(&mut [waits(output.as_raw_fd(), libc::POLLOUT)], -1);
                }
                Err(_) => return,
            }
        }
    }
}

/// Carries what the user types, and keeps their terminal in the state that the
/// run needs.
struct Keeper {
    terminal: OwnedFd,
    input: Option<OwnedFd>,
    /// None once the user's terminal is gone, so that the run's is too.
    outer: Option<File>,
    printing: Option<OwnedFd>,
    control: Option<UnixStream>,
    signals: File,
    /// Whether the run is in the foreground of its terminal, and so is to have
    /// the user's while bailey is in the foreground of that.
    is_front: bool,
    /// Whether other programs may print to the user's terminal meanwhile.
    is_piped: bool,
    /// The target was told to stop, since the run was brought to the front.
    is_asked: bool,
    /// Whether the target is in the foreground only to be told that there is
    /// nothing to read, since nobody can give it the user's terminal.
    is_refused: bool,
    /// The process that leads the job of the target.
    leader: libc::pid_t,
    /// The signal that the last key was for the job of the target.
    interrupt: Option<libc::c_int>,
    /// Whether the run's terminal still has the modes of a user's that a shell
    /// was reading a line from.
    is_new: bool,
    /// What was typed and the run has no room for yet.
    pending: Vec<u8>,
    /// The terminal is raw, and what is typed is for the run.
    raw: Option<Raw>,
}

impl Keeper {
    fn keep(&mut self, ended: RawFd) {
        let mut buffer = vec![0; CHUNK];
        loop {
            let reads = self.raw.is_some() && self.pending.is_empty();
            let control = self.control.as_ref().map_or(-1, AsRawFd::as_raw_fd);
            let outer = self.outer.as_ref().map_or(-1, AsRawFd::as_raw_fd);
            let input = self.input.as_ref().filter(|_| self.outer.is_some());
            let is_waiting = input.is_some()
                && self.raw.is_none()
                && !self.is_asked
                && (self.is_front || !self.is_piped);
            let mut waited = [
                waits(ended, 0),
                waits(
                    input.map_or(-1, AsRawFd::as_raw_fd),
                    if reads { libc::POLLIN } else { 0 },
                ),
                waits(
                    if self.pending.is_empty() { -1 } else { outer },
                    libc::POLLOUT,
                ),
                waits(control, libc::POLLIN),
                waits(self.signals.as_raw_fd(), libc::POLLIN),
            ];
            let is_watching = is_waiting || self.is_refused;
            poll(&mut waited, if is_watching { LOOKING } else { -1 });
            if self.is_refused {
                signals::tell_job(libc::SIGTTIN);
            } else if is_waiting && is_foreground(self.terminal.as_raw_fd()) {
                if self.is_front {
                    self.take();
                } else {
                    self.is_asked = true;
                    signals::tell_job(libc::SIGTTIN);
                }
            }
            let [ended, typed, room, stopped, signal] = waited.map(|it| it.revents != 0);
            if ended {
                self.raw = None;
                if let Some(signal) = self.interrupt {
                    tell_others(signal);
                }
                return;
            }
            if signal {
                self.settle();
            }
            if stopped {
                self.answer();
            }
            if typed && self.raw.is_some() {
                self.read(&mut buffer);
            } else if typed {
                self.check();
            }
            if room || typed {
                self.write();
            }
        }
    }

    fn read(&mut self, buffer: &mut [u8]) {
        let input = self.input.as_ref().map_or(-1, AsRawFd::as_raw_fd);
        match unsafe { libc::read(input, buffer.as_mut_ptr().cast(), buffer.len()) } {
            read @ 1.. => {
                let typed = &buffer[..read as usize];
                self.interrupt = typed.last().and_then(|key| self.signal_of(*key));
                self.pending.extend_from_slice(typed);
            }
            -1 if is_transient(&io::Error::last_os_error()) => {}
            _ => {
                self.raw = None;
                self.check();
            }
        }
    }

    /// The signal that `key` ends the job of the target with, if it is in the
    /// foreground.
    fn signal_of(&self, key: u8) -> Option<libc::c_int> {
        let outer = self.outer.as_ref()?.as_raw_fd();
        let modes = modes(outer).ok()?;
        let is_told =
            modes.c_lflag & libc::ISIG != 0 && unsafe { libc::tcgetpgrp(outer) } == self.leader;
        let signals = [(libc::VINTR, libc::SIGINT), (libc::VQUIT, libc::SIGQUIT)];
        let mut signals = signals.iter().filter(|_| is_told);
        let (_, signal) = signals.find(|(at, _)| modes.c_cc[*at] == key)?;
        Some(*signal)
    }

    /// Hang up if the user's terminal has.
    fn check(&mut self) {
        if modes(self.terminal.as_raw_fd()).is_err() {
            self.hang_up();
        }
    }

    /// Close the outer end, so that a read in the run ends as it does where a
    /// terminal is gone.
    fn hang_up(&mut self) {
        self.pending.clear();
        self.outer = None;
        self.printing = None;
    }

    /// Have the target read the end of its input, as it would get an error from a
    /// terminal that it can never be in the foreground of. Only a terminal that
    /// reads lines has such an end.
    fn refuse(&mut self) {
        self.is_refused = true;
        if let Some(outer) = &mut self.outer
            && let Ok(mut modes) = modes(outer.as_raw_fd())
        {
            modes.c_lflag |= libc::ICANON;
            unsafe { libc::tcsetattr(outer.as_raw_fd(), libc::TCSANOW, &modes) };
            let _ = outer.write(&[modes.c_cc[libc::VEOF]]);
        }
    }

    fn write(&mut self) {
        let Some(outer) = &mut self.outer else {
            return;
        };
        match outer.write(&self.pending) {
            Ok(written) => drop(self.pending.drain(..written)),
            Err(error) if is_transient(&error) => {}
            Err(_) => self.pending.clear(),
        }
    }

    /// Follow a new size, and take the terminal again after another job had it.
    fn settle(&mut self) {
        let mut arrived = [0; 64];
        let read = self.signals.read(&mut arrived).unwrap_or(0);
        if arrived[..read].contains(&(libc::SIGCONT as u8)) {
            self.raw = self.raw.take().filter(Raw::renew);
            if self.is_front && self.raw.is_none() {
                self.take();
            }
        }
        self.follow_size();
    }

    /// Give the run's terminal the size of the user's. The kernel tells the
    /// foreground of it, where the target may not be.
    fn follow_size(&self) {
        let Some(outer) = &self.outer else {
            return;
        };
        let (Ok(new), Ok(old)) = (size(self.terminal.as_raw_fd()), size(outer.as_raw_fd())) else {
            return;
        };
        if (new.ws_row, new.ws_col) == (old.ws_row, old.ws_col) {
            return;
        }
        unsafe { libc::ioctl(outer.as_raw_fd(), libc::TIOCSWINSZ, &new) };
        if !self.is_front {
            signals::tell_job(libc::SIGWINCH);
        }
    }

    /// Have the terminal be raw if this process may use it.
    fn take(&mut self) {
        let terminal = self.terminal.as_raw_fd();
        let (Some(outer), Some(_), true) = (&self.outer, &self.input, is_usable(terminal)) else {
            return;
        };
        if std::mem::take(&mut self.is_new)
            && let Ok(modes) = modes(terminal)
        {
            let _ = change(outer.as_raw_fd(), &modes);
        }
        self.raw = Raw::set(terminal, self.is_piped).ok();
    }

    /// Act on the stop of the target: give it the terminal if it wants that, or
    /// stop as it did. Returns once the target has the place it goes on in, since a
    /// key such as ^C is for whoever is in the foreground.
    fn answer(&mut self) {
        let mut signal = [0];
        let told = self
            .control
            .as_mut()
            .map(|control| control.read_exact(&mut signal));
        if !matches!(told, Some(Ok(()))) {
            self.control = None;
            return;
        }
        let terminal = self.terminal.as_raw_fd();
        self.raw = None;
        self.is_asked = false;
        let was_refused = std::mem::take(&mut self.is_refused);
        match libc::c_int::from(signal[0]) {
            libc::SIGTTIN if was_refused => {}
            signal @ (libc::SIGTTIN | libc::SIGTTOU) => {
                while !is_usable(terminal) && stop(signal) {}
                if self.input.is_none() || !is_usable(terminal) {
                    self.check();
                    self.refuse();
                } else {
                    self.is_front = true;
                }
            }
            _ => {
                stop(libc::SIGTSTP);
                self.is_front &= is_usable(terminal);
            }
        }
        if self.is_front {
            self.take();
        }
        let is_front = self.is_front || self.is_refused;
        let answer = [if is_front { FRONT } else { BACK }];
        let done = self.control.as_mut().map(|control| {
            control.write_all(&answer)?;
            control.read_exact(&mut signal)
        });
        if !matches!(done, Some(Ok(()))) {
            self.control = None;
        }
    }
}

/// Send `signal` to the others of the group of this process. The user's terminal
/// would have, had it not been raw, and a script ends for it.
fn tell_others(signal: libc::c_int) {
    let mut ignored: libc::sigaction = unsafe { std::mem::zeroed() };
    ignored.sa_sigaction = libc::SIG_IGN;
    let mut before: libc::sigaction = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigaction(signal, &ignored, &mut before);
        libc::kill(0, signal);
        libc::sigaction(signal, &before, std::ptr::null_mut());
    }
}

/// Stop this process and its group with `signal`, as a terminal would have.
/// Returns once they are continued, or `false` when nothing stopped them.
fn stop(signal: libc::c_int) -> bool {
    CONTINUED.store(0, Ordering::SeqCst);
    let mut default: libc::sigaction = unsafe { std::mem::zeroed() };
    default.sa_sigaction = libc::SIG_DFL;
    let mut before: libc::sigaction = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigaction(signal, &default, &mut before);
        libc::kill(0, signal);
    }
    let mut waited = Duration::ZERO;
    let step = Duration::from_millis(5);
    while CONTINUED.load(Ordering::SeqCst) == 0 && waited < STOPPING {
        std::thread::sleep(step);
        waited += step;
    }
    unsafe { libc::sigaction(signal, &before, std::ptr::null_mut()) };
    CONTINUED.load(Ordering::SeqCst) != 0
}

/// The modes that a terminal had, which it gets back when this is dropped.
struct Raw {
    terminal: RawFd,
    before: libc::termios,
    raw: libc::termios,
}

impl Raw {
    /// Have `terminal` be raw. The other programs of a pipeline rely on how it
    /// treats what they print, so it goes on doing so where the run `is_piped`.
    fn set(terminal: RawFd, is_piped: bool) -> io::Result<Self> {
        let before = modes(terminal)?;
        let mut raw = before;
        unsafe { libc::cfmakeraw(&mut raw) };
        if is_piped {
            raw.c_oflag = before.c_oflag;
        }
        change(terminal, &raw)?;
        Ok(Self {
            terminal,
            before,
            raw,
        })
    }

    /// Have it be raw again after another job had it, unless one has it now.
    fn renew(&self) -> bool {
        is_usable(self.terminal) && change(self.terminal, &self.raw).is_ok()
    }
}

impl Drop for Raw {
    fn drop(&mut self) {
        if is_usable(self.terminal) {
            let _ = change(self.terminal, &self.before);
        }
    }
}

fn change(terminal: RawFd, modes: &libc::termios) -> io::Result<()> {
    without_stopping(|| checked(unsafe { libc::tcsetattr(terminal, libc::TCSADRAIN, modes) }))
        .map(drop)
}

/// Where the handlers say which signal arrived, or -1.
static SIGNALS: AtomicI32 = AtomicI32::new(-1);

/// Whether this process was continued since it was last to stop.
static CONTINUED: AtomicI32 = AtomicI32::new(0);

extern "C" fn arrived(signal: libc::c_int) {
    if signal == libc::SIGCONT {
        CONTINUED.store(1, Ordering::SeqCst);
    }
    let errno = nix::errno::Errno::last_raw();
    let said = [signal as u8];
    unsafe { libc::write(SIGNALS.load(Ordering::SeqCst), said.as_ptr().cast(), 1) };
    nix::errno::Errno::set_raw(errno);
}

/// What this process does with the signals that concern a terminal, until this is
/// dropped.
struct Handlers {
    before: Vec<(libc::c_int, libc::sigaction)>,
    _told: OwnedFd,
}

impl Handlers {
    /// Have the signals that a key sends reach the job that `leader` leads, and
    /// return where the others are read from.
    fn install(leader: u32) -> io::Result<(File, Self)> {
        let flags = nix::fcntl::OFlag::O_CLOEXEC | nix::fcntl::OFlag::O_NONBLOCK;
        let (signals, told) = nix::unistd::pipe2(flags)?;
        SIGNALS.store(told.as_raw_fd(), Ordering::SeqCst);
        signals::follow_job(leader);
        let mut handlers = Self {
            before: Vec::new(),
            _told: told,
        };
        for signal in [libc::SIGWINCH, libc::SIGCONT, libc::SIGTSTP] {
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_flags = libc::SA_RESTART;
            action.sa_sigaction = arrived as *const () as usize;
            if signal == libc::SIGTSTP {
                action.sa_flags |= libc::SA_SIGINFO;
                action.sa_sigaction = signals::arrived as *const () as usize;
            }
            let mut before: libc::sigaction = unsafe { std::mem::zeroed() };
            checked(unsafe { libc::sigaction(signal, &action, &mut before) })?;
            handlers.before.push((signal, before));
        }
        Ok((signals.into(), handlers))
    }
}

impl Drop for Handlers {
    fn drop(&mut self) {
        signals::follow_job(0);
        for (signal, action) in &self.before {
            unsafe { libc::sigaction(*signal, action, std::ptr::null_mut()) };
        }
        SIGNALS.store(-1, Ordering::SeqCst);
    }
}

/// The right to stand between the user's terminal and a run, which one run of
/// this process has at a time.
struct Claim;

static IS_CLAIMED: AtomicBool = AtomicBool::new(false);

impl Claim {
    fn take() -> io::Result<Self> {
        match IS_CLAIMED.swap(true, Ordering::SeqCst) {
            false => Ok(Self),
            true => Err(io::Error::other(
                "another run of this process has the terminal, so this one cannot have one of \
                 its own",
            )),
        }
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        IS_CLAIMED.store(false, Ordering::SeqCst);
    }
}

/// Whether `terminal` is the one of the session of this process, so that the
/// session has a job in its foreground.
fn has_foreground(terminal: RawFd) -> bool {
    unsafe { libc::tcgetpgrp(terminal) >= 0 }
}

/// Whether this process is in the foreground of `terminal`.
fn is_foreground(terminal: RawFd) -> bool {
    unsafe { libc::tcgetpgrp(terminal) == libc::getpgrp() }
}

/// Whether the kernel lets this process read from `terminal`, which it does for
/// each process that has another one or none.
fn is_usable(terminal: RawFd) -> bool {
    !has_foreground(terminal) || is_foreground(terminal)
}

/// The terminal of the session of this process.
fn sessions() -> io::Result<File> {
    let mut terminal = File::options();
    terminal.read(true).write(true).custom_flags(libc::O_NOCTTY);
    terminal.open("/dev/tty")
}

fn copy(fd: RawFd) -> io::Result<OwnedFd> {
    let copy = checked(unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) })?;
    Ok(unsafe { OwnedFd::from_raw_fd(copy) })
}

/// Run `act`, which changes a terminal, without being stopped for it.
fn without_stopping<T>(act: impl FnOnce() -> T) -> T {
    use nix::sys::signal::{SigSet, SigmaskHow, Signal};

    let mut stops = SigSet::empty();
    stops.add(Signal::SIGTTOU);
    let before = stops.thread_swap_mask(SigmaskHow::SIG_BLOCK);
    let done = act();
    if let Ok(before) = before {
        let _ = before.thread_set_mask();
    }
    done
}

fn modes(terminal: RawFd) -> io::Result<libc::termios> {
    let mut modes: libc::termios = unsafe { std::mem::zeroed() };
    checked(unsafe { libc::tcgetattr(terminal, &mut modes) })?;
    Ok(modes)
}

fn size(terminal: RawFd) -> io::Result<libc::winsize> {
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    checked(unsafe { libc::ioctl(terminal, libc::TIOCGWINSZ, &mut size) })?;
    Ok(size)
}

fn waits(fd: RawFd, events: libc::c_short) -> libc::pollfd {
    libc::pollfd {
        fd,
        events,
        revents: 0,
    }
}

/// Wait until one of `waited` is ready, or for `patience` milliseconds.
fn poll(waited: &mut [libc::pollfd], patience: libc::c_int) {
    let ready = unsafe { libc::poll(waited.as_mut_ptr(), waited.len() as _, patience) };
    if ready < 0 {
        waited.iter_mut().for_each(|it| it.revents = 0);
    }
}

fn is_transient(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
    )
}

fn checked(result: libc::c_int) -> io::Result<libc::c_int> {
    match result {
        -1 => Err(io::Error::last_os_error()),
        result => Ok(result),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_run_at_a_time_has_the_terminal() {
        let first = Claim::take().unwrap();
        assert!(Claim::take().is_err());
        drop(first);
        assert!(Claim::take().is_ok());
    }
}
