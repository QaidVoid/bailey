//! The pipes between the processes that set a network up.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// One direction of a parent-and-child handshake over a pipe.
///
/// Both ends are held until the fork, then each side keeps the one it uses. A
/// read that ends without a byte means the other side died, which every caller
/// here treats as a refusal rather than as permission to carry on.
pub(crate) struct Relay {
    read: OwnedFd,
    write: OwnedFd,
}

pub(crate) struct Reader(pub(crate) OwnedFd);

pub(crate) struct Writer(pub(crate) OwnedFd);

impl Relay {
    pub(crate) fn new() -> io::Result<Self> {
        let mut fds = [0 as libc::c_int; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            read: unsafe { OwnedFd::from_raw_fd(fds[0]) },
            write: unsafe { OwnedFd::from_raw_fd(fds[1]) },
        })
    }

    pub(crate) fn into_reader(self) -> Reader {
        Reader(self.read)
    }

    pub(crate) fn into_writer(self) -> Writer {
        Writer(self.write)
    }
}

impl Reader {
    pub(crate) fn wait(&self) -> io::Result<()> {
        let mut byte = [0u8; 1];
        let read = unsafe { libc::read(self.0.as_raw_fd(), byte.as_mut_ptr().cast(), 1) };
        if read == 1 {
            Ok(())
        } else {
            Err(io::Error::from(io::ErrorKind::UnexpectedEof))
        }
    }
}

impl Writer {
    pub(crate) fn send(&self) -> io::Result<()> {
        let byte = [1u8; 1];
        let written = unsafe { libc::write(self.0.as_raw_fd(), byte.as_ptr().cast(), 1) };
        if written == 1 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}
