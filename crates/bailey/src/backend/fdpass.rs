//! Passing file descriptors over a Unix socket.
//!
//! Two handovers need the same `SCM_RIGHTS` shape: the forward listeners the
//! sandbox binds in its network namespace, and the seccomp listener the
//! forked child arms and sends to the audit supervisor. Both send one byte
//! of payload with the descriptors in the control message, and both receive
//! with `MSG_CMSG_CLOEXEC`, so a descriptor that lands anywhere has the
//! close-on-exec flag from birth.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

/// Send file descriptors over an already-connected socket.
pub(crate) fn send_fds(stream: RawFd, fds: &[RawFd]) -> io::Result<()> {
    send_message(stream, &[0], fds).map(drop)
}

/// Send `bytes`, or as many of them as fit, with `fds` alongside.
fn send_message(stream: RawFd, bytes: &[u8], fds: &[RawFd]) -> io::Result<usize> {
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    };
    let mut control = vec![0u8; cmsg_space(fds.len())];
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    if !fds.is_empty() {
        message.msg_controllen = control.len() as _;
        message.msg_control = control.as_mut_ptr().cast();
        unsafe {
            let header = libc::CMSG_FIRSTHDR(&message);
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            (*header).cmsg_len = libc::CMSG_LEN((size_of_val(fds)) as _) as _;
            std::ptr::copy_nonoverlapping(
                fds.as_ptr(),
                libc::CMSG_DATA(header).cast::<RawFd>(),
                fds.len(),
            );
        }
    }
    loop {
        let sent = unsafe { libc::sendmsg(stream, &message, libc::MSG_NOSIGNAL) };
        if sent >= 0 {
            return Ok(sent as usize);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// How many descriptors the kernel passes in one message.
const MOST_FDS: usize = 253;

/// Receive some bytes and the descriptors that came with them. No bytes is the
/// end of the stream.
pub(crate) fn recv_with_fds(
    stream: &UnixStream,
    buffer: &mut [u8],
) -> io::Result<(usize, Vec<OwnedFd>)> {
    recv_message(stream, buffer, MOST_FDS)
}

/// Receive some bytes with up to `most` descriptors.
fn recv_message(
    stream: &UnixStream,
    buffer: &mut [u8],
    most: usize,
) -> io::Result<(usize, Vec<OwnedFd>)> {
    let mut iov = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast(),
        iov_len: buffer.len(),
    };
    let mut control = vec![0u8; cmsg_space(most)];
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_controllen = control.len() as _;
    message.msg_control = control.as_mut_ptr().cast();
    let received = loop {
        let received =
            unsafe { libc::recvmsg(stream.as_raw_fd(), &mut message, libc::MSG_CMSG_CLOEXEC) };
        if received >= 0 {
            break received as usize;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    };
    let mut fds = Vec::new();
    unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&message);
        while !header.is_null() {
            if (*header).cmsg_level == libc::SOL_SOCKET && (*header).cmsg_type == libc::SCM_RIGHTS {
                let bytes = (*header).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                let source = libc::CMSG_DATA(header).cast_const().cast::<RawFd>();
                for item in 0..bytes / size_of::<RawFd>() {
                    fds.push(OwnedFd::from_raw_fd(source.add(item).read_unaligned()));
                }
            }
            header = libc::CMSG_NXTHDR(&message, header);
        }
    }
    Ok((received, fds))
}

/// Send all of `bytes`, with `fds` alongside the first of them.
pub(crate) fn send_all_with_fds(
    stream: &UnixStream,
    mut bytes: &[u8],
    fds: &[OwnedFd],
) -> io::Result<()> {
    let mut raw: Vec<RawFd> = fds.iter().map(AsRawFd::as_raw_fd).collect();
    while !bytes.is_empty() {
        let sent = send_message(stream.as_raw_fd(), bytes, &raw)?;
        bytes = &bytes[sent..];
        raw.clear();
    }
    Ok(())
}

/// Receive file descriptors, closing everything on a short read.
///
/// `what` names the descriptors in errors, so each caller's message says what
/// it was waiting for.
pub(crate) fn recv_fds(stream: &UnixStream, count: usize, what: &str) -> io::Result<Vec<RawFd>> {
    let (received, fds) = recv_message(stream, &mut [0], count)?;
    if received == 0 {
        return Err(io::Error::other(format!(
            "the sandbox closed before handing over the {what}"
        )));
    }
    if fds.len() != count {
        return Err(io::Error::other(format!(
            "the sandbox handed over {} of {count} {what}",
            fds.len()
        )));
    }
    Ok(fds.into_iter().map(IntoRawFd::into_raw_fd).collect())
}

/// The control-message buffer space `count` descriptors need.
fn cmsg_space(count: usize) -> usize {
    unsafe { libc::CMSG_SPACE((count * size_of::<RawFd>()) as _) as usize }
}
