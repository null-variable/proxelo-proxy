//! The listening socket options socket2 has no API for: TCP Fast Open
//! (nginx listen fastopen=) and Linux deferred accept (listen deferred);
//! and the host name, as nginx reads it for $hostname and mail greetings.

use std::io;
use std::os::fd::AsRawFd;

fn set_int(
    fd: &impl AsRawFd,
    level: libc::c_int,
    name: libc::c_int,
    v: libc::c_int,
) -> io::Result<()> {
    // SAFETY: the option value is a c_int that lives for the call, and
    // the length passed is its size.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            name,
            (&raw const v).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn get_int(fd: &impl AsRawFd, level: libc::c_int, name: libc::c_int) -> io::Result<libc::c_int> {
    let mut v: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: the buffer is a c_int and `len` its size; the kernel writes
    // at most `len` bytes.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            level,
            name,
            (&raw mut v).cast(),
            &raw mut len,
        )
    };
    if rc == 0 {
        Ok(v)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Sets TCP_FASTOPEN on a listening socket: the queue length of pending
/// Fast Open requests on Linux; macOS only turns it on.
pub fn set_fast_open(fd: &impl AsRawFd, queue: u32) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    let v = libc::c_int::from(queue != 0);
    #[cfg(not(target_os = "macos"))]
    let v = libc::c_int::try_from(queue).unwrap_or(libc::c_int::MAX);
    set_int(fd, libc::IPPROTO_TCP, libc::TCP_FASTOPEN, v)
}

/// TCP_FASTOPEN of a socket.
pub fn fast_open(fd: &impl AsRawFd) -> io::Result<u32> {
    get_int(fd, libc::IPPROTO_TCP, libc::TCP_FASTOPEN).map(|v| u32::try_from(v).unwrap_or(0))
}

/// Linux: TCP_DEFER_ACCEPT, so accept returns once data arrived. nginx
/// sets 1 second; the kernel still accepts after its retransmissions.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn set_deferred(fd: &impl AsRawFd, on: bool) -> io::Result<()> {
    set_int(
        fd,
        libc::IPPROTO_TCP,
        libc::TCP_DEFER_ACCEPT,
        libc::c_int::from(on),
    )
}

/// Elsewhere deferred accept is not available, as in nginx without
/// NGX_HAVE_DEFERRED_ACCEPT; the option is ignored.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn set_deferred(_fd: &impl AsRawFd, _on: bool) -> io::Result<()> {
    Ok(())
}

/// Linux: TCP_DEFER_ACCEPT of a socket in seconds.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn deferred(fd: &impl AsRawFd) -> io::Result<u32> {
    get_int(fd, libc::IPPROTO_TCP, libc::TCP_DEFER_ACCEPT).map(|v| u32::try_from(v).unwrap_or(0))
}

/// The host name, lowercased as nginx stores it.
pub fn hostname() -> io::Result<String> {
    let mut buf = [0u8; 256];
    // SAFETY: the buffer outlives the call and its length is passed; the
    // last byte stays 0, so the name is terminated even when truncated.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len() - 1) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    Ok(String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_open_on_a_listener() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        set_fast_open(&l, 16).unwrap();
        let v = fast_open(&l).unwrap();
        assert!(v == 16 || v == 1, "{v}");
        set_fast_open(&l, 0).unwrap();
        assert_eq!(fast_open(&l).unwrap(), 0);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn deferred_on_a_listener() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        set_deferred(&l, true).unwrap();
        assert!(deferred(&l).unwrap() >= 1);
        set_deferred(&l, false).unwrap();
        assert_eq!(deferred(&l).unwrap(), 0);
    }

    #[test]
    fn hostname_is_lowercase() {
        let h = hostname().unwrap();
        assert!(!h.is_empty());
        assert_eq!(h, h.to_ascii_lowercase());
        assert_eq!(
            h,
            String::from_utf8(
                std::process::Command::new("hostname")
                    .output()
                    .unwrap()
                    .stdout
            )
            .unwrap()
            .trim()
            .to_ascii_lowercase()
        );
    }
}
