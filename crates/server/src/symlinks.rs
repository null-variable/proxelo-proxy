//! nginx disable_symlinks: opening a path one component at a time so no
//! symbolic link in it is followed (`ngx_open_file_wrapper`).

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;

use proxelo_snapshot::Symlinks;
use rustix::fs::{AtFlags, CWD, Mode, OFlags, fstat, openat, statat};

use crate::exchange::Exchange;
use crate::vars::expand_into;

/// How a path is opened.
pub(crate) enum Check {
    /// Links are followed.
    Off,
    /// The links after the first `skip` bytes are refused, or with
    /// `if_not_owner` those whose owner is not their target's.
    On { skip: usize, if_not_owner: bool },
}

/// How `path` is opened for the request's disable_symlinks
/// (`ngx_http_set_disable_symlinks`).
pub(crate) fn check(x: &mut Exchange, path: &[u8]) -> Check {
    let Some(s) = x.http.symlinks.clone() else {
        return Check::Off;
    };
    check_with(x, &s, path)
}

fn check_with(x: &mut Exchange, s: &Symlinks, path: &[u8]) -> Check {
    let on = |skip| Check::On {
        skip,
        if_not_owner: s.if_not_owner,
    };
    let Some(t) = &s.from else {
        return on(0);
    };
    let mut from = Vec::new();
    expand_into(x, t, &mut from, None);
    if from.is_empty() || from.len() > path.len() || !path.starts_with(&from) {
        return on(0);
    }
    if from.len() == path.len() {
        return Check::Off;
    }
    if path[from.len()] == b'/' {
        return on(from.len());
    }
    // "from" ending in a slash: the slash is the boundary.
    if from.ends_with(b"/") {
        return on(from.len() - 1);
    }
    on(0)
}

/// Opens `path` for reading as `check` says. A refused link fails with
/// `ELOOP` (or `EMLINK`), which nginx answers with 403.
pub(crate) fn open(path: &[u8], check: &Check) -> io::Result<File> {
    let (skip, if_not_owner) = match *check {
        // Not File::open: musl's open sets close-on-exec a second time with
        // an fcntl for every file.
        Check::Off => {
            let flags = OFlags::RDONLY | OFlags::CLOEXEC;
            let fd = rustix::io::retry_on_intr(|| openat(CWD, path, flags, Mode::empty()))?;
            return Ok(File::from(fd));
        }
        Check::On { skip, if_not_owner } => (skip, if_not_owner),
    };
    let search = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let mut at: Option<OwnedFd> = None;
    let mut rest = path;
    if skip > 0 {
        at = Some(openat(CWD, &path[..skip], search, Mode::empty())?);
        rest = &path[skip + 1..];
    } else if let Some(r) = path.strip_prefix(b"/") {
        at = Some(openat(CWD, "/", search, Mode::empty())?);
        rest = r;
    }
    // Each directory in turn, then the last component.
    let mut parts = rest.split(|&c| c == b'/').peekable();
    let mut last: &[u8] = b"";
    while let Some(p) = parts.next() {
        if parts.peek().is_none() {
            last = p;
            break;
        }
        if p.is_empty() {
            continue;
        }
        let fd = open_at(at.as_ref(), p, search, if_not_owner)?;
        at = Some(fd);
    }
    let file = if last.is_empty() {
        // A path ending in a slash is the directory itself.
        open_at(at.as_ref(), b".", OFlags::RDONLY | OFlags::CLOEXEC, false)?
    } else {
        open_at(
            at.as_ref(),
            last,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            if_not_owner,
        )?
    };
    // Reads block as for File::open.
    rustix::fs::fcntl_setfl(&file, OFlags::empty())?;
    Ok(File::from(file))
}

/// Opens `name` in `at` (or the working directory) without following a
/// link, or with `if_not_owner` following one only to a target of the same
/// owner (`ngx_openat_file_owner`).
fn open_at(
    at: Option<&OwnedFd>,
    name: &[u8],
    flags: OFlags,
    if_not_owner: bool,
) -> io::Result<OwnedFd> {
    let dir = match at {
        Some(fd) => fd.as_fd(),
        None => CWD,
    };
    if !if_not_owner {
        return match openat(dir, name, flags | OFlags::NOFOLLOW, Mode::empty()) {
            Ok(fd) => Ok(fd),
            // Some systems (macOS) report a link opened as a directory as
            // ENOTDIR; it is a refused link as on Linux.
            Err(rustix::io::Errno::NOTDIR)
                if flags.contains(OFlags::DIRECTORY)
                    && statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)
                        .is_ok_and(|m| m.st_mode & 0o170000 == 0o120000) =>
            {
                Err(io::Error::from_raw_os_error(
                    rustix::io::Errno::LOOP.raw_os_error(),
                ))
            }
            Err(e) => Err(e.into()),
        };
    }
    let fd = openat(dir, name, flags, Mode::empty())?;
    // Compared even when the name is no link now: it may have been one at
    // the open.
    let link = statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
    if fstat(&fd)?.st_uid != link.st_uid {
        return Err(io::Error::from_raw_os_error(
            rustix::io::Errno::LOOP.raw_os_error(),
        ));
    }
    Ok(fd)
}

/// The metadata of `path` for the request (nginx open_file_cache's test),
/// opened as disable_symlinks says.
pub(crate) fn metadata(x: &mut Exchange, path: &[u8]) -> io::Result<std::fs::Metadata> {
    match check(x, path) {
        Check::Off => std::fs::metadata(OsStr::from_bytes(path)),
        c => open(path, &c)?.metadata(),
    }
}

/// Opens `path` for the request as disable_symlinks says.
pub(crate) fn open_for(x: &mut Exchange, path: &[u8]) -> io::Result<File> {
    let c = check(x, path);
    open(path, &c)
}

/// Whether `e` is a refused link (nginx NGX_ELOOP, NGX_EMLINK).
pub(crate) fn refused(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(n) if n == rustix::io::Errno::LOOP.raw_os_error() || n == rustix::io::Errno::MLINK.raw_os_error()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt as _;

    fn tree() -> std::path::PathBuf {
        // Canonical: the temp directory itself may be under a link.
        let d = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("proxelo-symlinks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("real")).unwrap();
        std::fs::write(d.join("real/f"), "x").unwrap();
        std::os::unix::fs::symlink(d.join("real"), d.join("link")).unwrap();
        std::os::unix::fs::symlink(d.join("real/f"), d.join("real/flink")).unwrap();
        d
    }

    #[test]
    fn opens_without_following_links() {
        let d = tree();
        let p = |s: &str| d.join(s).into_os_string().into_vec();
        let on = Check::On {
            skip: 0,
            if_not_owner: false,
        };
        assert!(open(&p("real/f"), &on).is_ok());
        assert!(open(&p("real/"), &on).is_ok());
        assert!(refused(&open(&p("link/f"), &on).unwrap_err()));
        assert!(refused(&open(&p("real/flink"), &on).unwrap_err()));
        assert_eq!(
            open(&p("real/none"), &on).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert!(open(&p("link/f"), &Check::Off).is_ok());
        // Below an unchecked prefix the link in it is followed.
        let root = p("link");
        let skip = Check::On {
            skip: root.len(),
            if_not_owner: false,
        };
        assert!(open(&p("link/f"), &skip).is_ok());
        assert!(refused(&open(&p("link/flink"), &skip).unwrap_err()));
        // Links to files of the same owner pass if_not_owner.
        let owner = Check::On {
            skip: 0,
            if_not_owner: true,
        };
        assert!(open(&p("link/flink"), &owner).is_ok());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
