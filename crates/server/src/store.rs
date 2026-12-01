//! nginx proxy_store, fastcgi_store and the like: upstream 200 responses
//! that arrive complete are saved to a file.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use proxelo_snapshot::Store;

use crate::exchange::Exchange;

/// A response body being written to a temporary file.
pub(crate) struct Storing {
    tmp: PathBuf,
    file: File,
    path: PathBuf,
    access: u32,
    /// The upstream's Last-Modified, in seconds.
    modified: Option<u64>,
    ok: bool,
}

impl Storing {
    /// Starts storing to the expansion of `s.path`; `None` when it is empty
    /// or the temporary file cannot be made.
    pub(crate) fn begin(x: &mut Exchange, s: &Store, modified: Option<&[u8]>) -> Option<Box<Self>> {
        crate::vars::expand(x, &s.path);
        if x.tmpl.is_empty() {
            return None;
        }
        let path = PathBuf::from(std::ffi::OsStr::from_bytes(&x.tmpl));
        let tmp = std::env::temp_dir().join(format!(
            "proxelo-store-{}-{:016x}",
            std::process::id(),
            crate::upstream::rand()
        ));
        let file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
        {
            Ok(f) => f,
            Err(e) => {
                eprintln!("store {}: {e}", tmp.display());
                return None;
            }
        };
        let modified = modified
            .and_then(|v| std::str::from_utf8(v).ok())
            .and_then(|v| crate::compress::httpdate_secs(v.trim()));
        Some(Box::new(Storing {
            tmp,
            file,
            path,
            access: s.access,
            modified,
            ok: true,
        }))
    }

    pub(crate) fn write(&mut self, data: &[u8]) {
        if self.ok && !data.is_empty() && self.file.write_all(data).is_err() {
            self.ok = false;
        }
    }

    /// Moves the file into place when the body arrived `complete`;
    /// otherwise discards it.
    pub(crate) fn finish(self, complete: bool) {
        let Storing {
            tmp,
            file,
            path,
            access,
            modified,
            ok,
        } = self;
        let r = if ok && complete {
            place(&tmp, file, &path, access, modified)
        } else {
            drop(file);
            Ok(())
        };
        if let Err(e) = r {
            eprintln!("store \"{}\": {e}", path.display());
        }
        let _ = fs::remove_file(&tmp);
    }
}

fn place(
    tmp: &Path,
    file: File,
    path: &Path,
    access: u32,
    modified: Option<u64>,
) -> io::Result<()> {
    // nginx ngx_ext_rename_file: the access applies whatever the umask, and
    // the time is the upstream's.
    file.set_permissions(fs::Permissions::from_mode(access))?;
    if let Some(t) = modified {
        file.set_modified(UNIX_EPOCH + Duration::from_secs(t))?;
    }
    drop(file);
    if let Some(dir) = path.parent()
        && !dir.as_os_str().is_empty()
        && !dir.exists()
    {
        let mut b = fs::DirBuilder::new();
        b.recursive(true).mode(crate::dav::dir_access(access));
        b.create(dir)?;
    }
    match fs::rename(tmp, path) {
        Err(e) if e.raw_os_error() == Some(rustix::io::Errno::XDEV.raw_os_error()) => {
            // Another file system: copied beside the path, then renamed.
            let mut name = path.as_os_str().to_owned();
            name.push(format!(".{:010}", crate::upstream::rand() % 10_000_000_000));
            let near = PathBuf::from(name);
            fs::copy(tmp, &near)?;
            let f = File::open(&near)?;
            if let Some(t) = modified {
                f.set_modified(UNIX_EPOCH + Duration::from_secs(t))?;
            }
            fs::rename(&near, path).inspect_err(|_| {
                let _ = fs::remove_file(&near);
            })
        }
        r => r,
    }
}

impl crate::conn::Conn {
    /// Starts saving the upstream response when the route stores it: a
    /// 200 with a body to read. The response is then read to its end also
    /// after the client went away, as nginx does.
    pub(crate) fn store_head(&mut self, route: &proxelo_snapshot::Route) {
        // nginx keeps either the cache or the store of a location.
        let Some(s) = route.edits.as_deref().and_then(|e| e.store.as_ref()) else {
            return;
        };
        if route.cache.is_some() {
            return;
        }
        let head = self.x.req.method == proxelo_http1::Method::Head && !self.x.as_get_upstream;
        if self.resp.status != 200 || head || self.x.drop_upstream_body {
            return;
        }
        let data = &self.ubuf.data;
        let modified = self
            .resp
            .headers
            .iter()
            .find(|h| h.name.get(data).eq_ignore_ascii_case(b"last-modified"))
            .map(|h| h.value.get(data).to_vec());
        self.store = Storing::begin(&mut self.x, s, modified.as_deref());
        if self.store.is_some() {
            self.x.ignore_abort = true;
        }
    }

    /// Ends saving: the file goes into place when the body arrived whole.
    pub(crate) fn store_end(&mut self, complete: bool) {
        if let Some(s) = self.store.take() {
            (*s).finish(complete);
        }
    }
}
