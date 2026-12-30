//! The request phases after the site is known, in nginx order:
//! server_rewrite (site rewrites and return), find_route, rewrite (route
//! rewrites), precontent (try_files), content. Internal redirects re-enter at
//! server_rewrite, `rewrite last` at find_route and named routes at rewrite,
//! with the same request.
//!
//! The phases decide without network I/O and stop at an [`Outcome`]; serving
//! sends it and the simulator reports it. Only a proxy outcome can come back:
//! when the upstream fails, [`Phases::fail`] continues with the error pages.

use std::fs::{File, Metadata};
use std::io;

use proxelo_http1::Method;
use proxelo_snapshot::{
    ALIAS_ALL, Action, ErrorPage, ErrorTarget, Fallback, FileTest, MatchError, Part, Return,
    Rewrite, RewriteCond, RewriteFlag, RewriteRule, Site, Slashes, StaticHandlers, Template,
    TryFiles, alias_rest,
};

use crate::exchange::{Exchange, to_get};
use crate::proxy_status::Failure;
pub(crate) use crate::vars::expand;

/// URI changes per request (rewrites that re-search the route and internal
/// redirects) before answering 500, as nginx's "rewrite or internal
/// redirection cycle".
const MAX_URI_CHANGES: usize = 10;

/// What the request ends with.
pub(crate) enum Outcome {
    /// `return` with a body, in `tmpl`.
    Text(u16),
    /// A redirect to the Location in `tmpl`; a path is made absolute.
    Redirect(u16),
    /// The built-in page for the status.
    Page(u16),
    /// A static file; its file system path is in `scratch`. `true` when it
    /// is the `.gz` of the requested file (gzip_static).
    File(File, Metadata, bool),
    /// A directory without a trailing slash: 301 to the path with one.
    Directory,
    /// A directory listing (autoindex) of the directory in `scratch`.
    Autoindex(proxelo_snapshot::Autoindex),
    /// A WebDAV method of the route's static action.
    Dav,
    /// An FLV file from this byte, after the FLV header (nginx flv).
    Flv(File, Metadata, u64),
    /// An MP4 file cut from `?start=` for `?end=` (nginx mp4), or whole when
    /// nginx would send it whole.
    Mp4(File, Metadata, Box<crate::mp4::Outcome>),
    /// Proxy to this upstream with these settings.
    Proxy(proxelo_snapshot::Proxy),
    /// A gateway, memcached or grpc action of the route, with its upstream
    /// settings.
    Pass(proxelo_snapshot::Proxy),
    /// Close without a response (444).
    Close,
    /// The stub_status page.
    StubStatus,
    /// The empty_gif image; `true`: 304.
    EmptyGif(bool),
    /// The route's access phase must run; continue with
    /// [`Phases::accessed`].
    Access(u32),
}

enum Next {
    /// Internal redirect: site rewrites, then find the route.
    Server,
    /// Find the route for the current path.
    Find,
    /// Run a route without searching for it. `true` for a named route.
    Route(u32, bool),
    /// The route's access phase passed: run its content.
    Content(u32),
    /// The status is answered with the error pages in effect.
    Error(u16),
}

/// Outcome of a list of rewrites.
enum Rw {
    /// Nothing matched, or matches without a flag that left the path as is.
    Continue,
    /// A match without a flag changed the path.
    Changed,
    Last,
    Break,
    /// The Location is in `tmpl`.
    Redirect(u16),
    /// A return step answered.
    Return(Box<Step>),
}

/// A phase either ends the request or moves it on.
type Step = Result<Outcome, Next>;

fn is_redirect(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

/// Where a request is in the phases of one site.
pub(crate) struct Phases<'s> {
    site: &'s Site,
    next: Next,
    pages: &'s [ErrorPage],
    changes: usize,
    /// The route that produced the outcome, if any.
    pub route: Option<u32>,
    /// Steps taken, for the simulator. `None` when serving.
    pub trace: Option<Vec<String>>,
    /// Routes whose mirrors are due (nginx mirrors in the precontent phase,
    /// after try_files).
    pub mirrors: Vec<u32>,
    /// A fault's delay, due before the content.
    pub delay: Option<std::time::Duration>,
    /// Fault injection was decided; error pages do not decide again.
    faulted: bool,
    /// The status an error on the error page in effect is answered with, 0
    /// for its own.
    kept: u16,
}

impl<'s> Phases<'s> {
    pub fn new(site: &'s Site, trace: bool) -> Self {
        Self {
            site,
            next: Next::Server,
            pages: &site.error_pages,
            changes: 0,
            route: None,
            trace: trace.then(Vec::new),
            mirrors: Vec::new(),
            delay: None,
            faulted: false,
            kept: 0,
        }
    }

    fn note(&mut self, f: impl FnOnce() -> String) {
        if let Some(t) = &mut self.trace {
            t.push(f());
        }
    }

    /// Starts at named route `r` rather than with the site's rewrites, as
    /// nginx jumps to a named location.
    pub fn named(&mut self, r: u32) {
        self.next = Next::Route(r, true);
    }

    /// The site's forward auth refused the request: the error pages apply.
    pub fn refused(&mut self, status: u16) {
        self.next = Next::Error(status);
    }

    /// A proxy outcome failed with 502 or 504: the error pages apply.
    pub fn fail(&mut self, status: u16) {
        self.note(|| format!("upstream failed: {status}"));
        self.next = Next::Error(status);
    }

    /// Continues after the access phase of route `r`: its content, or the
    /// error pages for the status it was refused with.
    pub fn accessed(&mut self, r: u32, result: Result<(), u16>) {
        self.next = match result {
            Ok(()) => Next::Content(r),
            Err(status) => {
                self.note(|| format!("access denied: {status}"));
                Next::Error(status)
            }
        };
    }

    /// Counts a URI change; past the limit the request ends with 500.
    fn too_many_changes(&mut self) -> bool {
        self.changes += 1;
        let over = self.changes > MAX_URI_CHANGES + 1;
        if over {
            self.note(|| "rewrite or internal redirection cycle".into());
        }
        over
    }

    /// Runs the phases until the request has an outcome.
    pub fn run(&mut self, x: &mut Exchange) -> Outcome {
        let site = self.site;
        loop {
            let step = match self.next {
                Next::Server => self.server(x),
                Next::Find => {
                    // The route lookup reads the request and replaces the
                    // captures, which live in it too.
                    let mut caps = std::mem::take(&mut x.caps);
                    let found = site.route(x, &mut caps);
                    x.caps = caps;
                    match found {
                        Ok(Some(r)) => Err(Next::Route(r, false)),
                        Ok(None) => {
                            self.note(|| "no route".into());
                            x.failure = Some(Failure::NoRoute);
                            Err(Next::Error(404))
                        }
                        Err(MatchError) => Err(Next::Error(500)),
                    }
                }
                Next::Route(r, named) => self.route(x, r, named),
                Next::Content(r) => {
                    let route = &site.routes[r as usize];
                    x.bandwidth = route.bandwidth;
                    self.content(x, r, &route.action)
                }
                Next::Error(status) => self.error_page(x, status),
            };
            match step {
                Ok(o) => return o,
                Err(next) => self.next = next,
            }
        }
    }

    fn server(&mut self, x: &mut Exchange) -> Step {
        if self.too_many_changes() {
            return Ok(Outcome::Page(500));
        }
        let site = self.site;
        self.pages = &site.error_pages;
        self.route = None;
        if !std::sync::Arc::ptr_eq(&x.http, &site.http) {
            x.http = std::sync::Arc::clone(&site.http);
        }
        x.compression = site.compression;
        x.filters.clone_from(&site.filters);
        x.trailers.clone_from(&site.response_trailers);
        match self.rewrite(x, &site.rewrites) {
            Ok(Rw::Continue | Rw::Changed) => match &site.ret {
                Some(r) => self.ret(x, r),
                None => Err(Next::Find),
            },
            // `last` in a server block acts like `break`.
            Ok(Rw::Last | Rw::Break) => Err(Next::Find),
            Ok(Rw::Redirect(s)) => Ok(Outcome::Redirect(s)),
            Ok(Rw::Return(step)) => *step,
            Err(MatchError) => Err(Next::Error(500)),
        }
    }

    /// Makes route `r`'s settings the request's: its error pages, response
    /// filters and document root.
    fn enter(&mut self, x: &mut Exchange, r: u32) {
        let route = &self.site.routes[r as usize];
        self.route = Some(r);
        self.pages = &route.error_pages;
        if let Action::Static {
            root,
            handlers,
            root_template,
            ..
        } = &route.action
        {
            // A regex location's alias takes the captures its match left.
            match root_template {
                Some(t) => {
                    expand(x, t);
                    std::mem::swap(&mut x.doc_root, &mut x.tmpl);
                }
                None => {
                    x.doc_root.clear();
                    x.doc_root.extend_from_slice(root);
                }
            }
            x.doc_alias = handlers.alias;
        }
        x.compression = route.compression;
        x.filters.clone_from(&route.filters);
        x.trailers.clone_from(&route.response_trailers);
        // The route's core settings hold from its rewrites on, as for an
        // nginx location ($invalid_referer, for one).
        if !std::sync::Arc::ptr_eq(&x.http, &route.http) {
            x.http = std::sync::Arc::clone(&route.http);
        }
    }

    fn route(&mut self, x: &mut Exchange, r: u32, named: bool) -> Step {
        let route = &self.site.routes[r as usize];
        self.enter(x, r);
        self.note(|| {
            let kind = if named { "named route" } else { "route" };
            format!("{kind} {}", route.id)
        });
        // nginx `internal`: only internal redirects and subrequests reach
        // the route.
        if route.internal && !x.uri_changed && !x.is_sub() {
            self.note(|| "internal route".into());
            return Err(Next::Error(404));
        }
        if !x.is_sub() {
            match &route.cors {
                Some(c) => {
                    if crate::cors::enter(x, c) {
                        self.note(|| "cors preflight".into());
                        x.tmpl.clear();
                        return Ok(Outcome::Text(204));
                    }
                }
                // An error page keeps the policy of the route that failed.
                None if x.error_paged => {}
                None => crate::cors::leave(x),
            }
        }
        let rw = self.rewrite(x, &route.rewrites);
        // An if block that held may have switched to its own settings.
        let r = self.route.expect("entered");
        let route = &self.site.routes[r as usize];
        match rw {
            // A named route is never searched for, so `last` cannot leave it.
            Ok(Rw::Last | Rw::Changed) if !named => {
                if self.too_many_changes() {
                    return Ok(Outcome::Page(500));
                }
                Err(Next::Find)
            }
            Ok(Rw::Redirect(s)) => Ok(Outcome::Redirect(s)),
            Ok(Rw::Return(step)) => *step,
            Ok(_) if route.access.is_empty() => Err(Next::Content(r)),
            Ok(_) => Ok(Outcome::Access(r)),
            Err(MatchError) => Err(Next::Error(500)),
        }
    }

    /// Marks the mirrors of route `r` due; a subrequest has none.
    fn mirror(&mut self, x: &Exchange, r: u32) {
        if self.site.routes[r as usize].mirror.is_some() && !x.is_sub() {
            self.note(|| "mirror".into());
            self.mirrors.push(r);
        }
    }

    fn content(&mut self, x: &mut Exchange, r: u32, action: &Action) -> Step {
        if let Some(f) = self.site.routes[r as usize].fault
            && !self.faulted
            && !x.is_sub()
        {
            self.faulted = true;
            // The simulator reports the fault without rolling for it.
            if self.trace.is_some() {
                self.note(|| {
                    format!(
                        "fault: {} bp delayed {:?}, {} bp aborted with {}",
                        f.delay_bp, f.delay, f.abort_bp, f.abort_status
                    )
                });
            } else {
                if f.abort_bp != 0 && crate::upstream::rand() % 10_000 < u64::from(f.abort_bp) {
                    x.failure = Some(Failure::Fault);
                    return Err(Next::Error(f.abort_status));
                }
                if f.delay_bp != 0 && crate::upstream::rand() % 10_000 < u64::from(f.delay_bp) {
                    self.delay = Some(f.delay);
                }
            }
        }
        // `return` answers in the rewrite phase, before any mirror.
        if !matches!(
            action,
            Action::Return(_)
                | Action::Static {
                    try_files: Some(_),
                    ..
                }
        ) {
            self.mirror(x, r);
        }
        match action {
            Action::Return(r) => self.ret(x, r),
            Action::Proxy(p) => Ok(Outcome::Proxy(p.clone())),
            Action::Gateway(g) => Ok(Outcome::Pass(g.proxy.clone())),
            Action::Memcached(m) => Ok(Outcome::Pass(m.proxy.clone())),
            Action::Grpc(p) => Ok(Outcome::Pass(p.clone())),
            // nginx answers other methods 405 from the tunnel handler.
            Action::Tunnel(_) if x.req.method != Method::Connect => Err(Next::Error(405)),
            Action::Tunnel(p) => Ok(Outcome::Pass(p.clone())),
            Action::StubStatus => {
                if matches!(x.req.method, Method::Get | Method::Head) {
                    Ok(Outcome::StubStatus)
                } else {
                    Err(Next::Error(405))
                }
            }
            Action::EmptyGif => {
                if !matches!(x.req.method, Method::Get | Method::Head) {
                    return Err(Next::Error(405));
                }
                match crate::special::empty_gif_precondition(x) {
                    Some(412) => Err(Next::Error(412)),
                    p => Ok(Outcome::EmptyGif(p == Some(304))),
                }
            }
            Action::Static {
                root,
                index,
                try_files,
                handlers,
                root_template,
            } => {
                // nginx expands a regex location's alias when it maps the
                // URI to a file, with the captures of then.
                let expanded;
                let root: &[u8] = match root_template {
                    Some(t) => {
                        expand(x, t);
                        // A capture can hold a `..` segment, as alias_rest.
                        let own = t
                            .parts()
                            .iter()
                            .any(|p| matches!(p, Part::Lit(l) if proxelo_snapshot::climbs(l)));
                        if !own && proxelo_snapshot::climbs(&x.tmpl) {
                            return Err(Next::Error(404));
                        }
                        x.doc_root.clone_from(&x.tmpl);
                        expanded = x.tmpl.clone();
                        &expanded
                    }
                    None => root,
                };
                if let Some(d) = &handlers.dav
                    && crate::dav::method(x, d).is_some()
                {
                    return Ok(Outcome::Dav);
                }
                if handlers.slashes == Slashes::Nginx
                    && !matches!(x.req.method, Method::Get | Method::Head)
                {
                    let alias = x.doc_alias;
                    // POST to a directory: nginx index takes it; with no
                    // index file every handler declines and the answer is
                    // 403. POST to a file is 405 only when it exists, as
                    // nginx's static handler opens it first; other methods
                    // are 405 at once.
                    if x.req.method == Method::Post && x.path.ends_with(b"/") {
                        if let Static::Index = resolve_static(x, root, alias, index) {
                            x.uri_changed = true;
                            return Err(Next::Server);
                        }
                        return Err(Next::Error(403));
                    }
                    if x.req.method == Method::Post && try_files.is_none() {
                        match resolve_static(x, root, alias, index) {
                            Static::Status(s) => return Err(Next::Error(s)),
                            Static::Directory => return Ok(Outcome::Directory),
                            _ => {}
                        }
                    }
                    return Err(Next::Error(405));
                }
                if let Some(t) = try_files
                    && !self.try_files(x, root, t)
                {
                    return Err(match &t.fallback {
                        Fallback::Uri(u) => {
                            // nginx keeps only the arguments the fallback
                            // names, as in "/index.php?$args".
                            expand(x, u);
                            set_uri(x, false);
                            self.note(|| {
                                format!("try_files fallback {}", String::from_utf8_lossy(&x.path))
                            });
                            Next::Server
                        }
                        Fallback::Status(s) => Next::Error(*s),
                        Fallback::Route(r) => Next::Route(*r, true),
                    });
                }
                if try_files.is_some() {
                    self.mirror(x, r);
                }
                // try_files may have put the file's name in the path.
                let alias = x.doc_alias;
                if handlers.slashes != Slashes::Nginx {
                    return canonical(x, root, alias, index, handlers);
                }
                if handlers.random_index
                    && x.path.ends_with(b"/")
                    && crate::autoindex::random_file(x, root, alias)
                {
                    x.uri_changed = true;
                    self.note(|| format!("random_index {}", String::from_utf8_lossy(&x.path)));
                    return Err(Next::Server);
                }
                if handlers.flv
                    && !x.path.ends_with(b"/")
                    && let Some(start) = flv_start(x)
                    && let Static::File(f, m) = resolve_static(x, root, alias, index)
                {
                    if start < m.len() {
                        return Ok(Outcome::Flv(f, m, start));
                    }
                    return Ok(Outcome::File(f, m, false));
                }
                if let Some(conf) = &handlers.mp4
                    && !x.path.ends_with(b"/")
                    && let Some((start, length)) = crate::mp4::times(&x.args)
                    && let Static::File(f, m) = resolve_static(x, root, alias, index)
                {
                    let cut = crate::mp4::cut(&f, m.len(), start, length, conf);
                    if let crate::mp4::Outcome::Error = cut {
                        return Err(Next::Error(500));
                    }
                    return Ok(Outcome::Mp4(f, m, Box::new(cut)));
                }
                match resolve_static(x, root, alias, index) {
                    Static::Status(403)
                        if x.path.ends_with(b"/") && handlers.autoindex.is_some() =>
                    {
                        Ok(Outcome::Autoindex(handlers.autoindex.expect("checked")))
                    }
                    Static::Index => {
                        x.uri_changed = true;
                        self.note(|| format!("index {}", String::from_utf8_lossy(&x.path)));
                        Err(Next::Server)
                    }
                    Static::File(f, m) => {
                        // gzip_static: file.gz, if it exists, for a client
                        // that takes it.
                        if let Some(gz) = gzip_static(x) {
                            return Ok(Outcome::File(gz.0, gz.1, true));
                        }
                        Ok(Outcome::File(f, m, false))
                    }
                    Static::Directory => Ok(Outcome::Directory),
                    Static::Status(s) => Err(Next::Error(s)),
                }
            }
        }
    }

    /// nginx error_page: the first page listing `status` turns the response
    /// into an internal redirect, a named route or a redirect, once per
    /// request unless recursive_error_pages is on.
    fn error_page(&mut self, x: &mut Exchange, status: u16) -> Step {
        // recursive_error_pages of the location the error happened in; the
        // redirection cycle limit still ends a loop.
        let recursive = match self.route {
            Some(r) => self.site.routes[r as usize].http.recursive_error_pages,
            None => self.site.http.recursive_error_pages,
        };
        let page = match self.pages.iter().find(|p| p.codes.contains(&status)) {
            Some(p) if recursive || !x.error_paged => p,
            _ if self.kept != 0 => return Ok(Outcome::Page(self.kept)),
            _ => return Ok(Outcome::Page(status)),
        };
        x.error_paged = true;
        self.kept = if page.keep_status { status } else { 0 };
        if let ErrorTarget::Uri(u) = &page.target {
            expand(x, u);
            if !x.tmpl.starts_with(b"/") {
                let code = match page.status {
                    Some(s) if is_redirect(s) => s,
                    _ => 302,
                };
                return Ok(Outcome::Redirect(code));
            }
        }
        x.err_status = page.status.unwrap_or(status);
        x.paged_status = status;
        // The redirected request is a GET without a body, unless HEAD.
        to_get(x);
        Err(match &page.target {
            ErrorTarget::Uri(_) => {
                set_uri(x, false);
                self.note(|| format!("error_page {status} {}", String::from_utf8_lossy(&x.path)));
                Next::Server
            }
            ErrorTarget::Route(r) => {
                self.note(|| format!("error_page {status}"));
                Next::Route(*r, true)
            }
        })
    }

    /// Runs the rewrite module directives in order. A matching regex (a
    /// rewrite or an if) replaces the captures.
    fn rewrite(&mut self, x: &mut Exchange, steps: &[Rewrite]) -> Result<Rw, MatchError> {
        let mut changed = false;
        let rw = self.steps(x, steps, &mut changed)?;
        Ok(match rw {
            Rw::Continue if changed => Rw::Changed,
            rw => rw,
        })
    }

    /// Runs `steps`; `Continue` means they ran to the end.
    fn steps(
        &mut self,
        x: &mut Exchange,
        steps: &[Rewrite],
        changed: &mut bool,
    ) -> Result<Rw, MatchError> {
        for step in steps {
            match step {
                Rewrite::Rule(rule) => match self.rule(x, rule)? {
                    Rw::Continue => {}
                    Rw::Changed => *changed = true,
                    rw => return Ok(rw),
                },
                Rewrite::If(c) => {
                    let holds = self.cond(x, &c.cond)? != c.negate;
                    self.note(|| format!("if: {holds}"));
                    if holds && let Some(r) = c.route {
                        // nginx swaps in the if block's location settings.
                        self.enter(x, r);
                        self.note(|| format!("if settings {}", self.site.routes[r as usize].id));
                    }
                    if holds {
                        match self.steps(x, &c.then, changed)? {
                            Rw::Continue => {}
                            rw => return Ok(rw),
                        }
                    }
                }
                Rewrite::Set { var, value } => crate::vars::set_var(x, *var, value),
                Rewrite::Break => return Ok(Rw::Break),
                Rewrite::Return(r) => return Ok(Rw::Return(Box::new(self.ret(x, r)))),
            }
        }
        Ok(Rw::Continue)
    }

    /// Whether an if condition holds, before negation.
    fn cond(&mut self, x: &mut Exchange, c: &RewriteCond) -> Result<bool, MatchError> {
        let value = |x: &mut Exchange, t: &Template| {
            expand(x, t);
            std::mem::take(&mut x.tmpl)
        };
        let mut v = match c {
            RewriteCond::Truth(t)
            | RewriteCond::Equal(t, _)
            | RewriteCond::Regex(t, _)
            | RewriteCond::File(t, _) => value(x, t),
        };
        let holds = match c {
            RewriteCond::Truth(_) => !v.is_empty() && v != b"0",
            RewriteCond::Equal(_, t) => {
                let w = value(x, t);
                let eq = v == w;
                x.tmpl = w;
                eq
            }
            RewriteCond::Regex(_, re) => re.captures(&v, &mut x.caps)?,
            RewriteCond::File(_, test) => {
                use std::os::unix::fs::PermissionsExt as _;
                let m = crate::symlinks::metadata(x, &v);
                match test {
                    FileTest::File => m.is_ok_and(|m| m.is_file()),
                    FileTest::Directory => m.is_ok_and(|m| m.is_dir()),
                    FileTest::Exists => m.is_ok(),
                    FileTest::Executable => {
                        m.is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                    }
                }
            }
        };
        if !matches!(c, RewriteCond::Equal(..)) {
            v.clear();
            x.tmpl = v;
        }
        Ok(holds)
    }

    /// One rewrite directive against the current path.
    fn rule(&mut self, x: &mut Exchange, rule: &RewriteRule) -> Result<Rw, MatchError> {
        if !rule.regex.captures(&x.path, &mut x.caps)? {
            return Ok(Rw::Continue);
        }
        expand(x, &rule.replacement);
        self.note(|| {
            format!(
                "rewrite {} -> {}",
                rule.regex.source(),
                String::from_utf8_lossy(&x.tmpl)
            )
        });
        if rule.absolute || matches!(rule.flag, RewriteFlag::Redirect | RewriteFlag::Permanent) {
            if rule.add_args && !x.args.is_empty() {
                let sep = if x.tmpl.contains(&b'?') { b'&' } else { b'?' };
                x.tmpl.push(sep);
                let Exchange { tmpl, args, .. } = x;
                tmpl.extend_from_slice(args);
            }
            return Ok(Rw::Redirect(if rule.flag == RewriteFlag::Permanent {
                301
            } else {
                302
            }));
        }
        set_uri(x, rule.add_args);
        Ok(match rule.flag {
            RewriteFlag::Last => Rw::Last,
            RewriteFlag::Break => Rw::Break,
            _ => Rw::Changed,
        })
    }

    /// nginx try_files: the first name that exists under `root` becomes the
    /// path; a name ending in `/` must be a directory, any other a file.
    fn try_files(&mut self, x: &mut Exchange, root: &[u8], t: &TryFiles) -> bool {
        let alias = x.doc_alias;
        for name in &t.files {
            expand(x, name);
            let file = &mut x.scratch;
            // With alias nginx drops the location prefix from a name that
            // starts with it, puts the rest right after the alias root, and
            // the URI becomes the location prefix followed by that rest.
            // A regex location's alias root takes the name as it is; a file
            // found becomes the URI and is then looked up under the root.
            let prefix = if alias == ALIAS_ALL {
                0
            } else {
                alias as usize
            };
            if prefix > x.path.len() {
                return false;
            }
            if prefix != 0 && x.tmpl.starts_with(&x.path[..prefix]) {
                x.tmpl.drain(..prefix);
            }
            if proxelo_snapshot::climbs(&x.tmpl) {
                continue;
            }
            file.clear();
            file.extend_from_slice(root);
            file.extend_from_slice(&x.tmpl);
            let dir = x.tmpl.ends_with(b"/");
            let path = std::mem::take(file);
            let found = crate::symlinks::metadata(x, &path).is_ok_and(|m| m.is_dir() == dir);
            x.scratch = path;
            if found {
                if alias == ALIAS_ALL {
                    if dir {
                        self.note(|| "try_files directory".into());
                        return true;
                    }
                    x.doc_alias = 0;
                }
                if prefix != 0 {
                    x.tmpl.splice(0..0, x.path[..prefix].iter().copied());
                }
                if x.tmpl != x.path {
                    std::mem::swap(&mut x.path, &mut x.tmpl);
                }
                self.note(|| format!("try_files {}", String::from_utf8_lossy(&x.path)));
                return true;
            }
        }
        false
    }

    /// nginx return. 444 closes the connection without an answer.
    fn ret(&mut self, x: &mut Exchange, r: &Return) -> Step {
        if r.status == 444 {
            return Ok(Outcome::Close);
        }
        if r.text.parts().is_empty() && r.status >= 300 && !is_redirect(r.status) {
            return Err(Next::Error(r.status));
        }
        // nginx ngx_http_send_response: the status is set before the text
        // is evaluated, so $status in it is the one returned.
        x.sent.status = r.status;
        expand(x, &r.text);
        if is_redirect(r.status) {
            return Ok(Outcome::Redirect(r.status));
        }
        Ok(Outcome::Text(r.status))
    }
}

/// Makes the URI in `tmpl` the current one. A `?` in it starts new arguments,
/// followed by the old ones when `add_args`; without one the old arguments
/// stay when `add_args`.
fn set_uri(x: &mut Exchange, add_args: bool) {
    x.uri_changed = true;
    match x.tmpl.iter().position(|&c| c == b'?') {
        Some(q) => {
            x.scratch.clear();
            x.scratch.extend_from_slice(&x.tmpl[q + 1..]);
            if add_args && !x.args.is_empty() {
                x.scratch.push(b'&');
                x.scratch.extend_from_slice(&x.args);
            }
            std::mem::swap(&mut x.args, &mut x.scratch);
            x.tmpl.truncate(q);
        }
        None if !add_args => x.args.clear(),
        None => {}
    }
    std::mem::swap(&mut x.path, &mut x.tmpl);
}

/// nginx gzip_static: opens `scratch` + ".gz" when the compression settings
/// allow it and the client accepts gzip. Sets `vary` either way for `on`.
fn gzip_static(x: &mut Exchange) -> Option<(File, Metadata)> {
    let comps = std::sync::Arc::clone(&x.compressions);
    let c = comps.get(x.compression? as usize)?;
    if c.static_gz == proxelo_snapshot::StaticGz::Off {
        return None;
    }
    let mut vary = false;
    let ok = crate::compress::static_ok(x, c, &mut vary);
    let n = x.scratch.len();
    x.scratch.extend_from_slice(b".gz");
    let path = std::mem::take(&mut x.scratch);
    let opened = crate::symlinks::open_for(x, &path);
    x.scratch = path;
    let opened = opened
        .ok()
        .and_then(|f| Some((f.metadata().ok().filter(|m| m.is_file())?, f)));
    if opened.is_some() {
        // nginx sets Vary for gzip_static on when the file exists.
        x.vary |= vary;
    }
    match opened {
        Some((m, f)) if ok => Some((f, m)),
        _ => {
            x.scratch.truncate(n);
            None
        }
    }
}

pub(crate) enum Static {
    File(File, Metadata),
    /// An index file exists; `path` was extended and is routed again.
    Index,
    /// A directory addressed without a trailing slash.
    Directory,
    Status(u16),
}

/// Caddy's file_server: an index file is served in place, without routing
/// again, and a trailing slash that does not fit the file is redirected away
/// from or ignored.
fn canonical(
    x: &mut Exchange,
    root: &[u8],
    alias: u32,
    index: &[Box<[u8]>],
    handlers: &StaticHandlers,
) -> Step {
    let mut file = std::mem::take(&mut x.scratch);
    let r = canonical_in(x, &mut file, root, alias, index, handlers);
    x.scratch = file;
    match r? {
        Outcome::File(f, m, _) => Ok(match gzip_static(x) {
            Some((f, m)) => Outcome::File(f, m, true),
            None => Outcome::File(f, m, false),
        }),
        o => Ok(o),
    }
}

fn canonical_in(
    x: &mut Exchange,
    file: &mut Vec<u8>,
    root: &[u8],
    alias: u32,
    index: &[Box<[u8]>],
    handlers: &StaticHandlers,
) -> Step {
    let failed = |e: io::Error| {
        Next::Error(match e.kind() {
            _ if crate::symlinks::refused(&e) => 403,
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => 404,
            io::ErrorKind::PermissionDenied => 403,
            _ => 500,
        })
    };
    push_file(file, root, alias, &x.path).map_err(Next::Error)?;
    if file.len() > 1 && file.ends_with(b"/") {
        file.pop();
    }
    let dir = crate::symlinks::metadata(x, file).map_err(failed)?.is_dir();
    let mut found = None;
    if dir {
        if !file.ends_with(b"/") {
            file.push(b'/');
        }
        let n = file.len();
        for name in index {
            file.extend_from_slice(name);
            if crate::symlinks::metadata(x, file).is_ok_and(|m| !m.is_dir()) {
                found = Some(name);
                break;
            }
            file.truncate(n);
        }
        if found.is_none() && handlers.autoindex.is_none() {
            return Err(Next::Error(404));
        }
    }
    // A listing's links are relative, so it needs the slash either way.
    if (handlers.slashes == Slashes::Canonical || (dir && found.is_none()))
        && slash_redirect(x, dir)
    {
        return Ok(Outcome::Redirect(308));
    }
    if !matches!(x.req.method, Method::Get | Method::Head) {
        return Err(Next::Error(405));
    }
    // The path names what is served, for its type and the variables.
    if dir != x.path.ends_with(b"/") {
        if dir {
            x.path.push(b'/');
        } else {
            x.path.pop();
        }
        x.uri_changed = true;
    }
    if let Some(name) = found {
        x.path.extend_from_slice(name);
        x.uri_changed = true;
    } else if dir {
        return Ok(Outcome::Autoindex(handlers.autoindex.expect("checked")));
    }
    let f = crate::symlinks::open_for(x, file).map_err(failed)?;
    let m = f.metadata().map_err(failed)?;
    Ok(Outcome::File(f, m, false))
}

/// Leaves in `tmpl` the client's path with a trailing slash for a directory
/// and without one for a file. False when it is so already, or when a rewrite
/// changed its last element: a redirect could then loop.
fn slash_redirect(x: &mut Exchange, dir: bool) -> bool {
    fn base(p: &[u8]) -> &[u8] {
        let end = p.iter().rposition(|&c| c != b'/').map_or(0, |i| i + 1);
        let start = p[..end].iter().rposition(|&c| c == b'/');
        &p[start.map_or(0, |i| i + 1)..end]
    }
    let mut path = Vec::new();
    if proxelo_http1::normalize_path_with(x.req.path.get(&x.head), &mut path, !x.keep_slashes)
        .is_err()
        || path.ends_with(b"/") == dir
        || base(&path) != base(&x.path)
    {
        return false;
    }
    if dir {
        path.push(b'/');
    } else {
        path.pop();
    }
    // "//host" would lead to another site.
    let lead = path.iter().take_while(|&&c| c == b'/').count();
    x.tmpl.clear();
    crate::reply::push_uri_path(&mut x.tmpl, &path[lead.saturating_sub(1)..]);
    if !x.args.is_empty() {
        x.tmpl.push(b'?');
        x.tmpl.extend_from_slice(&x.args);
    }
    true
}

/// The `start` argument of an FLV request when it is a positive offset.
fn flv_start(x: &Exchange) -> Option<u64> {
    let v = x
        .args
        .split(|&c| c == b'&')
        .find_map(|kv| kv.strip_prefix(b"start="))?;
    std::str::from_utf8(v).ok()?.parse().ok().filter(|&n| n > 0)
}

/// The file system path of `uri`: nginx root + uri, or with alias the root
/// in place of the first `alias` bytes of uri. The error is the status to
/// answer ([`alias_rest`]).
pub(crate) fn push_file(out: &mut Vec<u8>, root: &[u8], alias: u32, uri: &[u8]) -> Result<(), u16> {
    let rest = alias_rest(alias, uri)?;
    out.clear();
    out.extend_from_slice(root);
    out.extend_from_slice(rest);
    Ok(())
}

/// nginx `root` + `index`. The file system path is left in `scratch`.
fn resolve_static(x: &mut Exchange, root: &[u8], alias: u32, index: &[Box<[u8]>]) -> Static {
    let mut file = std::mem::take(&mut x.scratch);
    let r = resolve_in(x, &mut file, root, alias, index);
    x.scratch = file;
    r
}

fn resolve_in(
    x: &mut Exchange,
    file: &mut Vec<u8>,
    root: &[u8],
    alias: u32,
    index: &[Box<[u8]>],
) -> Static {
    if let Err(status) = push_file(file, root, alias, &x.path) {
        return Static::Status(status);
    }
    if x.path.ends_with(b"/") {
        let dir = file.len();
        for name in index {
            file.truncate(dir);
            file.extend_from_slice(name);
            match crate::symlinks::metadata(x, file) {
                Ok(m) if !m.is_dir() => {
                    x.path.extend_from_slice(name);
                    return Static::Index;
                }
                // nginx index: a refused link is 403.
                Err(e) if crate::symlinks::refused(&e) => return Static::Status(403),
                _ => {}
            }
        }
        file.truncate(dir);
        // nginx answers 403 for an existing directory without an index.
        return match crate::symlinks::metadata(x, file) {
            Ok(m) if m.is_dir() => Static::Status(403),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => Static::Status(403),
            Err(e) if crate::symlinks::refused(&e) => Static::Status(403),
            _ => Static::Status(404),
        };
    }
    match crate::symlinks::open_for(x, file) {
        Ok(f) => match f.metadata() {
            Ok(m) if m.is_dir() => Static::Directory,
            Ok(m) => Static::File(f, m),
            Err(_) => Static::Status(500),
        },
        Err(e) if crate::symlinks::refused(&e) => Static::Status(403),
        Err(e) => Static::Status(match e.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => 404,
            io::ErrorKind::PermissionDenied => 403,
            _ => 500,
        }),
    }
}
