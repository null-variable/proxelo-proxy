//! The libxml2 and libxslt calls nginx's xslt filter makes, behind a safe
//! API. Using the libraries themselves, as nginx does, keeps parsing,
//! entity handling, transformation and serialization byte for byte the
//! same.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::ptr::NonNull;
use std::sync::Once;

#[repr(C)]
struct RawDtd {
    _p: [u8; 0],
}
#[repr(C)]
struct RawSheet {
    _p: [u8; 0],
}
#[repr(C)]
struct RawDoc {
    _p: [u8; 0],
}

unsafe extern "C" {
    fn pxl_init();
    fn pxl_dtd_load(path: *const c_char) -> *mut RawDtd;
    fn pxl_dtd_free(dtd: *mut RawDtd);
    fn pxl_sheet_load(path: *const c_char) -> *mut RawSheet;
    fn pxl_sheet_free(s: *mut RawSheet);
    fn pxl_parse_doc(
        data: *const c_char,
        len: c_int,
        dtd: *mut RawDtd,
        external: c_int,
    ) -> *mut RawDoc;
    fn pxl_apply(
        sheet: *mut RawSheet,
        doc: *mut RawDoc,
        params: *const *const c_char,
        quoted: *const *const c_char,
        nquoted: c_int,
    ) -> *mut RawDoc;
    fn pxl_sheet_media_type(s: *mut RawSheet) -> *const c_char;
    fn pxl_sheet_encoding(s: *mut RawSheet) -> *const c_char;
    fn pxl_save(
        doc: *mut RawDoc,
        sheet: *mut RawSheet,
        out: *mut *mut c_char,
        html: *mut c_int,
    ) -> c_int;
    fn pxl_free(p: *mut c_void);
    fn pxl_doc_free(doc: *mut RawDoc);
}

static INIT: Once = Once::new();

fn init() {
    // SAFETY: called once, before any other libxml2 or libxslt call.
    INIT.call_once(|| unsafe { pxl_init() });
}

fn cpath(path: &str) -> Result<CString, String> {
    CString::new(path).map_err(|_| format!("{path:?}: contains a NUL byte"))
}

/// An xml_entities DTD, shared read-only by every parse.
#[derive(Debug)]
pub struct Dtd(NonNull<RawDtd>);

// SAFETY: a parsed DTD is only read once loaded; libxml2 reads it from
// several threads when it is set as the external subset of documents.
unsafe impl Send for Dtd {}
unsafe impl Sync for Dtd {}

impl Dtd {
    pub fn load(path: &str) -> Result<Self, String> {
        init();
        let c = cpath(path)?;
        // SAFETY: `c` is a valid C string for the call.
        let raw = unsafe { pxl_dtd_load(c.as_ptr()) };
        NonNull::new(raw)
            .map(Dtd)
            .ok_or_else(|| format!("{path}: xmlParseDTD() failed"))
    }
}

impl Drop for Dtd {
    fn drop(&mut self) {
        // SAFETY: owned, and no document refers to it any more: parses
        // clear their external subset.
        unsafe { pxl_dtd_free(self.0.as_ptr()) }
    }
}

/// A compiled stylesheet, shared read-only by every transform.
#[derive(Debug)]
pub struct Sheet(NonNull<RawSheet>);

// SAFETY: libxslt allows one compiled stylesheet to be applied from several
// threads at once; each transform has its own context.
unsafe impl Send for Sheet {}
unsafe impl Sync for Sheet {}

impl Sheet {
    pub fn load(path: &str) -> Result<Self, String> {
        init();
        let c = cpath(path)?;
        // SAFETY: `c` is a valid C string for the call.
        let raw = unsafe { pxl_sheet_load(c.as_ptr()) };
        NonNull::new(raw)
            .map(Sheet)
            .ok_or_else(|| format!("{path}: xsltParseStylesheetFile() failed"))
    }

    /// The media-type of xsl:output, here or in an import.
    pub fn media_type(&self) -> Option<String> {
        // SAFETY: the sheet is valid; the string lives as long as it.
        unsafe { owned(pxl_sheet_media_type(self.0.as_ptr())) }
    }

    /// The encoding of xsl:output, here or in an import.
    pub fn encoding(&self) -> Option<String> {
        // SAFETY: as media_type.
        unsafe { owned(pxl_sheet_encoding(self.0.as_ptr())) }
    }
}

impl Drop for Sheet {
    fn drop(&mut self) {
        // SAFETY: owned and no longer used.
        unsafe { pxl_sheet_free(self.0.as_ptr()) }
    }
}

/// # Safety
/// `p` is null or a NUL-terminated string.
unsafe fn owned(p: *const c_char) -> Option<String> {
    if p.is_null() {
        return None;
    }
    // SAFETY: per the contract.
    Some(unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned())
}

/// A parsed document, the input or the result of a transform.
struct Doc(NonNull<RawDoc>);

impl Doc {
    fn into_raw(self) -> *mut RawDoc {
        let p = self.0.as_ptr();
        std::mem::forget(self);
        p
    }
}

impl Drop for Doc {
    fn drop(&mut self) {
        // SAFETY: owned.
        unsafe { pxl_doc_free(self.0.as_ptr()) }
    }
}

/// The parameters of one stylesheet application, as nginx gathers them:
/// xslt_param pairs given as XPath expressions, xslt_string_param pairs
/// quoted as strings.
#[derive(Debug, Default)]
pub struct Params {
    pub xpath: Vec<(Vec<u8>, Vec<u8>)>,
    pub strings: Vec<(Vec<u8>, Vec<u8>)>,
}

/// The output of a transform chain.
#[derive(Debug, PartialEq, Eq)]
pub struct Output {
    pub body: Vec<u8>,
    /// The last stylesheet's xsl:output media-type and encoding.
    pub media_type: Option<String>,
    pub encoding: Option<String>,
    /// The result is an HTML document (xsl:output method="html").
    pub html: bool,
}

fn cstrings(pairs: &[(Vec<u8>, Vec<u8>)]) -> Option<Vec<CString>> {
    pairs
        .iter()
        .flat_map(|(n, v)| [n, v])
        .map(|s| CString::new(s.as_slice()).ok())
        .collect()
}

/// Parses `body` as nginx's xslt filter does, with `dtd` as the external
/// subset and system identifiers dropped unless `external_entities`, then
/// applies each stylesheet with its parameters in turn. None where nginx
/// fails the response with 500: a document that is not well-formed, a
/// failed transform, or an empty result.
pub fn transform(
    body: &[u8],
    dtd: Option<&Dtd>,
    external_entities: bool,
    sheets: &[(&Sheet, Params)],
) -> Option<Output> {
    init();
    let last = sheets.last()?.0;
    let len = c_int::try_from(body.len()).ok()?;
    let dtd = dtd.map_or(std::ptr::null_mut(), |d| d.0.as_ptr());
    // SAFETY: `body` is valid for `len` bytes; the DTD outlives the call
    // and the parse does not keep it.
    let raw = unsafe {
        pxl_parse_doc(
            body.as_ptr().cast(),
            len,
            dtd,
            c_int::from(external_entities),
        )
    };
    let mut doc = Doc(NonNull::new(raw)?);
    for (sheet, params) in sheets {
        let xpath = cstrings(&params.xpath)?;
        let strings = cstrings(&params.strings)?;
        let mut list: Vec<*const c_char> = xpath.iter().map(|c| c.as_ptr()).collect();
        list.push(std::ptr::null());
        let quoted: Vec<*const c_char> = strings.iter().map(|c| c.as_ptr()).collect();
        // SAFETY: the sheet is valid; the document is handed over and freed
        // by the call; the parameter strings live until it returns.
        let res = unsafe {
            pxl_apply(
                sheet.0.as_ptr(),
                doc.into_raw(),
                list.as_ptr(),
                quoted.as_ptr(),
                c_int::try_from(params.strings.len()).ok()?,
            )
        };
        doc = Doc(NonNull::new(res)?);
    }
    let mut out: *mut c_char = std::ptr::null_mut();
    let mut html: c_int = 0;
    // SAFETY: the document is handed over and freed; `out` receives a
    // buffer of the returned length, freed below.
    let n = unsafe { pxl_save(doc.into_raw(), last.0.as_ptr(), &mut out, &mut html) };
    if n <= 0 || out.is_null() {
        if !out.is_null() {
            // SAFETY: allocated by libxml2.
            unsafe { pxl_free(out.cast()) };
        }
        return None;
    }
    // SAFETY: `out` holds `n` bytes.
    let body = unsafe { std::slice::from_raw_parts(out.cast::<u8>(), n as usize) }.to_vec();
    // SAFETY: allocated by libxml2.
    unsafe { pxl_free(out.cast()) };
    Some(Output {
        body,
        media_type: last.media_type(),
        encoding: last.encoding(),
        html: html != 0,
    })
}
