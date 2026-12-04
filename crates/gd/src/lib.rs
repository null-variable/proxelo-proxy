//! The libgd calls nginx's image_filter makes, behind a safe API. Using
//! libgd itself, as nginx does, keeps decoding, resampling, palette
//! quantization and encoding byte for byte the same.

use std::ffi::{c_int, c_void};
use std::ptr::NonNull;

/// The start of libgd's `gdImage`, laid out as in gd.h since 2.0: the
/// fields read here come before any that changed between versions.
#[repr(C)]
struct Raw {
    pixels: *mut *mut u8,
    sx: c_int,
    sy: c_int,
    colors_total: c_int,
    red: [c_int; 256],
    green: [c_int; 256],
    blue: [c_int; 256],
    open: [c_int; 256],
    transparent: c_int,
    poly_ints: *mut c_int,
    poly_allocated: c_int,
    brush: *mut Raw,
    tile: *mut Raw,
    brush_color_map: [c_int; 256],
    tile_color_map: [c_int; 256],
    style_length: c_int,
    style_pos: c_int,
    style: *mut c_int,
    interlace: c_int,
    thick: c_int,
    alpha: [c_int; 256],
    true_color: c_int,
}

unsafe extern "C" {
    fn gdImageCreateFromJpegPtr(size: c_int, data: *mut c_void) -> *mut Raw;
    fn gdImageCreateFromGifPtr(size: c_int, data: *mut c_void) -> *mut Raw;
    fn gdImageCreateFromPngPtr(size: c_int, data: *mut c_void) -> *mut Raw;
    fn gdImageCreateFromWebpPtr(size: c_int, data: *mut c_void) -> *mut Raw;
    fn gdImageCreateTrueColor(sx: c_int, sy: c_int) -> *mut Raw;
    fn gdImageCreate(sx: c_int, sy: c_int) -> *mut Raw;
    fn gdImageDestroy(im: *mut Raw);
    fn gdImageSaveAlpha(im: *mut Raw, on: c_int);
    fn gdImageAlphaBlending(im: *mut Raw, on: c_int);
    fn gdImageCopyResampled(
        dst: *mut Raw,
        src: *mut Raw,
        dst_x: c_int,
        dst_y: c_int,
        src_x: c_int,
        src_y: c_int,
        dst_w: c_int,
        dst_h: c_int,
        src_w: c_int,
        src_h: c_int,
    );
    fn gdImageTrueColorToPalette(im: *mut Raw, dither: c_int, colors: c_int) -> c_int;
    fn gdImageCopyRotated(
        dst: *mut Raw,
        src: *mut Raw,
        dst_x: f64,
        dst_y: f64,
        src_x: c_int,
        src_y: c_int,
        src_w: c_int,
        src_h: c_int,
        angle: c_int,
    );
    fn gdImageCopy(
        dst: *mut Raw,
        src: *mut Raw,
        dst_x: c_int,
        dst_y: c_int,
        src_x: c_int,
        src_y: c_int,
        w: c_int,
        h: c_int,
    );
    fn gdImageColorTransparent(im: *mut Raw, color: c_int);
    fn gdImageColorExact(im: *mut Raw, r: c_int, g: c_int, b: c_int) -> c_int;
    fn gdImageSharpen(im: *mut Raw, pct: c_int);
    fn gdImageInterlace(im: *mut Raw, on: c_int);
    fn gdImageJpegPtr(im: *mut Raw, size: *mut c_int, quality: c_int) -> *mut c_void;
    fn gdImageGifPtr(im: *mut Raw, size: *mut c_int) -> *mut c_void;
    fn gdImagePngPtr(im: *mut Raw, size: *mut c_int) -> *mut c_void;
    fn gdImageWebpPtrEx(im: *mut Raw, size: *mut c_int, quality: c_int) -> *mut c_void;
    fn gdFree(m: *mut c_void);
}

/// The formats image_filter handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Jpeg,
    Gif,
    Png,
    Webp,
}

/// An image owned by libgd.
pub struct Image(NonNull<Raw>);

// An image is only reached through its owner; libgd keeps no global state
// for one.
unsafe impl Send for Image {}

impl Drop for Image {
    fn drop(&mut self) {
        unsafe { gdImageDestroy(self.0.as_ptr()) }
    }
}

impl Image {
    fn wrap(p: *mut Raw) -> Option<Self> {
        NonNull::new(p).map(Self)
    }

    fn raw(&self) -> &Raw {
        unsafe { self.0.as_ref() }
    }

    fn ptr(&self) -> *mut Raw {
        self.0.as_ptr()
    }

    /// Decodes `data` (gdImageCreateFrom*Ptr); `None` when libgd cannot.
    pub fn decode(format: Format, data: &[u8]) -> Option<Self> {
        let size = c_int::try_from(data.len()).ok()?;
        // libgd reads the buffer only; its API takes it as mutable.
        let p = data.as_ptr().cast_mut().cast();
        Self::wrap(unsafe {
            match format {
                Format::Jpeg => gdImageCreateFromJpegPtr(size, p),
                Format::Gif => gdImageCreateFromGifPtr(size, p),
                Format::Png => gdImageCreateFromPngPtr(size, p),
                Format::Webp => gdImageCreateFromWebpPtr(size, p),
            }
        })
    }

    /// A new true color image, or a palette one (gdImageCreate).
    pub fn new(width: i32, height: i32, palette: bool) -> Option<Self> {
        Self::wrap(unsafe {
            if palette {
                gdImageCreate(width, height)
            } else {
                gdImageCreateTrueColor(width, height)
            }
        })
    }

    pub fn width(&self) -> i32 {
        self.raw().sx
    }

    pub fn height(&self) -> i32 {
        self.raw().sy
    }

    /// gdImageColorsTotal: palette entries, 0 for a true color image.
    pub fn colors(&self) -> i32 {
        self.raw().colors_total
    }

    /// gdImageGetTransparent: the transparent color, or -1.
    pub fn transparent(&self) -> i32 {
        self.raw().transparent
    }

    /// gdImageRed, gdImageGreen and gdImageBlue of color `c`.
    pub fn rgb(&self, c: i32) -> (i32, i32, i32) {
        let r = self.raw();
        if r.true_color != 0 {
            ((c >> 16) & 0xff, (c >> 8) & 0xff, c & 0xff)
        } else {
            let i = usize::try_from(c).unwrap_or(0).min(255);
            (r.red[i], r.green[i], r.blue[i])
        }
    }

    pub fn set_transparent(&mut self, color: i32) {
        unsafe { gdImageColorTransparent(self.ptr(), color) }
    }

    pub fn save_alpha(&mut self, on: bool) {
        unsafe { gdImageSaveAlpha(self.ptr(), c_int::from(on)) }
    }

    pub fn alpha_blending(&mut self, on: bool) {
        unsafe { gdImageAlphaBlending(self.ptr(), c_int::from(on)) }
    }

    /// gdImageCopyResampled of all of `src` onto this image's top left
    /// `width` by `height`.
    pub fn resample_from(&mut self, src: &Image, width: i32, height: i32) {
        unsafe {
            gdImageCopyResampled(
                self.ptr(),
                src.ptr(),
                0,
                0,
                0,
                0,
                width,
                height,
                src.width(),
                src.height(),
            );
        }
    }

    pub fn to_palette(&mut self, dither: bool, colors: i32) {
        unsafe {
            gdImageTrueColorToPalette(self.ptr(), c_int::from(dither), colors);
        }
    }

    /// gdImageCopyRotated of `src` from its top left, `width` by `height`,
    /// centered at (`x`, `y`).
    pub fn rotate_from(
        &mut self,
        src: &Image,
        x: f64,
        y: f64,
        width: i32,
        height: i32,
        angle: i32,
    ) {
        unsafe { gdImageCopyRotated(self.ptr(), src.ptr(), x, y, 0, 0, width, height, angle) }
    }

    /// gdImageCopy of `src` from (`x`, `y`), `width` by `height`, to this
    /// image's top left.
    pub fn copy_from(&mut self, src: &Image, x: i32, y: i32, width: i32, height: i32) {
        unsafe { gdImageCopy(self.ptr(), src.ptr(), 0, 0, x, y, width, height) }
    }

    pub fn color_exact(&self, r: i32, g: i32, b: i32) -> i32 {
        unsafe { gdImageColorExact(self.ptr(), r, g, b) }
    }

    pub fn sharpen(&mut self, percent: i32) {
        unsafe { gdImageSharpen(self.ptr(), percent) }
    }

    pub fn interlace(&mut self, on: bool) {
        unsafe { gdImageInterlace(self.ptr(), c_int::from(on)) }
    }

    /// Encodes the image (gdImage*Ptr); `quality` is for JPEG and WebP.
    pub fn encode(&self, format: Format, quality: i32) -> Option<Vec<u8>> {
        let mut size: c_int = 0;
        let p = unsafe {
            match format {
                Format::Jpeg => gdImageJpegPtr(self.ptr(), &mut size, quality),
                Format::Gif => gdImageGifPtr(self.ptr(), &mut size),
                Format::Png => gdImagePngPtr(self.ptr(), &mut size),
                Format::Webp => gdImageWebpPtrEx(self.ptr(), &mut size, quality),
            }
        };
        if p.is_null() {
            return None;
        }
        let len = usize::try_from(size).unwrap_or(0);
        let out = unsafe { std::slice::from_raw_parts(p.cast::<u8>(), len) }.to_vec();
        unsafe { gdFree(p) }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let mut im = Image::new(4, 3, false).unwrap();
        assert_eq!((im.width(), im.height(), im.colors()), (4, 3, 0));
        im.interlace(false);
        let png = im.encode(Format::Png, 0).unwrap();
        assert!(png.starts_with(b"\x89PNG"));
        let back = Image::decode(Format::Png, &png).unwrap();
        assert_eq!((back.width(), back.height()), (4, 3));
        assert!(Image::decode(Format::Jpeg, b"not a jpeg").is_none());
        let mut p = Image::new(2, 2, true).unwrap();
        assert_eq!(p.colors(), 0);
        p.to_palette(true, 256);
        assert_eq!(p.transparent(), -1);
    }
}
