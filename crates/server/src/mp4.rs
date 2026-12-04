//! nginx mp4: `?start=` and `?end=` (seconds) cut an MP4 file at those
//! times. The answer is the ftyp atom, a moov atom rewritten for the cut and
//! an mdat atom with the samples from the first to the last kept chunk;
//! other atoms are dropped. This follows ngx_http_mp4_module step by step,
//! its buffered reads and its arithmetic included, so a cut file is byte for
//! byte the one nginx sends.

use std::fs::File;
use std::os::unix::fs::FileExt;

use proxelo_snapshot::Mp4;

use crate::range::Span;

/// The cut file: `head` (ftyp, moov and the mdat header) then `data` of the
/// file.
#[derive(Debug)]
pub(crate) struct Cut {
    pub head: Vec<u8>,
    pub data: Span,
}

/// What cutting a file came to.
#[derive(Debug)]
pub(crate) enum Outcome {
    Cut(Cut),
    /// The file as it is: moov comes before mdat and nothing is cut.
    Whole,
    /// Not an MP4 file nginx can cut: 500.
    Error,
}

/// `?start=` and `?end=` as nginx reads them: the start and the length to
/// keep in milliseconds (length zero: to the end). None without a start and
/// without an end above zero.
pub(crate) fn times(args: &[u8]) -> Option<(u64, u64)> {
    let mut start: i64 = -1;
    let mut length = 0;
    if let Some(v) = arg(args, b"start") {
        start = atofp(v).map_or(-1, |n| n as i64);
    }
    if let Some(end) = arg(args, b"end").and_then(atofp).filter(|&e| e > 0) {
        if start < 0 {
            start = 0;
        }
        length = end.saturating_sub(start as u64);
    }
    (start >= 0).then_some((start as u64, length))
}

/// nginx's ngx_http_arg: the first `name=` (any case) at the start or after
/// an `&`, up to the next `&`.
fn arg<'a>(args: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let mut i = 0;
    while i + name.len() < args.len() {
        if args[i..i + name.len()].eq_ignore_ascii_case(name)
            && (i == 0 || args[i - 1] == b'&')
            && args[i + name.len()] == b'='
        {
            let v = &args[i + name.len() + 1..];
            return Some(&v[..v.iter().position(|&c| c == b'&').unwrap_or(v.len())]);
        }
        i += 1;
    }
    None
}

/// nginx's ngx_http_mp4_atofp with three decimals: seconds as milliseconds,
/// further decimals ignored. None for an empty or malformed value.
fn atofp(v: &[u8]) -> Option<u64> {
    if v.is_empty() {
        return None;
    }
    let mut value: i64 = 0;
    let mut point: u32 = 3;
    let mut dot = false;
    for &c in v {
        if c == b'.' {
            if dot {
                return None;
            }
            dot = true;
            continue;
        }
        if !c.is_ascii_digit() {
            return None;
        }
        if point == 0 {
            continue;
        }
        value = value.checked_mul(10)?.checked_add(i64::from(c - b'0'))?;
        point -= u32::from(dot);
    }
    for _ in 0..point {
        value = value.checked_mul(10)?;
    }
    Some(value as u64)
}

fn get32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(b[at..at + 4].try_into().expect("4 bytes"))
}

fn get64(b: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(b[at..at + 8].try_into().expect("8 bytes"))
}

fn set32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_be_bytes());
}

fn set64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_be_bytes());
}

/// An atom header: size and name.
fn header(size: u64, name: &[u8; 4]) -> [u8; 8] {
    let mut h = [0; 8];
    set32(&mut h, 0, size as u32);
    h[4..].copy_from_slice(name);
    h
}

/// Where a trak's atoms go in the answer, as nginx's out[] slots.
const TRAK: usize = 0;
const TKHD: usize = 1;
const EDTS: usize = 2;
const ELST: usize = 3;
const MDIA: usize = 4;
const MDHD: usize = 5;
const HDLR: usize = 6;
const MINF: usize = 7;
const VMHD: usize = 8;
const SMHD: usize = 9;
const DINF: usize = 10;
const STBL: usize = 11;
const STSD: usize = 12;
const STTS: usize = 13;
const STTS_DATA: usize = 14;
const STSS: usize = 15;
const STSS_DATA: usize = 16;
const CTTS: usize = 17;
const CTTS_DATA: usize = 18;
const STSC: usize = 19;
const STSC_START: usize = 20;
const STSC_DATA: usize = 21;
const STSC_END: usize = 22;
const STSZ: usize = 23;
const STSZ_DATA: usize = 24;
const STCO: usize = 25;
const STCO_DATA: usize = 26;
const CO64: usize = 27;
const CO64_DATA: usize = 28;
const SLOTS: usize = 29;

/// The read size after the moov atom when mdat follows it.
const MOOV_EXCESS: u64 = 4096;

/// One track, as nginx's ngx_http_mp4_trak_t. `out` holds each slot's
/// bytes; for the tables, `win` is the kept window of the slot.
#[derive(Debug, Default)]
struct Trak {
    out: [Option<Vec<u8>>; SLOTS],
    win: [(usize, usize); SLOTS],
    timescale: u32,
    time_to_sample_entries: u32,
    sample_to_chunk_entries: u32,
    sync_samples_entries: u32,
    composition_offset_entries: u32,
    sample_sizes_entries: u32,
    chunks: u32,
    start_sample: u64,
    end_sample: u64,
    start_chunk: u64,
    end_chunk: u64,
    start_chunk_samples: u64,
    end_chunk_samples: u64,
    start_chunk_samples_size: u64,
    end_chunk_samples_size: u64,
    duration: u64,
    prefix: u64,
    movie_duration: u64,
    start_offset: u64,
    end_offset: u64,
    tkhd_size: u64,
    mdhd_size: u64,
    hdlr_size: u64,
    vmhd_size: u64,
    smhd_size: u64,
    dinf_size: u64,
    size: u64,
}

impl Trak {
    /// Sets a table slot to `bytes`, all kept.
    fn table(&mut self, slot: usize, bytes: Vec<u8>) {
        self.win[slot] = (0, bytes.len());
        self.out[slot] = Some(bytes);
    }

    /// The kept bytes of a table slot.
    fn kept(&self, slot: usize) -> u64 {
        (self.win[slot].1 - self.win[slot].0) as u64
    }
}

/// Why a step stopped: nginx's NGX_DECLINED or NGX_ERROR.
#[derive(Debug, PartialEq, Eq)]
enum Stop {
    Declined,
    Error,
}

type Rc = Result<(), Stop>;

/// The atoms nginx reads at each level; others are skipped.
#[derive(Debug, Clone, Copy)]
enum Level {
    Top,
    Moov,
    Trak,
    Mdia,
    Minf,
    Stbl,
}

/// The file being cut, as nginx's ngx_http_mp4_file_t: a read buffer over
/// the file and what has been read so far.
struct Cutter<'a> {
    file: &'a File,
    conf: &'a Mp4,
    buf: Vec<u8>,
    /// The buffer holds data (nginx's buffer_pos is set).
    has: bool,
    pos: usize,
    offset: u64,
    end: u64,
    buffer_size: u64,
    start: u64,
    length: u64,
    timescale: u32,
    traks: Vec<Trak>,
    ftyp: Option<Vec<u8>>,
    moov: bool,
    mvhd: Option<Vec<u8>>,
    /// The end of the mdat data in the file, once mdat is seen.
    mdat_last: Option<u64>,
}

impl Cutter<'_> {
    /// nginx's ngx_http_mp4_read: `size` bytes at the read position in the
    /// buffer, reading a buffer's worth from the file when they are not.
    fn read(&mut self, size: u64) -> Rc {
        if self.has && self.pos as u64 + size <= self.buf.len() as u64 {
            return Ok(());
        }
        if self.offset.saturating_add(self.buffer_size) > self.end {
            self.buffer_size = self.end.saturating_sub(self.offset);
        }
        if self.buffer_size < size {
            return Err(Stop::Error);
        }
        let n = usize::try_from(self.buffer_size).map_err(|_| Stop::Error)?;
        self.buf.clear();
        self.buf.resize(n, 0);
        if self.file.read_exact_at(&mut self.buf, self.offset).is_err() {
            return Err(Stop::Error);
        }
        self.pos = 0;
        self.has = true;
        Ok(())
    }

    /// nginx's ngx_mp4_atom_next.
    fn next(&mut self, n: u64) {
        let left = (self.buf.len() - self.pos) as u64;
        self.pos = if n > left {
            self.buf.len()
        } else {
            self.pos + n as usize
        };
        self.offset = self.offset.saturating_add(n);
    }

    /// The atom whose data starts at the read position and is `data` long,
    /// its 8 header bytes included. nginx reads only what it has in the
    /// buffer; an atom past it is an error here.
    fn atom(&self, data: u64) -> Result<Vec<u8>, Stop> {
        let start = self.pos.checked_sub(8).ok_or(Stop::Error)?;
        let end = usize::try_from(data)
            .ok()
            .and_then(|d| self.pos.checked_add(d))
            .ok_or(Stop::Error)?;
        self.buf
            .get(start..end)
            .map(<[u8]>::to_vec)
            .ok_or(Stop::Error)
    }

    /// The first `n` bytes of the atom at the read position, its header
    /// included.
    fn head(&self, n: usize) -> Result<Vec<u8>, Stop> {
        let start = self.pos.checked_sub(8).ok_or(Stop::Error)?;
        self.buf
            .get(start..start + n)
            .map(<[u8]>::to_vec)
            .ok_or(Stop::Error)
    }

    fn trak(&mut self) -> &mut Trak {
        self.traks.last_mut().expect("inside a trak")
    }
}

impl Cutter<'_> {
    /// nginx's ngx_http_mp4_read_atom: the atoms in the next `data` bytes.
    fn atoms(&mut self, level: Level, data: u64) -> Rc {
        let end = self.offset.checked_add(data).ok_or(Stop::Error)?;
        while self.offset < end {
            self.read(4)?;
            let mut size = u64::from(get32(&self.buf, self.pos));
            let mut head = 8;
            if size == 0 {
                return Ok(());
            }
            if size < 8 {
                if size != 1 {
                    return Err(Stop::Error);
                }
                self.read(16)?;
                size = get64(&self.buf, self.pos + 8);
                head = 16;
                if size < 16 {
                    return Err(Stop::Error);
                }
            }
            self.read(8)?;
            let name: [u8; 4] = self.buf[self.pos + 4..self.pos + 8]
                .try_into()
                .expect("4 bytes");
            if size > i64::MAX as u64 - self.offset || self.offset + size > end {
                return Err(Stop::Error);
            }
            if handles(level, &name) {
                self.next(head);
                self.handle(&name, size - head)?;
            } else {
                self.next(size);
            }
        }
        Ok(())
    }

    fn handle(&mut self, name: &[u8; 4], data: u64) -> Rc {
        match name {
            b"ftyp" => self.ftyp(data),
            b"moov" => self.moov(data),
            b"mdat" => {
                if self.mdat_last.is_some() {
                    return Err(Stop::Error);
                }
                self.mdat_last = Some(self.offset + data);
                if self.traks.is_empty() {
                    self.next(data);
                } else {
                    self.offset = self.end;
                }
                Ok(())
            }
            b"mvhd" => self.mvhd(data),
            b"trak" => self.trak_atom(data),
            b"tkhd" => self.tkhd(data),
            b"mdia" => self.container(MDIA, b"mdia", Level::Mdia, data),
            b"mdhd" => self.mdhd(data),
            b"hdlr" => self.leaf(HDLR, data),
            b"minf" => self.container(MINF, b"minf", Level::Minf, data),
            b"vmhd" | b"smhd" => self.leaf(if name == b"vmhd" { VMHD } else { SMHD }, data),
            b"dinf" => self.leaf(DINF, data),
            b"stbl" => self.container(STBL, b"stbl", Level::Stbl, data),
            b"stsd" => self.stsd(data),
            b"stts" => self.table_atom(STTS, 8, data),
            b"stss" => self.table_atom(STSS, 4, data),
            b"ctts" => self.table_atom(CTTS, 8, data),
            b"stsc" => self.table_atom(STSC, 12, data),
            b"stsz" => self.stsz(data),
            b"stco" => self.table_atom(STCO, 4, data),
            b"co64" => self.table_atom(CO64, 8, data),
            // cmov: compressed moov.
            _ => Err(Stop::Error),
        }
    }

    fn ftyp(&mut self, data: u64) -> Rc {
        if data > 1024 || self.pos as u64 + data > self.buf.len() as u64 || self.ftyp.is_some() {
            return Err(Stop::Error);
        }
        let mut a = header(8 + data, b"ftyp").to_vec();
        a.extend_from_slice(&self.buf[self.pos..self.pos + data as usize]);
        self.ftyp = Some(a);
        self.next(data);
        Ok(())
    }

    fn moov(&mut self, data: u64) -> Rc {
        let no_mdat = self.mdat_last.is_none();
        if no_mdat && self.start == 0 && self.length == 0 {
            return Err(Stop::Declined);
        }
        if self.moov {
            return Err(Stop::Error);
        }
        if data > self.buffer_size {
            if data > self.conf.max_buffer {
                return Err(Stop::Error);
            }
            self.has = false;
            self.buffer_size = data;
        }
        self.read(data)?;
        self.moov = true;
        let rc = self.atoms(Level::Moov, data);
        if no_mdat {
            // nginx reads on in buffers of this size, mdat's header next.
            self.buffer_size = MOOV_EXCESS;
        } else {
            self.offset = self.end;
        }
        rc
    }

    fn mvhd(&mut self, data: u64) -> Rc {
        if self.mvhd.is_some() || data < 100 {
            return Err(Stop::Error);
        }
        let mut a = self.atom(data)?;
        a[4..8].copy_from_slice(b"mvhd");
        let v0 = a[8] == 0;
        if !v0 && data < 112 {
            return Err(Stop::Error);
        }
        let (timescale, mut duration) = if v0 {
            (get32(&a, 20), u64::from(get32(&a, 24)))
        } else {
            (get32(&a, 28), get64(&a, 32))
        };
        self.timescale = timescale;
        let start_time = self.start * u64::from(timescale) / 1000;
        if duration < start_time {
            return Err(Stop::Error);
        }
        duration -= start_time;
        if self.length != 0 {
            duration = duration.min(self.length * u64::from(timescale) / 1000);
        }
        set32(&mut a, 0, (8 + data) as u32);
        if v0 {
            set32(&mut a, 24, duration as u32);
        } else {
            set64(&mut a, 32, duration);
        }
        self.mvhd = Some(a);
        self.next(data);
        Ok(())
    }

    fn trak_atom(&mut self, data: u64) -> Rc {
        let mut t = Trak::default();
        let mut h = self.head(8)?;
        h[4..8].copy_from_slice(b"trak");
        t.out[TRAK] = Some(h);
        self.traks.push(t);
        let atom_end = self.pos.saturating_add(data as usize).min(self.buf.len());
        let file_end = self.offset + data;
        match self.atoms(Level::Trak, data) {
            Err(Stop::Declined) => {
                self.traks.pop();
                self.pos = atom_end;
                self.offset = file_end;
                Ok(())
            }
            rc => rc,
        }
    }

    /// mdia, minf and stbl: a header, then the atoms inside.
    fn container(&mut self, slot: usize, name: &[u8; 4], level: Level, data: u64) -> Rc {
        let mut h = self.head(8)?;
        h[4..8].copy_from_slice(name);
        if self.trak().out[slot].is_some() {
            return Err(Stop::Error);
        }
        self.trak().out[slot] = Some(h);
        self.atoms(level, data)
    }

    /// hdlr, vmhd, smhd and dinf, kept as they are.
    fn leaf(&mut self, slot: usize, data: u64) -> Rc {
        let mut a = self.atom(data)?;
        set32(&mut a, 0, (8 + data) as u32);
        let t = self.trak();
        let taken = match slot {
            VMHD | SMHD => t.out[VMHD].is_some() || t.out[SMHD].is_some(),
            _ => t.out[slot].is_some(),
        };
        if taken {
            return Err(Stop::Error);
        }
        let size = 8 + data;
        match slot {
            HDLR => t.hdlr_size = size,
            VMHD => t.vmhd_size += size,
            SMHD => t.smhd_size += size,
            _ => t.dinf_size += size,
        }
        t.out[slot] = Some(a);
        self.next(data);
        Ok(())
    }
}

fn handles(level: Level, name: &[u8; 4]) -> bool {
    let names: &[&[u8; 4]] = match level {
        Level::Top => &[b"ftyp", b"moov", b"mdat"],
        Level::Moov => &[b"mvhd", b"trak", b"cmov"],
        Level::Trak => &[b"tkhd", b"mdia"],
        Level::Mdia => &[b"mdhd", b"hdlr", b"minf"],
        Level::Minf => &[b"vmhd", b"smhd", b"dinf", b"stbl"],
        Level::Stbl => &[
            b"stsd", b"stts", b"stss", b"ctts", b"stsc", b"stsz", b"stco", b"co64",
        ],
    };
    names.contains(&name)
}

impl Cutter<'_> {
    /// The track's duration from `start`, and at most `length`, in the
    /// timescale; Declined when the track ends by the start.
    fn cut_duration(&self, duration: u64, timescale: u32) -> Result<u64, Stop> {
        let start_time = self.start * u64::from(timescale) / 1000;
        if duration <= start_time {
            return Err(Stop::Declined);
        }
        let mut d = duration - start_time;
        if self.length != 0 {
            d = d.min(self.length * u64::from(timescale) / 1000);
        }
        Ok(d)
    }

    fn tkhd(&mut self, data: u64) -> Rc {
        let mut a = self.head(8)?;
        a[4..8].copy_from_slice(b"tkhd");
        if data < 84 {
            return Err(Stop::Error);
        }
        a = self.atom(data)?;
        a[4..8].copy_from_slice(b"tkhd");
        let v0 = a[8] == 0;
        if !v0 && data < 96 {
            return Err(Stop::Error);
        }
        let duration = if v0 {
            u64::from(get32(&a, 28))
        } else {
            get64(&a, 36)
        };
        let duration = self.cut_duration(duration, self.timescale)?;
        if self.trak().out[TKHD].is_some() {
            return Err(Stop::Error);
        }
        set32(&mut a, 0, (8 + data) as u32);
        if v0 {
            set32(&mut a, 28, duration as u32);
        } else {
            set64(&mut a, 36, duration);
        }
        let t = self.trak();
        t.tkhd_size = 8 + data;
        t.movie_duration = duration;
        t.out[TKHD] = Some(a);
        self.next(data);
        Ok(())
    }

    fn mdhd(&mut self, data: u64) -> Rc {
        if data < 24 {
            return Err(Stop::Error);
        }
        let mut a = self.atom(data)?;
        a[4..8].copy_from_slice(b"mdhd");
        let v0 = a[8] == 0;
        if !v0 && data < 36 {
            return Err(Stop::Error);
        }
        let (timescale, duration) = if v0 {
            (get32(&a, 20), u64::from(get32(&a, 24)))
        } else {
            (get32(&a, 28), get64(&a, 32))
        };
        let duration = self.cut_duration(duration, timescale)?;
        if self.trak().out[MDHD].is_some() {
            return Err(Stop::Error);
        }
        set32(&mut a, 0, (8 + data) as u32);
        let t = self.trak();
        t.mdhd_size = 8 + data;
        t.timescale = timescale;
        t.duration = duration;
        t.out[MDHD] = Some(a);
        self.next(data);
        Ok(())
    }

    fn stsd(&mut self, data: u64) -> Rc {
        let mut a = self.atom(data)?;
        set32(&mut a, 0, (8 + data) as u32);
        a[4..8].copy_from_slice(b"stsd");
        if data < 8 || self.trak().out[STSD].is_some() {
            return Err(Stop::Error);
        }
        let t = self.trak();
        t.size += 8 + data;
        t.out[STSD] = Some(a);
        self.next(data);
        Ok(())
    }

    /// stts, stss, ctts, stsc, stco and co64: a 16-byte header with the
    /// entry count, then the entries.
    fn table_atom(&mut self, slot: usize, entry: u64, data: u64) -> Rc {
        if data < 8 {
            return Err(Stop::Error);
        }
        let head = self.head(16)?;
        let entries = get32(&head, 12);
        if 8 + u64::from(entries) * entry > data {
            return Err(Stop::Error);
        }
        let t = self.trak();
        let taken = match slot {
            STCO | CO64 => t.out[STCO].is_some() || t.out[CO64].is_some(),
            _ => t.out[slot].is_some(),
        };
        if taken {
            return Err(Stop::Error);
        }
        let table = self.atom(8 + u64::from(entries) * entry)?[16..].to_vec();
        let t = self.trak();
        match slot {
            STTS => t.time_to_sample_entries = entries,
            STSS => t.sync_samples_entries = entries,
            CTTS => t.composition_offset_entries = entries,
            STSC => t.sample_to_chunk_entries = entries,
            _ => t.chunks = entries,
        }
        t.out[slot] = Some(head);
        t.table(slot + 1 + usize::from(slot == STSC), table);
        self.next(data);
        Ok(())
    }

    fn stsz(&mut self, data: u64) -> Rc {
        if data < 12 || self.trak().out[STSZ].is_some() {
            return Err(Stop::Error);
        }
        let mut head = self.head(20)?;
        let uniform = get32(&head, 12);
        let entries = get32(&head, 16);
        if uniform == 0 {
            if 12 + u64::from(entries) * 4 > data {
                return Err(Stop::Error);
            }
            let table = self.atom(12 + u64::from(entries) * 4)?[20..].to_vec();
            self.trak().table(STSZ_DATA, table);
        } else {
            // nginx keeps the header only but counts the whole atom.
            set32(&mut head, 0, (8 + data) as u32);
            self.trak().size += 8 + data;
        }
        let t = self.trak();
        t.sample_sizes_entries = entries;
        t.out[STSZ] = Some(head);
        self.next(data);
        Ok(())
    }
}

/// A table entry's 32-bit field: entry `i` of `size` bytes, field at `f`.
fn field(t: &Trak, slot: usize, i: usize, size: usize, f: usize) -> u32 {
    get32(t.out[slot].as_ref().expect("table"), i * size + f)
}

fn set_field(t: &mut Trak, slot: usize, i: usize, size: usize, f: usize, v: u32) {
    set32(t.out[slot].as_mut().expect("table"), i * size + f, v);
}

/// The kept entries of a table slot, as entry indexes `first..end`.
fn window(t: &Trak, slot: usize, size: usize) -> (usize, usize) {
    (t.win[slot].0 / size, t.win[slot].1 / size)
}

impl Cutter<'_> {
    /// nginx's ngx_http_mp4_crop_stts_data.
    fn crop_stts(&self, t: &mut Trak, start: bool) -> Rc {
        let sec = if start {
            self.start
        } else if self.length != 0 {
            self.length
        } else {
            return Ok(());
        };
        let mut start_time = sec * u64::from(t.timescale) / 1000 + t.prefix;
        let mut entries = t.time_to_sample_entries;
        let mut start_sample: u64 = 0;
        let (mut e, end) = window(t, STTS_DATA, 8);
        let (mut count, mut duration, mut rest);
        loop {
            if e >= end {
                if start {
                    return Err(Stop::Error);
                }
                t.end_sample = t.start_sample + start_sample;
                return Ok(());
            }
            count = field(t, STTS_DATA, e, 8, 0);
            duration = field(t, STTS_DATA, e, 8, 4);
            if start_time < u64::from(count) * u64::from(duration) {
                start_sample += start_time / u64::from(duration);
                rest = (start_time / u64::from(duration)) as u32;
                break;
            }
            start_sample += u64::from(count);
            start_time -= u64::from(count) * u64::from(duration);
            entries = entries.wrapping_sub(1);
            e += 1;
        }
        if start {
            let mut key_prefix = self.key_prefix(t, start_sample as u32)?;
            start_sample = start_sample.wrapping_sub(u64::from(key_prefix));
            while rest < key_prefix {
                t.prefix += u64::from(rest.wrapping_mul(duration));
                key_prefix -= rest;
                e = e.checked_sub(1).ok_or(Stop::Error)?;
                entries = entries.wrapping_add(1);
                count = field(t, STTS_DATA, e, 8, 0);
                duration = field(t, STTS_DATA, e, 8, 4);
                rest = count;
            }
            t.prefix += u64::from(key_prefix.wrapping_mul(duration));
            t.duration += t.prefix;
            rest -= key_prefix;
            set_field(t, STTS_DATA, e, 8, 0, count.wrapping_sub(rest));
            t.win[STTS_DATA].0 = e * 8;
            t.time_to_sample_entries = entries;
            t.start_sample = start_sample;
        } else {
            set_field(t, STTS_DATA, e, 8, 0, rest);
            t.win[STTS_DATA].1 = (e + 1) * 8;
            t.time_to_sample_entries = t
                .time_to_sample_entries
                .wrapping_sub(entries.wrapping_sub(1));
            t.end_sample = t.start_sample + start_sample;
        }
        Ok(())
    }

    /// nginx's ngx_http_mp4_seek_key_frame: how many samples before
    /// `start_sample` the key frame is, with mp4_start_key_frame.
    fn key_prefix(&self, t: &Trak, start_sample: u32) -> Result<u32, Stop> {
        if !self.conf.start_key_frame || t.out[STSS_DATA].is_none() {
            return Ok(0);
        }
        let start_sample = start_sample.wrapping_add(1);
        let mut key_prefix = 0;
        let (first, end) = window(t, STSS_DATA, 4);
        for e in first..end {
            let sample = field(t, STSS_DATA, e, 4, 0);
            if sample == 0 {
                return Err(Stop::Error);
            }
            if sample > start_sample {
                break;
            }
            key_prefix = start_sample - sample;
        }
        Ok(key_prefix)
    }

    /// nginx's ngx_http_mp4_crop_stss_data.
    fn crop_stss(&self, t: &mut Trak, start: bool) {
        let start_sample = if start {
            t.start_sample + 1
        } else if self.length != 0 {
            t.end_sample + 1
        } else {
            return;
        } as u32;
        let mut entries = t.sync_samples_entries;
        let (mut e, end) = window(t, STSS_DATA, 4);
        while e < end {
            if field(t, STSS_DATA, e, 4, 0) >= start_sample {
                break;
            }
            entries = entries.wrapping_sub(1);
            e += 1;
        }
        if start {
            t.win[STSS_DATA].0 = e * 4;
            t.sync_samples_entries = entries;
        } else {
            t.win[STSS_DATA].1 = e * 4;
            t.sync_samples_entries = t.sync_samples_entries.wrapping_sub(entries);
        }
    }

    /// nginx's ngx_http_mp4_crop_ctts_data.
    fn crop_ctts(&self, t: &mut Trak, start: bool) {
        let mut start_sample = if start {
            t.start_sample + 1
        } else if self.length != 0 {
            t.end_sample.wrapping_sub(t.start_sample) + 1
        } else {
            return;
        } as u32;
        let mut entries = t.composition_offset_entries;
        let (mut e, end) = window(t, CTTS_DATA, 8);
        while e < end {
            let count = field(t, CTTS_DATA, e, 8, 0);
            if start_sample <= count {
                let rest = start_sample - 1;
                if start {
                    set_field(t, CTTS_DATA, e, 8, 0, count - rest);
                    t.win[CTTS_DATA].0 = e * 8;
                    t.composition_offset_entries = entries;
                } else {
                    set_field(t, CTTS_DATA, e, 8, 0, rest);
                    t.win[CTTS_DATA].1 = (e + 1) * 8;
                    t.composition_offset_entries = t
                        .composition_offset_entries
                        .wrapping_sub(entries.wrapping_sub(1));
                }
                return;
            }
            start_sample -= count;
            entries = entries.wrapping_sub(1);
            e += 1;
        }
        if start {
            t.win[CTTS_DATA].0 = end * 8;
            t.composition_offset_entries = 0;
        }
    }
}

impl Cutter<'_> {
    /// nginx's ngx_http_mp4_crop_stsc_data.
    fn crop_stsc(&self, t: &mut Trak, start: bool) -> Rc {
        let mut entries = t.sample_to_chunk_entries.wrapping_sub(1);
        let mut start_sample: u32;
        if start {
            start_sample = t.start_sample as u32;
        } else if self.length != 0 {
            start_sample = t.end_sample.wrapping_sub(t.start_sample) as u32;
            if let Some(first) = &mut t.out[STSC_START] {
                let mut samples = get32(first, 4);
                entries = entries.wrapping_sub(1);
                if samples > start_sample {
                    samples = start_sample;
                    set32(first, 4, samples);
                }
                start_sample -= samples;
            }
        } else {
            return Ok(());
        }
        let (mut e, end) = window(t, STSC_DATA, 12);
        if e >= end {
            return Err(Stop::Error);
        }
        let mut chunk = field(t, STSC_DATA, e, 12, 0);
        let mut samples = field(t, STSC_DATA, e, 12, 4);
        let mut id = field(t, STSC_DATA, e, 12, 8);
        let mut prev_samples = 0;
        e += 1;
        let mut next_chunk;
        let mut found = false;
        while e < end {
            next_chunk = field(t, STSC_DATA, e, 12, 0);
            if next_chunk < chunk {
                return Err(Stop::Error);
            }
            let n = u64::from(next_chunk - chunk) * u64::from(samples);
            if u64::from(start_sample) < n {
                found = true;
                break;
            }
            start_sample -= n as u32;
            if next_chunk > chunk {
                prev_samples = samples;
            }
            chunk = next_chunk;
            samples = field(t, STSC_DATA, e, 12, 4);
            id = field(t, STSC_DATA, e, 12, 8);
            entries = entries.wrapping_sub(1);
            e += 1;
        }
        if !found {
            next_chunk = t.chunks.wrapping_add(1);
            if next_chunk < chunk {
                return Err(Stop::Error);
            }
            let n = u64::from(next_chunk - chunk) * u64::from(samples);
            if u64::from(start_sample) > n {
                return Err(Stop::Error);
            }
        }
        entries = entries.wrapping_add(1);
        e -= 1;
        if samples == 0 || chunk == 0 {
            return Err(Stop::Error);
        }
        let target_chunk = u64::from(chunk - 1) + u64::from(start_sample / samples);
        let chunk_samples = start_sample % samples;
        let mut next_chunk = next_chunk_value(t, e, found);
        if start {
            t.win[STSC_DATA].0 = e * 12;
            t.sample_to_chunk_entries = entries;
            t.start_chunk = target_chunk;
            t.start_chunk_samples = u64::from(chunk_samples);
            set_field(t, STSC_DATA, e, 12, 0, (t.start_chunk + 1) as u32);
            samples -= chunk_samples;
        } else {
            if start_sample != 0 {
                t.win[STSC_DATA].1 = (e + 1) * 12;
                t.sample_to_chunk_entries = t
                    .sample_to_chunk_entries
                    .wrapping_sub(entries.wrapping_sub(1));
                t.end_chunk_samples = u64::from(samples);
            } else {
                t.win[STSC_DATA].1 = e * 12;
                t.sample_to_chunk_entries = t.sample_to_chunk_entries.wrapping_sub(entries);
                t.end_chunk_samples = u64::from(prev_samples);
            }
            if chunk_samples != 0 {
                t.end_chunk = target_chunk + 1;
                t.end_chunk_samples = u64::from(chunk_samples);
            } else {
                t.end_chunk = target_chunk;
            }
            samples = chunk_samples;
            next_chunk = chunk + 1;
        }
        if chunk_samples != 0 && u64::from(next_chunk).wrapping_sub(target_chunk) == 2 {
            set_field(t, STSC_DATA, e, 12, 4, samples);
        } else if chunk_samples != 0 && start {
            let mut first = vec![0; 12];
            set32(&mut first, 0, 1);
            set32(&mut first, 4, samples);
            set32(&mut first, 8, id);
            t.table(STSC_START, first);
            set_field(t, STSC_DATA, e, 12, 0, (t.start_chunk + 2) as u32);
            t.sample_to_chunk_entries += 1;
        } else if chunk_samples != 0 {
            let mut last = vec![0; 12];
            set32(&mut last, 0, t.end_chunk.wrapping_sub(t.start_chunk) as u32);
            set32(&mut last, 4, samples);
            set32(&mut last, 8, id);
            t.table(STSC_END, last);
            t.sample_to_chunk_entries += 1;
        }
        Ok(())
    }
}

/// nginx's next_chunk at the found label: the chunk of the entry after the
/// one found, or the chunk count plus one when the walk ran out.
fn next_chunk_value(t: &Trak, e: usize, found: bool) -> u32 {
    if found {
        field(t, STSC_DATA, e + 1, 12, 0)
    } else {
        t.chunks.wrapping_add(1)
    }
}

impl Cutter<'_> {
    fn update_stts(&self, t: &mut Trak) -> Rc {
        if t.out[STTS_DATA].is_none() {
            return Err(Stop::Error);
        }
        self.crop_stts(t, true)?;
        self.crop_stts(t, false)?;
        let size = 16 + t.kept(STTS_DATA);
        t.size += size;
        let h = t.out[STTS].as_mut().expect("stts");
        set32(h, 0, size as u32);
        set32(h, 12, t.time_to_sample_entries);
        Ok(())
    }

    fn update_stss(&self, t: &mut Trak) {
        if t.out[STSS_DATA].is_none() {
            return;
        }
        self.crop_stss(t, true);
        self.crop_stss(t, false);
        let size = if t.sync_samples_entries != 0 {
            let (first, end) = window(t, STSS_DATA, 4);
            for e in first..end {
                let v = field(t, STSS_DATA, e, 4, 0).wrapping_sub(t.start_sample as u32);
                set_field(t, STSS_DATA, e, 4, 0, v);
            }
            16 + t.kept(STSS_DATA)
        } else {
            // nginx drops the entries but counts them in the size.
            let size = 16 + t.kept(STSS_DATA);
            t.out[STSS_DATA] = None;
            size
        };
        t.size += size;
        let entries = t.sync_samples_entries;
        let h = t.out[STSS].as_mut().expect("stss");
        set32(h, 0, size as u32);
        set32(h, 12, entries);
    }

    fn update_ctts(&self, t: &mut Trak) {
        if t.out[CTTS_DATA].is_none() {
            return;
        }
        self.crop_ctts(t, true);
        self.crop_ctts(t, false);
        if t.composition_offset_entries == 0 {
            t.out[CTTS] = None;
            t.out[CTTS_DATA] = None;
            return;
        }
        let size = 16 + t.kept(CTTS_DATA);
        t.size += size;
        let entries = t.composition_offset_entries;
        let h = t.out[CTTS].as_mut().expect("ctts");
        set32(h, 0, size as u32);
        set32(h, 12, entries);
    }

    fn update_stsc(&self, t: &mut Trak) -> Rc {
        if t.out[STSC_DATA].is_none() || t.sample_to_chunk_entries == 0 {
            return Err(Stop::Error);
        }
        self.crop_stsc(t, true)?;
        self.crop_stsc(t, false)?;
        let (first, end) = window(t, STSC_DATA, 12);
        for e in first..end {
            let v = field(t, STSC_DATA, e, 12, 0).wrapping_sub(t.start_chunk as u32);
            set_field(t, STSC_DATA, e, 12, 0, v);
        }
        let size = 16 + u64::from(t.sample_to_chunk_entries) * 12;
        t.size += size;
        let entries = t.sample_to_chunk_entries;
        let h = t.out[STSC].as_mut().expect("stsc");
        set32(h, 0, size as u32);
        set32(h, 12, entries);
        Ok(())
    }

    fn update_stsz(&self, t: &mut Trak) -> Rc {
        if t.out[STSZ_DATA].is_none() {
            return Ok(());
        }
        let mut entries = u64::from(t.sample_sizes_entries);
        if t.start_sample >= entries {
            return Err(Stop::Error);
        }
        entries -= t.start_sample;
        t.win[STSZ_DATA].0 += (t.start_sample * 4) as usize;
        let pos = t.win[STSZ_DATA].0 / 4;
        let from = pos
            .checked_sub(t.start_chunk_samples as usize)
            .ok_or(Stop::Error)?;
        for e in from..pos {
            t.start_chunk_samples_size += u64::from(field(t, STSZ_DATA, e, 4, 0));
        }
        if t.start_chunk_samples_size > self.end {
            return Err(Stop::Error);
        }
        if self.length != 0 {
            let kept = t.end_sample.wrapping_sub(t.start_sample);
            if kept > entries {
                return Err(Stop::Error);
            }
            entries = kept;
            t.win[STSZ_DATA].1 = t.win[STSZ_DATA].0 + (entries * 4) as usize;
            let last = t.win[STSZ_DATA].1 / 4;
            let from = last
                .checked_sub(t.end_chunk_samples as usize)
                .ok_or(Stop::Error)?;
            for e in from..last {
                t.end_chunk_samples_size += u64::from(field(t, STSZ_DATA, e, 4, 0));
            }
            if t.end_chunk_samples_size > self.end {
                return Err(Stop::Error);
            }
        }
        let size = 20 + t.kept(STSZ_DATA);
        t.size += size;
        let h = t.out[STSZ].as_mut().expect("stsz");
        set32(h, 0, size as u32);
        set32(h, 16, entries as u32);
        Ok(())
    }

    /// stco (`wide` false) and co64.
    fn update_offsets(&self, t: &mut Trak, wide: bool) -> Rc {
        let (atom, data, w) = if wide {
            (CO64, CO64_DATA, 8)
        } else {
            (STCO, STCO_DATA, 4)
        };
        if t.out[data].is_none() || t.start_chunk >= u64::from(t.chunks) {
            return Err(Stop::Error);
        }
        let get = |t: &Trak, e: usize| {
            let b = t.out[data].as_ref().expect("offsets");
            if wide {
                get64(b, e * 8)
            } else {
                u64::from(get32(b, e * 4))
            }
        };
        t.win[data].0 += (t.start_chunk * w) as usize;
        let first = t.win[data].0 / w as usize;
        let check = |offset: u64, size: u64| {
            offset > self.end.wrapping_sub(size) || (!wide && offset + size > u64::from(u32::MAX))
        };
        let offset = get(t, first);
        let samples = t.start_chunk_samples_size;
        if check(offset, samples) {
            return Err(Stop::Error);
        }
        t.start_offset = offset + samples;
        let b = t.out[data].as_mut().expect("offsets");
        if wide {
            set64(b, first * 8, t.start_offset);
        } else {
            set32(b, first * 4, t.start_offset as u32);
        }
        let entries;
        if self.length != 0 {
            if t.end_chunk > u64::from(t.chunks) {
                return Err(Stop::Error);
            }
            entries = t.end_chunk.wrapping_sub(t.start_chunk);
            t.win[data].1 = t.win[data].0 + (entries * w) as usize;
            if entries != 0 {
                let offset = get(t, t.win[data].1 / w as usize - 1);
                let samples = t.end_chunk_samples_size;
                if check(offset, samples) {
                    return Err(Stop::Error);
                }
                t.end_offset = offset + samples;
            }
        } else {
            entries = u64::from(t.chunks) - t.start_chunk;
            t.end_offset = self.mdat_last.expect("mdat seen");
        }
        if entries == 0 {
            t.start_offset = self.end;
            t.end_offset = 0;
        }
        let size = 16 + t.kept(data);
        t.size += size;
        let h = t.out[atom].as_mut().expect("offsets atom");
        set32(h, 0, size as u32);
        set32(h, 12, entries as u32);
        Ok(())
    }

    /// Adds `adjustment` to the kept chunk offsets, as nginx: 32-bit
    /// offsets wrap.
    fn adjust_offsets(t: &mut Trak, adjustment: i64) {
        let wide = t.out[CO64_DATA].is_some();
        let (data, w) = if wide { (CO64_DATA, 8) } else { (STCO_DATA, 4) };
        let (first, end) = window(t, data, w);
        let b = t.out[data].as_mut().expect("offsets");
        for e in first..end {
            if wide {
                let v = get64(b, e * 8).wrapping_add(adjustment as u64);
                set64(b, e * 8, v);
            } else {
                let v = get32(b, e * 4).wrapping_add(adjustment as i32 as u32);
                set32(b, e * 4, v);
            }
        }
    }
}

/// Cuts `file` of `len` bytes from `start` milliseconds for `length` (zero:
/// to the end), as nginx's ngx_http_mp4_process.
pub(crate) fn cut(file: &File, len: u64, start: u64, length: u64, conf: &Mp4) -> Outcome {
    let mut c = Cutter {
        file,
        conf,
        buf: Vec::new(),
        has: false,
        pos: 0,
        offset: 0,
        end: len,
        buffer_size: conf.buffer,
        start,
        length,
        timescale: 0,
        traks: Vec::new(),
        ftyp: None,
        moov: false,
        mvhd: None,
        mdat_last: None,
    };
    match c.process() {
        Ok(cut) => Outcome::Cut(cut),
        Err(Stop::Declined) => Outcome::Whole,
        Err(Stop::Error) => Outcome::Error,
    }
}

impl Cutter<'_> {
    fn process(&mut self) -> Result<Cut, Stop> {
        self.atoms(Level::Top, self.end)?;
        let mdat_last = self.mdat_last.ok_or(Stop::Error)?;
        if self.traks.is_empty() {
            return Err(Stop::Error);
        }
        let ftyp_size = self.ftyp.as_ref().map_or(0, |f| f.len() as u64);
        let mut moov_size = self.mvhd.as_ref().map_or(0, |m| m.len() as u64);
        let mut start_offset = self.end;
        let mut end_offset = 0;
        let mut traks = std::mem::take(&mut self.traks);
        for t in &mut traks {
            self.update_stts(t)?;
            self.update_stss(t);
            self.update_ctts(t);
            self.update_stsc(t)?;
            self.update_stsz(t)?;
            self.update_offsets(t, t.out[CO64_DATA].is_some())?;
            // stbl, minf, mdhd, hdlr, mdia, tkhd, edts and trak sizes.
            t.size += 8;
            set32(t.out[STBL].as_mut().ok_or(Stop::Error)?, 0, t.size as u32);
            t.size += 8 + t.vmhd_size + t.smhd_size + t.dinf_size;
            set32(t.out[MINF].as_mut().ok_or(Stop::Error)?, 0, t.size as u32);
            if let Some(m) = &mut t.out[MDHD] {
                if m[8] == 0 {
                    set32(m, 24, t.duration as u32);
                } else {
                    set64(m, 32, t.duration);
                }
                t.size += t.mdhd_size;
            }
            t.size += t.hdlr_size;
            t.size += 8;
            set32(t.out[MDIA].as_mut().ok_or(Stop::Error)?, 0, t.size as u32);
            t.size += t.tkhd_size;
            if t.prefix != 0 {
                t.out[EDTS] = Some(header(8 + 36, b"edts").to_vec());
                let mut elst = header(36, b"elst").to_vec();
                elst.extend_from_slice(&[1, 0, 0, 0]);
                elst.extend_from_slice(&1u32.to_be_bytes());
                elst.extend_from_slice(&t.movie_duration.to_be_bytes());
                elst.extend_from_slice(&t.prefix.to_be_bytes());
                elst.extend_from_slice(&[0, 1, 0, 0]);
                t.out[ELST] = Some(elst);
                t.size += 8 + 36;
            }
            t.size += 8;
            set32(t.out[TRAK].as_mut().ok_or(Stop::Error)?, 0, t.size as u32);
            moov_size += t.size;
            start_offset = start_offset.min(t.start_offset);
            end_offset = end_offset.max(t.end_offset);
        }
        if end_offset <= start_offset {
            return Err(Stop::Error);
        }
        moov_size += 8;
        if start_offset >= mdat_last {
            return Err(Stop::Error);
        }
        let data = end_offset - start_offset;
        let mdat_head: Vec<u8> = if data > u64::from(u32::MAX) - 8 {
            let mut h = header(1, b"mdat").to_vec();
            h.extend_from_slice(&(16 + data).to_be_bytes());
            h
        } else {
            header(8 + data, b"mdat").to_vec()
        };
        let adjustment =
            (ftyp_size + moov_size + mdat_head.len() as u64) as i64 - start_offset as i64;
        for t in &mut traks {
            Self::adjust_offsets(t, adjustment);
        }
        let mut head = Vec::with_capacity((ftyp_size + moov_size) as usize + 16);
        if let Some(f) = &self.ftyp {
            head.extend_from_slice(f);
        }
        head.extend_from_slice(&header(moov_size, b"moov"));
        if let Some(m) = &self.mvhd {
            head.extend_from_slice(m);
        }
        for t in &traks {
            for slot in 0..SLOTS {
                if let Some(b) = &t.out[slot] {
                    let (s, e) = if is_table(slot) {
                        t.win[slot]
                    } else {
                        (0, b.len())
                    };
                    head.extend_from_slice(&b[s..e]);
                }
            }
        }
        head.extend_from_slice(&mdat_head);
        Ok(Cut {
            head,
            data: Span {
                start: start_offset,
                end: end_offset,
            },
        })
    }
}

/// Slots holding table entries, cut to their kept window.
fn is_table(slot: usize) -> bool {
    matches!(
        slot,
        STTS_DATA
            | STSS_DATA
            | CTTS_DATA
            | STSC_START
            | STSC_DATA
            | STSC_END
            | STSZ_DATA
            | STCO_DATA
            | CO64_DATA
    )
}
