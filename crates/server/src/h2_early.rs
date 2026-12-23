//! Which HTTP/2 requests came in TLS early data. On its own so that
//! fuzz/fuzz_targets/h2_early.rs can include it.

pub(crate) const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// The last stream whose request head came whole in `early`, the TLS early
/// data of a connection; 0 for none. Clients open streams in increasing
/// order, so those up to it are early and later ones are not.
pub(crate) fn last_early_stream(early: &[u8]) -> u32 {
    const HEADERS: u8 = 1;
    const CONTINUATION: u8 = 9;
    const END_HEADERS: u8 = 4;
    let mut rest = early.strip_prefix(H2_PREFACE).unwrap_or(b"");
    let mut last = 0;
    while let Some((&[a, b, c, kind, flags, id @ ..], tail)) = rest.split_first_chunk::<9>() {
        let len = u32::from_be_bytes([0, a, b, c]) as usize;
        let Some(next) = tail.get(len..) else {
            break;
        };
        if matches!(kind, HEADERS | CONTINUATION) && flags & END_HEADERS != 0 {
            last = last.max(u32::from_be_bytes(id) & 0x7fff_ffff);
        }
        rest = next;
    }
    last
}
