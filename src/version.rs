use crate::{Error, Result, State, Status, iter::Bytes};

#[inline]
/// Parse an HTTP/1.x version.
///
/// Returns `0` for HTTP/1.0 and `1` for HTTP/1.1. A higher minor version,
/// `HTTP/1.2` to `HTTP/1.9`, is reported as HTTP/1.1, the highest supported
/// minor version (RFC 9110 section 2.5).
pub fn parse_version(src: &[u8]) -> Result<u8> {
    let mut st = State::default();
    let mut bytes = Bytes::new(src, &mut st);
    parse_version_inner(&mut bytes)
}

const H10: u64 = u64::from_le_bytes(*b"HTTP/1.0");
// '0' and '1' differ only in this bit of the minor version digit
const MINOR_LSB: u64 = 1 << 56;

// Kept small so it inlines; the slow paths take values, not `bytes`, so the
// caller's `State` is not forced to memory.
#[inline]
#[allow(missing_docs)]
pub(crate) fn parse_version_inner(bytes: &mut Bytes<'_, '_>) -> Result<u8> {
    if let Some(eight) = bytes.peek_n::<8>() {
        let w = u64::from_le_bytes(eight);
        // peek_n before ensures within bounds
        bytes.advance(8);
        if (w ^ H10) & !MINOR_LSB == 0 {
            return Ok(Status::Complete(u8::from(w & MINOR_LSB != 0)));
        }
        return parse_version_other(eight);
    }
    parse_version_partial(bytes.as_ref())
}

/// `HTTP/1.2` to `HTTP/1.9`, or an invalid version.
#[cold]
#[inline(never)]
fn parse_version_other(eight: [u8; 8]) -> Result<u8> {
    if eight[..7] == *b"HTTP/1." && eight[7].is_ascii_digit() {
        Ok(Status::Complete(1))
    } else {
        Err(Error::Version)
    }
}

/// Fewer than 8 bytes: `Partial` if they are a prefix of `HTTP/1.`, so an
/// invalid version is detected early.
#[cold]
#[inline(never)]
fn parse_version_partial(rest: &[u8]) -> Result<u8> {
    if b"HTTP/1.".starts_with(rest) {
        Ok(Status::Partial)
    } else {
        Err(Error::Version)
    }
}
