//! GUID codec: brace-form ProductCode <-> 32-hex compressed registry key form.
//! Port of MSIMATSFN.ps1:459-471 (CompressGUID). Decompress not needed: every
//! registry/API boundary in the port stays in compressed form.

use std::fmt;

/// Compress `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` (len 38) to 32 hex chars.
///
/// Mirrors PS .NET `Substring` (0-based) + `ReverseString`:
/// - reverse `s[1..9)`, `s[10..14)`, `s[15..19)`
/// - reverse pairs at `[20..22)`, `[22..24)`, skip `s[24]='-'`,
///   then `[25..27)`, `[27..29)`, `[29..31)`, `[31..33)`, `[33..35)`, `[35..37)`
///
/// `shortcut:` MS GUID only (ASCII hex + dashes/braces); non-GUID input returns Err,
/// upgrade to full parse if non-MS guid forms ever needed.
pub fn compress_guid(input: &str) -> Result<String, GuidError> {
    let s = input.trim();
    let bytes = s.as_bytes();
    if s.len() != 38
        || bytes[0] != b'{'
        || bytes[37] != b'}'
        || bytes[9] != b'-'
        || bytes[14] != b'-'
        || bytes[19] != b'-'
        || bytes[24] != b'-'
    {
        return Err(GuidError::BadFormat);
    }
    let rev = |a: usize, b: usize| -> Result<String, GuidError> {
        let seg = &s[a..b];
        if !seg.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(GuidError::BadFormat);
        }
        Ok(seg.chars().rev().collect())
    };
    let mut out = String::with_capacity(32);
    out.push_str(&rev(1, 9)?);
    out.push_str(&rev(10, 14)?);
    out.push_str(&rev(15, 19)?);
    for (a, b) in [
        (20, 22),
        (22, 24),
        (25, 27),
        (27, 29),
        (29, 31),
        (31, 33),
        (33, 35),
        (35, 37),
    ] {
        out.push_str(&rev(a, b)?);
    }
    Ok(out)
}

#[derive(Debug, PartialEq, Eq)]
pub enum GuidError {
    BadFormat,
}

impl fmt::Display for GuidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GuidError::BadFormat => write!(f, "invalid GUID format"),
        }
    }
}

impl std::error::Error for GuidError {}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hand-derived from MSIMATSFN.ps1:459-471 semantics.
    const PAIRS: &[(&str, &str)] = &[
        (
            "{12345678-9ABC-DEF0-1234-56789ABCDEF0}",
            "87654321CBA90FED21436587A9CBED0F",
        ),
        (
            "{00000000-0000-0000-0000-000000000000}",
            "00000000000000000000000000000000",
        ),
        (
            "{FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF}",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
        ),
        (
            "{01234567-89AB-CDEF-0123-456789ABCDEF}",
            "76543210BA98FEDC1032547698BADCFE",
        ),
    ];

    #[test]
    fn compress_fixed_pairs() {
        for (product, cguid) in PAIRS {
            assert_eq!(compress_guid(product).unwrap(), *cguid, "compress {product}");
        }
    }

    #[test]
    fn rejects_bad_input() {
        assert!(compress_guid("not-a-guid").is_err());
        assert!(compress_guid("{12345678-9ABC-DEF0-1234-56789ABCDEF0").is_err());
        assert!(compress_guid("{12345678_9ABC_DEF0_1234_56789ABCDEF0}").is_err());
    }

    #[test]
    fn ps_substring_slice_semantics() {
        // Substring(1,8)="ABCDEF12" reversed → "21FEDCBA"
        let p = "{ABCDEF12-3456-7890-ABCD-EF0123456789}";
        let c = compress_guid(p).unwrap();
        assert_eq!(&c[0..8], "21FEDCBA", "seg1, got {c}");
        assert_eq!(&c[8..12], "6543", "seg2, got {c}");
        assert_eq!(&c[12..16], "0987", "seg3, got {c}");
        // pairs: "AB"→"BA", "CD"→"DC", then "EF"→"FE","01"→"10","23"→"32","45"→"54","67"→"76","89"→"98"
        assert_eq!(&c[16..32], "BADCFE1032547698", "tail, got {c}");
    }
}
