//! Cryptographically secure randomness.
//!
//! Native builds use the OS CSPRNG via `getrandom`. The wasm build has no
//! RNG inside the module: callers pass entropy from `crypto.getRandomValues`.

/// Fill `buf` with secure random bytes.
#[cfg(feature = "native")]
pub fn fill(buf: &mut [u8]) {
    getrandom::getrandom(buf).expect("OS CSPRNG unavailable");
}

#[cfg(feature = "native")]
pub fn bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    fill(&mut b);
    b
}

#[cfg(feature = "native")]
pub fn u32() -> u32 {
    u32::from_be_bytes(bytes::<4>())
}

#[cfg(feature = "native")]
pub fn u64() -> u64 {
    u64::from_be_bytes(bytes::<8>())
}

/// Random string from the ICE charset (RFC 8445 `ice-char`: ALPHA / DIGIT / + /).
/// Uses rejection sampling to avoid modulo bias.
#[cfg(feature = "native")]
pub fn ice_string(len: usize) -> String {
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(len);
    while out.len() < len {
        for b in bytes::<32>() {
            // 64 symbols: low 6 bits are unbiased.
            out.push(CHARSET[(b & 0x3f) as usize] as char);
            if out.len() == len {
                break;
            }
        }
    }
    out
}

#[cfg(all(test, feature = "native"))]
mod tests {
    #[test]
    fn ice_string_len_and_charset() {
        let s = super::ice_string(24);
        assert_eq!(s.len(), 24);
        assert!(s
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/'));
    }
}
