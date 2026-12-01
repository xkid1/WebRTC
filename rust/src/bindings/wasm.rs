//! WebAssembly exports for browsers (`wasm32-unknown-unknown`).
//!
//! A small, hand-written C ABI instead of wasm-bindgen: no generated JS glue
//! and no runtime dependency; the TypeScript loader
//! (`package/src/apps/browser/wasm.ts`) binds these exports directly.
//! Conventions:
//!
//! * The host allocates input with `rtc_alloc` and frees with `rtc_free`
//!   (which wipes the buffer: hosts pass keys through it).
//! * Fallible calls return `0` on success or a negative error code; the
//!   output (or error message) is read via `rtc_result_ptr/len`.
//! * Stateful objects live in a handle table (`u32` handles, `0` = invalid,
//!   at most `MAX_HANDLES` live at once). A constructor that returns `0`
//!   wipes the result buffer and writes a fixed `"<CODE>: <message>"` line
//!   there; the host reads the `ERR_*` code from it.
//! * No randomness inside the module: keys come from the host's WebCrypto.

use std::alloc::{alloc, dealloc, Layout};
use std::any::Any;
use std::cell::RefCell;
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::mem::MaybeUninit;

use zeroize::Zeroize;

use crate::libs::e2ee::{safety_number, sender_fingerprint, SframeReceiver, SframeSender};
use crate::libs::ice::Candidate;
use crate::libs::monitor::quality_score;
use crate::libs::sdp::SessionDescription;
use crate::utils::error::Error;

/// `(next id, live objects)`.
type HandleTable = (u32, HashMap<u32, Box<dyn Any>>);

/// Upper bound on live handles so a leaking host cannot grow memory forever.
const MAX_HANDLES: usize = 4096;

/// Upper bound on sender `(kid, key)` fingerprints remembered for the
/// module's lifetime (32 bytes each, 2 MiB at most). When full, new senders
/// are refused with `ERR_LIMIT`; entries are never evicted.
const MAX_SENDER_KEYS: usize = 65_536;

/// Cap actually enforced: unit tests use a small one so the full-registry
/// test stays fast (also under Miri).
const SENDER_KEY_CAP: usize = if cfg!(test) { 256 } else { MAX_SENDER_KEYS };

thread_local! {
    static RESULT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static HANDLES: RefCell<HandleTable> = RefCell::new((1, HashMap::new()));
    /// Fingerprints of every `(kid, key)` ever used by a sender. Never
    /// released on free: re-creating a sender restarts its counter at 0,
    /// which would reuse AES-GCM nonces.
    static USED_SENDER_KEYS: RefCell<HashSet<[u8; 32]>> = RefCell::new(HashSet::new());
}

fn set_result(bytes: Vec<u8>) {
    RESULT.with(|r| {
        let mut r = r.borrow_mut();
        // The previous result may be a decrypted frame.
        r.zeroize();
        *r = bytes;
    });
}

/// Replaces the result (wiping the old one) with `"<CODE>: <message>"`.
fn set_error(e: &Error) {
    set_result(format!("{}: {}", e.code(), e).into_bytes());
}

fn finish(res: Result<Vec<u8>, Error>) -> i32 {
    match res {
        Ok(v) => {
            set_result(v);
            0
        }
        Err(e) => {
            set_error(&e);
            -1
        }
    }
}

/// Maps a handle-returning call to the export convention: the handle, or 0
/// with the error in the (wiped and replaced) result buffer, so a previous
/// result such as a decrypted frame does not linger.
fn handle_or_zero(res: Result<u32, Error>) -> u32 {
    res.unwrap_or_else(|e| {
        set_error(&e);
        0
    })
}

fn insert_handle(obj: Box<dyn Any>) -> Result<u32, Error> {
    match insert(obj) {
        0 => Err(Error::Limit("handle table full".into())),
        id => Ok(id),
    }
}

/// Borrows host input. A null `ptr` is only accepted with `len == 0`.
///
/// # Safety
/// Unless `ptr` is null, `ptr..ptr+len` must be initialized memory from
/// `rtc_alloc` that stays allocated and unmodified while the slice is used.
unsafe fn input<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], Error> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(Error::Malformed("null input pointer".into()));
    }
    if isize::try_from(len).is_err() {
        return Err(Error::Malformed("input too large".into()));
    }
    // SAFETY: `ptr` is non-null, `u8` has alignment 1 and `len <= isize::MAX`;
    // validity, initialization and lifetime of the range are guaranteed by
    // the caller contract above.
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}

fn utf8(b: &[u8]) -> Result<&str, Error> {
    std::str::from_utf8(b).map_err(|_| Error::Malformed("invalid UTF-8".into()))
}

/// Stores `obj` and returns its handle, or `0` when the table is full.
fn insert(obj: Box<dyn Any>) -> u32 {
    HANDLES.with(|h| {
        let mut h = h.borrow_mut();
        let (next, objects) = &mut *h;
        if objects.len() >= MAX_HANDLES {
            return 0;
        }
        // Fewer than MAX_HANDLES ids are taken, so a free id is found within
        // MAX_HANDLES + 1 probes; ids still in use after a wrap are skipped.
        for _ in 0..=MAX_HANDLES {
            let id = *next;
            *next = next.wrapping_add(1).max(1);
            if let Entry::Vacant(slot) = objects.entry(id) {
                slot.insert(obj);
                return id;
            }
        }
        0
    })
}

fn with_handle<T: 'static, R>(
    id: u32,
    f: impl FnOnce(&mut T) -> Result<R, Error>,
) -> Result<R, Error> {
    HANDLES.with(|h| {
        let mut h = h.borrow_mut();
        let obj =
            h.1.get_mut(&id)
                .and_then(|b| b.downcast_mut::<T>())
                .ok_or_else(|| Error::NotFound("handle".into()))?;
        f(obj)
    })
}

/// Layout of an `rtc_alloc` block: a `usize` header holding `len`, then
/// `len` data bytes. Returns the layout and the data offset, which does not
/// depend on `len` (`u8` needs no alignment).
fn buffer_layout(len: usize) -> Option<(Layout, usize)> {
    Layout::new::<usize>()
        .extend(Layout::array::<u8>(len).ok()?)
        .ok()
}

/// Allocates `len` bytes for host input. Returns null on failure; never
/// null on success, even for `len == 0`.
#[no_mangle]
pub extern "C" fn rtc_alloc(len: usize) -> *mut u8 {
    let Some((layout, offset)) = buffer_layout(len) else {
        return std::ptr::null_mut();
    };
    // SAFETY: `layout` has a non-zero size (it includes the header).
    let base = unsafe { alloc(layout) };
    if base.is_null() {
        return base;
    }
    // SAFETY: `base` is live for `layout.size()` bytes and aligned for
    // `usize` (the layout's alignment); `offset <= layout.size()`.
    unsafe {
        base.cast::<usize>().write(len);
        base.add(offset)
    }
}

/// Wipes and frees a buffer from `rtc_alloc`. A null `ptr` is ignored.
///
/// The allocated length is stored in front of the buffer. If `len` does not
/// match it, nothing is freed: the buffer is leaked rather than risking heap
/// corruption.
///
/// # Safety
/// A non-null `ptr` must have been returned by `rtc_alloc` and not freed
/// yet. It must not be used after a successful free.
#[no_mangle]
pub unsafe extern "C" fn rtc_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() {
        return;
    }
    let Some((_, offset)) = buffer_layout(len) else {
        return;
    };
    // SAFETY: per the contract `ptr` is `offset` bytes into a live block
    // from `rtc_alloc`, whose aligned `usize` header holds its length.
    let (base, stored_len) = unsafe {
        let base = ptr.sub(offset);
        (base, base.cast::<usize>().read())
    };
    if stored_len != len {
        return;
    }
    let Some((layout, _)) = buffer_layout(stored_len) else {
        return;
    };
    // SAFETY: `base` was returned by `alloc(layout)` for this exact layout
    // and is live, so `layout.size()` bytes are writable. `MaybeUninit<u8>`
    // is valid for uninitialized bytes, so the host need not have written
    // the whole buffer.
    let block =
        unsafe { std::slice::from_raw_parts_mut(base.cast::<MaybeUninit<u8>>(), layout.size()) };
    // Volatile wipe of the header and exactly `stored_len` data bytes: the
    // host may have passed key material through the buffer.
    block.zeroize();
    // SAFETY: same pointer and layout as the `alloc` call; no references
    // into the block remain.
    unsafe { dealloc(base, layout) }
}

#[no_mangle]
pub extern "C" fn rtc_result_ptr() -> *const u8 {
    RESULT.with(|r| r.borrow().as_ptr())
}

#[no_mangle]
pub extern "C" fn rtc_result_len() -> usize {
    RESULT.with(|r| r.borrow().len())
}

/// # Safety
/// See [`input`].
#[no_mangle]
pub unsafe extern "C" fn rtc_sdp_parse(ptr: *const u8, len: usize) -> i32 {
    // SAFETY: forwarded caller contract of `input`.
    let b = unsafe { input(ptr, len) };
    finish(
        b.and_then(utf8)
            .and_then(SessionDescription::parse)
            .and_then(|sd| Ok(serde_json::to_vec(&sd)?)),
    )
}

/// # Safety
/// See [`input`].
#[no_mangle]
pub unsafe extern "C" fn rtc_sdp_serialize(ptr: *const u8, len: usize) -> i32 {
    // SAFETY: forwarded caller contract of `input`.
    let b = unsafe { input(ptr, len) };
    finish(
        b.and_then(|b| serde_json::from_slice::<SessionDescription>(b).map_err(Error::from))
            .map(|sd| sd.serialize().into_bytes()),
    )
}

/// # Safety
/// See [`input`].
#[no_mangle]
pub unsafe extern "C" fn rtc_candidate_parse(ptr: *const u8, len: usize) -> i32 {
    // SAFETY: forwarded caller contract of `input`.
    let b = unsafe { input(ptr, len) };
    finish(
        b.and_then(utf8)
            .and_then(Candidate::parse)
            .and_then(|c| Ok(serde_json::to_vec(&c)?)),
    )
}

#[no_mangle]
pub extern "C" fn rtc_quality_score(loss_pct: f64, jitter_ms: f64, rtt_ms: f64) -> f64 {
    quality_score(loss_pct, jitter_ms, rtt_ms)
}

/// # Safety
/// `a` and `b` must each be null (reported as an error) or point to 32
/// readable bytes, as in [`input`].
#[no_mangle]
pub unsafe extern "C" fn rtc_safety_number(a: *const u8, b: *const u8) -> i32 {
    fn public_key(bytes: Result<&[u8], Error>) -> Result<&[u8; 32], Error> {
        bytes?
            .try_into()
            .map_err(|_| Error::Malformed("public key must be 32 bytes".into()))
    }
    // SAFETY: forwarded caller contract of `input`.
    let (a, b) = unsafe { (input(a, 32), input(b, 32)) };
    finish(
        public_key(a)
            .and_then(|a| Ok((a, public_key(b)?)))
            .map(|(a, b)| safety_number(a, b).into_bytes()),
    )
}

/// Creates an SFrame sender and returns its handle.
///
/// On every `0` return the previous result is wiped and replaced with a
/// fixed `"<CODE>: <message>"` line. The TypeScript loader reads the `ERR_*`
/// code from that line, so these codes are part of the export contract:
///
/// * `ERR_MALFORMED`: null key pointer with a non-zero length, or a key
///   shorter than `MIN_BASE_KEY_LEN` (16) bytes, including an empty key;
/// * `ERR_STATE`: this `(kid, key)` was already used by a sender during
///   this module's lifetime (live or freed);
/// * `ERR_LIMIT`: the handle table or the sender-key registry
///   (`MAX_SENDER_KEYS`, 65 536 pairs) is full. Registry entries are never
///   evicted, so a full registry needs a module reload.
///
/// # Security
/// Two senders with the same `(kid, key)` — live at the same time or one
/// after the other — reuse AES-GCM nonces, which breaks confidentiality and
/// integrity. This export refuses such a pair for the module's lifetime, but
/// cannot see other module instances or the native addon: the host must use
/// a fresh `kid` (or key) for every sender.
///
/// # Safety
/// See [`input`].
#[no_mangle]
pub unsafe extern "C" fn rtc_sframe_sender_new(kid: u32, key: *const u8, key_len: usize) -> u32 {
    // SAFETY: forwarded caller contract of `input`.
    let key = unsafe { input(key, key_len) };
    handle_or_zero(key.and_then(|k| create_sender(u64::from(kid), k)))
}

/// Creates a sender for a `(kid, key)` never used before and records it.
/// The fingerprint is only recorded once the handle exists, so a full handle
/// table does not burn the pair.
fn create_sender(kid: u64, key: &[u8]) -> Result<u32, Error> {
    let sender = SframeSender::new(kid, key)?;
    let fingerprint = sender_fingerprint(kid, key);
    USED_SENDER_KEYS.with(|used| {
        let mut used = used.borrow_mut();
        if used.contains(&fingerprint) {
            return Err(Error::State(
                "SFrame (kid, key) already used by a sender; use a fresh kid".into(),
            ));
        }
        if used.len() >= SENDER_KEY_CAP {
            return Err(Error::Limit("SFrame sender key registry full".into()));
        }
        let handle = insert_handle(Box::new(sender))?;
        used.insert(fingerprint);
        Ok(handle)
    })
}

/// # Safety
/// See [`input`].
#[no_mangle]
pub unsafe extern "C" fn rtc_sframe_encrypt(
    handle: u32,
    ptr: *const u8,
    len: usize,
    clear_prefix: u32,
) -> i32 {
    // SAFETY: forwarded caller contract of `input`.
    let frame = unsafe { input(ptr, len) };
    finish(frame.and_then(|frame| {
        with_handle::<SframeSender, _>(handle, |s| s.encrypt(frame, clear_prefix as usize))
    }))
}

/// Creates an SFrame receiver and returns its handle.
///
/// Returns `0` when the handle table is full; the previous result is then
/// wiped and replaced with a fixed `ERR_LIMIT: ...` line, which the
/// TypeScript loader reads to pick the error code.
#[no_mangle]
pub extern "C" fn rtc_sframe_receiver_new() -> u32 {
    handle_or_zero(insert_handle(Box::new(SframeReceiver::new())))
}

/// Installs a receiver key. Returns `-1` with `ERR_MALFORMED` for a key
/// shorter than `MIN_BASE_KEY_LEN` (16) bytes and `ERR_NOT_FOUND` for an
/// unknown handle.
///
/// # Safety
/// See [`input`].
#[no_mangle]
pub unsafe extern "C" fn rtc_sframe_receiver_set_key(
    handle: u32,
    kid: u32,
    key: *const u8,
    key_len: usize,
) -> i32 {
    // SAFETY: forwarded caller contract of `input`.
    let k = unsafe { input(key, key_len) };
    finish(k.and_then(|k| {
        with_handle::<SframeReceiver, _>(handle, |r| {
            r.set_key(u64::from(kid), k).map(|_| Vec::new())
        })
    }))
}

/// # Safety
/// See [`input`].
#[no_mangle]
pub unsafe extern "C" fn rtc_sframe_decrypt(
    handle: u32,
    ptr: *const u8,
    len: usize,
    clear_prefix: u32,
) -> i32 {
    // SAFETY: forwarded caller contract of `input`.
    let data = unsafe { input(ptr, len) };
    finish(data.and_then(|data| {
        with_handle::<SframeReceiver, _>(handle, |r| {
            r.decrypt(data, clear_prefix as usize).map(|(_, pt)| pt)
        })
    }))
}

/// Frees a handle (unknown handles are ignored) and wipes and clears the
/// result buffer, which may still hold the last decrypted frame.
#[no_mangle]
pub extern "C" fn rtc_handle_free(handle: u32) {
    HANDLES.with(|h| h.borrow_mut().1.remove(&handle));
    set_result(Vec::new());
}

#[cfg(test)]
mod tests {
    use std::ptr;

    use super::*;

    /// Copies `data` into an `rtc_alloc` buffer, runs `f(ptr, len)` and frees
    /// the buffer, like the JS host does.
    fn with_host_buf<R>(data: &[u8], f: impl FnOnce(*const u8, usize) -> R) -> R {
        let buf = rtc_alloc(data.len());
        assert!(!buf.is_null());
        // SAFETY: `buf` is a fresh allocation of at least `data.len()` bytes,
        // so it is writable and cannot overlap `data`.
        unsafe { ptr::copy_nonoverlapping(data.as_ptr(), buf, data.len()) };
        let out = f(buf, data.len());
        // SAFETY: matches `rtc_alloc(data.len())`; `f` has returned, so the
        // buffer is no longer borrowed.
        unsafe { rtc_free(buf, data.len()) };
        out
    }

    fn result() -> Vec<u8> {
        let (ptr, len) = (rtc_result_ptr(), rtc_result_len());
        // SAFETY: points at the live `RESULT` buffer of `len` initialized
        // bytes, which is not modified while the slice exists.
        unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec()
    }

    /// Fresh handle table and sender-key registry for this test thread.
    fn reset_handles() {
        HANDLES.with(|h| *h.borrow_mut() = (1, HashMap::new()));
        USED_SENDER_KEYS.with(|u| u.borrow_mut().clear());
    }

    fn new_sender(kid: u32, key: &[u8]) -> u32 {
        // SAFETY: `p`/`n` describe a live `rtc_alloc` buffer.
        with_host_buf(key, |p, n| unsafe { rtc_sframe_sender_new(kid, p, n) })
    }

    #[test]
    fn alloc_free_roundtrip_including_zero_len() {
        for len in [0usize, 1, 32, 4096] {
            let buf = rtc_alloc(len);
            assert!(!buf.is_null(), "len {len}");
            // SAFETY: `rtc_alloc(len)` returns `len` writable bytes.
            unsafe { buf.write_bytes(0xA5, len) };
            // SAFETY: matches `rtc_alloc(len)` and is not used afterwards.
            unsafe { rtc_free(buf, len) };
        }
    }

    #[test]
    fn free_with_wrong_len_leaks_instead_of_corrupting() {
        let buf = rtc_alloc(16);
        // SAFETY: `buf` is live; a mismatched length must be a no-op.
        unsafe { rtc_free(buf, 15) };
        // SAFETY: as above, with a length larger than the allocation.
        unsafe { rtc_free(buf, 4096) };
        // SAFETY: the block is still live (header untouched), so the
        // matching length frees it; not used afterwards.
        unsafe {
            assert_eq!(
                buf.sub(std::mem::size_of::<usize>()).cast::<usize>().read(),
                16
            );
            rtc_free(buf, 16);
        }
    }

    #[test]
    fn free_with_unrepresentable_len_is_ignored() {
        let buf = rtc_alloc(8);
        // SAFETY: `buf` is live; an impossible length must be a no-op.
        unsafe { rtc_free(buf, usize::MAX) };
        // SAFETY: matching length; not used afterwards.
        unsafe { rtc_free(buf, 8) };
    }

    #[test]
    fn free_accepts_buffer_the_host_never_wrote() {
        let buf = rtc_alloc(64);
        // SAFETY: matches `rtc_alloc(64)`; the wipe must not read the bytes.
        unsafe { rtc_free(buf, 64) };
    }

    #[test]
    fn alloc_returns_null_for_impossible_size() {
        assert!(rtc_alloc(usize::MAX).is_null());
    }

    #[test]
    fn free_ignores_null() {
        // SAFETY: a null pointer is explicitly allowed and ignored.
        unsafe { rtc_free(ptr::null_mut(), 16) };
    }

    #[test]
    fn freed_handle_is_not_found() {
        reset_handles();
        let a = insert(Box::new(1u8));
        let b = insert(Box::new(2u8));

        rtc_handle_free(a);

        assert_eq!((a, b), (1, 2));
        assert!(with_handle::<u8, _>(a, |_| Ok(())).is_err());
        assert_eq!(with_handle::<u8, _>(b, |v| Ok(*v)), Ok(2));
    }

    #[test]
    fn handle_wraparound_skips_ids_in_use() {
        reset_handles();
        let first = insert(Box::new(()));
        let second = insert(Box::new(()));
        HANDLES.with(|h| h.borrow_mut().0 = u32::MAX);

        let last = insert(Box::new(()));
        let wrapped = insert(Box::new(()));

        assert_eq!((first, second, last, wrapped), (1, 2, u32::MAX, 3));
    }

    #[test]
    fn handle_table_is_capped() {
        reset_handles();
        let ids: Vec<u32> = (0..MAX_HANDLES)
            .map(|_| rtc_sframe_receiver_new())
            .collect();
        assert!(ids.iter().all(|&id| id != 0));

        assert_eq!(rtc_sframe_receiver_new(), 0, "table full");
        rtc_handle_free(ids[10]);
        assert_ne!(rtc_sframe_receiver_new(), 0, "slot freed");
    }

    #[test]
    fn sframe_roundtrip_through_exports() {
        reset_handles();
        let key = [0x42u8; 16];
        let frame = b"\x90 frame payload".to_vec();
        // SAFETY (all export calls below): `p`/`n` describe a live
        // `rtc_alloc` buffer filled by `with_host_buf`.
        let sender = with_host_buf(&key, |p, n| unsafe { rtc_sframe_sender_new(5, p, n) });
        let receiver = rtc_sframe_receiver_new();
        let rc = with_host_buf(&key, |p, n| unsafe {
            rtc_sframe_receiver_set_key(receiver, 5, p, n)
        });
        assert_ne!(sender, 0);
        assert_eq!(rc, 0);

        let rc = with_host_buf(&frame, |p, n| unsafe {
            rtc_sframe_encrypt(sender, p, n, 1)
        });
        assert_eq!(rc, 0);
        let protected = result();
        assert_eq!(protected[0], frame[0], "clear prefix kept");

        let rc = with_host_buf(&protected, |p, n| unsafe {
            rtc_sframe_decrypt(receiver, p, n, 1)
        });
        assert_eq!(rc, 0);
        assert_eq!(result(), frame);

        let rc = with_host_buf(&protected, |p, n| unsafe {
            rtc_sframe_decrypt(receiver, p, n, 1)
        });
        assert_eq!(rc, -1);
        assert!(result().starts_with(b"ERR_REPLAY: "));
    }

    #[test]
    fn unknown_handle_reports_error_code() {
        reset_handles();
        // SAFETY: `p`/`n` describe a live `rtc_alloc` buffer.
        let rc = with_host_buf(&[0u8; 32], |p, n| unsafe {
            rtc_sframe_decrypt(999, p, n, 0)
        });

        assert_eq!(rc, -1);
        assert!(result().starts_with(b"ERR_NOT_FOUND: "));
    }

    #[test]
    fn huge_clear_prefix_is_an_error_not_a_trap() {
        reset_handles();
        let receiver = rtc_sframe_receiver_new();
        // SAFETY: `p`/`n` describe a live `rtc_alloc` buffer.
        let rc = with_host_buf(&[0x42u8; 16], |p, n| unsafe {
            rtc_sframe_receiver_set_key(receiver, 1, p, n)
        });
        assert_eq!(rc, 0);

        // SAFETY: `p`/`n` describe a live `rtc_alloc` buffer.
        let rc = with_host_buf(&[0u8; 64], |p, n| unsafe {
            rtc_sframe_decrypt(receiver, p, n, u32::MAX)
        });

        assert_eq!(rc, -1);
        assert!(result().starts_with(b"ERR_MALFORMED: "));
    }

    #[test]
    fn null_input_is_rejected_unless_empty() {
        reset_handles();
        let receiver = rtc_sframe_receiver_new();
        // SAFETY (all calls below): null pointers are rejected before any
        // read; a null pointer with length 0 is never dereferenced.
        unsafe {
            assert_eq!(rtc_sframe_decrypt(receiver, ptr::null(), 64, 0), -1);
            assert!(result().starts_with(b"ERR_MALFORMED: "));
            assert_eq!(rtc_sframe_sender_new(1, ptr::null(), 16), 0);
            assert_eq!(rtc_safety_number(ptr::null(), ptr::null()), -1);
            assert_eq!(rtc_sdp_parse(ptr::null(), 10), -1);

            assert_eq!(rtc_sframe_sender_new(1, ptr::null(), 0), 0, "empty key");
            assert!(result().starts_with(b"ERR_MALFORMED: "));
        }
        let sender = new_sender(1, &[1u8; 16]);
        assert_ne!(sender, 0);
        // SAFETY: a null pointer with length 0 is never dereferenced.
        assert_eq!(
            unsafe { rtc_sframe_encrypt(sender, ptr::null(), 0, 0) },
            0,
            "empty frame"
        );
    }

    #[test]
    fn short_sender_and_receiver_keys_are_rejected() {
        reset_handles();
        let short = [7u8; 15];

        assert_eq!(new_sender(1, &short), 0);
        assert!(result().starts_with(b"ERR_MALFORMED: "));

        let receiver = rtc_sframe_receiver_new();
        // SAFETY: `p`/`n` describe a live `rtc_alloc` buffer.
        let rc = with_host_buf(&short, |p, n| unsafe {
            rtc_sframe_receiver_set_key(receiver, 1, p, n)
        });
        assert_eq!(rc, -1);
        assert!(result().starts_with(b"ERR_MALFORMED: "));
    }

    #[test]
    fn duplicate_live_sender_is_rejected() {
        reset_handles();
        let first = new_sender(5, &[0x42u8; 16]);
        set_result(b"decrypted frame".to_vec());

        let second = new_sender(5, &[0x42u8; 16]);

        assert_ne!(first, 0);
        assert_eq!(second, 0);
        assert!(result().starts_with(b"ERR_STATE: "));
        assert_ne!(new_sender(6, &[0x42u8; 16]), 0, "fresh kid is fine");
        assert_ne!(new_sender(5, &[0x43u8; 16]), 0, "fresh key is fine");
    }

    #[test]
    fn freed_sender_key_stays_reserved() {
        reset_handles();
        let sender = new_sender(5, &[0x42u8; 16]);
        assert_ne!(sender, 0);

        rtc_handle_free(sender);

        assert_eq!(new_sender(5, &[0x42u8; 16]), 0);
        assert!(result().starts_with(b"ERR_STATE: "));
    }

    #[test]
    fn sender_key_registry_is_sized_for_two_mib() {
        assert_eq!(MAX_SENDER_KEYS, 65_536);
        assert_eq!(MAX_SENDER_KEYS * 32, 2 << 20);
    }

    #[test]
    fn full_sender_key_registry_is_reported() {
        reset_handles();
        USED_SENDER_KEYS.with(|u| {
            let mut u = u.borrow_mut();
            for i in 0..SENDER_KEY_CAP {
                let mut fingerprint = [0u8; 32];
                fingerprint[..8].copy_from_slice(&(i as u64).to_be_bytes());
                u.insert(fingerprint);
            }
        });

        assert_eq!(new_sender(5, &[0x42u8; 16]), 0);
        assert!(result().starts_with(b"ERR_LIMIT: "));
    }

    #[test]
    fn full_handle_table_does_not_burn_sender_key() {
        reset_handles();
        let receivers: Vec<u32> = (0..MAX_HANDLES)
            .map(|_| rtc_sframe_receiver_new())
            .collect();
        assert_eq!(new_sender(5, &[0x42u8; 16]), 0);
        assert!(result().starts_with(b"ERR_LIMIT: "));

        rtc_handle_free(receivers[0]);

        assert_ne!(new_sender(5, &[0x42u8; 16]), 0);
    }

    #[test]
    fn failed_handle_creation_replaces_previous_result() {
        reset_handles();
        set_result(b"decrypted frame".to_vec());

        // SAFETY: a null pointer with a length is rejected before any read.
        assert_eq!(unsafe { rtc_sframe_sender_new(1, ptr::null(), 16) }, 0);
        assert!(result().starts_with(b"ERR_MALFORMED: "));

        set_result(b"decrypted frame".to_vec());
        for _ in 0..MAX_HANDLES {
            assert_ne!(rtc_sframe_receiver_new(), 0);
        }
        assert_eq!(rtc_sframe_receiver_new(), 0);
        assert!(result().starts_with(b"ERR_LIMIT: "));
    }

    #[test]
    fn handle_free_clears_result() {
        reset_handles();
        let receiver = rtc_sframe_receiver_new();
        set_result(b"decrypted frame".to_vec());

        rtc_handle_free(receiver);

        assert_eq!(rtc_result_len(), 0);
    }

    #[test]
    fn safety_number_through_export() {
        let (a, b) = ([1u8; 32], [2u8; 32]);
        // SAFETY: both pointers are live 32-byte `rtc_alloc` buffers.
        let rc = with_host_buf(&a, |pa, _| {
            with_host_buf(&b, |pb, _| unsafe { rtc_safety_number(pa, pb) })
        });

        assert_eq!(rc, 0);
        assert_eq!(result(), safety_number(&a, &b).into_bytes());
    }
}
