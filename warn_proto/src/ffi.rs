//! C ABI bindings for `warn_proto`.
//!
//! This module exposes a flat, `extern "C"` surface over the safe Rust API so a
//! C project can encode/sign and decode/verify WARN packets and walk their TLV
//! payloads. Build the crate as a `staticlib` (see `[lib]` in `Cargo.toml`) to
//! get `libwarn_proto.a` for static linking; the generated header lives at
//! `include/warn_proto.h`.
//!
//! ## Memory & lifetime contract
//!
//! - Most functions here allocate nothing and hand back no owned pointers;
//!   every output is written into a caller-supplied buffer/struct. The sole
//!   exception is the `warn_tlv_builder_*` family (feature `alloc`), which owns
//!   a heap buffer you must release with `warn_tlv_builder_free`.
//! - On a successful decode, the returned TLV pointer (`out_tlv_ptr`) points
//!   *into the input buffer* the caller passed. It is valid only as long as that
//!   input buffer is alive and unmodified.
//! - All pointer arguments must be non-NULL (unless documented otherwise) and
//!   point to at least the stated number of bytes. Violating this is UB, exactly
//!   as in any C API.

use crate::{
    Alert, AncestralWarn, DecodeError, EncodeError, TlvElement, TlvError, WarnPacket, consts,
};
use ed25519_dalek::{SigningKey, VerifyingKey};

#[cfg(feature = "alloc")]
use alloc::boxed::Box;

/// Length of an ed25519 key (signing seed or verifying key), in bytes.
pub const WARN_KEY_LEN: usize = 32;
/// Length of an ed25519 signature, in bytes.
pub const WARN_SIG_LEN: usize = 64;

/// Result code returned by every fallible binding. `WarnStatus_Ok` (0) means
/// success; anything else is a failure (or, for iteration, end-of-stream).
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarnStatus {
    /// Operation succeeded.
    Ok = 0,
    /// A required pointer argument was NULL.
    NullPointer = 1,
    /// Output buffer was smaller than required.
    BufferTooSmall = 2,
    /// A provided key (signing or verifying) was malformed.
    BadKey = 3,
    /// TLV record had an invalid length.
    TlvSize = 10,
    /// TLV record had an unknown kind/variant.
    TlvVariant = 11,
    /// TLV record body was malformed.
    TlvFormat = 12,
    /// Iteration finished; no more TLV elements.
    TlvEnd = 13,
    /// Packet was too short to decode.
    DecodeSize = 20,
    /// Packet had an illegal alignment (should not happen with byte-aligned layouts).
    DecodeAlignment = 21,
    /// Packet contained invalid field content.
    DecodeValidity = 22,
    /// Magic bytes were not `WARN`.
    BadMagic = 30,
    /// Unsupported major protocol version.
    BadVersion = 31,
    /// Signature verification failed.
    BadSignature = 32,
    /// Packet decoded but is not an ALERT (e.g. an unsupported future type).
    Unsupported = 33,
}

impl From<TlvError> for WarnStatus {
    fn from(e: TlvError) -> Self {
        match e {
            TlvError::Size => WarnStatus::TlvSize,
            TlvError::Variant => WarnStatus::TlvVariant,
            TlvError::Format => WarnStatus::TlvFormat,
        }
    }
}

impl From<DecodeError> for WarnStatus {
    fn from(e: DecodeError) -> Self {
        match e {
            DecodeError::Size => WarnStatus::DecodeSize,
            DecodeError::Alignment => WarnStatus::DecodeAlignment,
            DecodeError::Validity => WarnStatus::DecodeValidity,
        }
    }
}

impl From<EncodeError> for WarnStatus {
    fn from(e: EncodeError) -> Self {
        match e {
            EncodeError::Size => WarnStatus::BufferTooSmall,
        }
    }
}

/// Flat, C-friendly view of an [`Alert`]'s fixed fields (no borrowed TLV slice).
/// Field order and types mirror [`Alert`]; the TLV blob is passed separately as
/// a pointer + length.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct WarnAlertFields {
    pub flags: Flags,
    pub timestamp_s: u64,
    pub event_id: u32,
    pub seq: u16,
    pub hazard_major: u8,
    pub hazard_minor: u8,
    pub urgency: u8,
    pub severity: u8,
    pub certainty: u8,
    pub response: u8,
    pub onset_s: u64,
    pub expiry_s: u64,
    pub key_id: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Flags(pub(crate) u16);

impl From<crate::Flags> for Flags {
    fn from(value: crate::Flags) -> Self {
        Self(value.0)
    }
}

/// # Safety
/// `flags` must be a valid pointer to an initialized `Flags`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn is_alert(flags: *const Flags) -> bool {
    (unsafe { *flags }).0 & (1 << 15) != 0
}

/// # Safety
/// `flags` must be a valid pointer to an initialized `Flags`, with exclusive access.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn set_alert(flags: *mut Flags, alert: bool) {
    if alert {
        unsafe { (*flags).0 |= 1 << 15 };
    } else {
        unsafe { (*flags).0 &= !(1 << 15) };
    }
}

/// # Safety
/// `flags` must be a valid pointer to an initialized `Flags`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn is_update(flags: *const Flags) -> bool {
    (unsafe { *flags }).0 & (1 << 14) != 0
}

/// # Safety
/// `flags` must be a valid pointer to an initialized `Flags`, with exclusive access.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn set_update(flags: *mut Flags, update: bool) {
    if update {
        unsafe { (*flags).0 |= 1 << 14 };
    } else {
        unsafe { (*flags).0 &= !(1 << 14) };
    }
}

/// # Safety
/// `flags` must be a valid pointer to an initialized `Flags`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn is_cancel(flags: *const Flags) -> bool {
    (unsafe { *flags }).0 & (1 << 13) != 0
}

/// # Safety
/// `flags` must be a valid pointer to an initialized `Flags`, with exclusive access.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn set_cancel(flags: *mut Flags, cancel: bool) {
    if cancel {
        unsafe { (*flags).0 |= 1 << 13 };
    } else {
        unsafe { (*flags).0 &= !(1 << 13) };
    }
}

/// # Safety
/// `flags` must be a valid pointer to an initialized `Flags`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn is_test(flags: *const Flags) -> bool {
    (unsafe { *flags }).0 & (1 << 12) != 0
}

/// # Safety
/// `flags` must be a valid pointer to an initialized `Flags`, with exclusive access.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn set_test(flags: *mut Flags, test: bool) {
    if test {
        unsafe { (*flags).0 |= 1 << 12 };
    } else {
        unsafe { (*flags).0 &= !(1 << 12) };
    }
}

// SAFETY: `p` must be non-null and valid for `len` bytes for the duration of the call.
unsafe fn as_slice<'a>(p: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        &[]
    } else {
        unsafe { core::slice::from_raw_parts(p, len) }
    }
}

/// Number of bytes [`warn_alert_encode`] will write for a TLV payload of
/// `tlv_len` bytes. Use this to size your output buffer.
#[unsafe(no_mangle)]
pub extern "C" fn warn_alert_encoded_len(tlv_len: usize) -> usize {
    // PREFIX(6) + AlertFixed + tlv + key_id(4) + SIG(64). Reuse `encoded_len`
    // with an empty TLV so we never duplicate the layout constants, then add the
    // caller's TLV size.
    ZERO_ALERT.encoded_len() + tlv_len
}

/// An all-zero ALERT with an empty TLV, used only to query the fixed encoded size.
const ZERO_ALERT: Alert<'static> = Alert {
    flags: crate::Flags(0),
    timestamp_s: 0,
    event_id: 0,
    seq: 0,
    hazard_major: 0,
    hazard_minor: 0,
    urgency: 0,
    severity: 0,
    certainty: 0,
    response: 0,
    onset_s: 0,
    expiry_s: 0,
    tlv: &[],
    key_id: 0,
    sig: [0u8; WARN_SIG_LEN],
};

/// Derive the 32-byte ed25519 verifying (public) key from a 32-byte signing
/// seed. `signing_seed` and `out_verifying_key` must each point to
/// [`WARN_KEY_LEN`] bytes.
///
/// # Safety
/// Both pointers must be non-NULL and valid for `WARN_KEY_LEN` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn warn_verifying_key_from_seed(
    signing_seed: *const u8,
    out_verifying_key: *mut u8,
) -> WarnStatus {
    if signing_seed.is_null() || out_verifying_key.is_null() {
        return WarnStatus::NullPointer;
    }
    let seed = unsafe { as_slice(signing_seed, WARN_KEY_LEN) };
    let mut arr = [0u8; WARN_KEY_LEN];
    arr.copy_from_slice(seed);
    let sk = SigningKey::from_bytes(&arr);
    let vk = sk.verifying_key().to_bytes();
    unsafe { core::ptr::copy_nonoverlapping(vk.as_ptr(), out_verifying_key, WARN_KEY_LEN) };
    WarnStatus::Ok
}

/// Encode and sign an ALERT into `out`.
///
/// - `fields`: the fixed alert fields.
/// - `tlv` / `tlv_len`: the (already-built) TLV payload; `tlv` may be NULL iff
///   `tlv_len == 0`.
/// - `signing_seed`: 32-byte ed25519 signing seed.
/// - `out` / `out_cap`: caller buffer; must be at least
///   [`warn_alert_encoded_len`]`(tlv_len)`.
/// - `out_len`: receives the number of bytes written.
///
/// # Safety
/// All non-NULL pointers must be valid for their stated lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn warn_alert_encode(
    fields: *const WarnAlertFields,
    tlv: *const u8,
    tlv_len: usize,
    signing_seed: *const u8,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> WarnStatus {
    if fields.is_null() || signing_seed.is_null() || out.is_null() || out_len.is_null() {
        return WarnStatus::NullPointer;
    }
    if tlv.is_null() && tlv_len != 0 {
        return WarnStatus::NullPointer;
    }
    let f = unsafe { &*fields };
    let tlv_bytes = unsafe { as_slice(tlv, tlv_len) };

    let mut seed = [0u8; WARN_KEY_LEN];
    seed.copy_from_slice(unsafe { as_slice(signing_seed, WARN_KEY_LEN) });
    let sk = SigningKey::from_bytes(&seed);

    let alert = Alert {
        flags: f.flags.into(),
        timestamp_s: f.timestamp_s,
        event_id: f.event_id,
        seq: f.seq,
        hazard_major: f.hazard_major,
        hazard_minor: f.hazard_minor,
        urgency: f.urgency,
        severity: f.severity,
        certainty: f.certainty,
        response: f.response,
        onset_s: f.onset_s,
        expiry_s: f.expiry_s,
        tlv: tlv_bytes,
        key_id: f.key_id,
        sig: [0u8; WARN_SIG_LEN],
    };

    let out_buf = unsafe { core::slice::from_raw_parts_mut(out, out_cap) };
    match alert.encode_into(out_buf, &sk) {
        Ok(written) => {
            unsafe { *out_len = written.len() };
            WarnStatus::Ok
        }
        Err(e) => e.into(),
    }
}

/// Opaque, pre-parsed ed25519 signing key.
///
/// [`warn_alert_encode`] calls `SigningKey::from_bytes` every time, which
/// re-derives the public key (a base-point scalar multiply) on each call — for a
/// fixed seed that's ~half the encode cost wasted. Build this once and reuse it
/// across many [`warn_alert_encode_with_key`] calls to pay that derivation only
/// once.
#[cfg(feature = "alloc")]
pub struct WarnSigningKey(SigningKey);

/// Parse a 32-byte signing seed into a reusable key handle. Returns NULL if
/// `signing_seed` is NULL. Free with [`warn_signing_key_free`].
///
/// # Safety
/// `signing_seed` must be non-NULL and valid for `WARN_KEY_LEN` bytes.
#[cfg(feature = "alloc")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn warn_signing_key_new(signing_seed: *const u8) -> *mut WarnSigningKey {
    if signing_seed.is_null() {
        return core::ptr::null_mut();
    }
    let mut seed = [0u8; WARN_KEY_LEN];
    seed.copy_from_slice(unsafe { as_slice(signing_seed, WARN_KEY_LEN) });
    Box::into_raw(Box::new(WarnSigningKey(SigningKey::from_bytes(&seed))))
}

/// Free a handle from [`warn_signing_key_new`]. NULL is a no-op.
///
/// # Safety
/// `key` must have come from [`warn_signing_key_new`] and not be used afterward.
#[cfg(feature = "alloc")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn warn_signing_key_free(key: *mut WarnSigningKey) {
    if !key.is_null() {
        drop(unsafe { Box::from_raw(key) });
    }
}

/// Like [`warn_alert_encode`] but signs with a pre-parsed [`WarnSigningKey`],
/// skipping the per-call key derivation. Output is byte-identical.
///
/// # Safety
/// Same contract as [`warn_alert_encode`]; `key` must be a live handle from
/// [`warn_signing_key_new`].
#[cfg(feature = "alloc")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn warn_alert_encode_with_key(
    fields: *const WarnAlertFields,
    tlv: *const u8,
    tlv_len: usize,
    key: *const WarnSigningKey,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> WarnStatus {
    if fields.is_null() || key.is_null() || out.is_null() || out_len.is_null() {
        return WarnStatus::NullPointer;
    }
    if tlv.is_null() && tlv_len != 0 {
        return WarnStatus::NullPointer;
    }
    let alert = fields_to_alert(unsafe { &*fields }, unsafe { as_slice(tlv, tlv_len) });
    let sk = unsafe { &(*key).0 };
    let out_buf = unsafe { core::slice::from_raw_parts_mut(out, out_cap) };
    match alert.encode_into(out_buf, sk) {
        Ok(written) => {
            unsafe { *out_len = written.len() };
            WarnStatus::Ok
        }
        Err(e) => e.into(),
    }
}

/// Decode and verify an ALERT packet.
///
/// - `bytes` / `len`: the raw packet.
/// - `verifying_key`: 32-byte ed25519 public key to verify against.
/// - `out_fields`: receives the decoded fixed fields.
/// - `out_tlv_ptr` / `out_tlv_len`: receive a pointer + length describing the
///   TLV payload. **The pointer aliases into `bytes`** and is valid only while
///   `bytes` lives unmodified. Either out-pointer may be NULL to ignore it.
///
/// # Safety
/// `bytes` must be valid for `len` bytes; `verifying_key` for `WARN_KEY_LEN`
/// bytes; `out_fields` must be a valid, writable `WarnAlertFields`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn warn_alert_decode_verify(
    bytes: *const u8,
    len: usize,
    verifying_key: *const u8,
    out_fields: *mut WarnAlertFields,
    out_tlv_ptr: *mut *const u8,
    out_tlv_len: *mut usize,
) -> WarnStatus {
    if bytes.is_null() || verifying_key.is_null() || out_fields.is_null() {
        return WarnStatus::NullPointer;
    }
    let buf = unsafe { as_slice(bytes, len) };

    let mut vkb = [0u8; WARN_KEY_LEN];
    vkb.copy_from_slice(unsafe { as_slice(verifying_key, WARN_KEY_LEN) });
    let vk = match VerifyingKey::from_bytes(&vkb) {
        Ok(k) => k,
        Err(_) => return WarnStatus::BadKey,
    };

    let ancestral = match AncestralWarn::try_from(buf) {
        Ok(a) => a,
        Err(e) => return e.into(),
    };

    let packet = match ancestral.upgrade_with(&vk) {
        Ok(p) => p,
        Err(e) => return upgrade_err_to_status(e),
    };

    let WarnPacket::Alert(a) = packet;
    unsafe { *out_fields = alert_to_fields(&a) };
    if !out_tlv_ptr.is_null() {
        unsafe { *out_tlv_ptr = a.tlv.as_ptr() };
    }
    if !out_tlv_len.is_null() {
        unsafe { *out_tlv_len = a.tlv.len() };
    }
    WarnStatus::Ok
}

fn upgrade_err_to_status(e: crate::UpgradeError) -> WarnStatus {
    use crate::UpgradeError::*;
    match e {
        Magic => WarnStatus::BadMagic,
        MajorVersion(_) => WarnStatus::BadVersion,
        Signature(_) => WarnStatus::BadSignature,
        Decode(d) => d.into(),
        Todo => WarnStatus::Unsupported,
    }
}

fn alert_to_fields(a: &Alert<'_>) -> WarnAlertFields {
    WarnAlertFields {
        flags: a.flags.into(),
        timestamp_s: a.timestamp_s,
        event_id: a.event_id,
        seq: a.seq,
        hazard_major: a.hazard_major,
        hazard_minor: a.hazard_minor,
        urgency: a.urgency,
        severity: a.severity,
        certainty: a.certainty,
        response: a.response,
        onset_s: a.onset_s,
        expiry_s: a.expiry_s,
        key_id: a.key_id,
    }
}

// ---------------------------------------------------------------------------
// Ancestral (unverified) inspection
// ---------------------------------------------------------------------------

/// Basic, *unverified* header information extracted from a raw WARN packet.
///
/// This is what [`warn_ancestral_decode`] recovers without a verifying key:
/// enough to triage a packet (is it WARN? is the version supported? which key
/// signed it?) before deciding whether to verify it. None of these fields have
/// been authenticated — treat them as untrusted until a verifying decode (e.g.
/// [`warn_alert_decode_verify`]) succeeds.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct WarnAncestralInfo {
    /// The 4-byte magic tag as found in the packet.
    pub magic: [u8; 4],
    /// `true` iff `magic` equals `WARN`.
    pub magic_ok: bool,
    /// Advertised major protocol version.
    pub v_major: u8,
    /// Advertised minor protocol version.
    pub v_minor: u8,
    /// `true` iff this library's major version can decode `v_major`.
    pub version_supported: bool,
    /// Signing key id the packet claims to be signed with.
    pub key_id: u32,
    /// Raw ed25519 signature (unverified).
    pub sig: [u8; WARN_SIG_LEN],
    /// Pointer to the unverified body between the prefix and the signature.
    /// **Aliases into `bytes`** and is valid only while `bytes` lives unmodified.
    pub body_ptr: *const u8,
    /// Length of the body region in bytes.
    pub body_len: usize,
    /// `true` iff the body parsed as an ALERT header. When `false`, every field
    /// below is zero/meaningless.
    pub is_alert: bool,
    // ---- unverified ALERT header (valid only when `is_alert`) -------------
    // Mirrors the meaningful fields of [`WarnAlertFields`]; `key_id` lives above.
    // These are read straight off the wire and are NOT authenticated.
    pub flags: u16,
    pub timestamp_s: u64,
    pub event_id: u32,
    pub seq: u16,
    pub hazard_major: u8,
    pub hazard_minor: u8,
    pub urgency: u8,
    pub severity: u8,
    pub certainty: u8,
    pub response: u8,
    pub onset_s: u64,
    pub expiry_s: u64,
}

impl Default for WarnAncestralInfo {
    fn default() -> Self {
        WarnAncestralInfo {
            magic: [0u8; 4],
            magic_ok: false,
            v_major: 0,
            v_minor: 0,
            version_supported: false,
            key_id: 0,
            sig: [0u8; WARN_SIG_LEN],
            body_ptr: core::ptr::null(),
            body_len: 0,
            is_alert: false,
            flags: 0,
            timestamp_s: 0,
            event_id: 0,
            seq: 0,
            hazard_major: 0,
            hazard_minor: 0,
            urgency: 0,
            severity: 0,
            certainty: 0,
            response: 0,
            onset_s: 0,
            expiry_s: 0,
        }
    }
}

/// Extract basic, **unverified** information from a raw WARN packet.
///
/// Unlike [`warn_alert_decode_verify`], this needs no key and performs no
/// signature check: it only parses the fixed prefix/suffix framing and reports
/// what the packet *claims* (magic, version, key id, signature, body region).
/// Use it to triage a packet before committing to verification; the body
/// pointer aliases `bytes` and is valid only while `bytes` lives unmodified.
///
/// Returns `WarnStatus_Ok` with `out_info` filled, or a `Decode*` status if the
/// bytes are too short / malformed to even frame.
///
/// # Safety
/// `bytes` must be valid for `len` bytes; `out_info` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn warn_ancestral_decode(
    bytes: *const u8,
    len: usize,
    out_info: *mut WarnAncestralInfo,
) -> WarnStatus {
    if bytes.is_null() || out_info.is_null() {
        return WarnStatus::NullPointer;
    }
    let buf = unsafe { as_slice(bytes, len) };
    let ancestral = match AncestralWarn::try_from(buf) {
        Ok(a) => a,
        Err(e) => return e.into(),
    };
    let version = ancestral.version();
    let body = ancestral.body();
    let mut info = WarnAncestralInfo {
        magic: ancestral.magic(),
        magic_ok: ancestral.has_valid_magic(),
        v_major: version.major,
        v_minor: version.minor,
        version_supported: ancestral.is_supported(),
        key_id: ancestral.key_id(),
        sig: ancestral.signature(),
        body_ptr: body.as_ptr(),
        body_len: body.len(),
        ..WarnAncestralInfo::default()
    };
    // Best-effort, UNVERIFIED ALERT header (event_id, seq, hazard, ...). Absent
    // for non-ALERT packets or bodies too short to frame one.
    if let Some(a) = ancestral.peek_alert() {
        info.is_alert = true;
        info.flags = a.flags.into();
        info.timestamp_s = a.timestamp_s;
        info.event_id = a.event_id;
        info.seq = a.seq;
        info.hazard_major = a.hazard_major;
        info.hazard_minor = a.hazard_minor;
        info.urgency = a.urgency;
        info.severity = a.severity;
        info.certainty = a.certainty;
        info.response = a.response;
        info.onset_s = a.onset_s;
        info.expiry_s = a.expiry_s;
    }
    unsafe { *out_info = info };
    WarnStatus::Ok
}

/// This library's protocol major version (see [`warn_ancestral_decode`]'s
/// `version_supported`).
#[unsafe(no_mangle)]
pub extern "C" fn warn_version_major() -> u8 {
    consts::VERSION.major
}

/// This library's protocol minor version.
#[unsafe(no_mangle)]
pub extern "C" fn warn_version_minor() -> u8 {
    consts::VERSION.minor
}

// ---------------------------------------------------------------------------
// Human-readable formatting
// ---------------------------------------------------------------------------

/// Rebuild an [`Alert`] from the flat FFI view + a borrowed TLV slice. The
/// signature is irrelevant to formatting, so it is left zeroed.
fn fields_to_alert<'a>(f: &WarnAlertFields, tlv: &'a [u8]) -> Alert<'a> {
    Alert {
        flags: f.flags.into(),
        timestamp_s: f.timestamp_s,
        event_id: f.event_id,
        seq: f.seq,
        hazard_major: f.hazard_major,
        hazard_minor: f.hazard_minor,
        urgency: f.urgency,
        severity: f.severity,
        certainty: f.certainty,
        response: f.response,
        onset_s: f.onset_s,
        expiry_s: f.expiry_s,
        tlv,
        key_id: f.key_id,
        sig: [0u8; WARN_SIG_LEN],
    }
}

/// `core::fmt::Write` sink over a fixed byte buffer with `snprintf` semantics:
/// it never overflows `buf`, but keeps counting `needed` so the caller learns
/// the full length even when truncated.
struct FmtBuf<'a> {
    buf: &'a mut [u8],
    pos: usize,
    needed: usize,
}

impl core::fmt::Write for FmtBuf<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        self.needed += bytes.len();
        if self.pos < self.buf.len() {
            let n = (self.buf.len() - self.pos).min(bytes.len());
            self.buf[self.pos..self.pos + n].copy_from_slice(&bytes[..n]);
            self.pos += n;
        }
        Ok(())
    }
}

/// Render a decoded alert as a human-readable, NUL-terminated string into `out`.
///
/// - `fields`: the decoded fixed fields (e.g. from [`warn_alert_decode_verify`]).
/// - `tlv` / `tlv_len`: the alert's TLV payload (may be NULL iff `tlv_len == 0`);
///   its records are appended to the summary.
/// - `pretty`: `false` => one compact line; `true` => an indented multi-line view.
/// - `out` / `out_cap`: caller buffer; always NUL-terminated when `out_cap > 0`.
/// - `out_len` (optional): receives the length **excluding** the NUL that the
///   full (untruncated) string would need — like `snprintf`'s return value.
///
/// Returns `WarnStatus_Ok`, or `WarnStatus_BufferTooSmall` if the text was
/// truncated to fit (the partial result is still valid and NUL-terminated).
///
/// # Safety
/// `fields` must be valid; `out` valid for `out_cap` bytes; `tlv` for `tlv_len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn warn_alert_format(
    fields: *const WarnAlertFields,
    tlv: *const u8,
    tlv_len: usize,
    pretty: bool,
    out: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> WarnStatus {
    if fields.is_null() || out.is_null() {
        return WarnStatus::NullPointer;
    }
    if tlv.is_null() && tlv_len != 0 {
        return WarnStatus::NullPointer;
    }
    if out_cap == 0 {
        return WarnStatus::BufferTooSmall;
    }
    use core::fmt::Write;
    let alert = fields_to_alert(unsafe { &*fields }, unsafe { as_slice(tlv, tlv_len) });
    let dst = unsafe { core::slice::from_raw_parts_mut(out, out_cap) };
    // Reserve the final byte for the NUL terminator.
    let mut w = FmtBuf {
        buf: &mut dst[..out_cap - 1],
        pos: 0,
        needed: 0,
    };
    let _ = if pretty {
        write!(w, "{alert:#}")
    } else {
        write!(w, "{alert}")
    };
    let pos = w.pos;
    let needed = w.needed;
    dst[pos] = 0; // NUL-terminate (pos <= out_cap - 1)
    if !out_len.is_null() {
        unsafe { *out_len = needed };
    }
    if needed > out_cap - 1 {
        WarnStatus::BufferTooSmall
    } else {
        WarnStatus::Ok
    }
}

/// Allocate a human-readable, NUL-terminated string for a decoded alert and
/// return it. Caller owns it and must release it with [`warn_string_free`].
/// Returns NULL on allocation failure. Requires the `alloc` feature.
///
/// # Safety
/// `fields` must be valid; `tlv` valid for `tlv_len` bytes (NULL iff 0).
#[cfg(feature = "alloc")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn warn_alert_to_string(
    fields: *const WarnAlertFields,
    tlv: *const u8,
    tlv_len: usize,
    pretty: bool,
) -> *mut core::ffi::c_char {
    if fields.is_null() || (tlv.is_null() && tlv_len != 0) {
        return core::ptr::null_mut();
    }
    let alert = fields_to_alert(unsafe { &*fields }, unsafe { as_slice(tlv, tlv_len) });
    let mut s = if pretty {
        alloc::format!("{alert:#}")
    } else {
        alloc::format!("{alert}")
    };
    s.push('\0'); // C wants a terminator
    let boxed = s.into_bytes().into_boxed_slice();
    Box::into_raw(boxed) as *mut core::ffi::c_char
}

/// Free a string returned by [`warn_alert_to_string`]. NULL is a no-op.
/// Requires the `alloc` feature.
///
/// # Safety
/// `s` must have come from [`warn_alert_to_string`] and not be used afterward.
#[cfg(feature = "alloc")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn warn_string_free(s: *mut core::ffi::c_char) {
    if s.is_null() {
        return;
    }
    // Recover the original length by scanning to the NUL we appended.
    let mut len = 0usize;
    while unsafe { *s.add(len) } != 0 {
        len += 1;
    }
    let slice = core::ptr::slice_from_raw_parts_mut(s as *mut u8, len + 1);
    drop(unsafe { Box::from_raw(slice) });
}

// ---------------------------------------------------------------------------
// TLV reading
// ---------------------------------------------------------------------------

/// Discriminant for [`WarnTlvElement`].
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WarnTlvKind {
    Unused = 0,
    HazardName = 1,
    Polygon = 2,
    Replaces = 3,
    Same = 4,
    Circle = 5,
}

/// A single polygon vertex (lat/lon as fixed-point integers, per spec).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct WarnPolygonPoint {
    pub lat: i32,
    pub lon: i32,
}

/// A decoded TLV element. `kind` selects which group of fields is meaningful:
/// - `HazardName`: `name_ptr` (aliases the source buffer) + `name_len` (UTF-8 bytes).
/// - `Polygon`: `polygon[0..polygon_len]`.
/// - `Replaces`: `replaces[0..replaces_len]`.
/// - `Same`: `same[0..same_len]`.
/// - `Circle`: `circle_lat`, `circle_lon`, `circle_radius_10m`.
/// - `Unused`: no payload.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WarnTlvElement {
    pub kind: WarnTlvKind,
    pub name_ptr: *const u8,
    pub name_len: usize,
    pub polygon: [WarnPolygonPoint; 8],
    pub polygon_len: usize,
    pub replaces: [u32; 16],
    pub replaces_len: usize,
    pub same: [u32; 16],
    pub same_len: usize,
    pub circle_lat: i32,
    pub circle_lon: i32,
    pub circle_radius_10m: u16,
}

impl Default for WarnTlvElement {
    fn default() -> Self {
        WarnTlvElement {
            kind: WarnTlvKind::Unused,
            name_ptr: core::ptr::null(),
            name_len: 0,
            polygon: [WarnPolygonPoint::default(); 8],
            polygon_len: 0,
            replaces: [0u32; 16],
            replaces_len: 0,
            same: [0u32; 16],
            same_len: 0,
            circle_lat: 0,
            circle_lon: 0,
            circle_radius_10m: 0,
        }
    }
}

/// Stateful cursor over a TLV blob. Initialise with [`warn_tlv_reader_init`],
/// then call [`warn_tlv_next`] until it returns `WarnStatus_TlvEnd`. Treat the
/// fields as opaque.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct WarnTlvReader {
    ptr: *const u8,
    len: usize,
    cursor: usize,
}

/// Initialize a reader over `tlv` / `tlv_len`. `tlv` may be NULL iff `tlv_len == 0`.
///
/// # Safety
/// `reader` must be writable; `tlv` valid for `tlv_len` bytes (and must outlive
/// all iteration through `reader`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn warn_tlv_reader_init(
    reader: *mut WarnTlvReader,
    tlv: *const u8,
    tlv_len: usize,
) -> WarnStatus {
    if reader.is_null() || (tlv.is_null() && tlv_len != 0) {
        return WarnStatus::NullPointer;
    }
    unsafe {
        *reader = WarnTlvReader {
            ptr: tlv,
            len: tlv_len,
            cursor: 0,
        }
    };
    WarnStatus::Ok
}

/// Pull the next TLV element into `out`. Returns `WarnStatus_Ok` with `out`
/// filled, `WarnStatus_TlvEnd` when iteration is complete, or a `Tlv*` error.
/// On any non-Ok status the reader is advanced to the end (no infinite loops).
///
/// # Safety
/// `reader` must have been initialised by [`warn_tlv_reader_init`]; `out` must
/// be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn warn_tlv_next(
    reader: *mut WarnTlvReader,
    out: *mut WarnTlvElement,
) -> WarnStatus {
    if reader.is_null() || out.is_null() {
        return WarnStatus::NullPointer;
    }
    let r = unsafe { &mut *reader };
    let blob = unsafe { as_slice(r.ptr, r.len) };
    let start = r.cursor.min(blob.len());
    let remaining = &blob[start..];

    // Step the safe reader once over the not-yet-consumed tail.
    match crate::TlvReader::new(remaining).next() {
        None => {
            r.cursor = r.len;
            WarnStatus::TlvEnd
        }
        Some(Ok(el)) => {
            // A successful parse always consumed a full `kind(1) | len(1) | body`
            // record, so the body length byte tells us exactly how far to advance.
            let body_len = remaining[1] as usize;
            r.cursor = start + 2 + body_len;
            unsafe { *out = element_to_c(el) };
            WarnStatus::Ok
        }
        Some(Err(e)) => {
            r.cursor = r.len;
            e.into()
        }
    }
}

fn element_to_c(el: TlvElement<'_>) -> WarnTlvElement {
    let mut out = WarnTlvElement::default();
    match el {
        TlvElement::Unused => out.kind = WarnTlvKind::Unused,
        TlvElement::HazardName(s) => {
            out.kind = WarnTlvKind::HazardName;
            out.name_ptr = s.as_ptr();
            out.name_len = s.len();
        }
        TlvElement::Polygon(p) => {
            out.kind = WarnTlvKind::Polygon;
            let pts = p.as_slice();
            out.polygon_len = pts.len();
            for (dst, src) in out.polygon.iter_mut().zip(pts) {
                dst.lat = src.lat();
                dst.lon = src.lon();
            }
        }
        TlvElement::Replaces(rp) => {
            out.kind = WarnTlvKind::Replaces;
            let ids = rp.as_slice();
            out.replaces_len = ids.len();
            out.replaces[..ids.len()].copy_from_slice(ids);
        }
        TlvElement::Same(sm) => {
            out.kind = WarnTlvKind::Same;
            let codes = sm.as_slice();
            out.same_len = codes.len();
            out.same[..codes.len()].copy_from_slice(codes);
        }
        TlvElement::Circle(c) => {
            out.kind = WarnTlvKind::Circle;
            out.circle_lat = c.lat;
            out.circle_lon = c.lon;
            out.circle_radius_10m = c.radius_10m;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// TLV building (heap-backed; feature `alloc`)
// ---------------------------------------------------------------------------
//
// These wrap `crate::TlvBuilder` behind an opaque pointer so C can assemble a
// TLV payload (hazard-name strings, polygons, replaces) without sizing a buffer
// up front. Lifecycle: `warn_tlv_builder_new` -> push records -> read with
// `warn_tlv_builder_bytes` -> `warn_tlv_builder_free`. Requires `alloc`.

#[cfg(feature = "alloc")]
mod builder {
    use super::{WarnPolygonPoint, WarnStatus};
    use crate::{Circle, PolygonPoint, TlvBuilder};
    use alloc::boxed::Box;

    /// Allocate a new, empty TLV builder. Returns NULL on allocation failure.
    /// Free it with [`warn_tlv_builder_free`].
    #[unsafe(no_mangle)]
    pub extern "C" fn warn_tlv_builder_new() -> *mut TlvBuilder {
        Box::into_raw(Box::new(TlvBuilder::new()))
    }

    /// Free a builder created by [`warn_tlv_builder_new`]. NULL is a no-op.
    ///
    /// # Safety
    /// `b` must have come from [`warn_tlv_builder_new`] and not be used afterward.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn warn_tlv_builder_free(b: *mut TlvBuilder) {
        if !b.is_null() {
            drop(unsafe { Box::from_raw(b) });
        }
    }

    /// Bytes written so far.
    ///
    /// # Safety
    /// `b` must be a live builder pointer.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn warn_tlv_builder_len(b: *const TlvBuilder) -> usize {
        if b.is_null() {
            return 0;
        }
        unsafe { &*b }.len()
    }

    /// Borrow the TLV blob built so far. Writes the length to `out_len` (may be
    /// NULL) and returns a pointer into the builder. The pointer is valid until
    /// the next mutation or [`warn_tlv_builder_free`]. Returns NULL if `b` is NULL.
    ///
    /// # Safety
    /// `b` must be a live builder pointer; `out_len` NULL or writable.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn warn_tlv_builder_bytes(
        b: *const TlvBuilder,
        out_len: *mut usize,
    ) -> *const u8 {
        if b.is_null() {
            return core::ptr::null();
        }
        let bytes = unsafe { &*b }.as_bytes();
        if !out_len.is_null() {
            unsafe { *out_len = bytes.len() };
        }
        bytes.as_ptr()
    }

    /// Append an `Unused` (kind 0) record.
    ///
    /// # Safety
    /// `b` must be a live builder pointer.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn warn_tlv_builder_unused(b: *mut TlvBuilder) -> WarnStatus {
        if b.is_null() {
            return WarnStatus::NullPointer;
        }
        match unsafe { &mut *b }.unused() {
            Ok(_) => WarnStatus::Ok,
            Err(e) => e.into(),
        }
    }

    /// Append a `HazardName` record from `len` bytes of UTF-8 at `name`. The
    /// bytes are validated as UTF-8 (`WarnStatus_TlvFormat` if not) and copied,
    /// so `name` need not outlive the call.
    ///
    /// # Safety
    /// `name` must be valid for `len` bytes (or NULL iff `len == 0`); `b` live.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn warn_tlv_builder_hazard_name(
        b: *mut TlvBuilder,
        name: *const u8,
        len: usize,
    ) -> WarnStatus {
        if b.is_null() || (name.is_null() && len != 0) {
            return WarnStatus::NullPointer;
        }
        let bytes = unsafe { super::as_slice(name, len) };
        let s = match core::str::from_utf8(bytes) {
            Ok(s) => s,
            Err(_) => return WarnStatus::TlvFormat,
        };
        match unsafe { &mut *b }.hazard_name(s) {
            Ok(_) => WarnStatus::Ok,
            Err(e) => e.into(),
        }
    }

    /// Append a `Polygon` record from `n` points (max 8).
    ///
    /// # Safety
    /// `points` must be valid for `n` elements (or NULL iff `n == 0`); `b` live.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn warn_tlv_builder_polygon(
        b: *mut TlvBuilder,
        points: *const WarnPolygonPoint,
        n: usize,
    ) -> WarnStatus {
        if b.is_null() || (points.is_null() && n != 0) {
            return WarnStatus::NullPointer;
        }
        let src = if n == 0 {
            &[][..]
        } else {
            unsafe { core::slice::from_raw_parts(points, n) }
        };
        let mut pts = [PolygonPoint::new(0, 0); 8];
        if n > pts.len() {
            return WarnStatus::TlvFormat;
        }
        for (dst, s) in pts.iter_mut().zip(src) {
            *dst = PolygonPoint::new(s.lat, s.lon);
        }
        match unsafe { &mut *b }.polygon(&pts[..n]) {
            Ok(_) => WarnStatus::Ok,
            Err(e) => e.into(),
        }
    }

    /// Append a `Replaces` record from `n` alert IDs (max 16).
    ///
    /// # Safety
    /// `ids` must be valid for `n` elements (or NULL iff `n == 0`); `b` live.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn warn_tlv_builder_replaces(
        b: *mut TlvBuilder,
        ids: *const u32,
        n: usize,
    ) -> WarnStatus {
        if b.is_null() || (ids.is_null() && n != 0) {
            return WarnStatus::NullPointer;
        }
        let src = if n == 0 {
            &[][..]
        } else {
            unsafe { core::slice::from_raw_parts(ids, n) }
        };
        match unsafe { &mut *b }.replaces(src) {
            Ok(_) => WarnStatus::Ok,
            Err(e) => e.into(),
        }
    }

    /// Append a `Same` record from `n` SAME codes (max 16).
    ///
    /// # Safety
    /// `codes` must be valid for `n` elements (or NULL iff `n == 0`); `b` live.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn warn_tlv_builder_same(
        b: *mut TlvBuilder,
        codes: *const u32,
        n: usize,
    ) -> WarnStatus {
        if b.is_null() || (codes.is_null() && n != 0) {
            return WarnStatus::NullPointer;
        }
        let src = if n == 0 {
            &[][..]
        } else {
            unsafe { core::slice::from_raw_parts(codes, n) }
        };
        match unsafe { &mut *b }.same(src) {
            Ok(_) => WarnStatus::Ok,
            Err(e) => e.into(),
        }
    }

    /// Append a `Circle` record.
    ///
    /// # Safety
    /// `b` must be live.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn warn_tlv_builder_circle(
        b: *mut TlvBuilder,
        lat: i32,
        lon: i32,
        radius_10m: u16,
    ) -> WarnStatus {
        if b.is_null() {
            return WarnStatus::NullPointer;
        }
        match unsafe { &mut *b }.circle(&Circle::new(lat, lon, radius_10m)) {
            Ok(_) => WarnStatus::Ok,
            Err(e) => e.into(),
        }
    }
}
