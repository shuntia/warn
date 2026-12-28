#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "alloc")]
extern crate alloc;
use core::fmt::Display;

#[cfg(feature = "alloc")]
use alloc::{string::String, string::ToString, vec, vec::Vec};

use ed25519_dalek::{Signature, SignatureError, Signer, SigningKey, VerifyingKey};
use thiserror::Error;
use zerocopy::byteorder::little_endian::{I32 as I32le, U16 as U16le, U32 as U32le, U64 as U64le};
use zerocopy::*;

pub mod codes;
pub mod consts;
pub mod ffi;

#[cfg(all(not(feature = "std"), feature = "panic-handler"))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

/// A `#[global_allocator]` that forwards to the C runtime's `malloc`/`free`, so
/// the `alloc`-based helpers work when this crate is linked as a standalone
/// `no_std` staticlib into a C environment with libc (e.g. ESP-IDF / newlib).
/// Gated behind `libc-alloc`; never active under `std`. See the `libc-alloc`
/// feature in `Cargo.toml`.
#[cfg(all(not(feature = "std"), feature = "libc-alloc"))]
mod libc_alloc {
    use core::alloc::{GlobalAlloc, Layout};
    use core::mem::size_of;
    use core::ptr;

    unsafe extern "C" {
        fn malloc(size: usize) -> *mut u8;
        fn free(ptr: *mut u8);
    }

    struct LibcAlloc;

    unsafe impl GlobalAlloc for LibcAlloc {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let align = layout.align().max(size_of::<usize>());
            // Room for the requested block + alignment slack + the stored base ptr.
            let total = layout.size() + align + size_of::<usize>();
            let base = unsafe { malloc(total) };
            if base.is_null() {
                return ptr::null_mut();
            }
            // Leave a word for the base pointer, then round up to `align`.
            let raw = base as usize + size_of::<usize>();
            let aligned = (raw + align - 1) & !(align - 1);
            let user = aligned as *mut u8;
            unsafe { (user as *mut usize).offset(-1).write(base as usize) };
            user
        }

        unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
            if ptr.is_null() {
                return;
            }
            let base = unsafe { (ptr as *mut usize).offset(-1).read() };
            unsafe { free(base as *mut u8) };
        }
    }

    #[global_allocator]
    static ALLOC: LibcAlloc = LibcAlloc;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WarnPacket<'payload> {
    Alert(Alert<'payload>),
}

/// Reading cursor over a raw TLV blob. Construct one with [`TlvReader::new`] (or via
/// [`Alert::tlvs`]) and iterate it to pull out [`TlvElement`]s.
///
/// To *build* a TLV blob without allocating, use [`TlvWriter`] instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TlvReader<'tlv> {
    /// Offset of current point to read.
    current: usize,
    inner: &'tlv [u8],
}

impl<'tlv> TlvReader<'tlv> {
    /// Begin reading the given raw TLV blob.
    pub fn new(inner: &'tlv [u8]) -> Self {
        Self { current: 0, inner }
    }

    /// The raw bytes this cursor reads from, in their entirety.
    pub fn as_bytes(&self) -> &'tlv [u8] {
        self.inner
    }
}

/// A raw TLV blob becomes a reader.
impl<'tlv> From<&'tlv [u8]> for TlvReader<'tlv> {
    fn from(inner: &'tlv [u8]) -> Self {
        TlvReader::new(inner)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TlvElement<'tlv> {
    /// An unknown TLV with kind 0.
    ///
    /// This usually occurs in 2 situations:
    ///
    /// - Testing placeholder
    /// - Padding residue from non-legitimate generation
    ///
    /// Neither impact the integrity of TLV parsing.
    Unused,
    /// Name of unknown hazard.
    HazardName(&'tlv str),
    // Spec limits to 8 points
    /// Polygon of up to 8 points encoded by lat/lon.
    Polygon(Polygon),
    // Spec limits to 16 alerts
    /// Alerts to replace on client
    Replaces(Replaces),
    // Spec limits to 16 codes
    /// SAME area codes covered by the alert.
    Same(Same),
    /// Epicenter and affected radius of the alert.
    Circle(Circle),
}

#[cfg(feature = "alloc")]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TlvElementOwned {
    /// An unknown TLV with kind 0.
    ///
    /// This usually occurs in 2 situations:
    ///
    /// - Testing placeholder
    /// - Padding residue from non-legitimate generation
    ///
    /// Neither impact the integrity of TLV parsing.
    Unused,
    /// Name of unknown hazard.
    HazardName(String),
    // Spec limits to 8 points
    /// Polygon of up to 8 points encoded by lat/lon.
    Polygon(Polygon),
    // Spec limits to 16 alerts
    /// Alerts to replace on client
    Replaces(Replaces),
    // Spec limits to 16 codes
    /// SAME area codes covered by the alert.
    Same(Same),
    /// Epicenter and affected radius of the alert.
    Circle(Circle),
}

#[cfg(feature = "alloc")]
impl From<TlvElement<'_>> for TlvElementOwned {
    fn from(value: TlvElement<'_>) -> Self {
        match value {
            TlvElement::Unused => TlvElementOwned::Unused,
            TlvElement::HazardName(s) => TlvElementOwned::HazardName(s.to_string()),
            TlvElement::Polygon(p) => TlvElementOwned::Polygon(p),
            TlvElement::Replaces(r) => TlvElementOwned::Replaces(r),
            TlvElement::Same(sm) => TlvElementOwned::Same(sm),
            TlvElement::Circle(c) => TlvElementOwned::Circle(c),
        }
    }
}

/// WARN flags as a bitfield.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Flags(pub(crate) u16);

impl From<ffi::Flags> for Flags {
    fn from(value: ffi::Flags) -> Self {
        Self(value.0)
    }
}

impl Display for Flags {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Flags({:#06x})", self.0)
    }
}

impl From<u16> for Flags {
    fn from(value: u16) -> Self {
        Self(value)
    }
}

impl From<Flags> for u16 {
    fn from(value: Flags) -> Self {
        value.0
    }
}

impl Flags {
    pub fn is_alert(&self) -> bool {
        self.0 & (1 << 15) != 0
    }

    pub fn set_alert(&mut self, alert: bool) {
        if alert {
            self.0 |= 1 << 15;
        } else {
            self.0 &= !(1 << 15);
        }
    }

    pub fn is_update(&self) -> bool {
        self.0 & (1 << 14) != 0
    }

    pub fn set_update(&mut self, update: bool) {
        if update {
            self.0 |= 1 << 14;
        } else {
            self.0 &= !(1 << 14);
        }
    }

    pub fn is_cancel(&self) -> bool {
        self.0 & (1 << 13) != 0
    }

    pub fn set_cancel(&mut self, cancel: bool) {
        if cancel {
            self.0 |= 1 << 13;
        } else {
            self.0 &= !(1 << 13);
        }
    }

    pub fn is_test(&self) -> bool {
        self.0 & (1 << 12) != 0
    }

    pub fn set_test(&mut self, test: bool) {
        if test {
            self.0 |= 1 << 12;
        } else {
            self.0 &= !(1 << 12);
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Polygon {
    inner: [PolygonPoint; 8],
    len: usize,
}

impl Polygon {
    pub fn from_points(points: &[PolygonPoint]) -> Result<Self, TlvError> {
        if points.len() > 8 {
            return Err(TlvError::Format);
        }
        let mut inner = [PolygonPoint::default(); 8];
        inner[..points.len()].copy_from_slice(points);
        Ok(Self {
            inner,
            len: points.len(),
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Replaces {
    inner: [u32; 16],
    len: usize,
}

impl Replaces {
    /// Build from alert IDs. The spec caps this at 16.
    pub fn from_ids(ids: &[u32]) -> Result<Self, TlvError> {
        if ids.len() > 16 {
            return Err(TlvError::Format);
        }
        let mut inner = [0u32; 16];
        inner[..ids.len()].copy_from_slice(ids);
        Ok(Self {
            inner,
            len: ids.len(),
        })
    }

    /// The alert IDs to replace, without the unused tail of the backing array.
    pub fn as_slice(&self) -> &[u32] {
        &self.inner[..self.len]
    }
}

/// Up to 16 SAME area codes (6 digits each, so they fit a `u32`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Same {
    inner: [u32; 16],
    len: usize,
}

impl Same {
    /// Build from SAME codes. The spec caps this at 16.
    pub fn from_codes(codes: &[u32]) -> Result<Self, TlvError> {
        if codes.len() > 16 {
            return Err(TlvError::Format);
        }
        let mut inner = [0u32; 16];
        inner[..codes.len()].copy_from_slice(codes);
        Ok(Self {
            inner,
            len: codes.len(),
        })
    }

    /// The SAME codes, without the unused tail of the backing array.
    pub fn as_slice(&self) -> &[u32] {
        &self.inner[..self.len]
    }
}

impl Polygon {
    /// The polygon vertices, without the unused tail of the backing array.
    pub fn as_slice(&self) -> &[PolygonPoint] {
        &self.inner[..self.len]
    }
}
#[derive(Error, Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TlvError {
    #[error("Invalid size of TLV")]
    Size,
    #[error("Invalid/unknown variant of TLV")]
    Variant,
    #[error("Invalid format of TLV")]
    Format,
}

#[derive(
    FromBytes, IntoBytes, KnownLayout, Immutable, Clone, Copy, Debug, Default, PartialEq, Eq, Hash,
)]
#[repr(C)]
pub struct PolygonPointLayout {
    lat: I32le,
    lon: I32le,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PolygonPoint {
    pub lat: i32,
    pub lon: i32,
}

impl PolygonPoint {
    pub fn new(lat: i32, lon: i32) -> Self {
        Self { lat, lon }
    }

    pub fn lat(&self) -> i32 {
        self.lat
    }

    pub fn lon(&self) -> i32 {
        self.lon
    }
}

impl From<PolygonPointLayout> for PolygonPoint {
    fn from(value: PolygonPointLayout) -> Self {
        Self {
            lat: value.lat.get(),
            lon: value.lon.get(),
        }
    }
}

/// Wire layout of a [`Circle`].
#[derive(
    FromBytes, IntoBytes, KnownLayout, Immutable, Clone, Copy, Debug, Default, PartialEq, Eq, Hash,
)]
#[repr(C)]
pub struct CircleLayout {
    lat: I32le,
    lon: I32le,
    radius_10m: U16le,
}

/// Epicenter (100-nanodegree units) and affected radius (10 m units).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Circle {
    pub lat: i32,
    pub lon: i32,
    pub radius_10m: u16,
}

impl Circle {
    pub fn new(lat: i32, lon: i32, radius_10m: u16) -> Self {
        Self {
            lat,
            lon,
            radius_10m,
        }
    }
}

impl From<CircleLayout> for Circle {
    fn from(value: CircleLayout) -> Self {
        Self {
            lat: value.lat.get(),
            lon: value.lon.get(),
            radius_10m: value.radius_10m.get(),
        }
    }
}

impl From<Circle> for CircleLayout {
    fn from(value: Circle) -> Self {
        Self {
            lat: I32le::new(value.lat),
            lon: I32le::new(value.lon),
            radius_10m: U16le::new(value.radius_10m),
        }
    }
}

/// Builds a TLV blob into a buffer. Recommended size is around 255 bytes.
#[derive(Debug)]
pub struct TlvWriter<'buf> {
    buf: &'buf mut [u8],
    pos: usize,
}

impl<'buf> TlvWriter<'buf> {
    /// Start writing into `buf`.
    pub fn new(buf: &'buf mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Number of bytes written so far.
    pub fn len(&self) -> usize {
        self.pos
    }

    pub fn is_empty(&self) -> bool {
        self.pos == 0
    }

    /// Write one `kind | len | body` record. `body` must be at most 255 bytes
    /// and must fit in the remaining buffer, else [`TlvError::Size`].
    fn push(&mut self, kind: u8, body: &[u8]) -> Result<&mut Self, TlvError> {
        let len = u8::try_from(body.len()).map_err(|_| TlvError::Size)?;
        let end = self.pos + 2 + body.len();
        if end > self.buf.len() {
            return Err(TlvError::Size);
        }
        self.buf[self.pos] = kind;
        self.buf[self.pos + 1] = len;
        self.buf[self.pos + 2..end].copy_from_slice(body);
        self.pos = end;
        Ok(self)
    }

    pub fn _unused(&mut self) -> Result<&mut Self, TlvError> {
        self.push(0, &[])
    }

    /// Append a `HazardName`  record. Names that don't fit are rejected.
    pub fn hazard_name(&mut self, name: &str) -> Result<&mut Self, TlvError> {
        self.push(1, name.as_bytes())
    }

    /// Append a `Polygon` record. The spec caps polygons at 8 points.
    pub fn polygon(&mut self, points: &[PolygonPoint]) -> Result<&mut Self, TlvError> {
        if points.len() > 8 {
            return Err(TlvError::Format);
        }
        let mut body = [0u8; 8 * size_of::<PolygonPointLayout>()];
        let mut n = 0;
        for p in points {
            let layout = PolygonPointLayout {
                lat: I32le::new(p.lat),
                lon: I32le::new(p.lon),
            };
            body[n..n + size_of::<PolygonPointLayout>()].copy_from_slice(layout.as_bytes());
            n += size_of::<PolygonPointLayout>();
        }
        self.push(2, &body[..n])
    }

    /// Append a `Replaces` record. The spec caps this at 16 IDs.
    pub fn replaces(&mut self, ids: &[u32]) -> Result<&mut Self, TlvError> {
        if ids.len() > 16 {
            return Err(TlvError::Format);
        }
        let mut body = [0u8; 16 * size_of::<U32le>()];
        let mut n = 0;
        for id in ids {
            body[n..n + size_of::<U32le>()].copy_from_slice(U32le::new(*id).as_bytes());
            n += size_of::<U32le>();
        }
        self.push(3, &body[..n])
    }

    /// Append a `Same` record. The spec caps this at 16 codes.
    pub fn same(&mut self, codes: &[u32]) -> Result<&mut Self, TlvError> {
        if codes.len() > 16 {
            return Err(TlvError::Format);
        }
        let mut body = [0u8; 16 * size_of::<U32le>()];
        let mut n = 0;
        for c in codes {
            body[n..n + size_of::<U32le>()].copy_from_slice(U32le::new(*c).as_bytes());
            n += size_of::<U32le>();
        }
        self.push(4, &body[..n])
    }

    /// Append a `Circle` record.
    pub fn circle(&mut self, circle: &Circle) -> Result<&mut Self, TlvError> {
        self.push(5, CircleLayout::from(*circle).as_bytes())
    }

    /// Consume the writer and return the buffer it wrote.
    pub fn finish(self) -> &'buf [u8] {
        let full: &'buf [u8] = self.buf;
        &full[..self.pos]
    }
}

/// Heap-backed sibling of [`TlvWriter`] for callers that would rather grow a
/// buffer than size one up front. Same `kind | len | body` records, same 255-byte
/// per-record cap, but it owns a [`Vec`] and never returns [`TlvError::Size`] for
/// a full buffer. Requires the `alloc` (or `std`) feature.
///
/// ```
/// # use warn_proto::TlvBuilder;
/// let mut b = TlvBuilder::new();
/// b.hazard_name("Earthquake").unwrap();
/// let bytes = b.into_bytes();
/// assert_eq!(&bytes[..2], &[1, 10]); // kind=1 (HazardName), len=10
/// ```
#[cfg(feature = "alloc")]
#[derive(Debug, Default, Clone, PartialEq, Eq, Hash)]
pub struct TlvBuilder {
    buf: Vec<u8>,
}

#[cfg(feature = "alloc")]
impl TlvBuilder {
    /// A new, empty builder.
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// A new builder that preallocates `cap` bytes.
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    /// Bytes written so far.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// The TLV blob built so far.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    /// Consume the builder and return the owned TLV blob.
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    /// Append a `kind | len | body` record. `body` must be at most 255 bytes,
    /// else [`TlvError::Size`].
    fn push(&mut self, kind: u8, body: &[u8]) -> Result<&mut Self, TlvError> {
        let len = u8::try_from(body.len()).map_err(|_| TlvError::Size)?;
        self.buf.push(kind);
        self.buf.push(len);
        self.buf.extend_from_slice(body);
        Ok(self)
    }

    /// Append an `Unused` (kind 0) record.
    pub fn unused(&mut self) -> Result<&mut Self, TlvError> {
        self.push(0, &[])
    }

    /// Append a `HazardName` record from a UTF-8 string.
    pub fn hazard_name(&mut self, name: &str) -> Result<&mut Self, TlvError> {
        self.push(1, name.as_bytes())
    }

    /// Append a `Polygon` record. The spec caps polygons at 8 points.
    pub fn polygon(&mut self, points: &[PolygonPoint]) -> Result<&mut Self, TlvError> {
        if points.len() > 8 {
            return Err(TlvError::Format);
        }
        let mut body = [0u8; 8 * size_of::<PolygonPointLayout>()];
        let mut n = 0;
        for p in points {
            let layout = PolygonPointLayout {
                lat: I32le::new(p.lat),
                lon: I32le::new(p.lon),
            };
            body[n..n + size_of::<PolygonPointLayout>()].copy_from_slice(layout.as_bytes());
            n += size_of::<PolygonPointLayout>();
        }
        self.push(2, &body[..n])
    }

    /// Append a `Replaces` record. The spec caps this at 16 IDs.
    pub fn replaces(&mut self, ids: &[u32]) -> Result<&mut Self, TlvError> {
        if ids.len() > 16 {
            return Err(TlvError::Format);
        }
        let mut body = [0u8; 16 * size_of::<U32le>()];
        let mut n = 0;
        for id in ids {
            body[n..n + size_of::<U32le>()].copy_from_slice(U32le::new(*id).as_bytes());
            n += size_of::<U32le>();
        }
        self.push(3, &body[..n])
    }

    /// Append a `Same` record. The spec caps this at 16 codes.
    pub fn same(&mut self, codes: &[u32]) -> Result<&mut Self, TlvError> {
        if codes.len() > 16 {
            return Err(TlvError::Format);
        }
        let mut body = [0u8; 16 * size_of::<U32le>()];
        let mut n = 0;
        for c in codes {
            body[n..n + size_of::<U32le>()].copy_from_slice(U32le::new(*c).as_bytes());
            n += size_of::<U32le>();
        }
        self.push(4, &body[..n])
    }

    /// Append a `Circle` record.
    pub fn circle(&mut self, circle: &Circle) -> Result<&mut Self, TlvError> {
        self.push(5, CircleLayout::from(*circle).as_bytes())
    }
}

impl<'tlv> Iterator for TlvReader<'tlv> {
    type Item = Result<TlvElement<'tlv>, TlvError>;

    fn next(&mut self) -> Option<Self::Item> {
        let content_idx = self.current + 2;
        let kind = *self.inner.get(self.current)?;
        let size = *self.inner.get(self.current + 1)? as usize;
        if self.inner.len() - self.current < size + 2 {
            //Move iterator to end to prevent further element generation
            self.current = self.inner.len();
            return Some(Err(TlvError::Size));
        }
        let element = match kind {
            // Unused
            0 => {
                if size != 0 {
                    Some(Err(TlvError::Format))
                } else {
                    Some(Ok(TlvElement::Unused))
                }
            }
            // Hazard name(UTF-8)
            1 => Some(
                match str::from_utf8(&self.inner[content_idx..content_idx + size]) {
                    Ok(s) => Ok(TlvElement::HazardName(s)),
                    Err(_) => Err(TlvError::Format),
                },
            ),
            // Polygon of affected area
            2 => {
                // Spec caps a polygon at 8 points;
                if size > 8 * size_of::<PolygonPointLayout>()
                    || !size.is_multiple_of(size_of::<PolygonPointLayout>())
                {
                    Some(Err(TlvError::Format))
                } else {
                    match <[PolygonPointLayout]>::ref_from_bytes(
                        &self.inner[content_idx..content_idx + size],
                    ) {
                        Ok(layouts) => {
                            let mut points = [PolygonPoint::default(); 8];
                            for (dst, src) in points.iter_mut().zip(layouts) {
                                *dst = (*src).into();
                            }
                            Some(Ok(TlvElement::Polygon(Polygon {
                                len: layouts.len(),
                                inner: points,
                            })))
                        }
                        Err(_) => Some(Err(TlvError::Format)),
                    }
                }
            }
            // Alerts this one replaces
            3 => {
                if size > 16 * size_of::<U32le>() || !size.is_multiple_of(size_of::<U32le>()) {
                    Some(Err(TlvError::Format))
                } else {
                    match <[U32le]>::ref_from_bytes(&self.inner[content_idx..content_idx + size]) {
                        Ok(ids) => {
                            let mut replaces = [0u32; 16];
                            for (dst, src) in replaces.iter_mut().zip(ids) {
                                *dst = src.get();
                            }
                            Some(Ok(TlvElement::Replaces(Replaces {
                                len: ids.len(),
                                inner: replaces,
                            })))
                        }
                        Err(_) => Some(Err(TlvError::Format)),
                    }
                }
            }
            // SAME area codes
            4 => {
                if size > 16 * size_of::<U32le>() || !size.is_multiple_of(size_of::<U32le>()) {
                    Some(Err(TlvError::Format))
                } else {
                    match <[U32le]>::ref_from_bytes(&self.inner[content_idx..content_idx + size]) {
                        Ok(codes) => {
                            let mut same = [0u32; 16];
                            for (dst, src) in same.iter_mut().zip(codes) {
                                *dst = src.get();
                            }
                            Some(Ok(TlvElement::Same(Same {
                                len: codes.len(),
                                inner: same,
                            })))
                        }
                        Err(_) => Some(Err(TlvError::Format)),
                    }
                }
            }
            // Epicenter and affected radius
            5 => {
                if size != size_of::<CircleLayout>() {
                    Some(Err(TlvError::Format))
                } else {
                    match CircleLayout::ref_from_bytes(&self.inner[content_idx..content_idx + size])
                    {
                        Ok(layout) => Some(Ok(TlvElement::Circle((*layout).into()))),
                        Err(_) => Some(Err(TlvError::Format)),
                    }
                }
            }
            _ => Some(Err(TlvError::Variant)),
        };
        self.current += size + 2;
        element
    }
}

/// WARN alert.
///
/// This version avoids as much allocation as possible and is supposed to work without allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Alert<'tlv> {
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
    pub tlv: &'tlv [u8],
    pub key_id: u32,
    pub sig: [u8; 64],
}

/// Owned WARN alert.
#[cfg(feature = "alloc")]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AlertOwned {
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
    pub tlv: Vec<TlvElementOwned>,
    pub key_id: u32,
    pub sig: [u8; 64],
}

#[cfg(feature = "alloc")]
impl From<Alert<'_>> for AlertOwned {
    fn from(value: Alert<'_>) -> Self {
        let tlv = value
            .tlvs()
            .map(|e| e.map(TlvElementOwned::from))
            .collect::<Result<Vec<_>, _>>()
            .unwrap_or_default();
        Self {
            flags: value.flags,
            timestamp_s: value.timestamp_s,
            event_id: value.event_id,
            seq: value.seq,
            hazard_major: value.hazard_major,
            hazard_minor: value.hazard_minor,
            urgency: value.urgency,
            severity: value.severity,
            certainty: value.certainty,
            response: value.response,
            onset_s: value.onset_s,
            expiry_s: value.expiry_s,
            tlv,
            key_id: value.key_id,
            sig: value.sig,
        }
    }
}

impl<'tlv> Alert<'tlv> {
    /// A reading cursor over this alert's TLV blob.
    pub fn tlvs(&self) -> TlvReader<'tlv> {
        TlvReader::new(self.tlv)
    }
}

/// Layout of the ALERT fields.
#[derive(
    FromBytes, IntoBytes, Immutable, KnownLayout, Debug, Clone, Copy, Default, PartialEq, Eq, Hash,
)]
#[repr(C)]
#[doc(hidden)]
struct AlertFixed {
    flags: U16le,
    timestamp_s: U64le,
    event_id: U32le,
    seq: U16le,
    hazard_major: u8,
    hazard_minor: u8,
    urgency: u8,
    severity: u8,
    certainty: u8,
    response: u8,
    onset_s: U64le,
    expiry_s: U64le,
}

#[derive(TryFromBytes, Immutable, KnownLayout, Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(C)]
#[doc(hidden)]
struct AncestralWarnPrefix {
    magic: [u8; 4],
    v_major: u8,
    v_minor: u8,
}

#[derive(TryFromBytes, Immutable, KnownLayout, Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(C)]
#[doc(hidden)]
struct AncestralWarnSuffix {
    key_id: U32le,
    sig: [u8; 64],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AncestralWarn<'payload> {
    full_payload: &'payload [u8],
    magic: [u8; 4],
    v_major: u8,
    v_minor: u8,
    unknown: &'payload [u8],
    key_id: u32,
    sig: [u8; 64],
}

impl<'payload> AncestralWarn<'payload> {
    /// The 4-byte magic of this unverified packet (should be `b"WARN"`).
    pub fn magic(&self) -> [u8; 4] {
        self.magic
    }

    /// Whether the magic matches the expected `WARN` tag. A `false` here means
    /// the bytes are almost certainly not a WARN packet at all.
    pub fn has_valid_magic(&self) -> bool {
        self.magic == *b"WARN"
    }

    /// Protocol version advertised by this unverified packet.
    pub fn version(&self) -> consts::Version {
        consts::Version {
            major: self.v_major,
            minor: self.v_minor,
        }
    }

    /// Whether this crate's major version can decode the advertised one.
    pub fn is_supported(&self) -> bool {
        self.v_major == consts::VERSION.major
    }

    /// The signing key id this unverified packet claims to be signed with.
    pub fn key_id(&self) -> u32 {
        self.key_id
    }

    /// The raw ed25519 signature carried by this unverified packet. It is *not*
    /// checked here; verification happens in [`AncestralWarn::upgrade_with`].
    pub fn signature(&self) -> [u8; 64] {
        self.sig
    }

    /// The unverified body between the prefix and the signature suffix. For a
    /// version this crate understands this is the encoded packet payload (e.g.
    /// the `AlertFixed` header followed by the TLV blob).
    pub fn body(&self) -> &'payload [u8] {
        self.unknown
    }

    /// Parse this packet's ALERT header **without verifying its signature**.
    ///
    /// Returns `Some` only when the packet advertises the ALERT type (the high
    /// flag bit) and its fixed header decodes. The resulting [`Alert`]'s fields
    /// — `event_id`, `seq`, hazard, epicenter, etc. — come straight off the wire
    /// and are **not** authenticated; use this only to triage/route a packet
    /// (e.g. index it by `event_id`) before a verifying [`AncestralWarn::upgrade_with`].
    /// Returns `None` for non-ALERT packets or bodies too short to frame one.
    pub fn peek_alert(&self) -> Option<Alert<'payload>> {
        match self.upgrade_unchecked() {
            Ok(WarnPacket::Alert(a)) => Some(a),
            Err(_) => None,
        }
    }
}

#[derive(Error, Debug)]
/// Error expressing reason why an AncestralWarn struct could not be parsed to a WarnPacket.
pub enum UpgradeError {
    #[error("Magic: WARN was not set.")]
    Magic,
    #[error("Unknown major version: {0}")]
    MajorVersion(u8),
    // Not `#[from]`: `signature::Error` only implements `core::error::Error`
    // under its `std` feature, so an automatic `#[source]` would break `no_std`.
    // `Display` is always available, so `{0}` is fine; the `From` impl is below.
    #[error("Faulty signature or body: {0}")]
    Signature(SignatureError),
    #[error("Failed to decode content from bytes: {0}")]
    Decode(#[from] DecodeError),
    #[error("Todo")]
    Todo,
}

impl From<SignatureError> for UpgradeError {
    fn from(e: SignatureError) -> Self {
        UpgradeError::Signature(e)
    }
}

#[derive(Error, Debug, Clone, Copy, PartialEq, Eq, Hash)]
/// Error expressing potentially unsafe transmutation.
pub enum DecodeError {
    #[error("Unsafe size.")]
    Size,
    #[error("Illegal alignment.")]
    Alignment,
    #[error("Invalid content.")]
    Validity,
}

#[derive(Error, Debug, Clone, Copy, PartialEq, Eq, Hash)]
/// Error returned when encoding a packet into a caller-supplied buffer.
pub enum EncodeError {
    #[error("Output buffer too small.")]
    Size,
}

impl<'payload> TryFrom<&'payload [u8]> for AncestralWarn<'payload> {
    type Error = DecodeError;

    fn try_from(value: &'payload [u8]) -> Result<Self, Self::Error> {
        if value.len() < 6 {
            return Err(DecodeError::Size);
        }
        let (prefix, rest) =
            AncestralWarnPrefix::try_ref_from_prefix(value).map_err(|e| match e {
                ConvertError::Size(_) => DecodeError::Size,
                ConvertError::Validity(_) => DecodeError::Validity,
                ConvertError::Alignment(_) => DecodeError::Alignment,
            })?;
        let (body, suffix) =
            AncestralWarnSuffix::try_ref_from_suffix(rest).map_err(|e| match e {
                ConvertError::Size(_) => DecodeError::Size,
                ConvertError::Validity(_) => DecodeError::Validity,
                ConvertError::Alignment(_) => DecodeError::Alignment,
            })?;
        Ok(AncestralWarn {
            full_payload: value,
            magic: prefix.magic,
            v_major: prefix.v_major,
            v_minor: prefix.v_minor,
            unknown: body,
            key_id: suffix.key_id.get(),
            sig: suffix.sig,
        })
    }
}

impl<'payload> AncestralWarn<'payload> {
    #[inline]
    /// Verify signature and upgrade packet
    ///
    /// NOTE: AncestralWarn does not manage keys.
    pub fn upgrade_with(self, key: &VerifyingKey) -> Result<WarnPacket<'payload>, UpgradeError> {
        // Assertions
        // Magic
        if self.magic != *b"WARN" {
            return Err(UpgradeError::Magic);
        }

        // Version
        if self.v_major != consts::VERSION.major {
            return Err(UpgradeError::MajorVersion(self.v_major));
        }

        // Signature
        let sig = Signature::from_bytes(&self.sig);
        let signed_payload = &self.full_payload[..self.full_payload.len() - 64];
        if let Err(e) = key.verify_strict(signed_payload, &sig) {
            return Err(UpgradeError::Signature(e));
        };

        self.upgrade_unchecked()
    }

    #[inline]
    #[doc(hidden)]
    /// Upgrade AncestralWarn into an actual WARN packet without verifying the signature.
    /// zerocopy checks for memory safety, but this function does not verify the signature.
    ///
    /// NOTE: This does NOT check if the packet is valid. If you intend to use this method, you have
    /// been warned.
    fn upgrade_unchecked(self) -> Result<WarnPacket<'payload>, UpgradeError> {
        if U16le::try_ref_from_prefix(self.unknown)
            .map_err(|e| match e {
                ConvertError::Size(_) => DecodeError::Size,
                ConvertError::Validity(_) => DecodeError::Validity,
                ConvertError::Alignment(_) => DecodeError::Alignment,
            })?
            .0
            .get()
            & 1 << 15
            == 0
        {
            return Err(UpgradeError::Todo);
        };
        let (f, tlv) = AlertFixed::try_ref_from_prefix(self.unknown).map_err(|e| match e {
            ConvertError::Size(_) => DecodeError::Size,
            ConvertError::Validity(_) => DecodeError::Validity,
            ConvertError::Alignment(_) => DecodeError::Alignment,
        })?;

        Ok(WarnPacket::Alert(Alert {
            flags: f.flags.get().into(),
            timestamp_s: f.timestamp_s.get(),
            event_id: f.event_id.get(),
            seq: f.seq.get(),
            hazard_major: f.hazard_major,
            hazard_minor: f.hazard_minor,
            urgency: f.urgency,
            severity: f.severity,
            certainty: f.certainty,
            response: f.response,
            onset_s: f.onset_s.get(),
            expiry_s: f.expiry_s.get(),
            tlv,
            key_id: self.key_id,
            sig: self.sig,
        }))
    }
}

impl Alert<'_> {
    /// `magic(4) | v_major(1) | v_minor(1)`
    const PREFIX_LEN: usize = 6;
    /// Ed25519 signature length.
    const SIG_LEN: usize = 64;

    /// Total size of this alert once encoded, in bytes.
    pub fn encoded_len(&self) -> usize {
        Self::PREFIX_LEN
            + size_of::<AlertFixed>()
            + self.tlv.len()
            + size_of::<U32le>()
            + Self::SIG_LEN
    }

    /// Encode and sign this alert into a caller-supplied buffer, allocating
    /// nothing. Returns the written prefix of `buf`, or [`EncodeError::Size`]
    /// if `buf` is shorter than [`Alert::encoded_len`].
    pub fn encode_into<'b>(
        &self,
        buf: &'b mut [u8],
        signing_key: &SigningKey,
    ) -> Result<&'b [u8], EncodeError> {
        let total = self.encoded_len();
        if buf.len() < total {
            return Err(EncodeError::Size);
        }
        let fixed = self.fixed();

        let mut n = 0;
        let mut put = |bytes: &[u8]| {
            buf[n..n + bytes.len()].copy_from_slice(bytes);
            n += bytes.len();
        };
        put(b"WARN");
        put(&[consts::VERSION.major, consts::VERSION.minor]);
        put(fixed.as_bytes());
        put(self.tlv);
        put(U32le::new(self.key_id).as_bytes());

        // Sign everything written so far, then append the signature.
        let sig: Signature = signing_key.sign(&buf[..n]);
        buf[n..n + Self::SIG_LEN].copy_from_slice(&sig.to_bytes());
        n += Self::SIG_LEN;

        Ok(&buf[..n])
    }

    /// Convenience wrapper around [`Alert::encode_into`] that allocates the
    /// output `Vec` for callers that do not need the no-alloc path.
    ///
    /// Requires the `alloc` (or `std`) feature. `no_std`-without-`alloc` callers
    /// should use [`Alert::encode_into`] with a caller-supplied buffer.
    #[cfg(feature = "alloc")]
    pub fn to_bytes(&self, signing_key: &SigningKey) -> Vec<u8> {
        let mut buf = vec![0u8; self.encoded_len()];
        let len = self
            .encode_into(&mut buf, signing_key)
            .expect("buffer sized via encoded_len")
            .len();
        buf.truncate(len);
        buf
    }

    fn fixed(&self) -> AlertFixed {
        AlertFixed {
            flags: U16le::new(self.flags.into()),
            timestamp_s: U64le::new(self.timestamp_s),
            event_id: U32le::new(self.event_id),
            seq: U16le::new(self.seq),
            hazard_major: self.hazard_major,
            hazard_minor: self.hazard_minor,
            urgency: self.urgency,
            severity: self.severity,
            certainty: self.certainty,
            response: self.response,
            onset_s: U64le::new(self.onset_s),
            expiry_s: U64le::new(self.expiry_s),
        }
    }

    pub fn decode_with<'a>(bytes: &'a [u8], key: &VerifyingKey) -> Result<Alert<'a>, UpgradeError> {
        match AncestralWarn::try_from(bytes)?.upgrade_with(key)? {
            WarnPacket::Alert(a) => Ok(a),
        }
    }

    pub fn decode_unchecked(bytes: &[u8]) -> Result<Alert<'_>, UpgradeError> {
        match AncestralWarn::try_from(bytes)?.upgrade_unchecked()? {
            WarnPacket::Alert(a) => Ok(a),
        }
    }
}

// ---------------------------------------------------------------------------
// Human-readable formatting
// ---------------------------------------------------------------------------
//
// `Display` renders a compact one-line summary by default and an indented,
// multi-line view under the alternate flag (`{:#}`). `Debug` is derived on every
// type, so `{:?}` / pretty `{:#?}` work too. This is all `core::fmt`, so it works
// in `no_std`; turning it into an owned `String` needs the `alloc` feature (or
// use the no-alloc `warn_alert_format` C helper, which formats into a buffer).

impl core::fmt::Display for consts::Version {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

impl core::fmt::Display for PolygonPoint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "({}, {})", self.lat, self.lon)
    }
}

impl core::fmt::Display for Polygon {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("[")?;
        for (i, p) in self.as_slice().iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{p}")?;
        }
        f.write_str("]")
    }
}

impl core::fmt::Display for Replaces {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("[")?;
        for (i, id) in self.as_slice().iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "0x{id:08x}")?;
        }
        f.write_str("]")
    }
}

impl core::fmt::Display for Same {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("[")?;
        for (i, c) in self.as_slice().iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{c:06}")?;
        }
        f.write_str("]")
    }
}

impl core::fmt::Display for Circle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "(({}, {}), r={}x10m)",
            self.lat, self.lon, self.radius_10m
        )
    }
}

impl core::fmt::Display for TlvElement<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            TlvElement::Unused => f.write_str("Unused"),
            TlvElement::HazardName(s) => write!(f, "HazardName({s:?})"),
            TlvElement::Polygon(p) => write!(f, "Polygon{p}"),
            TlvElement::Replaces(r) => write!(f, "Replaces{r}"),
            TlvElement::Same(sm) => write!(f, "Same{sm}"),
            TlvElement::Circle(c) => write!(f, "Circle{c}"),
        }
    }
}

impl core::fmt::Display for TlvElementOwned {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            TlvElementOwned::Unused => f.write_str("Unused"),
            TlvElementOwned::HazardName(s) => write!(f, "HazardName({s:?})"),
            TlvElementOwned::Polygon(p) => write!(f, "Polygon{p}"),
            TlvElementOwned::Replaces(r) => write!(f, "Replaces{r}"),
            TlvElementOwned::Same(sm) => write!(f, "Same{sm}"),
            TlvElementOwned::Circle(c) => write!(f, "Circle{c}"),
        }
    }
}

impl core::fmt::Display for Alert<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if f.alternate() {
            writeln!(f, "WARN v{} ALERT", consts::VERSION)?;
            writeln!(f, "  event_id : 0x{:08x}", self.event_id)?;
            writeln!(f, "  seq      : {}", self.seq)?;
            writeln!(f, "  flags    : {}", self.flags)?;
            writeln!(
                f,
                "  hazard   : {}.{}",
                self.hazard_major, self.hazard_minor
            )?;
            writeln!(f, "  urgency  : {}", self.urgency)?;
            writeln!(f, "  severity : {}", self.severity)?;
            writeln!(f, "  certainty: {}", self.certainty)?;
            writeln!(f, "  response : {}", self.response)?;
            writeln!(f, "  timestamp: {} s", self.timestamp_s)?;
            writeln!(f, "  onset    : {} s", self.onset_s)?;
            writeln!(f, "  expiry   : {} s", self.expiry_s)?;
            writeln!(f, "  key_id   : 0x{:08x}", self.key_id)?;
            write!(f, "  tlv      : {} byte(s)", self.tlv.len())?;
            for el in self.tlvs() {
                f.write_str("\n    ")?;
                match el {
                    Ok(e) => write!(f, "{e}")?,
                    Err(e) => write!(f, "<tlv error: {e}>")?,
                }
            }
            Ok(())
        } else {
            write!(
                f,
                "WARN v{} ALERT event=0x{:08x} seq={} flags={} hazard={}.{} \
                 urg={} sev={} cert={} resp={} ts={} key=0x{:08x} tlv[{}B]",
                consts::VERSION,
                self.event_id,
                self.seq,
                self.flags,
                self.hazard_major,
                self.hazard_minor,
                self.urgency,
                self.severity,
                self.certainty,
                self.response,
                self.timestamp_s,
                self.key_id,
                self.tlv.len(),
            )?;
            for el in self.tlvs() {
                match el {
                    Ok(e) => write!(f, " {e}")?,
                    Err(e) => write!(f, " <tlv error: {e}>")?,
                }
            }
            Ok(())
        }
    }
}

impl core::fmt::Display for AlertOwned {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if f.alternate() {
            writeln!(f, "WARN v{} ALERT", consts::VERSION)?;
            writeln!(f, "  event_id : 0x{:08x}", self.event_id)?;
            writeln!(f, "  seq      : {}", self.seq)?;
            writeln!(f, "  flags    : {}", self.flags)?;
            writeln!(
                f,
                "  hazard   : {}.{}",
                self.hazard_major, self.hazard_minor
            )?;
            writeln!(f, "  urgency  : {}", self.urgency)?;
            writeln!(f, "  severity : {}", self.severity)?;
            writeln!(f, "  certainty: {}", self.certainty)?;
            writeln!(f, "  response : {}", self.response)?;
            writeln!(f, "  timestamp: {} s", self.timestamp_s)?;
            writeln!(f, "  onset    : {} s", self.onset_s)?;
            writeln!(f, "  expiry   : {} s", self.expiry_s)?;
            writeln!(f, "  key_id   : 0x{:08x}", self.key_id)?;
            write!(f, "  tlv      : {} byte(s)", self.tlv.len())?;
            for el in self.tlv.iter() {
                write!(f, "\n    {el}")?;
            }
            Ok(())
        } else {
            write!(
                f,
                "WARN v{} ALERT event=0x{:08x} seq={} flags={} hazard={}.{} \
                 urg={} sev={} cert={} resp={} ts={} key=0x{:08x} tlv[{}B]",
                consts::VERSION,
                self.event_id,
                self.seq,
                self.flags,
                self.hazard_major,
                self.hazard_minor,
                self.urgency,
                self.severity,
                self.certainty,
                self.response,
                self.timestamp_s,
                self.key_id,
                self.tlv.len(),
            )?;
            for el in self.tlv.iter() {
                write!(f, " {el}")?;
            }
            Ok(())
        }
    }
}

impl core::fmt::Display for WarnPacket<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            WarnPacket::Alert(a) => {
                if f.alternate() {
                    write!(f, "{a:#}")
                } else {
                    write!(f, "{a}")
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
