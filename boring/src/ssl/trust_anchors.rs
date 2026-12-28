use super::{SslContextBuilder, SslRef};
use crate::error::ErrorStack;
use crate::util::DebugBytes;
use std::cell::RefCell;
use std::fmt;
/// A serialized list of trust-anchor IDs.
#[derive(Clone)]
pub struct TrustAnchorIdList<T>(T);

/// An owned serialized list of trust-anchor IDs.
pub type OwnedTrustAnchorIdList = TrustAnchorIdList<Box<[u8]>>;

/// A borrowed serialized list of trust-anchor IDs.
pub type BorrowedTrustAnchorIdList<'a> = TrustAnchorIdList<&'a [u8]>;

impl<T: AsRef<[u8]>> fmt::Debug for TrustAnchorIdList<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ids = DebugIds(RefCell::new(self.into_iter()));

        let mut debug = f.debug_struct("TrustAnchorIdList");
        debug.field("ids", &ids);
        let trailing = ids.0.borrow().inner;
        if !trailing.is_empty() {
            debug.field("trailing", &DebugBytes::new(trailing));
        }
        debug.finish()
    }
}

struct DebugIds<'a>(RefCell<TrustAnchorIdListIter<'a>>);

impl fmt::Debug for DebugIds<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.0.borrow_mut().by_ref().map(DebugRelativeOid))
            .finish()
    }
}

struct DebugRelativeOid<'a>(&'a [u8]);

impl fmt::Debug for DebugRelativeOid<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // DER relative OIDs are minimally encoded base-128 components.
        // Validate the entire ID before writing a partial representation.
        let components = self.0.split_inclusive(|byte| byte & 0x80 == 0);
        let mut overflow = false;
        for component in components.clone() {
            if component[0] == 0x80 || component.last().unwrap() & 0x80 != 0 {
                return InvalidRelativeOid(DebugBytes::new(self.0)).fmt(f);
            }
            overflow |= component.len() > 10 || (component.len() == 10 && component[0] > 0x81);
        }
        if overflow {
            return RelativeOidBytes(DebugBytes::new(self.0)).fmt(f);
        }
        for (i, component) in components.enumerate() {
            if i != 0 {
                f.write_str(".")?;
            }
            let value = component
                .iter()
                .fold(0u64, |n, b| n << 7 | u64::from(b & 0x7f));
            write!(f, "{value}")?;
        }
        Ok(())
    }
}

struct RelativeOidBytes<'a>(DebugBytes<'a>);

impl fmt::Debug for RelativeOidBytes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RelativeOidBytes").field(&self.0).finish()
    }
}

struct InvalidRelativeOid<'a>(DebugBytes<'a>);

impl fmt::Debug for InvalidRelativeOid<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("InvalidRelativeOid").field(&self.0).finish()
    }
}

impl TrustAnchorIdList<Box<[u8]>> {
    /// Serializes trust-anchor IDs as non-empty, `u8`-length-prefixed byte strings.
    ///
    /// An empty list is valid and may be used to signal support for the trust-anchor retry flow
    /// without requesting a specific trust anchor. BoringSSL validates the binary format of each
    /// trust-anchor ID when the list is applied to an SSL context or connection.
    pub fn new<T: AsRef<[u8]>>(ids: &[T]) -> Result<Self, TrustAnchorIdListError> {
        let mut encoded = Vec::new();
        for (index, id) in ids.iter().enumerate() {
            let id = id.as_ref();
            if id.is_empty() {
                return Err(TrustAnchorIdListError(
                    TrustAnchorIdListErrorKind::EmptyId { index },
                ));
            }
            if id.len() > u8::MAX as usize {
                return Err(TrustAnchorIdListError(
                    TrustAnchorIdListErrorKind::IdTooLong {
                        index,
                        len: id.len(),
                    },
                ));
            }

            encoded
                .len()
                .checked_add(1)
                .and_then(|len| len.checked_add(id.len()))
                .ok_or(TrustAnchorIdListError(
                    TrustAnchorIdListErrorKind::LengthOverflow,
                ))?;
            encoded.push(id.len() as u8);
            encoded.extend_from_slice(id);
        }

        Ok(Self(encoded.into_boxed_slice()))
    }
}

impl<'a> TrustAnchorIdList<&'a [u8]> {
    /// Borrows a serialized trust-anchor ID list after validating its framing.
    pub fn from_bytes(bytes: &'a [u8]) -> Result<Self, TrustAnchorIdListError> {
        let mut remaining = bytes;
        let mut index = 0;
        while !remaining.is_empty() {
            let id_len = usize::from(remaining[0]);
            remaining = &remaining[1..];
            if id_len == 0 {
                return Err(TrustAnchorIdListError(
                    TrustAnchorIdListErrorKind::EmptyId { index },
                ));
            }
            if id_len > remaining.len() {
                return Err(TrustAnchorIdListError(
                    TrustAnchorIdListErrorKind::TruncatedId {
                        index,
                        declared: id_len,
                        remaining: remaining.len(),
                    },
                ));
            }

            remaining = &remaining[id_len..];
            index += 1;
        }

        Ok(Self::from_bytes_unchecked(bytes))
    }

    /// Borrows a serialized trust-anchor ID list without validating its framing.
    ///
    /// Iteration stops before the first malformed ID. The [`Debug`] implementation indicates
    /// malformed input with a `trailing` field containing the unparsed bytes.
    #[must_use]
    pub fn from_bytes_unchecked(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// Copies this list into an owned list.
    #[must_use]
    pub fn to_owned(&self) -> OwnedTrustAnchorIdList {
        TrustAnchorIdList(self.0.into())
    }
}

impl<T: AsRef<[u8]>> TrustAnchorIdList<T> {
    /// Returns the serialized trust-anchor ID list.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_ref()
    }

    /// Borrows this list's serialized representation.
    #[must_use]
    pub fn as_ref(&self) -> BorrowedTrustAnchorIdList<'_> {
        TrustAnchorIdList(self.as_bytes())
    }

    /// Returns an iterator over the trust-anchor IDs in this list.
    ///
    /// For a list constructed without validation, iteration stops before the first malformed ID.
    pub fn iter(&self) -> TrustAnchorIdListIter<'_> {
        TrustAnchorIdListIter {
            inner: self.as_bytes(),
        }
    }
}

impl<'a, T: AsRef<[u8]>> IntoIterator for &'a TrustAnchorIdList<T> {
    type Item = &'a [u8];
    type IntoIter = TrustAnchorIdListIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// An iterator over the IDs in a [`TrustAnchorIdList`].
pub struct TrustAnchorIdListIter<'a> {
    inner: &'a [u8],
}

impl<'a> Iterator for TrustAnchorIdListIter<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        if self.inner.is_empty() {
            return None;
        }

        let len = usize::from(self.inner[0]);
        if len == 0 || len > self.inner.len() - 1 {
            return None;
        }

        let id = &self.inner[1..1 + len];
        self.inner = &self.inner[1 + len..];
        Some(id)
    }
}

impl std::iter::FusedIterator for TrustAnchorIdListIter<'_> {}

/// An error encountered while constructing a [`TrustAnchorIdList`].
#[derive(Debug)]
pub struct TrustAnchorIdListError(TrustAnchorIdListErrorKind);

#[derive(Debug)]
enum TrustAnchorIdListErrorKind {
    EmptyId {
        index: usize,
    },
    IdTooLong {
        index: usize,
        len: usize,
    },
    TruncatedId {
        index: usize,
        declared: usize,
        remaining: usize,
    },
    LengthOverflow,
}

impl fmt::Display for TrustAnchorIdListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            TrustAnchorIdListErrorKind::EmptyId { index } => {
                write!(f, "trust-anchor ID at index {index} must not be empty")
            }
            TrustAnchorIdListErrorKind::IdTooLong { index, len } => write!(
                f,
                "trust-anchor ID at index {index} is {len} bytes, exceeding the maximum of {} bytes",
                u8::MAX
            ),
            TrustAnchorIdListErrorKind::TruncatedId {
                index,
                declared,
                remaining,
            } => write!(
                f,
                "trust-anchor ID at index {index} declares length {declared}, but remaining data length is {remaining}"
            ),
            TrustAnchorIdListErrorKind::LengthOverflow => {
                f.write_str("encoded trust-anchor ID list length overflowed usize")
            }
        }
    }
}

impl std::error::Error for TrustAnchorIdListError {}

impl SslContextBuilder {
    /// Applies a serialized list of requested trust anchor IDs.
    pub fn set_requested_trust_anchor_list(
        &mut self,
        ids: &TrustAnchorIdList<impl AsRef<[u8]>>,
    ) -> Result<(), ErrorStack> {
        self.set_requested_trust_anchors(ids.as_bytes())
    }
    /// Applies a serialized list of available trust anchor IDs.
    pub fn set_available_trust_anchor_list(
        &mut self,
        ids: &TrustAnchorIdList<impl AsRef<[u8]>>,
    ) -> Result<(), ErrorStack> {
        self.set_available_trust_anchors(ids.as_bytes())
    }
}
impl SslRef {
    /// Applies a serialized list of requested trust anchor IDs.
    pub fn set_requested_trust_anchor_list(
        &mut self,
        ids: &TrustAnchorIdList<impl AsRef<[u8]>>,
    ) -> Result<(), ErrorStack> {
        self.set_requested_trust_anchors(ids.as_bytes())
    }
    /// Applies a serialized list of available trust anchor IDs.
    pub fn set_available_trust_anchor_list(
        &mut self,
        ids: &TrustAnchorIdList<impl AsRef<[u8]>>,
    ) -> Result<(), ErrorStack> {
        self.set_available_trust_anchors(ids.as_bytes())
    }
}
impl SslRef {
    /// Borrows the available anchor list sent by the server, when present.
    pub fn peer_available_trust_anchor_list(&self) -> Option<BorrowedTrustAnchorIdList<'_>> {
        let bytes = self.peer_available_trust_anchors();
        (!bytes.is_empty()).then(|| TrustAnchorIdList::from_bytes_unchecked(bytes))
    }
}
