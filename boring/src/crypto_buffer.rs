use crate::cvt_p;
use crate::error::ErrorStack;
use crate::ffi;
use crate::stack::Stackable;
use foreign_types::{ForeignType, ForeignTypeRef};
use std::ptr;
use std::slice;

// SAFETY: pool.h guarantees immutable, thread-safe buffers after
// initialization. dup_ref and free acquire and release one reference.
foreign_type! {
    /// An immutable, reference-counted byte buffer.
    ///
    /// The buffer is not cleansed when freed and should not contain secret material.
    pub unsafe type CryptoBuffer: Send + Sync {
        type CType = ffi::CRYPTO_BUFFER;
        fn drop = ffi::CRYPTO_BUFFER_free;
        fn clone = ffi::CRYPTO_BUFFER_dup_ref;
    }
}

impl CryptoBuffer {
    /// Fills one allocation before sharing it with native consumers.
    pub(crate) fn try_build_u16_prefixed<E>(
        payload_len: u16,
        fill: impl FnOnce(&mut [u8]) -> Result<(), E>,
    ) -> Result<Self, E>
    where
        E: From<ErrorStack>,
    {
        ffi::init();
        let mut data = ptr::null_mut();
        let len = usize::from(payload_len) + 2;
        // SAFETY: pool.h returns a fresh unpooled allocation and a
        // writable pointer covering len bytes, or null on failure.
        let raw = cvt_p(unsafe { ffi::CRYPTO_BUFFER_alloc(&mut data, len) })?;
        // SAFETY: the successful, nonempty allocation is uniquely held.
        // Zero every byte before creating a Rust slice or calling free.
        unsafe { data.write_bytes(0, len) };
        // SAFETY: raw now owns a fully initialized buffer. The wrapper
        // frees it even if fill fails or unwinds, and is never exposed
        // until after the exclusive slice borrow ends.
        let buffer = unsafe { Self::from_ptr(raw) };
        // SAFETY: one allocation of at most 65537 initialized bytes,
        // alignment one. Only fill can access the contents for this call.
        let bytes = unsafe { slice::from_raw_parts_mut(data, len) };
        bytes[..2].copy_from_slice(&payload_len.to_be_bytes());
        fill(&mut bytes[2..])?;
        Ok(buffer)
    }

    /// Copies `bytes` into a new buffer.
    pub fn copy_from_slice(bytes: &[u8]) -> Result<Self, ErrorStack> {
        ffi::init();
        // SAFETY: pool.h copies the live slice synchronously with no
        // pooling. cvt_p rejects null before taking the owned reference.
        unsafe {
            cvt_p(ffi::CRYPTO_BUFFER_new(
                bytes.as_ptr(),
                bytes.len(),
                ptr::null_mut(),
            ))
            .map(|buffer| Self::from_ptr(buffer))
        }
    }
}

impl CryptoBufferRef {
    /// Returns the bytes stored in this buffer.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: pool.h gives the initialized byte count for this live buffer.
        let len = unsafe { ffi::CRYPTO_BUFFER_len(self.as_ptr()) };
        // SAFETY: the immutable bytes remain owned by this borrowed buffer.
        let data = unsafe { ffi::CRYPTO_BUFFER_data(self.as_ptr()) };
        if data.is_null() {
            debug_assert_eq!(len, 0);
            return &[];
        }

        assert!(len <= isize::MAX as usize);
        // SAFETY: the checked pointer covers len initialized bytes in
        // one live immutable allocation, aligned for u8. Tie to self.
        unsafe { slice::from_raw_parts(data, len) }
    }
}

impl AsRef<[u8]> for CryptoBuffer {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl AsRef<[u8]> for CryptoBufferRef {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl Stackable for CryptoBuffer {
    type StackType = ffi::stack_st_CRYPTO_BUFFER;
}

#[cfg(test)]
mod tests {
    use super::CryptoBuffer;
    use crate::stack::Stack;

    #[test]
    fn copies_bytes() {
        let buffer = CryptoBuffer::copy_from_slice(b"test").unwrap();
        assert_eq!(buffer.as_bytes(), b"test");
        assert_eq!(AsRef::<[u8]>::as_ref(&buffer), b"test");
        assert_eq!(AsRef::<[u8]>::as_ref(&*buffer), b"test");

        let mut buffers = Stack::new().unwrap();
        buffers.push(buffer).unwrap();
        assert_eq!(buffers.len(), 1);
        assert_eq!(buffers[0].as_bytes(), b"test");

        let empty = CryptoBuffer::copy_from_slice(&[]).unwrap();
        assert!(empty.as_bytes().is_empty());
    }
}
