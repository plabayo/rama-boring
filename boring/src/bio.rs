use crate::ffi;
use crate::ffi::BIO_new_mem_buf;
use crate::try_int;
use std::marker::PhantomData;

use crate::cvt_p;
use crate::error::ErrorStack;

pub struct MemBioSlice<'a>(*mut ffi::BIO, PhantomData<&'a [u8]>);

impl Drop for MemBioSlice<'_> {
    fn drop(&mut self) {
        unsafe {
            ffi::BIO_free_all(self.0);
        }
    }
}

impl<'a> MemBioSlice<'a> {
    pub fn new(buf: &'a [u8]) -> Result<MemBioSlice<'a>, ErrorStack> {
        ffi::init();

        let bio = unsafe { cvt_p(BIO_new_mem_buf(buf.as_ptr().cast(), try_int(buf.len())?))? };

        Ok(MemBioSlice(bio, PhantomData))
    }

    pub fn as_ptr(&self) -> *mut ffi::BIO {
        self.0
    }
}

pub struct MemBio(*mut ffi::BIO);

impl Drop for MemBio {
    fn drop(&mut self) {
        unsafe {
            ffi::BIO_free_all(self.0);
        }
    }
}

impl MemBio {
    pub fn new() -> Result<MemBio, ErrorStack> {
        ffi::init();

        let bio = unsafe { cvt_p(ffi::BIO_new(ffi::BIO_s_mem()))? };
        Ok(MemBio(bio))
    }

    pub fn as_ptr(&self) -> *mut ffi::BIO {
        self.0
    }

    pub fn get_buf(&self) -> &[u8] {
        let mut data = std::ptr::null();
        let mut len = 0;
        // SAFETY: bio.h reads this live memory BIO and sets the two
        // disjoint outputs to its contiguous initialized contents.
        if unsafe { ffi::BIO_mem_contents(self.0, &mut data, &mut len) } != 1 {
            return &[];
        }
        // SAFETY: the BIO owns the byte range, which cannot be written
        // or freed during this borrow. The helper handles empty buffers
        // and the checked length fits in isize.
        assert!(len <= isize::MAX as usize);
        unsafe { crate::util::slice_or_empty(data, len) }
    }
}
