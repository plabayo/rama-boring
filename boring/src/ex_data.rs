use crate::libc_types::c_int;
use std::marker::PhantomData;

/// A slot in a type's "extra data" structure.
///
/// It is parameterized over the type containing the extra data as well as the
/// type of the data in the slot.
// The slot only holds an integer. It owns neither type and must be
// invariant in both so a lifetime cannot be narrowed before replacement.
#[allow(clippy::type_complexity)]
pub struct Index<T, U>(c_int, PhantomData<fn(T, U) -> (T, U)>);

impl<T, U> Copy for Index<T, U> {}

impl<T, U> Clone for Index<T, U> {
    fn clone(&self) -> Index<T, U> {
        *self
    }
}

impl<T, U> Index<T, U> {
    /// Creates an `Index` from a raw integer index.
    ///
    /// # Safety
    ///
    /// The caller must ensure that the index correctly maps to a `U` value stored in a `T`.
    #[must_use]
    pub unsafe fn from_raw(idx: c_int) -> Index<T, U> {
        Index(idx, PhantomData)
    }

    #[allow(clippy::trivially_copy_pass_by_ref)]
    #[must_use]
    pub fn as_raw(&self) -> c_int {
        self.0
    }
}

/// Installs a new boxed value or drops it and panics on allocation failure.
///
/// # Safety
///
/// The caller must supply the matching ex_data setter for the live, exclusively
/// writable owner and an empty index registered to free a Box<T>. The setter
/// must store the pointer only on success and never unwind. On success the
/// owner is responsible for freeing the box exactly once.
pub(crate) unsafe fn set_boxed<O: foreign_types::ForeignType, T>(
    owner: &mut O::Ref,
    set: unsafe extern "C" fn(*mut O::CType, c_int, *mut std::ffi::c_void) -> c_int,
    index: Index<O, T>,
    data: T,
) {
    use foreign_types::ForeignTypeRef;
    let data = Box::into_raw(Box::new(data));
    // SAFETY: the matching setter and empty typed slot are required above.
    // Box::into_raw supplies a unique, aligned T, including for ZSTs.
    // Ownership passes to the slot only on success.
    if unsafe { set(owner.as_ptr(), index.as_raw(), data.cast()) } == 0 {
        // SAFETY: failure retained nothing, so this exact Box::into_raw
        // pointer is still ours to reclaim once with its original type.
        drop(unsafe { Box::from_raw(data) });
        panic!("failed to store ex_data: out of memory");
    }
}
