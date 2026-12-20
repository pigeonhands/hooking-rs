//! [`PlacedCode`]: where a hook's generated code lives in its arena.

use std::ffi::c_void;
use std::marker::PhantomData;
use std::ptr::NonNull;

use stubbing::stub::{AsPart, Placed};

/// A piece of a hook's code, placed in its arena (which the hook borrows
/// for `'a`): its address and length. It does not borrow the bytes, as the
/// arena may write them while the hook lives; [`bytes`](Self::bytes) copies
/// them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlacedCode<'a> {
    address: NonNull<u8>,
    len: usize,
    arena: PhantomData<&'a ()>,
}

// An address and length of code in an arena, which any thread may read.
unsafe impl Send for PlacedCode<'_> {}
unsafe impl Sync for PlacedCode<'_> {}

impl<'a> PlacedCode<'a> {
    /// Part `part` of a placed stub.
    pub(crate) fn of(placed: &Placed<'a>, part: impl AsPart + Copy) -> Self {
        let address =
            NonNull::new(placed.addr(part) as *mut u8).expect("placed code has an address");
        Self {
            address,
            len: placed.bytes(part).len(),
            arena: PhantomData,
        }
    }

    /// The code's address.
    pub fn as_ptr(&self) -> *const u8 {
        self.address.as_ptr()
    }

    /// The code's address, as a function pointer is.
    pub fn as_non_null(&self) -> NonNull<c_void> {
        self.address.cast()
    }

    /// The code's length in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the code is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// A copy of the code's bytes.
    pub fn bytes(&self) -> Vec<u8> {
        // SAFETY: the code is placed and stays mapped while the arena lives,
        // and the read copies it at once.
        unsafe { std::slice::from_raw_parts(self.address.as_ptr(), self.len) }.to_vec()
    }
}
