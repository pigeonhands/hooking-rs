//! The words a hook keeps just before its original function, where code
//! holding only the original's address can find them.
//!
//! ```text
//! ... | detour cell | context | original function ...
//!                             ^ Hook::original_function()
//! ```
//!
//! - **context**: one word of the caller's, set with
//!   [`HookBuilder::context`](crate::HookBuilder::context) and read back with
//!   [`hook_context`]. Zero unless set.
//! - **detour cell**: where a save-registers hook's dispatch finds its
//!   detour. Zero in every other hook.
//!
//! Both the code that lays a hook out and the code that reads the words go
//! through this module, so the offsets are written down once.

use std::ffi::c_void;
use std::ptr::NonNull;

use stubbing::arch::HostArch;
use stubbing::stub::{Part, Ptr, Stub};

use crate::error::HookingError;

/// How far before the original function the context word starts.
const CONTEXT_BEFORE_ORIGINAL: usize = size_of::<usize>();
/// How far before the original function the detour cell word starts.
#[cfg(any(test, target_arch = "x86_64"))]
const DETOUR_CELL_BEFORE_ORIGINAL: usize = 2 * size_of::<usize>();

/// The words placed before a hook's original function.
#[derive(Debug, Clone, Copy, Default)]
pub(in crate::hooks) struct HookWords {
    /// The caller's word: see [`hook_context`].
    pub(in crate::hooks) context: usize,
    /// The address of a save-registers hook's detour cell, or zero.
    pub(in crate::hooks) detour_cell: usize,
}

/// Add `words` and then the original function's code part to `stub`,
/// returning that part for the caller to define.
pub(in crate::hooks) fn original_after_words(
    stub: &mut Stub<HostArch, HookingError>,
    words: HookWords,
) -> Part {
    stub.data(Ptr(words.detour_cell as u64));
    stub.data(Ptr(words.context as u64));
    stub.code_part()
}

/// Read the word `distance` bytes before `original`.
///
/// # Safety
/// `original` must be the original function of a hook this crate laid out.
unsafe fn word_before(original: NonNull<c_void>, distance: usize) -> usize {
    // The words follow variable-length code, so they may be unaligned.
    unsafe {
        original
            .as_ptr()
            .cast::<u8>()
            .sub(distance)
            .cast::<usize>()
            .read_unaligned()
    }
}

/// The detour cell word of the hook whose original function is `original`.
///
/// # Safety
/// As for [`hook_context`].
#[cfg(target_arch = "x86_64")]
pub(in crate::hooks) unsafe fn detour_cell(original: NonNull<c_void>) -> usize {
    unsafe { word_before(original, DETOUR_CELL_BEFORE_ORIGINAL) }
}

/// The context word of the hook whose original function is `original`: what
/// [`HookBuilder::context`](crate::HookBuilder::context) was given when the
/// hook was made, or zero.
///
/// One detour can serve many hooks and tell them apart without a lookup: give
/// each hook a context (an index, or a pointer to its own data), and read it
/// back from the original function the detour is handed — a save-registers
/// dispatch's `original` argument, [`Call::original`](crate::Call::original),
/// [`Dispatch::original`](crate::Dispatch), or
/// [`original_function_ptr`](crate::original_function_ptr) in a raw detour.
///
/// ```
/// use std::ffi::c_void;
/// use std::ptr::NonNull;
///
/// use hooking::{HookBuilder, hook_context};
/// # #[inline(never)] extern "C" fn target(a: u64) -> u64 { std::hint::black_box(a) + 1 }
/// # extern "C" fn detour(a: u64) -> u64 { a }
/// let target = NonNull::new(target as *mut c_void).unwrap();
/// let detour = NonNull::new(detour as *mut c_void).unwrap();
/// let hook = unsafe { HookBuilder::at(target).context(0x1234).detour_raw(detour) }.unwrap();
/// assert_eq!(unsafe { hook_context(hook.original_function()) }, 0x1234);
/// ```
///
/// # Safety
/// `original` must be the `original_function` of a live [`Hook`](crate::Hook)
/// or [`MiniHook`](crate::MiniHook) (or of a hook built on one: a
/// save-registers, typed or native hook) whose code hasn't been released. A
/// [`SlotHook`](crate::SlotHook)'s original is the hooked function itself,
/// which has no context.
pub unsafe fn hook_context(original: NonNull<c_void>) -> usize {
    unsafe { word_before(original, CONTEXT_BEFORE_ORIGINAL) }
}

#[cfg(test)]
mod tests {
    use stubbing::arena::SealedArena;

    use super::*;

    /// The words are read back from where the layout put them, wherever
    /// the code before them ends.
    #[test]
    fn words_are_read_back_from_before_the_original() {
        let arena = SealedArena::new();
        for leading_code in 0..9usize {
            let mut stub = Stub::<HostArch, HookingError>::new();
            let before = stub.code_part();
            let words = HookWords {
                context: 0x1111 + leading_code,
                detour_cell: 0x2222 + leading_code,
            };
            let original = original_after_words(&mut stub, words);
            stub.define_portable(
                before,
                move |a| Ok(a.emit_bytes(&vec![0x90; leading_code])?),
            );
            stub.define_portable(original, |a| Ok(a.emit_bytes(&[0xC3])?));
            let placed = stub.place(&arena).unwrap();
            let original = placed.part_ptr(original).cast::<c_void>();
            assert_eq!(unsafe { hook_context(original) }, words.context);
            #[cfg(target_arch = "x86_64")]
            assert_eq!(unsafe { detour_cell(original) }, words.detour_cell);
            assert_eq!(
                unsafe { word_before(original, DETOUR_CELL_BEFORE_ORIGINAL) },
                words.detour_cell
            );
        }
    }
}
