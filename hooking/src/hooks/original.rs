//! [`Original`]: a hooked function's original, typed and shared with its
//! detour.

use core::ffi::c_void;
use core::marker::PhantomData;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicPtr, Ordering};

/// `function` as a function pointer of type `F`.
///
/// # Safety
/// `F` must be a function pointer type that `function` can be called as.
pub(in crate::hooks) unsafe fn function_pointer<F: Copy>(function: NonNull<c_void>) -> F {
    const {
        assert!(
            size_of::<F>() == size_of::<*const c_void>(),
            "the original is a function pointer"
        )
    };
    unsafe { core::mem::transmute_copy(&function.as_ptr()) }
}

/// Where a raw detour finds the original of the function it hooks, typed as
/// the function pointer `F`. Usually a `static`, which the detour reads:
///
/// ```no_run
/// use std::ffi::c_void;
/// use std::ptr::NonNull;
///
/// use hooking::Original;
/// # #[inline(never)] extern "C" fn add(a: u64, b: u64) -> u64 { a + b }
/// type AddFn = extern "C" fn(u64, u64) -> u64;
/// static ADD: Original<AddFn> = Original::new();
///
/// extern "C" fn add_one_more(a: u64, b: u64) -> u64 {
///     (unsafe { ADD.get() })(a, b) + 1
/// }
///
/// let add = NonNull::new(add as *mut c_void).unwrap();
/// let add_one_more = NonNull::new(add_one_more as *mut c_void).unwrap();
/// let hook = unsafe { hooking::detour_raw(add, add_one_more, Some(&ADD)) };
/// ```
///
/// [`detour_raw`](crate::detour_raw) and
/// [`detour_raw_by_name`](crate::detour_raw_by_name) set it before
/// the hook is applied, so the detour finds it set even when another thread
/// calls the target the moment the patch lands. Unlike
/// [`original_function_ptr`](crate::original_function_ptr), it can be read
/// anywhere: later in the detour, or outside it.
///
/// Reading it is a single load: there is no "is it set" state to check.
pub struct Original<F> {
    function: AtomicPtr<c_void>,
    signature: PhantomData<F>,
}

impl<F: Copy> Original<F> {
    /// An original that isn't set yet.
    pub const fn new() -> Self {
        Self {
            function: AtomicPtr::new(core::ptr::null_mut()),
            signature: PhantomData,
        }
    }

    /// The original, to call.
    ///
    /// # Safety
    /// It must be set (as it is inside a detour installed with
    /// [`detour_raw`](crate::detour_raw)), and `F` must be a function
    /// pointer type matching the hooked function.
    pub unsafe fn get(&self) -> F {
        let function = self.function.load(Ordering::Acquire);
        debug_assert!(!function.is_null(), "Original read before it was set");
        unsafe { function_pointer(NonNull::new_unchecked(function)) }
    }

    /// The original, or `None` while it isn't set.
    ///
    /// # Safety
    /// `F` must be a function pointer type matching the hooked function.
    pub unsafe fn try_get(&self) -> Option<F> {
        self.address()
            .map(|function| unsafe { function_pointer(function) })
    }

    /// Set the original (`None` clears it), as for a hook built with
    /// [`Hook::create`](crate::Hook::create): set it to
    /// [`Hook::original_function`](crate::Hook::original_function) before
    /// applying the hook.
    pub fn set(&self, function: Option<NonNull<c_void>>) {
        let function = function.map_or(core::ptr::null_mut(), NonNull::as_ptr);
        self.function.store(function, Ordering::Release);
    }

    /// The original's address, `None` while it isn't set.
    pub fn address(&self) -> Option<NonNull<c_void>> {
        NonNull::new(self.function.load(Ordering::Acquire))
    }
}

/// Somewhere a hook's original can be stored, for
/// [`detour_raw`](crate::detour_raw) and
/// [`detour_raw_by_name`](crate::detour_raw_by_name) to set before they apply
/// the hook. Storing needs no signature, so `None` needs no type annotation.
pub trait OriginalSlot {
    /// Store `function` (`None` clears it).
    fn set_original(&self, function: Option<NonNull<c_void>>);
}

impl<F: Copy> OriginalSlot for Original<F> {
    fn set_original(&self, function: Option<NonNull<c_void>>) {
        self.set(function);
    }
}

/// Holds the original's address, null while it isn't set.
impl OriginalSlot for AtomicPtr<c_void> {
    fn set_original(&self, function: Option<NonNull<c_void>>) {
        let function = function.map_or(core::ptr::null_mut(), NonNull::as_ptr);
        self.store(function, Ordering::Release);
    }
}

impl<F: Copy> Default for Original<F> {
    fn default() -> Self {
        Self::new()
    }
}

impl<F> core::fmt::Debug for Original<F> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("Original")
            .field(&self.function.load(Ordering::Acquire))
            .finish()
    }
}
