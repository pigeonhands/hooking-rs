//! [`Original`]: a hooked function's original, typed and shared with its
//! detour.

use core::ffi::c_void;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicPtr, Ordering};

/// Where a raw detour finds the original of the function it hooks, typed as
/// the function pointer `F`. Usually a `static`, which the detour reads:
///
/// ```no_run
/// use hooking::Original;
/// # #[inline(never)] extern "C" fn add(a: u64, b: u64) -> u64 { a + b }
/// type AddFn = extern "C" fn(u64, u64) -> u64;
/// static ADD: Original<AddFn> = Original::new();
///
/// extern "C" fn add_one_more(a: u64, b: u64) -> u64 {
///     (unsafe { ADD.get() })(a, b) + 1
/// }
///
/// let hook =
///     unsafe { hooking::detour_raw(add as *mut u8, add_one_more as *mut u8, Some(&ADD)) };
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
        unsafe { Self::cast(function) }
    }

    /// The original, or `None` while it isn't set.
    ///
    /// # Safety
    /// `F` must be a function pointer type matching the hooked function.
    pub unsafe fn try_get(&self) -> Option<F> {
        let function = self.function.load(Ordering::Acquire);
        (!function.is_null()).then(|| unsafe { Self::cast(function) })
    }

    /// Set the original (null clears it), as for a hook built with
    /// [`Hook::create`](crate::Hook::create): set it to
    /// [`Hook::original_function`](crate::Hook::original_function) before
    /// applying the hook.
    pub fn set(&self, function: *mut c_void) {
        self.function.store(function, Ordering::Release);
    }

    /// The original as a raw pointer, null while it isn't set.
    pub fn as_ptr(&self) -> *mut c_void {
        self.function.load(Ordering::Acquire)
    }

    unsafe fn cast(function: *mut c_void) -> F {
        const {
            assert!(
                size_of::<F>() == size_of::<*mut c_void>(),
                "Original<F> needs F to be a function pointer type"
            )
        };
        unsafe { core::mem::transmute_copy(&function) }
    }
}

/// Somewhere a hook's original can be stored, for
/// [`detour_raw`](crate::detour_raw) and
/// [`detour_raw_by_name`](crate::detour_raw_by_name) to set before they apply
/// the hook. Storing needs no signature, so `None` needs no type annotation.
pub trait OriginalSlot {
    /// Store `function` (null clears it).
    fn set_original(&self, function: *mut c_void);
}

impl<F: Copy> OriginalSlot for Original<F> {
    fn set_original(&self, function: *mut c_void) {
        self.set(function);
    }
}

impl OriginalSlot for AtomicPtr<c_void> {
    fn set_original(&self, function: *mut c_void) {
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
