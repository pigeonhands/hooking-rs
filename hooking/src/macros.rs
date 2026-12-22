//! Support used by the `#[hook]` and `#[mini_hook]` attribute macros to hold a
//! hook in a `static` and drive it. Not meant to be used directly.

use crate::error::{HookingError, Result};
use crate::{CreateHook, Hook, HookKind};
use std::ffi::{CStr, c_void};
use std::ptr::NonNull;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

/// The hook created by a `#[hook]` or `#[mini_hook]`, set once when the
/// program starts.
pub struct StaticHook<H = Hook<'static>>(OnceLock<Result<Initialized<H>>>);

struct Initialized<H> {
    hook: Mutex<H>,
    /// Kept outside the mutex so hooks can read it without locking.
    original_function: NonNull<c_void>,
}

// The original function is only ever called, never written through; the
// hook is behind the mutex.
unsafe impl<H: Send> Send for Initialized<H> {}
unsafe impl<H: Send> Sync for Initialized<H> {}

impl<H> StaticHook<H> {
    /// Creates an uninitialized static hook; it is filled in by `init_hook`.
    pub const fn new() -> Self {
        Self(OnceLock::new())
    }

    fn hook(&'static self) -> Result<StaticHookGuard<H>> {
        let Some(Ok(initialized)) = self.0.get() else {
            return Err(HookingError::NotHooked);
        };
        // A panic while the hook was locked leaves it usable: its state is
        // whatever the patcher last wrote.
        Ok(initialized
            .hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner))
    }
}

impl<H> Default for StaticHook<H> {
    fn default() -> Self {
        Self::new()
    }
}

/// A locked, mutable borrow of the hook inside a [`StaticHook`].
pub type StaticHookGuard<H = Hook<'static>> = MutexGuard<'static, H>;

/// Called by `#[hook]` and `#[mini_hook]` when the program starts.
///
/// If the hook can't be created (say the symbol isn't loaded), the error is
/// kept for [`init_error`]: [`original_function`] gives `None` and enabling
/// the hook fails with [`HookingError::NotHooked`]. This runs before `main`,
/// where panicking would abort the program.
///
/// # Safety
/// As for [`CreateHook::create_by_name`].
pub unsafe fn init_hook<H: CreateHook>(
    static_hook: &StaticHook<H>,
    module: Option<&CStr>,
    symbol: &CStr,
    destination: NonNull<c_void>,
) {
    let initialized =
        unsafe { H::create_by_name(module, symbol, destination) }.map(|hook| Initialized {
            original_function: hook.original_function(),
            hook: Mutex::new(hook),
        });

    if static_hook.0.set(initialized).is_err() {
        panic!("hook {symbol:?} was initialized twice");
    }
}

/// The address of the original (unhooked) function, or `None` if the hook has
/// not been initialized yet. Reads without locking.
pub fn original_function<H>(static_hook: &StaticHook<H>) -> Option<NonNull<c_void>> {
    Some(static_hook.0.get()?.as_ref().ok()?.original_function)
}

/// Why [`init_hook`] couldn't create the hook, or `None` if it did or
/// hasn't run.
pub fn init_error<H>(static_hook: &StaticHook<H>) -> Option<&HookingError> {
    static_hook.0.get()?.as_ref().err()
}

/// # Safety
/// As for [`Hook::apply_hook`].
pub unsafe fn enable_hook<H: HookKind>(static_hook: &'static StaticHook<H>) -> Result<()> {
    unsafe { static_hook.hook()?.apply_hook() }
}

/// # Safety
/// As for [`Hook::remove_hook`].
pub unsafe fn disable_hook<H: HookKind>(static_hook: &'static StaticHook<H>) -> Result<()> {
    unsafe { static_hook.hook()?.remove_hook() }
}

/// # Safety
/// The returned hook must not be applied or removed in ways that break the
/// requirements of [`Hook::apply_hook`] and [`Hook::remove_hook`].
pub unsafe fn get_hook<H>(static_hook: &'static StaticHook<H>) -> Result<StaticHookGuard<H>> {
    static_hook.hook()
}

/// The macros refuse functions a hook can't stand in for.
///
/// No ABI (a Rust function):
/// ```compile_fail
/// #[hooking::hook(method = "puts")]
/// fn hooked(s: *const u8) -> i32 { 0 }
/// fn main() {}
/// ```
///
/// Generic:
/// ```compile_fail
/// #[hooking::hook(method = "puts")]
/// extern "C" fn hooked<T>(s: *const T) -> i32 { 0 }
/// fn main() {}
/// ```
///
/// Variadic:
/// ```compile_fail
/// #[hooking::hook(method = "printf")]
/// unsafe extern "C" fn hooked(format: *const u8, args: ...) -> i32 { 0 }
/// fn main() {}
/// ```
///
/// `get_hook` is unsafe, as applying or removing the hook is:
/// ```compile_fail
/// #[hooking::hook(method = "puts")]
/// extern "C" fn hooked(s: *const u8) -> i32 { 0 }
/// fn main() {
///     let _ = hooked::get_hook();
/// }
/// ```
///
/// An `unsafe` hook function's pointer type is `unsafe` too:
/// ```
/// #[hooking::hook(method = "puts")]
/// unsafe extern "C" fn hooked(s: *const std::ffi::c_char) -> i32 { 0 }
/// fn main() {
///     let _: Option<unsafe extern "C" fn(*const std::ffi::c_char) -> i32> =
///         unsafe { hooked::original_function() };
///     // The same function, with no `unsafe`: allowed.
///     let _guard = unsafe { hooked::get_hook() };
/// }
/// ```
///
/// The signature's types are named as they are where the function is
/// written, imports included:
/// ```
/// use std::ffi::c_char;
///
/// struct Stream;
///
/// #[hooking::hook(method = "fputs")]
/// unsafe extern "C" fn hooked(s: *const c_char, stream: *mut Stream) -> i32 { 0 }
/// fn main() {
///     let _: Option<hooked::FunctionSignature> = unsafe { hooked::original_function() };
/// }
/// ```
#[cfg(doctest)]
pub struct SignatureChecks;

#[cfg(test)]
mod tests {
    use super::*;

    extern "C" fn detour() {}

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn hooks_can_live_in_statics() {
        assert_send_sync::<crate::Hook<'static>>();
        assert_send_sync::<crate::MiniHook<'static>>();
        assert_send_sync::<StaticHook<crate::Hook<'static>>>();
        assert_send_sync::<StaticHook<crate::MiniHook<'static>>>();
    }

    #[test]
    fn a_missing_symbol_leaves_the_hook_unset() {
        static HOOK: StaticHook = StaticHook::new();
        assert!(init_error(&HOOK).is_none());
        unsafe {
            init_hook(
                &HOOK,
                None,
                c"hooking_no_such_symbol_5f1c",
                NonNull::new(detour as *mut c_void).unwrap(),
            )
        };
        assert!(original_function(&HOOK).is_none());
        let error = init_error(&HOOK).expect("the failure is kept");
        assert!(matches!(error, HookingError::MemoryError(_)), "{error:?}");
        assert!(matches!(
            unsafe { enable_hook(&HOOK) },
            Err(HookingError::NotHooked)
        ));
    }
}
