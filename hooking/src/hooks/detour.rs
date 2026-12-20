//! The one-call detours: each creates a hook with a [`Hook`] constructor and
//! applies it before returning.

use core::ffi::CStr;

use crate::error::Result;

use super::hook::Hook;
use super::original::OriginalSlot;
#[cfg(target_arch = "x86_64")]
use super::save_registers::SavedRegisterHook;
#[cfg(target_arch = "x86_64")]
use super::typed::TypedDetour;

/// Hooks the function at `target` with `destination`, a function of the same
/// signature, and applies the hook, so calls to `target` run `destination` as
/// soon as this returns: [`Hook::create`] followed by
/// [`apply_hook`](Hook::apply_hook).
///
/// `original`, usually an [`Original`](crate::Original) `static` the detour
/// calls through, is set to the hook's original *before* the hook is applied:
/// another thread can call `target` the moment the patch lands, and its detour
/// then finds the original already set. If applying fails, it is cleared
/// again. Pass `None` for a detour that never calls the original.
///
/// The returned hook is already applied, so there's no `apply_hook` to call.
/// Disable it with `remove_hook` (and re-enable it with `apply_hook`), or
/// [`guard`](crate::Guard::guard) it to remove it when the guard drops.
/// Dropping the hook leaves the patch in place. For an unapplied hook, use
/// [`Hook::create`].
///
/// ```no_run
/// use hooking::Original;
/// # #[inline(never)] extern "C" fn add(a: u64, b: u64) -> u64 { a + b }
/// type AddFn = extern "C" fn(u64, u64) -> u64;
/// static ADD: Original<AddFn> = Original::new();
///
/// extern "C" fn add_twice(a: u64, b: u64) -> u64 {
///     let add = unsafe { ADD.get() };
///     add(a, b) + add(a, b)
/// }
/// let mut hook =
///     unsafe { hooking::detour_raw(add as *mut u8, add_twice as *mut u8, Some(&ADD)) }.unwrap();
/// assert!(hook.is_applied()); // add(6, 7) now returns 26
/// unsafe { hook.remove_hook().unwrap() };
/// ```
///
/// # Safety
/// As for [`Hook::create`], and as for applying the hook
/// ([`Hook::apply_hook`]): nothing else may patch the same bytes while it is
/// applied.
pub unsafe fn detour_raw(
    target: *mut u8,
    destination: *mut u8,
    original: Option<&dyn OriginalSlot>,
) -> Result<Hook<'static>> {
    let hook = unsafe { Hook::create(target, destination)? };
    unsafe { apply_setting_original(hook, original) }
}

/// Hooks the exported function `symbol` — in `module`, or in any loaded module
/// for `None` — with `destination`, a function of the same signature, and
/// applies the hook: [`Hook::by_name`] followed by
/// [`apply_hook`](Hook::apply_hook). `original` is set before the hook is
/// applied, as for [`detour_raw`].
///
/// The returned hook is already applied, so there's no `apply_hook` to call.
/// Disable it with `remove_hook` (and re-enable it with `apply_hook`), or
/// [`guard`](crate::Guard::guard) it to remove it when the guard drops.
/// Dropping the hook leaves the patch in place. For an unapplied hook, use
/// [`Hook::by_name`].
///
/// ```no_run
/// extern "C" fn absolute_or_zero(n: i64) -> i64 {
///     n.max(0)
/// }
/// let mut hook = unsafe {
///     hooking::detour_raw_by_name(None, c"labs", absolute_or_zero as *mut u8, None)
/// }
/// .unwrap();
/// // labs(-5) now returns 0.
/// unsafe { hook.remove_hook().unwrap() };
/// ```
///
/// # Safety
/// As for [`Hook::by_name`], and as for applying the hook
/// ([`Hook::apply_hook`]): nothing else may patch the same bytes while it is
/// applied.
pub unsafe fn detour_raw_by_name(
    module: Option<&CStr>,
    symbol: &CStr,
    destination: *mut u8,
    original: Option<&dyn OriginalSlot>,
) -> Result<Hook<'static>> {
    let hook = unsafe { Hook::by_name(module, symbol, destination)? };
    unsafe { apply_setting_original(hook, original) }
}

/// Set `original`, then apply `hook`; clear `original` again if that fails.
unsafe fn apply_setting_original(
    mut hook: Hook<'static>,
    original: Option<&dyn OriginalSlot>,
) -> Result<Hook<'static>> {
    if let Some(original) = original {
        original.set_original(hook.original_function().as_ptr());
    }
    if let Err(error) = unsafe { hook.apply_hook() } {
        if let Some(original) = original {
            original.set_original(core::ptr::null_mut());
        }
        return Err(error);
    }
    Ok(hook)
}

/// Hooks the function at `target` with a [`TypedDetour`] and applies the hook,
/// so calls to `target` run `detour` as soon as this returns:
/// [`Hook::create_typed`] followed by [`apply_hook`](Hook::apply_hook).
///
/// The returned hook is already applied, so there's no `apply_hook` to call.
/// Disable it with `remove_hook` (and re-enable it with `apply_hook`), or
/// [`guard`](crate::Guard::guard) it to remove it when the guard drops.
/// Dropping the hook while it is applied leaves the patch in place, and calls
/// then go straight to the original. For an unapplied hook, use
/// [`Hook::create_typed`].
///
/// ```no_run
/// # #[inline(never)] extern "C" fn add(a: u64, b: u64) -> u64 { a + b }
/// let mut hook = unsafe { hooking::detour(add as *mut u8, |a: u64, b: u64| Some(a * b)) }.unwrap();
/// assert!(hook.is_applied()); // add(6, 7) now returns 42
/// unsafe { hook.remove_hook().unwrap() };
/// ```
///
/// # Safety
/// As for [`Hook::create_typed`], and as for applying the hook
/// ([`Hook::apply_hook`]): nothing else may patch the
/// same bytes while it is applied.
#[cfg(target_arch = "x86_64")]
pub unsafe fn detour<M, D: TypedDetour<M>>(
    target: *mut u8,
    detour: D,
) -> Result<SavedRegisterHook<'static>> {
    let mut hook = unsafe { Hook::create_typed(target, detour)? };
    unsafe { hook.apply_hook()? };
    Ok(hook)
}

/// Hooks the exported function `symbol` — in `module`, or in any loaded module
/// for `None` — with a [`TypedDetour`] and applies the hook, so calls to it run
/// `detour` as soon as this returns: [`Hook::by_name_typed`] followed by
/// [`apply_hook`](Hook::apply_hook).
///
/// The returned hook is already applied, so there's no `apply_hook` to call.
/// Disable it with `remove_hook` (and re-enable it with `apply_hook`), or
/// [`guard`](crate::Guard::guard) it to remove it when the guard drops.
/// Dropping the hook while it is applied leaves the patch in place, and calls
/// then go straight to the original. For an unapplied hook, use
/// [`Hook::by_name_typed`].
///
/// ```no_run
/// use std::ffi::c_char;
/// let mut hook = unsafe {
///     hooking::detour_by_name(None, c"strlen", |s: *const c_char| -> Option<usize> {
///         if s.is_null() { Some(0) } else { None }
///     })
/// }
/// .unwrap();
/// // strlen(NULL) now returns 0.
/// unsafe { hook.remove_hook().unwrap() };
/// ```
///
/// # Safety
/// As for [`Hook::by_name_typed`], and as for applying the hook
/// ([`Hook::apply_hook`]): nothing else may patch the
/// same bytes while it is applied.
#[cfg(target_arch = "x86_64")]
pub unsafe fn detour_by_name<M, D: TypedDetour<M>>(
    module: Option<&CStr>,
    symbol: &CStr,
    detour: D,
) -> Result<SavedRegisterHook<'static>> {
    let mut hook = unsafe { Hook::by_name_typed(module, symbol, detour)? };
    unsafe { hook.apply_hook()? };
    Ok(hook)
}
