//! The one-call detours: each creates a hook and applies it before returning.

use core::ffi::CStr;

use crate::error::Result;

use super::builder::{HookBuilder, SavedRegisterHook};
use super::typed::TypedDetour;

/// Hooks the function at `target` with a [`TypedDetour`] and applies the hook,
/// so calls to `target` run `detour` as soon as this returns:
/// [`HookBuilder::at`]`(target).`[`typed_detour`](HookBuilder::typed_detour)`(detour)`
/// followed by [`apply_hook`](crate::Hook::apply_hook).
///
/// The returned hook is already applied, so there's no `apply_hook` to call.
/// Disable it with `remove_hook` (and re-enable it with `apply_hook`), or
/// [`guard`](crate::Guard::guard) it to remove it when the guard drops.
/// Dropping the hook while it is applied leaves the patch in place, and calls
/// then go straight to the original. For an unapplied hook, use
/// [`HookBuilder::typed_detour`].
///
/// ```no_run
/// # #[inline(never)] extern "C" fn add(a: u64, b: u64) -> u64 { a + b }
/// let mut hook = unsafe { hooking::detour(add as *mut u8, |a: u64, b: u64| Some(a * b)) }.unwrap();
/// assert!(hook.is_applied()); // add(6, 7) now returns 42
/// unsafe { hook.remove_hook().unwrap() };
/// ```
///
/// # Safety
/// As for [`HookBuilder::typed_detour`], and as for applying the hook
/// ([`Hook::apply_hook`](crate::Hook::apply_hook)): nothing else may patch the
/// same bytes while it is applied.
pub unsafe fn detour<M, D: TypedDetour<M>>(
    target: *mut u8,
    detour: D,
) -> Result<SavedRegisterHook<'static>> {
    let mut hook = unsafe { HookBuilder::at(target).typed_detour(detour)? };
    unsafe { hook.apply_hook()? };
    Ok(hook)
}

/// Hooks the exported function `symbol` — in `module`, or in any loaded module
/// for `None` — with a [`TypedDetour`] and applies the hook, so calls to it run
/// `detour` as soon as this returns.
///
/// The returned hook is already applied, so there's no `apply_hook` to call.
/// Disable it with `remove_hook` (and re-enable it with `apply_hook`), or
/// [`guard`](crate::Guard::guard) it to remove it when the guard drops.
/// Dropping the hook while it is applied leaves the patch in place, and calls
/// then go straight to the original. For an unapplied hook, use
/// [`HookBuilder::by_name`] or [`HookBuilder::in_module`] with
/// [`typed_detour`](HookBuilder::typed_detour).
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
/// As for [`HookBuilder::typed_detour`], and as for applying the hook
/// ([`Hook::apply_hook`](crate::Hook::apply_hook)): nothing else may patch the
/// same bytes while it is applied.
pub unsafe fn detour_by_name<M, D: TypedDetour<M>>(
    module: Option<&CStr>,
    symbol: &CStr,
    detour: D,
) -> Result<SavedRegisterHook<'static>> {
    let builder = match module {
        Some(module) => HookBuilder::in_module(module, symbol),
        None => HookBuilder::by_name(symbol),
    };
    let mut hook = unsafe { builder.typed_detour(detour)? };
    unsafe { hook.apply_hook()? };
    Ok(hook)
}
