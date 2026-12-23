//! The one-call detours: each creates a hook and applies it before
//! returning. They are named `detour_`, the kind of detour, and `_by_name`
//! when the target is a symbol; the [`HookBuilder`](crate::HookBuilder)
//! terminal of the same name makes the same hook unapplied. The target of the
//! others is an address or any other [`HookTarget`].

use core::ffi::{CStr, c_void};
use core::ptr::NonNull;

use crate::error::Result;

use crate::hooks::build::target::HookTarget;
use crate::hooks::hook::Hook;
use crate::hooks::kind::HookKind;
use crate::hooks::mini::MiniHook;
use crate::hooks::original::OriginalSlot;
#[cfg(target_arch = "x86_64")]
use crate::hooks::save_registers::SavedRegisterHook;
#[cfg(target_arch = "x86_64")]
use crate::hooks::save_registers::SavedRegsDispatch;
#[cfg(target_arch = "x86_64")]
use crate::hooks::typed::TypedDetour;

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
/// use std::ffi::c_void;
/// use std::ptr::NonNull;
///
/// use hooking::Original;
/// # #[inline(never)] extern "C" fn add(a: u64, b: u64) -> u64 { a + b }
/// type AddFn = extern "C" fn(u64, u64) -> u64;
/// static ADD: Original<AddFn> = Original::new();
///
/// extern "C" fn add_twice(a: u64, b: u64) -> u64 {
///     let add = unsafe { ADD.get() };
///     add(a, b) + add(a, b)
/// }
/// let target = NonNull::new(add as *mut c_void).unwrap();
/// let destination = NonNull::new(add_twice as *mut c_void).unwrap();
/// let mut hook = unsafe { hooking::detour_raw(target, destination, Some(&ADD)) }.unwrap();
/// assert!(hook.is_applied()); // add(6, 7) now returns 26
/// unsafe { hook.remove_hook().unwrap() };
/// ```
///
/// # Safety
/// As for [`Hook::create`], and as for applying the hook
/// ([`Hook::apply_hook`]): nothing else may patch the same bytes while it is
/// applied.
pub unsafe fn detour_raw(
    target: impl Into<HookTarget>,
    destination: NonNull<c_void>,
    original: Option<&dyn OriginalSlot>,
) -> Result<Hook<'static>> {
    let hook = unsafe { Hook::create(target, destination)? };
    unsafe { apply_setting_original(hook, original) }
}

/// Hooks the exported function `symbol` — in `module`, or in any loaded module
/// for `None` — with `destination`, a function of the same signature, and
/// applies the hook: [`Hook::create_by_name`] followed by
/// [`apply_hook`](Hook::apply_hook). `original` is set before the hook is
/// applied, as for [`detour_raw`].
///
/// ```no_run
/// use std::ffi::c_void;
/// use std::ptr::NonNull;
///
/// extern "C" fn absolute_or_zero(n: i64) -> i64 {
///     n.max(0)
/// }
/// let destination = NonNull::new(absolute_or_zero as *mut c_void).unwrap();
/// let mut hook =
///     unsafe { hooking::detour_raw_by_name(None, c"labs", destination, None) }.unwrap();
/// // labs(-5) now returns 0.
/// unsafe { hook.remove_hook().unwrap() };
/// ```
///
/// # Safety
/// As for [`Hook::create_by_name`], and as for applying the hook
/// ([`Hook::apply_hook`]): nothing else may patch the same bytes while it is
/// applied.
pub unsafe fn detour_raw_by_name(
    module: Option<&CStr>,
    symbol: &CStr,
    destination: NonNull<c_void>,
    original: Option<&dyn OriginalSlot>,
) -> Result<Hook<'static>> {
    // SAFETY: the caller's contract, for the function the symbol names.
    unsafe { detour_raw(HookTarget::symbol(module, symbol)?, destination, original) }
}

/// Set `original`, then apply `hook`; clear `original` again if that fails.
unsafe fn apply_setting_original<H: HookKind>(
    mut hook: H,
    original: Option<&dyn OriginalSlot>,
) -> Result<H> {
    if let Some(original) = original {
        original.set_original(Some(hook.original_function()));
    }
    if let Err(error) = unsafe { hook.apply_hook() } {
        if let Some(original) = original {
            original.set_original(None);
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
/// [`guard`](crate::Guard::guard) it to remove it when the guard drops. For
/// an unapplied hook, use [`Hook::create_typed`].
///
/// ```no_run
/// use std::ffi::c_void;
/// use std::ptr::NonNull;
///
/// # #[inline(never)] extern "C" fn add(a: u64, b: u64) -> u64 { a + b }
/// let target = NonNull::new(add as *mut c_void).unwrap();
/// let mut hook = unsafe { hooking::detour_typed(target, |a: u64, b: u64| Some(a * b)) }.unwrap();
/// assert!(hook.is_applied()); // add(6, 7) now returns 42
/// unsafe { hook.remove_hook().unwrap() };
/// ```
///
/// # Safety
/// As for [`Hook::create_typed`], and as for applying the hook
/// ([`Hook::apply_hook`]): nothing else may patch the
/// same bytes while it is applied.
#[cfg(target_arch = "x86_64")]
pub unsafe fn detour_typed<M, D: TypedDetour<M>>(
    target: impl Into<HookTarget>,
    detour: D,
) -> Result<SavedRegisterHook<'static>> {
    let mut hook = unsafe { Hook::create_typed(target, detour)? };
    unsafe { hook.apply_hook()? };
    Ok(hook)
}

/// Hooks the exported function `symbol` — in `module`, or in any loaded module
/// for `None` — with a [`TypedDetour`] and applies the hook, so calls to it run
/// `detour` as soon as this returns: [`Hook::create_typed_by_name`] followed by
/// [`apply_hook`](Hook::apply_hook).
///
/// ```no_run
/// use std::ffi::c_char;
/// let mut hook = unsafe {
///     hooking::detour_typed_by_name(None, c"strlen", |s: *const c_char| -> Option<usize> {
///         if s.is_null() { Some(0) } else { None }
///     })
/// }
/// .unwrap();
/// // strlen(NULL) now returns 0.
/// unsafe { hook.remove_hook().unwrap() };
/// ```
///
/// # Safety
/// As for [`Hook::create_typed_by_name`], and as for applying the hook
/// ([`Hook::apply_hook`]): nothing else may patch the
/// same bytes while it is applied.
#[cfg(target_arch = "x86_64")]
pub unsafe fn detour_typed_by_name<M, D: TypedDetour<M>>(
    module: Option<&CStr>,
    symbol: &CStr,
    detour: D,
) -> Result<SavedRegisterHook<'static>> {
    // SAFETY: the caller's contract, for the function the symbol names.
    unsafe { detour_typed(HookTarget::symbol(module, symbol)?, detour) }
}

/// Hooks the function at `target` with a [`MiniHook`] jumping straight to
/// `destination` (no trampoline), and applies it: [`MiniHook::create`]
/// followed by [`apply_hook`](MiniHook::apply_hook). `original` is set
/// before the hook is applied, as for [`detour_raw`].
///
/// ```no_run
/// use std::ffi::c_void;
/// use std::ptr::NonNull;
///
/// use hooking::Original;
/// # #[inline(never)] extern "C" fn add(a: u64, b: u64) -> u64 { a + b }
/// static ADD: Original<extern "C" fn(u64, u64) -> u64> = Original::new();
/// extern "C" fn add_one_more(a: u64, b: u64) -> u64 {
///     let add = unsafe { ADD.get() };
///     add(a, b) + 1
/// }
/// let target = NonNull::new(add as *mut c_void).unwrap();
/// let destination = NonNull::new(add_one_more as *mut c_void).unwrap();
/// let mut hook = unsafe { hooking::detour_mini(target, destination, Some(&ADD)) }.unwrap();
/// unsafe { hook.remove_hook().unwrap() };
/// ```
///
/// # Safety
/// As for [`MiniHook::create`], and as for applying the hook.
pub unsafe fn detour_mini(
    target: impl Into<HookTarget>,
    destination: NonNull<c_void>,
    original: Option<&dyn OriginalSlot>,
) -> Result<MiniHook<'static>> {
    let hook = unsafe { MiniHook::create(target, destination)? };
    unsafe { apply_setting_original(hook, original) }
}

/// As [`detour_mini`], on the exported function `symbol` in `module`, or in
/// any loaded module for `None`: [`MiniHook::create_by_name`] followed by
/// [`apply_hook`](MiniHook::apply_hook).
///
/// # Safety
/// As for [`MiniHook::create_by_name`], and as for applying the hook.
pub unsafe fn detour_mini_by_name(
    module: Option<&CStr>,
    symbol: &CStr,
    destination: NonNull<c_void>,
    original: Option<&dyn OriginalSlot>,
) -> Result<MiniHook<'static>> {
    // SAFETY: the caller's contract, for the function the symbol names.
    unsafe { detour_mini(HookTarget::symbol(module, symbol)?, destination, original) }
}

/// Hooks the function at `target` with a save-registers hook calling
/// `dispatch`, and applies it: [`Hook::create_save_registers`] followed by
/// [`apply_hook`](Hook::apply_hook).
///
/// ```no_run
/// use std::ffi::c_void;
/// use std::ptr::NonNull;
///
/// use hooking::{DispatchResult, SavedRegs};
/// # #[inline(never)] extern "C" fn double(a: u64) -> u64 { a * 2 }
/// extern "C" fn dispatch(
///     _original: NonNull<c_void>,
///     int_regs: *mut u64,
///     sse_regs: *mut [u8; 16],
/// ) -> DispatchResult {
///     // The pointers are the ones this dispatch was called with.
///     let regs = unsafe { SavedRegs::from_raw(int_regs, sse_regs) };
///     regs.write_int(0, regs.read_int(0) + 1); // double(x) now doubles x + 1
///     DispatchResult::Passthrough
/// }
/// let target = NonNull::new(double as *mut c_void).unwrap();
/// let mut hook = unsafe { hooking::detour_save_registers(target, dispatch) }.unwrap();
/// unsafe { hook.remove_hook().unwrap() };
/// ```
///
/// # Safety
/// As for [`Hook::create_save_registers`], and as for applying the hook.
#[cfg(target_arch = "x86_64")]
pub unsafe fn detour_save_registers(
    target: impl Into<HookTarget>,
    dispatch: SavedRegsDispatch,
) -> Result<SavedRegisterHook<'static>> {
    let hook = unsafe { Hook::create_save_registers(target, dispatch)? };
    unsafe { apply_setting_original(hook, None) }
}

/// As [`detour_save_registers`], on the exported function `symbol` in
/// `module`, or in any loaded module for `None`.
///
/// # Safety
/// As for [`Hook::create_save_registers_by_name`], and as for applying the
/// hook.
#[cfg(target_arch = "x86_64")]
pub unsafe fn detour_save_registers_by_name(
    module: Option<&CStr>,
    symbol: &CStr,
    dispatch: SavedRegsDispatch,
) -> Result<SavedRegisterHook<'static>> {
    // SAFETY: the caller's contract, for the function the symbol names.
    unsafe { detour_save_registers(HookTarget::symbol(module, symbol)?, dispatch) }
}
