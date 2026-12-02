//! The ergonomic hook API: [`HookBuilder`] for configuring a hook fluently, and
//! the high-level closure-based save-registers hooks ([`SavedRegisterHook`]),
//! layered over the raw [`SavedRegsDispatch`](super::SavedRegsDispatch) ABI.

use core::ffi::CStr;
use std::ffi::c_void;

use crate::error::{HookingError, Result};
use crate::sys;

use super::hook::Hook;
use super::writer::HookWriter;

#[cfg(target_arch = "x86_64")]
use super::save_registers::{
    DispatchResult, SaveRegsEntry, SavedRegs, SavedRegsDispatch, raw_entry,
};
#[cfg(target_arch = "x86_64")]
use std::ops::{Deref, DerefMut};

/// What a [`HookBuilder`] places a hook on: a resolved address, or a symbol to
/// resolve (optionally within a named module).
enum Target<'t> {
    Address(*mut u8),
    Symbol {
        module: Option<&'t CStr>,
        symbol: &'t CStr,
    },
}

impl Target<'_> {
    /// Resolve to the function address to hook.
    unsafe fn resolve(&self) -> Result<std::ptr::NonNull<c_void>> {
        match self {
            Target::Address(addr) => std::ptr::NonNull::new(*addr as *mut c_void)
                .ok_or(HookingError::InvalidTarget(*addr as *const _)),
            Target::Symbol { module, symbol } => Ok(unsafe { sys::find_symbol(*module, symbol)? }),
        }
    }
}

/// Fluently configures and installs a hook.
///
/// Pick a target with [`at`](Self::at) / [`by_name`](Self::by_name), optionally
/// a custom [`writer`](Self::with_writer), then a terminal that chooses the
/// detour kind: [`detour`](Self::detour) (a raw destination), or — on x86-64 —
/// [`save_registers`](Self::save_registers) (a raw signature-agnostic dispatch)
/// or [`save_registers_fn`](Self::save_registers_fn) (a Rust closure).
///
/// ```no_run
/// # use core::ffi::CStr;
/// # use hooking::HookBuilder;
/// # #[cfg(target_arch = "x86_64")] {
/// let hook = unsafe {
///     HookBuilder::by_name(c"getenv")
///         .save_registers_fn(|d| {
///             println!("getenv called, first arg = {:#x}", d.regs.read_int(0));
///             hooking::DispatchResult::Passthrough
///         })
/// }
/// .unwrap();
/// # }
/// ```
pub struct HookBuilder<'t, 'w> {
    target: Target<'t>,
    writer: HookWriter<'w>,
}

impl<'t> HookBuilder<'t, 'static> {
    /// Hook the function at `target`, using the default arena and patcher.
    pub fn at(target: *mut u8) -> Self {
        Self {
            target: Target::Address(target),
            writer: HookWriter::from_static(),
        }
    }

    /// Hook the exported function `symbol`, resolved in any loaded module.
    pub fn by_name(symbol: &'t CStr) -> Self {
        Self {
            target: Target::Symbol {
                module: None,
                symbol,
            },
            writer: HookWriter::from_static(),
        }
    }

    /// Hook the exported function `symbol` resolved within `module`.
    pub fn in_module(module: &'t CStr, symbol: &'t CStr) -> Self {
        Self {
            target: Target::Symbol {
                module: Some(module),
                symbol,
            },
            writer: HookWriter::from_static(),
        }
    }
}

impl<'t, 'w> HookBuilder<'t, 'w> {
    /// Use a specific [`HookWriter`] (custom arena / patcher) for this hook.
    pub fn with_writer(self, writer: HookWriter<'w>) -> Self {
        Self { writer, ..self }
    }

    /// Install an ordinary detour: calls jump to `destination`, which must have
    /// the same signature and calling convention as the target.
    ///
    /// # Safety
    /// The target must be a function at least as long as the patch, and
    /// `destination` must match its signature and calling convention.
    pub unsafe fn detour(self, destination: *mut u8) -> Result<Hook<'w>> {
        let target = unsafe { self.target.resolve()? };
        let destination = std::ptr::NonNull::new(destination as *mut c_void)
            .ok_or(HookingError::InvalidDestination(destination as *const _))?;
        unsafe { self.writer.create_hook(target, destination) }
    }

    /// Install a save-registers hook with a raw, signature-agnostic `dispatch`.
    ///
    /// # Safety
    /// The target must point to the start of a function.
    #[cfg(target_arch = "x86_64")]
    pub unsafe fn save_registers(self, dispatch: SavedRegsDispatch) -> Result<Hook<'w>> {
        let target = unsafe { self.target.resolve()? };
        unsafe {
            self.writer.install_save_registers(
                target,
                [raw_entry as SaveRegsEntry as usize, dispatch as usize],
            )
        }
    }

    /// Install a save-registers hook whose detour is a Rust closure. The closure
    /// receives each call's saved registers as a [`Dispatch`] and returns a
    /// [`DispatchResult`]; the returned [`SavedRegisterHook`] owns the closure.
    ///
    /// # Safety
    /// The target must point to the start of a function.
    #[cfg(target_arch = "x86_64")]
    pub unsafe fn save_registers_fn<F>(self, detour: F) -> Result<SavedRegisterHook<'w>>
    where
        F: Fn(Dispatch) -> DispatchResult + Send + Sync + 'static,
    {
        let target = unsafe { self.target.resolve()? };
        // Box twice: the context data slot is a thin pointer, but `dyn Fn` is a
        // fat pointer, so store a thin pointer to the boxed trait object.
        let detour: BoxedDetour = Box::new(detour);
        let detour_ptr = Box::into_raw(Box::new(detour));
        let context = [closure_entry as SaveRegsEntry as usize, detour_ptr as usize];
        match unsafe { self.writer.install_save_registers(target, context) } {
            Ok(hook) => Ok(SavedRegisterHook {
                hook,
                detour: detour_ptr,
            }),
            Err(e) => {
                // Installation failed; reclaim the closure so it isn't leaked.
                drop(unsafe { Box::from_raw(detour_ptr) });
                Err(e)
            }
        }
    }
}

/// The saved argument registers of one hooked call, handed to a closure detour.
#[cfg(target_arch = "x86_64")]
pub struct Dispatch<'a> {
    /// The original-function stub address (stable per hook).
    pub original: usize,
    /// The saved integer and SSE argument registers, readable and writable.
    pub regs: &'a SavedRegs,
}

#[cfg(target_arch = "x86_64")]
type BoxedDetour = Box<dyn Fn(Dispatch) -> DispatchResult + Send + Sync + 'static>;

/// The [`SaveRegsEntry`] for a closure detour: `data` is a `*mut BoxedDetour`.
#[cfg(target_arch = "x86_64")]
extern "C" fn closure_entry(
    original: usize,
    int_regs: *mut u64,
    sse_regs: *mut [u8; 16],
    data: *mut c_void,
) -> DispatchResult {
    let detour = unsafe { &*(data as *const BoxedDetour) };
    let regs = SavedRegs { int_regs, sse_regs };
    detour(Dispatch {
        original,
        regs: &regs,
    })
}

/// A save-registers hook whose detour is a Rust closure (from
/// [`HookBuilder::save_registers_fn`]). It owns the boxed closure and frees it
/// on drop, and derefs to the underlying [`Hook`] for `apply_hook` / etc.
#[cfg(target_arch = "x86_64")]
pub struct SavedRegisterHook<'a> {
    hook: Hook<'a>,
    detour: *mut BoxedDetour,
}

// The closure is `Send + Sync`, so the hook that owns it is too.
#[cfg(target_arch = "x86_64")]
unsafe impl Send for SavedRegisterHook<'_> {}
#[cfg(target_arch = "x86_64")]
unsafe impl Sync for SavedRegisterHook<'_> {}

#[cfg(target_arch = "x86_64")]
impl<'a> Deref for SavedRegisterHook<'a> {
    type Target = Hook<'a>;
    fn deref(&self) -> &Hook<'a> {
        &self.hook
    }
}

#[cfg(target_arch = "x86_64")]
impl<'a> DerefMut for SavedRegisterHook<'a> {
    fn deref_mut(&mut self) -> &mut Hook<'a> {
        &mut self.hook
    }
}

#[cfg(target_arch = "x86_64")]
impl Drop for SavedRegisterHook<'_> {
    fn drop(&mut self) {
        // Free the boxed closure. The hook is removed by `Hook`'s own teardown;
        // keeping the hook applied past this drop is the caller's responsibility
        // (as with a raw `Hook`), so leak it with `std::mem::forget` to persist.
        drop(unsafe { Box::from_raw(self.detour) });
    }
}
