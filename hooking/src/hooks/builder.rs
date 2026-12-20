//! The ergonomic hook API: [`HookBuilder`] for configuring a hook fluently, and
//! the high-level closure-based save-registers hooks ([`SavedRegisterHook`]),
//! layered over the raw [`SavedRegsDispatch`](super::SavedRegsDispatch) ABI.
//!
//! ```no_run
//! use hooking::HookBuilder;
//! # extern "C" fn target(a: u64) -> u64 { a }
//! # extern "C" fn detour(a: u64) -> u64 { a + 1 }
//! // Pick a target, then a detour kind:
//! let mut hook = unsafe { HookBuilder::at(target as *mut u8).detour(detour as *mut u8) }.unwrap();
//! unsafe { hook.apply_hook().unwrap() };
//! ```

use core::ffi::CStr;
use std::ffi::c_void;

use crate::error::{HookingError, Result};

use super::hook::Hook;
use super::writer::HookWriter;

#[cfg(target_arch = "x86_64")]
use super::call::{Call, Outcome, call_detour};
#[cfg(target_arch = "x86_64")]
use super::save_registers::{
    Dispatch, DispatchResult, SaveRegsEntry, SavedRegisterHook, SavedRegsDispatch, box_detour,
    closure_entry, raw_entry,
};
#[cfg(target_arch = "x86_64")]
use super::signature::Signature;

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
            Target::Symbol { module, symbol } => super::find_symbol(*module, symbol),
        }
    }
}

/// Fluently configures and installs a hook.
///
/// Pick a target with [`at`](Self::at) / [`by_name`](Self::by_name), optionally
/// a custom [`writer`](Self::with_writer), then a terminal that chooses the
/// detour kind: [`detour`](Self::detour) (a raw destination), or — on x86-64 —
/// [`typed_detour`](Self::typed_detour) (a closure whose types are the
/// signature), [`save_registers_call`](Self::save_registers_call) (a closure
/// over a runtime [`Signature`]), [`save_registers_fn`](Self::save_registers_fn)
/// (a closure over the raw registers) or [`save_registers`](Self::save_registers)
/// (a raw signature-agnostic dispatch).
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
        Self::symbol(None, symbol)
    }

    /// Hook the exported function `symbol` resolved within `module`.
    pub fn in_module(module: &'t CStr, symbol: &'t CStr) -> Self {
        Self::symbol(Some(module), symbol)
    }

    /// Hook the exported function `symbol`, resolved in `module`, or in any
    /// loaded module when `module` is `None`.
    pub(crate) fn symbol(module: Option<&'t CStr>, symbol: &'t CStr) -> Self {
        Self {
            target: Target::Symbol { module, symbol },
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

    /// Install a [`MiniHook`](super::MiniHook): a trampoline-less detour that
    /// jumps straight to `destination`, leaving r10/r11 untouched.
    ///
    /// # Safety
    /// The target must be a function at least as long as the patch, and
    /// `destination` must match its signature and calling convention.
    pub unsafe fn mini(self, destination: *mut u8) -> Result<super::MiniHook<'w>> {
        let target = unsafe { self.target.resolve()? };
        let destination = std::ptr::NonNull::new(destination as *mut c_void)
            .ok_or(HookingError::InvalidDestination(destination as *const _))?;
        unsafe { self.writer.create_mini_hook(target, destination) }
    }

    /// Install a save-registers hook with a raw, signature-agnostic `dispatch`.
    /// No allocation: the returned [`SavedRegisterHook`] has no owned closure
    /// (its `detour` is `None`), and still lets the dispatch be swapped later
    /// with [`set_dispatch`](SavedRegisterHook::set_dispatch).
    ///
    /// # Safety
    /// The target must point to the start of a function.
    #[cfg(target_arch = "x86_64")]
    pub unsafe fn save_registers(
        self,
        dispatch: SavedRegsDispatch,
    ) -> Result<SavedRegisterHook<'w>> {
        let target = unsafe { self.target.resolve()? };
        let arena = self.writer.arena;
        let context = [raw_entry as SaveRegsEntry as usize, dispatch as usize];
        let hook = unsafe { self.writer.install_save_registers(target, context)? };
        Ok(SavedRegisterHook::new(hook, arena, None))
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
        let arena = self.writer.arena;
        let detour_ptr = box_detour(detour);
        let context = [closure_entry as SaveRegsEntry as usize, detour_ptr as usize];
        match unsafe { self.writer.install_save_registers(target, context) } {
            Ok(hook) => Ok(SavedRegisterHook::new(hook, arena, Some(detour_ptr))),
            Err(e) => {
                // Installation failed; reclaim the closure so it isn't leaked.
                drop(unsafe { Box::from_raw(detour_ptr) });
                Err(e)
            }
        }
    }

    /// Install a save-registers hook whose detour reads the call through
    /// `signature`: it gets a [`Call`] (typed arguments, the original run at
    /// most once) and returns an [`Outcome`], which is turned into the
    /// [`DispatchResult`] by the return class. The hook owns the closure, as
    /// with [`save_registers_fn`](Self::save_registers_fn).
    ///
    /// ```no_run
    /// use hooking::{ArgClass, HookBuilder, Outcome, ReturnClass, ReturnValue, Signature};
    /// # #[inline(never)] extern "C" fn target(a: u64) -> f64 { a as f64 }
    /// let sig = Signature::new([ArgClass::Int], ReturnClass::F64);
    /// let hook = unsafe {
    ///     HookBuilder::at(target as *mut u8)
    ///         .save_registers_call(sig, |_| Outcome::Return(ReturnValue::F64(0.5)))
    /// }
    /// .unwrap();
    /// ```
    ///
    /// # Safety
    /// The target must point to the start of a function, and `signature` must
    /// describe it.
    #[cfg(target_arch = "x86_64")]
    pub unsafe fn save_registers_call<F>(
        self,
        signature: Signature,
        detour: F,
    ) -> Result<SavedRegisterHook<'w>>
    where
        F: Fn(&Call) -> Outcome + Send + Sync + 'static,
    {
        unsafe { self.save_registers_fn(call_detour(signature, detour)) }
    }
}
