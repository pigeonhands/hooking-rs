//! [`HookBuilder`]: what to hook, which original slot to fill and which
//! writer to use, then the kind of detour.
//!
//! ```no_run
//! use std::ffi::c_void;
//! use std::ptr::NonNull;
//!
//! use hooking::HookBuilder;
//! # extern "C" fn target(a: u64) -> u64 { a }
//! # extern "C" fn detour(a: u64) -> u64 { a + 1 }
//! let target = NonNull::new(target as *mut c_void).unwrap();
//! let detour = NonNull::new(detour as *mut c_void).unwrap();
//! // Pick a target, then a detour kind:
//! let mut hook = unsafe { HookBuilder::at(target).detour_raw(detour) }.unwrap();
//! unsafe { hook.apply_hook().unwrap() };
//! ```

use std::ffi::c_void;
use std::ptr::NonNull;

#[cfg(target_arch = "x86_64")]
use crate::error::HookingError;
use crate::error::Result;

use crate::hooks::build::target::HookTarget;
use crate::hooks::build::writer::HookWriter;
use crate::hooks::context::HookWords;
use crate::hooks::hook::Hook;
use crate::hooks::original::OriginalSlot;

#[cfg(target_arch = "x86_64")]
use crate::hooks::save_registers::call::{Call, Outcome, call_detour, registers_only};
#[cfg(target_arch = "x86_64")]
use crate::hooks::save_registers::signature::Signature;
#[cfg(target_arch = "x86_64")]
use crate::hooks::save_registers::{
    Detour, Dispatch, DispatchResult, RegisterConvention, SavedRegisterHook, SavedRegsDispatch,
};

/// Fluently configures and installs a hook.
///
/// Give [`at`](Self::at) the target (an address, or a [`HookTarget`] found by
/// symbol, byte pattern or module offset), optionally set a
/// [`context`](Self::context), a custom [`writer`](Self::with_writer) and an
/// [`original`](Self::original) slot to fill, then name a terminal that
/// chooses the detour kind. Every
/// terminal is `detour_` and the kind, and returns the hook unapplied:
/// [`detour_raw`](Self::detour_raw) (a raw destination),
/// [`detour_mini`](Self::detour_mini) (a raw destination, no trampoline),
/// or — on x86-64 — [`detour_typed`](Self::detour_typed) (a closure whose
/// types are the signature),
/// [`detour_save_registers_call`](Self::detour_save_registers_call) (a
/// closure over a runtime [`Signature`]),
/// [`detour_save_registers_fn`](Self::detour_save_registers_fn) (a closure
/// over the raw registers) or
/// [`detour_save_registers`](Self::detour_save_registers) (a raw
/// signature-agnostic dispatch).
///
/// ```no_run
/// use hooking::{HookBuilder, HookTarget};
///
/// # #[cfg(target_arch = "x86_64")] {
/// let getenv = HookTarget::symbol(None, c"getenv")?;
/// let hook = unsafe {
///     HookBuilder::at(getenv).detour_save_registers_fn(|d| {
///         println!("getenv called, first arg = {:#x}", d.regs.read_int(0));
///         hooking::DispatchResult::Passthrough
///     })?
/// };
/// # }
/// # Ok::<(), hooking::HookingError>(())
/// ```
#[derive(Clone, Copy)]
pub struct HookBuilder<'t, 'w> {
    target: HookTarget,
    writer: HookWriter<'w>,
    original: Option<&'t dyn OriginalSlot>,
    context: usize,
    #[cfg(target_arch = "x86_64")]
    register_convention: Option<RegisterConvention>,
}

impl std::fmt::Debug for HookBuilder<'_, '_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HookBuilder")
            .field("target", &self.target)
            .field("writer", &self.writer)
            .field("fills_original", &self.original.is_some())
            .field("context", &self.context)
            .finish()
    }
}

impl<'t> HookBuilder<'t, 'static> {
    /// Hook the function at `target`, using the default arena and patcher.
    ///
    /// `target` is an address, or a [`HookTarget`] that finds one: an
    /// exported symbol, a match of a byte pattern, an offset into a module.
    ///
    /// ```no_run
    /// use std::ffi::c_void;
    /// use std::ptr::NonNull;
    ///
    /// use hooking::{HookBuilder, HookTarget};
    /// # extern "C" fn detour(a: i64) -> i64 { a + 1 }
    /// let detour = NonNull::new(detour as *mut c_void).unwrap();
    /// let labs = HookTarget::symbol(None, c"labs")?;
    /// let hook = unsafe { HookBuilder::at(labs).context(7).detour_raw(detour)? };
    /// # Ok::<(), hooking::HookingError>(())
    /// ```
    pub fn at(target: impl Into<HookTarget>) -> Self {
        Self {
            target: target.into(),
            writer: HookWriter::from_static(),
            original: None,
            context: 0,
            #[cfg(target_arch = "x86_64")]
            register_convention: None,
        }
    }
}

impl<'t, 'w> HookBuilder<'t, 'w> {
    /// Use a specific [`HookWriter`] (custom arena / patcher) for this hook.
    pub fn with_writer<'v>(self, writer: HookWriter<'v>) -> HookBuilder<'t, 'v> {
        HookBuilder {
            target: self.target,
            writer,
            original: self.original,
            context: self.context,
            #[cfg(target_arch = "x86_64")]
            register_convention: self.register_convention,
        }
    }

    /// Store the hook's original function in `original` when the hook is
    /// made, before it can be applied, so a detour never finds it unset.
    ///
    /// ```no_run
    /// use std::ffi::c_void;
    /// use std::ptr::NonNull;
    ///
    /// use hooking::{HookBuilder, Original};
    ///
    /// static ORIGINAL: Original<extern "C" fn(u64) -> u64> = Original::new();
    /// # extern "C" fn target(a: u64) -> u64 { a }
    /// extern "C" fn detour(a: u64) -> u64 {
    ///     let original = unsafe { ORIGINAL.get() };
    ///     original(a) + 1
    /// }
    /// let target = NonNull::new(target as *mut c_void).unwrap();
    /// let detour = NonNull::new(detour as *mut c_void).unwrap();
    /// let mut hook =
    ///     unsafe { HookBuilder::at(target).original(&ORIGINAL).detour_mini(detour) }.unwrap();
    /// unsafe { hook.apply_hook().unwrap() };
    /// ```
    pub fn original(self, original: &'t dyn OriginalSlot) -> Self {
        Self {
            original: Some(original),
            ..self
        }
    }

    /// Give the hook a word of the caller's, which
    /// [`hook_context`](crate::hook_context) reads back from the hook's
    /// original function. One detour shared by many hooks can tell them
    /// apart by it, with no lookup. Every detour kind takes it; a hook made
    /// without one has a context of zero.
    ///
    /// ```
    /// # #[cfg(target_arch = "x86_64")] {
    /// use std::ffi::c_void;
    /// use std::ptr::NonNull;
    ///
    /// use hooking::{DispatchResult, HookBuilder, hook_context};
    ///
    /// #[inline(never)]
    /// extern "C" fn first(a: u64) -> u64 { std::hint::black_box(a) + 1 }
    /// #[inline(never)]
    /// extern "C" fn second(a: u64) -> u64 { std::hint::black_box(a) + 2 }
    ///
    /// // One dispatch for both hooks: each returns its own context.
    /// extern "C" fn dispatch(
    ///     original: NonNull<c_void>,
    ///     _int_regs: *mut u64,
    ///     _sse_regs: *mut [u8; 16],
    /// ) -> DispatchResult {
    ///     DispatchResult::OverrideInt(unsafe { hook_context(original) } as u64)
    /// }
    ///
    /// let mut hooks = Vec::new();
    /// for (target, context) in [(first as extern "C" fn(u64) -> u64, 100), (second, 200)] {
    ///     let target = NonNull::new(target as *mut c_void).unwrap();
    ///     let mut hook =
    ///         unsafe { HookBuilder::at(target).context(context).detour_save_registers(dispatch) }
    ///             .unwrap();
    ///     unsafe { hook.apply_hook().unwrap() };
    ///     hooks.push(hook);
    /// }
    /// let call = |f: extern "C" fn(u64) -> u64| std::hint::black_box(f)(0);
    /// assert_eq!((call(first), call(second)), (100, 200));
    /// for hook in &mut hooks {
    ///     unsafe { hook.remove_hook().unwrap() };
    /// }
    /// # }
    /// ```
    pub fn context(self, context: usize) -> Self {
        Self { context, ..self }
    }

    /// Say which calling convention the target follows, for the detours
    /// that save its argument registers:
    /// [`detour_save_registers`](Self::detour_save_registers),
    /// [`detour_save_registers_fn`](Self::detour_save_registers_fn) and
    /// [`detour_typed`](Self::detour_typed). Without it they take the
    /// target for this process's own code ([`RegisterConvention::host`]).
    ///
    /// For code of another convention than the host's: a Linux process
    /// hooking Windows code that runs in it under Wine says
    /// [`RegisterConvention::Win64`].
    /// [`detour_save_registers_call`](Self::detour_save_registers_call)
    /// takes the convention from its [`Signature`], and fails if this names
    /// another.
    ///
    /// ```no_run
    /// use hooking::{HookBuilder, HookTarget, RegisterConvention};
    ///
    /// // `DamageDealt(entity*, float)` in a Windows game, hooked from a
    /// // library loaded into its Wine process.
    /// let pattern = "48 89 5C 24 08 57 48 83 EC 30 0F 29 74 24 20";
    /// let damage_dealt = HookTarget::pattern(Some(c"game.exe"), pattern)?;
    /// let hook = unsafe {
    ///     HookBuilder::at(damage_dealt)
    ///         .register_convention(RegisterConvention::Win64)
    ///         .detour_typed(|_entity: usize, damage: f32| -> Option<()> {
    ///             println!("{damage} damage");
    ///             None
    ///         })?
    /// };
    /// # Ok::<(), hooking::HookingError>(())
    /// ```
    #[cfg(target_arch = "x86_64")]
    pub fn register_convention(self, convention: RegisterConvention) -> Self {
        Self {
            register_convention: Some(convention),
            ..self
        }
    }

    /// The convention a detour saves registers by: the one given, or the
    /// host's.
    #[cfg(target_arch = "x86_64")]
    pub(in crate::hooks) fn convention(&self) -> RegisterConvention {
        self.register_convention.unwrap_or_default()
    }

    /// The words placed before the hook's original function.
    fn words(&self) -> HookWords {
        HookWords {
            context: self.context,
            ..HookWords::default()
        }
    }

    /// Fill the [`original`](Self::original) slot, if one was given.
    fn record_original(&self, original_function: NonNull<c_void>) {
        if let Some(slot) = self.original {
            slot.set_original(Some(original_function));
        }
    }

    /// Install an ordinary detour: calls jump to `destination`, which must have
    /// the same signature and calling convention as the target.
    ///
    /// # Safety
    /// The target must be a function at least as long as the patch, and
    /// `destination` must match its signature and calling convention.
    pub unsafe fn detour_raw(self, destination: NonNull<c_void>) -> Result<Hook<'w>> {
        let target = self.target.pointer()?;
        let hook = unsafe {
            self.writer
                .create_with_words(target, destination, self.words())?
        };
        self.record_original(hook.original_function());
        Ok(hook)
    }

    /// Install a [`MiniHook`](crate::hooks::MiniHook): a trampoline-less detour that
    /// jumps straight to `destination`, leaving r10/r11 untouched.
    ///
    /// # Safety
    /// The target must be a function at least as long as the patch, and
    /// `destination` must match its signature and calling convention.
    pub unsafe fn detour_mini(
        self,
        destination: NonNull<c_void>,
    ) -> Result<crate::hooks::MiniHook<'w>> {
        let target = self.target.pointer()?;
        let hook = unsafe {
            self.writer
                .create_mini_with_words(target, destination, self.words())?
        };
        self.record_original(hook.original_function());
        Ok(hook)
    }

    /// Install a [`MiniHook`](crate::hooks::MiniHook) whose code enters the
    /// trampoline that saves `convention`'s registers, which runs the detour
    /// in the cell `detour_cell` is the word of.
    #[cfg(all(feature = "native", target_arch = "x86_64"))]
    pub(in crate::hooks) unsafe fn detour_mini_save_registers(
        self,
        convention: RegisterConvention,
        detour_cell: usize,
    ) -> Result<crate::hooks::MiniHook<'w>> {
        let target = self.target.pointer()?;
        let words = HookWords {
            context: self.context,
            detour_cell,
        };
        // SAFETY: the target is the function the caller described.
        let hook = unsafe {
            self.writer
                .install_save_registers_mini(target, words, convention)?
        };
        self.record_original(hook.original_function());
        Ok(hook)
    }

    /// Install a save-registers hook with a raw, signature-agnostic `dispatch`.
    /// The returned [`SavedRegisterHook`] owns no closure, and lets the
    /// dispatch be swapped later with
    /// [`set_dispatch`](SavedRegisterHook::set_dispatch).
    ///
    /// The dispatch is given the registers of the target's convention
    /// ([`register_convention`](Self::register_convention), or the host's):
    /// wrap them with [`SavedRegs::from_raw_with_convention`](crate::SavedRegs::from_raw_with_convention)
    /// when it isn't the host's.
    ///
    /// # Safety
    /// The target must point to the start of a function.
    #[cfg(target_arch = "x86_64")]
    pub unsafe fn detour_save_registers(
        self,
        dispatch: SavedRegsDispatch,
    ) -> Result<SavedRegisterHook<'w>> {
        let target = self.target.pointer()?;
        let hook = unsafe {
            SavedRegisterHook::install(
                &self.writer,
                target,
                self.context,
                self.convention(),
                Detour::raw(dispatch),
            )?
        };
        self.record_original(hook.original_function());
        Ok(hook)
    }

    /// Install a save-registers hook whose detour is a Rust closure. The closure
    /// receives each call's saved registers as a [`Dispatch`] and returns a
    /// [`DispatchResult`]; the returned [`SavedRegisterHook`] owns the closure.
    ///
    /// # Safety
    /// The target must point to the start of a function.
    #[cfg(target_arch = "x86_64")]
    pub unsafe fn detour_save_registers_fn<F>(self, detour: F) -> Result<SavedRegisterHook<'w>>
    where
        F: Fn(Dispatch) -> DispatchResult + Send + Sync + 'static,
    {
        let target = self.target.pointer()?;
        let hook = unsafe {
            SavedRegisterHook::install(
                &self.writer,
                target,
                self.context,
                self.convention(),
                Detour::closure(detour),
            )?
        };
        self.record_original(hook.original_function());
        Ok(hook)
    }

    /// Install a save-registers hook whose detour reads the call through
    /// `signature`: it gets a [`Call`] (typed arguments, the original run at
    /// most once) and returns an [`Outcome`], which is turned into the
    /// [`DispatchResult`] by the return class. The hook owns the closure, as
    /// with [`detour_save_registers_fn`](Self::detour_save_registers_fn).
    ///
    /// ```no_run
    /// use std::ffi::c_void;
    /// use std::ptr::NonNull;
    ///
    /// use hooking::{ArgClass, HookBuilder, Outcome, ReturnClass, ReturnValue, Signature};
    /// # #[inline(never)] extern "C" fn target(a: u64) -> f64 { a as f64 }
    /// let sig = Signature::new([ArgClass::Int], ReturnClass::F64);
    /// let target = NonNull::new(target as *mut c_void).unwrap();
    /// let hook = unsafe {
    ///     HookBuilder::at(target)
    ///         .detour_save_registers_call(sig, |_| Outcome::Return(ReturnValue::F64(0.5)))
    /// }
    /// .unwrap();
    /// ```
    ///
    /// The hook saves the registers of the signature's convention
    /// ([`Signature::with_convention`]), and calls the original by it.
    ///
    /// Fails with [`ArgError::OnStack`](crate::hooks::ArgError::OnStack) if an
    /// argument is passed on the stack, as a detour only has the saved
    /// registers.
    ///
    /// # Safety
    /// The target must point to the start of a function, and `signature` must
    /// describe it.
    #[cfg(target_arch = "x86_64")]
    pub unsafe fn detour_save_registers_call<F>(
        self,
        signature: Signature,
        detour: F,
    ) -> Result<SavedRegisterHook<'w>>
    where
        F: Fn(&Call) -> Outcome + Send + Sync + 'static,
    {
        registers_only(&signature)?;
        let convention = signature.convention();
        if self
            .register_convention
            .is_some_and(|given| given != convention)
        {
            return Err(HookingError::ConventionMismatch {
                hook: self.convention(),
                signature: convention,
            });
        }
        unsafe {
            self.register_convention(convention)
                .detour_save_registers_fn(call_detour(signature, detour))
        }
    }
}
