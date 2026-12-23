//! [`HookBuilder`]: where to hook, which original slot to fill and which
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

use core::ffi::CStr;
use std::ffi::c_void;
use std::ptr::NonNull;

use crate::error::{HookingError, Result};

use crate::hooks::build::writer::HookWriter;
use crate::hooks::context::HookWords;
use crate::hooks::hook::Hook;
use crate::hooks::original::OriginalSlot;
use stubbing::module::{Module, ModuleInfo, Pattern};

#[cfg(target_arch = "x86_64")]
use crate::hooks::save_registers::call::{Call, Outcome, call_detour, registers_only};
#[cfg(target_arch = "x86_64")]
use crate::hooks::save_registers::signature::Signature;
#[cfg(target_arch = "x86_64")]
use crate::hooks::save_registers::{
    Detour, Dispatch, DispatchResult, RegisterConvention, SavedRegisterHook, SavedRegsDispatch,
};

/// What a [`HookBuilder`] places a hook on: a resolved address, a symbol to
/// resolve (optionally within a named module), the first match of a byte
/// pattern in a module, or an offset into a module. For the last two, no
/// module means the main program.
#[derive(Debug, Clone, Copy)]
enum Target<'t> {
    Address(NonNull<c_void>),
    Symbol {
        module: Option<&'t CStr>,
        symbol: &'t CStr,
    },
    Pattern {
        module: Option<&'t CStr>,
        pattern: &'t str,
    },
    Offset {
        module: Option<&'t CStr>,
        offset: usize,
    },
}

/// The loaded module `module` names, or the main program, with a name to
/// report it by.
fn module_info(module: Option<&CStr>) -> Result<(String, ModuleInfo)> {
    match module {
        Some(module) => {
            let name = crate::hooks::module_name(module)?;
            Ok((name.to_owned(), Module::find(name)?.info()?))
        }
        None => {
            let info = ModuleInfo::main_program()?;
            Ok((info.path.display().to_string(), info))
        }
    }
}

impl Target<'_> {
    /// Resolve to an address.
    unsafe fn resolve(&self) -> Result<NonNull<c_void>> {
        match *self {
            Target::Address(target) => Ok(target),
            Target::Symbol { module, symbol } => crate::hooks::find_symbol(module, symbol),
            Target::Pattern { module, pattern } => {
                let parsed: Pattern = pattern.parse()?;
                let (name, info) = module_info(module)?;
                let found = info.find_code_pattern(&parsed)?;
                let found = found.ok_or_else(|| HookingError::PatternNotFound {
                    module: name,
                    pattern: pattern.into(),
                })?;
                NonNull::new(found as *mut c_void).ok_or(HookingError::InvalidTarget(found))
            }
            Target::Offset { module, offset } => {
                let (name, info) = module_info(module)?;
                if offset >= info.size {
                    return Err(HookingError::OffsetOutsideModule {
                        module: name,
                        offset,
                    });
                }
                let address = info.base + offset;
                NonNull::new(address as *mut c_void).ok_or(HookingError::InvalidTarget(address))
            }
        }
    }
}

/// A step from the address a [`Target`] resolved to towards the function to
/// hook.
#[derive(Debug, Clone, Copy)]
enum TargetStep {
    /// Move by this many bytes.
    Offset(isize),
    /// Read the 32-bit displacement here, and go where it points: the
    /// address after it, plus the displacement.
    FollowRel32,
}

impl TargetStep {
    /// Take the step from `address`.
    ///
    /// # Safety
    /// For [`FollowRel32`](Self::FollowRel32), four bytes at `address` must
    /// be readable.
    unsafe fn take(self, address: NonNull<c_void>) -> Result<NonNull<c_void>> {
        let from = address.as_ptr() as usize;
        let to = match self {
            TargetStep::Offset(bytes) => from.wrapping_add_signed(bytes),
            TargetStep::FollowRel32 => {
                let displacement = unsafe { address.cast::<i32>().read_unaligned() };
                from.wrapping_add(size_of::<i32>())
                    .wrapping_add_signed(displacement as isize)
            }
        };
        NonNull::new(to as *mut c_void).ok_or(HookingError::InvalidTarget(to))
    }
}

/// The most [`offset`](HookBuilder::offset) and
/// [`follow_rel32`](HookBuilder::follow_rel32) steps one builder holds.
const MAX_TARGET_STEPS: usize = 8;

/// Fluently configures and installs a hook.
///
/// Pick a target with [`at`](Self::at), [`symbol`](Self::symbol),
/// [`pattern`](Self::pattern) or [`at_offset`](Self::at_offset), adjust it
/// with [`offset`](Self::offset) / [`follow_rel32`](Self::follow_rel32) if it
/// isn't the function's start, optionally give a [`context`](Self::context), a
/// custom [`writer`](Self::with_writer) and an [`original`](Self::original)
/// slot to fill, then a terminal that chooses the detour kind. Every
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
/// # use hooking::HookBuilder;
/// # #[cfg(target_arch = "x86_64")] {
/// let hook = unsafe {
///     HookBuilder::symbol(None, c"getenv").detour_save_registers_fn(|d| {
///         println!("getenv called, first arg = {:#x}", d.regs.read_int(0));
///         hooking::DispatchResult::Passthrough
///     })
/// }
/// .unwrap();
/// # }
/// ```
#[derive(Clone, Copy)]
pub struct HookBuilder<'t, 'w> {
    target: Target<'t>,
    writer: HookWriter<'w>,
    original: Option<&'t dyn OriginalSlot>,
    context: usize,
    steps: [Option<TargetStep>; MAX_TARGET_STEPS],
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
            .field("steps", &self.steps.iter().flatten().collect::<Vec<_>>())
            .finish()
    }
}

impl<'t> HookBuilder<'t, 'static> {
    /// Hook the function at `target`, using the default arena and patcher.
    pub fn at(target: NonNull<c_void>) -> Self {
        Self::new(Target::Address(target))
    }

    fn new(target: Target<'t>) -> Self {
        Self {
            target,
            writer: HookWriter::from_static(),
            original: None,
            context: 0,
            steps: [None; MAX_TARGET_STEPS],
            #[cfg(target_arch = "x86_64")]
            register_convention: None,
        }
    }

    /// Hook the exported function `symbol`, resolved in `module`, or in any
    /// loaded module when `module` is `None`.
    pub fn symbol(module: Option<&'t CStr>, symbol: &'t CStr) -> Self {
        Self::new(Target::Symbol { module, symbol })
    }

    /// Hook the function at the first match of a byte `pattern` in the
    /// loaded `module`, or in the main program for `None`: hex bytes
    /// separated by spaces, with `??` for any byte (`"48 8B ?? ?? E8"`),
    /// searched in the module's executable pages when a terminal installs
    /// the hook.
    ///
    /// A pattern that matches inside a function, or at a call to it, reaches
    /// the function's start with [`offset`](Self::offset) and
    /// [`follow_rel32`](Self::follow_rel32).
    ///
    /// ```no_run
    /// use std::ffi::c_void;
    /// use std::ptr::NonNull;
    ///
    /// use hooking::HookBuilder;
    /// # extern "C" fn detour() {}
    /// let detour = NonNull::new(detour as *mut c_void).unwrap();
    /// let hook = unsafe {
    ///     HookBuilder::pattern(Some(c"game.dll"), "40 53 48 83 EC 20 8B D9 E8 ?? ?? ?? ??")
    ///         .detour_raw(detour)
    /// };
    /// ```
    pub fn pattern(module: Option<&'t CStr>, pattern: &'t str) -> Self {
        Self::new(Target::Pattern { module, pattern })
    }

    /// Hook the function `offset` bytes into the loaded `module` (from its
    /// base address), or into the main program for `None`: for a function
    /// found once in a disassembler.
    pub fn at_offset(module: Option<&'t CStr>, offset: usize) -> Self {
        Self::new(Target::Offset { module, offset })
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
            steps: self.steps,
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
    /// use hooking::{HookBuilder, RegisterConvention};
    ///
    /// // `DamageDealt(entity*, float)` in a Windows game, hooked from a
    /// // library loaded into its Wine process.
    /// let hook = unsafe {
    ///     HookBuilder::pattern(Some(c"game.exe"), "48 89 5C 24 08 57 48 83 EC 30 0F 29 74 24 20")
    ///         .register_convention(RegisterConvention::Win64)
    ///         .detour_typed(|_entity: usize, damage: f32| -> Option<()> {
    ///             println!("{damage} damage");
    ///             None
    ///         })
    /// };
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

    /// Move the target by `bytes` from where it resolved to (or from where
    /// the steps before this one left it): back to the start of a function a
    /// pattern matched inside, or on to an operand to follow.
    ///
    /// # Panics
    /// If the builder already holds eight steps.
    pub fn offset(self, bytes: isize) -> Self {
        self.step(TargetStep::Offset(bytes))
    }

    /// Follow the 32-bit relative displacement at the target: the operand of
    /// a `call` or `jmp` there. The target becomes the address after the
    /// displacement plus the displacement, which is where the instruction
    /// goes when the displacement is its last four bytes.
    ///
    /// A pattern matching a call site hooks the function called: skip the
    /// opcode with [`offset`](Self::offset), then follow the operand.
    ///
    /// ```no_run
    /// use std::ffi::c_void;
    /// use std::ptr::NonNull;
    ///
    /// use hooking::HookBuilder;
    /// # extern "C" fn detour() {}
    /// let detour = NonNull::new(detour as *mut c_void).unwrap();
    /// // The pattern ends in `call rel32` (E8 and four bytes), nine bytes in.
    /// let hook = unsafe {
    ///     HookBuilder::pattern(None, "48 89 5C 24 08 8B D9 33 C9 E8 ?? ?? ?? ??")
    ///         .offset(10)
    ///         .follow_rel32()
    ///         .detour_raw(detour)
    /// };
    /// ```
    ///
    /// The terminal reads the displacement, so its safety contract covers
    /// the four bytes being readable.
    ///
    /// # Panics
    /// If the builder already holds eight steps.
    pub fn follow_rel32(self) -> Self {
        self.step(TargetStep::FollowRel32)
    }

    fn step(mut self, step: TargetStep) -> Self {
        let free = self
            .steps
            .iter_mut()
            .find(|slot| slot.is_none())
            .expect("a hook target takes at most eight offset and follow steps");
        *free = Some(step);
        self
    }

    /// The address to hook: the target, after every step.
    unsafe fn resolve_target(&self) -> Result<NonNull<c_void>> {
        let mut address = unsafe { self.target.resolve()? };
        for step in self.steps.iter().flatten() {
            address = unsafe { step.take(address)? };
        }
        Ok(address)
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
        let target = unsafe { self.resolve_target()? };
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
        let target = unsafe { self.resolve_target()? };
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
        // SAFETY: the caller's contract, as for every detour.
        let target = unsafe { self.resolve_target()? };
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
        let target = unsafe { self.resolve_target()? };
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
        let target = unsafe { self.resolve_target()? };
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
