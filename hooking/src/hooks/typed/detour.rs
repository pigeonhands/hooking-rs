//! Typed detours themselves: [`TypedDetour`] and the hooks that install one.

use core::ffi::CStr;

use crate::error::Result;
use crate::hooks::build::builder::HookBuilder;
use crate::hooks::build::target::HookTarget;
use crate::hooks::hook::Hook;
use crate::hooks::save_registers::RegisterConvention;
use crate::hooks::save_registers::SavedRegisterHook;
use crate::hooks::save_registers::call::{ArgError, Call, Outcome, registers_only};
use crate::hooks::save_registers::signature::Signature;

use super::convert::{HookArg, HookArgs, HookReturn};

/// Marks a [`TypedDetour`] that takes only the hooked function's arguments.
#[derive(Debug, Clone, Copy)]
pub struct ArgsOnly;

/// Marks a [`TypedDetour`] that takes the [`Call`] before the arguments.
#[derive(Debug, Clone, Copy)]
pub struct WithCall;

/// A closure whose parameter and return types are a hooked function's
/// signature: `|a: A1, …| -> Option<R>`, or `|call: &Call, a: A1, …| ->
/// Option<R>`, with up to 8 [`HookArg`] arguments and a [`HookReturn`] `R`.
/// `Marker` tells the forms apart and is always inferred.
///
/// A typed detour is a closure taking the hooked function's arguments, each a
/// [`HookArg`] type (`u64`, `i32`, `f32`, `*const T`, …), optionally after a
/// leading [`&Call`](Call) for the call itself. It returns `Option<R>`, where
/// `R` is the function's [`HookReturn`] type: `Some(value)` returns `value`
/// instead of running the original, and `None` lets the original run (or, if
/// the detour already ran it with [`Call::call_original_forwarded`], returns
/// what it returned). A void function's detour returns `Option<()>`.
///
/// ```no_run
/// use std::ffi::c_void;
/// use std::ptr::NonNull;
///
/// use hooking::Call;
/// # #[inline(never)] extern "C" fn add(a: u64, b: u64) -> u64 { a + b }
/// let add = NonNull::new(add as *mut c_void).unwrap();
/// // Arguments only: double every sum.
/// let mut hook =
///     unsafe { hooking::detour_typed(add, |a: u64, b: u64| Some((a + b) * 2)) }.unwrap();
///
/// // With the call: run the original, and keep its result unless it is zero.
/// unsafe {
///     hook.set_typed_detour(|call: &Call, _a: u64, _b: u64| -> Option<u64> {
///         match call.call_original_forwarded::<u64>() {
///             0 => Some(42),
///             _ => None, // returns what the original returned; it doesn't run again
///         }
///     })
/// }
/// .unwrap();
/// ```
///
/// The signature is built from the types, in the target's convention
/// ([`HookBuilder::register_convention`], or the host's), and the hook
/// is a [`HookBuilder::detour_save_registers_call`] hook: everything a [`Call`] does
/// (typed arguments in the platform's registers, the original run at most
/// once) applies.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a typed detour",
    note = "a typed detour is a closure `|[call: &Call,] arg: A, ...| -> Option<R>` whose \
            argument types implement `HookArg` and whose `R` implements `HookReturn`; \
            annotate every parameter's type"
)]
pub trait TypedDetour<Marker>: Send + Sync + 'static {
    /// The hooked function's signature in `convention`, from the closure's
    /// types.
    fn signature(convention: RegisterConvention) -> Signature;

    /// Runs the detour on `call`: reads the arguments, calls the closure, and
    /// turns its `Option` into an [`Outcome`].
    fn invoke(&self, call: &Call<'_>) -> Outcome;
}

/// Argument `index` of `call`, as `A`. The hook's signature was checked to
/// have every argument in a register when it was installed.
fn read_arg<A: HookArg>(call: &Call<'_>, index: usize) -> A {
    A::from_arg(
        call.arg(index)
            .expect("a typed detour's arguments are all in registers"),
    )
}

fn into_outcome<R: HookReturn>(returned: Option<R>) -> Outcome {
    match returned {
        Some(value) => Outcome::Return(value.into_return()),
        None => Outcome::Passthrough,
    }
}

macro_rules! typed_detours {
    ($($arg:ident $index:tt),*) => {
        impl<F, R, $($arg),*> TypedDetour<(ArgsOnly, R, $($arg,)*)> for F
        where
            F: Fn($($arg),*) -> Option<R> + Send + Sync + 'static,
            R: HookReturn,
            $($arg: HookArg,)*
        {
            fn signature(convention: RegisterConvention) -> Signature {
                Signature::with_convention(
                    convention,
                    [$(<$arg as HookArg>::CLASS),*],
                    R::CLASS,
                )
            }

            #[allow(unused_variables)]
            fn invoke(&self, call: &Call<'_>) -> Outcome {
                into_outcome(self($(read_arg::<$arg>(call, $index)),*))
            }
        }

        impl<F, R, $($arg),*> TypedDetour<(WithCall, R, $($arg,)*)> for F
        where
            F: for<'c, 'a> Fn(&'c Call<'a>, $($arg),*) -> Option<R> + Send + Sync + 'static,
            R: HookReturn,
            $($arg: HookArg,)*
        {
            fn signature(convention: RegisterConvention) -> Signature {
                Signature::with_convention(
                    convention,
                    [$(<$arg as HookArg>::CLASS),*],
                    R::CLASS,
                )
            }

            fn invoke(&self, call: &Call<'_>) -> Outcome {
                into_outcome(self(call, $(read_arg::<$arg>(call, $index)),*))
            }
        }
    };
}

typed_detours!();
typed_detours!(A0 0);
typed_detours!(A0 0, A1 1);
typed_detours!(A0 0, A1 1, A2 2);
typed_detours!(A0 0, A1 1, A2 2, A3 3);
typed_detours!(A0 0, A1 1, A2 2, A3 3, A4 4);
typed_detours!(A0 0, A1 1, A2 2, A3 3, A4 4, A5 5);
typed_detours!(A0 0, A1 1, A2 2, A3 3, A4 4, A5 5, A6 6);
typed_detours!(A0 0, A1 1, A2 2, A3 3, A4 4, A5 5, A6 6, A7 7);

/// `D`'s signature, if every argument is passed in a register (the saved
/// registers are all a detour can read).
fn register_signature<M, D: TypedDetour<M>>(convention: RegisterConvention) -> Result<Signature> {
    let signature = D::signature(convention);
    registers_only(&signature)?;
    Ok(signature)
}

impl<'w> HookBuilder<'_, 'w> {
    /// Install a save-registers hook whose detour is a [`TypedDetour`]: a
    /// closure taking the hooked function's arguments (optionally after the
    /// [`&Call`](Call)) and returning `Option` of its return type. `Some`
    /// returns that value, `None` lets the original run.
    ///
    /// ```no_run
    /// use std::ffi::c_void;
    /// use std::ptr::NonNull;
    ///
    /// use hooking::HookBuilder;
    /// # #[inline(never)] extern "C" fn add(a: u64, b: u64) -> u64 { a + b }
    /// let bias = 100;
    /// let add = NonNull::new(add as *mut c_void).unwrap();
    /// let mut hook = unsafe {
    ///     HookBuilder::at(add).detour_typed(move |a: u64, b: u64| Some(a + b + bias))
    /// }
    /// .unwrap();
    /// unsafe { hook.apply_hook().unwrap() };
    /// ```
    ///
    /// [`Hook::create_typed`] and [`Hook::create_typed_by_name`] are this with the
    /// default arena and patcher.
    ///
    /// Fails with [`HookingError::Signature`](crate::error::HookingError::Signature) if an argument would be passed on
    /// the stack (more than 6 integer or 8 float arguments for a System V
    /// target, more than 4 arguments for a Windows x64 one).
    ///
    /// # Safety
    /// The target must point to the start of a function, and the closure's
    /// types must match its signature.
    pub unsafe fn detour_typed<M, D: TypedDetour<M>>(
        self,
        detour: D,
    ) -> Result<SavedRegisterHook<'w>> {
        let signature = register_signature::<M, D>(self.convention())?;
        unsafe { self.detour_save_registers_call(signature, move |call| detour.invoke(call)) }
    }
}

impl Hook<'static> {
    /// Create a hook on `target` whose detour is a [`TypedDetour`], using the
    /// default arena and patcher: [`HookBuilder::at`]`(target).`[`detour_typed`](HookBuilder::detour_typed)`(detour)`.
    /// The hook starts unapplied; [`hooking::detour_typed`](crate::detour_typed)
    /// also applies it.
    ///
    /// ```no_run
    /// use std::ffi::c_void;
    /// use std::ptr::NonNull;
    ///
    /// use hooking::Hook;
    /// # #[inline(never)] extern "C" fn add(a: u64, b: u64) -> u64 { a + b }
    /// let add = NonNull::new(add as *mut c_void).unwrap();
    /// let mut hook = unsafe { Hook::create_typed(add, |a: u64, b: u64| Some(a * b)) }.unwrap();
    /// unsafe { hook.apply_hook().unwrap() }; // add(6, 7) now returns 42
    /// ```
    ///
    /// # Safety
    /// As for [`HookBuilder::detour_typed`].
    pub unsafe fn create_typed<M, D: TypedDetour<M>>(
        target: impl Into<HookTarget>,
        detour: D,
    ) -> Result<SavedRegisterHook<'static>> {
        unsafe { HookBuilder::at(target).detour_typed(detour) }
    }

    /// Create a hook on the exported function `symbol` — in `module`, or in
    /// any loaded module for `None` — whose detour is a [`TypedDetour`], using
    /// the default arena and patcher. The hook starts unapplied;
    /// [`hooking::detour_typed_by_name`](crate::detour_typed_by_name) also
    /// applies it.
    ///
    /// # Safety
    /// As for [`HookBuilder::detour_typed`].
    pub unsafe fn create_typed_by_name<M, D: TypedDetour<M>>(
        module: Option<&CStr>,
        symbol: &CStr,
        detour: D,
    ) -> Result<SavedRegisterHook<'static>> {
        // SAFETY: the caller's contract, for the function the symbol names.
        unsafe { Self::create_typed(HookTarget::symbol(module, symbol)?, detour) }
    }
}

impl SavedRegisterHook<'_> {
    /// Replace the detour with a [`TypedDetour`], as
    /// [`HookBuilder::detour_typed`] installs. Takes effect on the next call.
    ///
    /// # Safety
    /// The closure's types must match the hooked function's signature.
    pub unsafe fn set_typed_detour<M, D: TypedDetour<M>>(&mut self, detour: D) -> Result<()> {
        let signature = register_signature::<M, D>(self.convention())?;
        unsafe { self.set_call_detour(signature, move |call| detour.invoke(call)) }
    }
}

impl Call<'_> {
    /// Runs the original with `args`, a tuple of the hooked function's argument
    /// types, and returns its result as `R`.
    ///
    /// ```no_run
    /// use std::ffi::c_void;
    /// use std::ptr::NonNull;
    ///
    /// use hooking::Call;
    /// # #[inline(never)] extern "C" fn add(a: u64, b: u64) -> u64 { a + b }
    /// let add = NonNull::new(add as *mut c_void).unwrap();
    /// // Run the original on each half of the arguments, and sum the results.
    /// let hook = unsafe {
    ///     hooking::detour_typed(add, |call: &Call, a: u64, b: u64| -> Option<u64> {
    ///         let first: u64 = call.call_original((a / 2, b / 2)).ok()?;
    ///         let second: u64 = call.call_original((a - a / 2, b - b / 2)).ok()?;
    ///         Some(first + second)
    ///     })
    /// }
    /// .unwrap();
    /// ```
    ///
    /// As [`call_original_raw`](Self::call_original_raw): the caller's
    /// arguments aren't changed, the original runs every time this is called,
    /// and its latest result is what passing through (`None`) returns. Fails
    /// with [`ArgError::Count`] or [`ArgError::Mismatch`] if `args` doesn't
    /// match the hook's signature, without running the original.
    pub fn call_original<R: HookReturn>(
        &self,
        args: impl HookArgs,
    ) -> std::result::Result<R, ArgError> {
        self.call_original_raw(args.into_args().as_ref())
            .map(R::from_return)
    }

    /// Runs the original with the caller's arguments, at most once, as
    /// [`call_original_forwarded_raw`](Self::call_original_forwarded_raw)
    /// does, and returns its result as `R`.
    pub fn call_original_forwarded<R: HookReturn>(&self) -> R {
        R::from_return(self.call_original_forwarded_raw())
    }
}
