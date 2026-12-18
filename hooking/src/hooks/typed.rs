//! Typed detours: the closure's own parameter and return types are the hooked
//! function's signature.
//!
//! See [`TypedDetour`].

use core::ffi::CStr;

use crate::error::{HookingError, Result};

use super::builder::{HookBuilder, SavedRegisterHook};
use super::call::{ArgError, ArgValue, Call, Outcome, ReturnValue};
use super::signature::{ArgClass, ArgSlot, ReturnClass, Signature};

/// A type a hooked function's argument can be read as.
///
/// Integers of any width read the low bits of their register; `bool` is
/// whether the low byte is non-zero; pointers, `usize` and `isize` are
/// [`ArgClass::Ptr`]; `f32` and `f64` are read from an SSE register; and
/// `[u64; 2]` is a 16-byte value passed as an [`ArgClass::IntPair`].
pub trait HookArg: Sized {
    /// How the argument is passed.
    const CLASS: ArgClass;

    /// The argument, from the value read for its [`CLASS`](Self::CLASS).
    fn from_arg(value: ArgValue) -> Self;

    /// The value to pass for this argument, in its [`CLASS`](Self::CLASS)'s
    /// variant: the reverse of [`from_arg`](Self::from_arg).
    fn into_arg(self) -> ArgValue;
}

/// A type a hooked function can return.
///
/// The same types as [`HookArg`] (but not `[u64; 2]`), and `()` for a void
/// function.
pub trait HookReturn: Sized {
    /// The register the value is returned in.
    const CLASS: ReturnClass;

    /// The value, to return from the hooked function.
    fn into_return(self) -> ReturnValue;

    /// The value, from what the original returned.
    fn from_return(value: ReturnValue) -> Self;
}

/// The bits an integer-register value holds; a float converts.
fn int_bits(value: ArgValue) -> u64 {
    match value {
        ArgValue::Int(n) => n,
        ArgValue::Ptr(p) => p as u64,
        ArgValue::F32(f) => f as u64,
        ArgValue::F64(f) => f as u64,
        ArgValue::IntPair([low, _]) => low,
    }
}

/// A float value; an integer converts.
fn float_value(value: ArgValue) -> f64 {
    match value {
        ArgValue::F32(f) => f as f64,
        ArgValue::F64(f) => f,
        ArgValue::Int(n) => n as f64,
        ArgValue::Ptr(p) => p as f64,
        ArgValue::IntPair([low, _]) => low as f64,
    }
}

/// The bits an integer-register return value holds; a float converts.
fn return_bits(value: ReturnValue) -> u64 {
    match value {
        ReturnValue::Int(n) => n,
        ReturnValue::Ptr(p) => p as u64,
        ReturnValue::F32(f) => f as u64,
        ReturnValue::F64(f) => f as u64,
        ReturnValue::Void => 0,
    }
}

/// A float return value; an integer converts.
fn return_float(value: ReturnValue) -> f64 {
    match value {
        ReturnValue::F32(f) => f as f64,
        ReturnValue::F64(f) => f,
        ReturnValue::Int(n) => n as f64,
        ReturnValue::Ptr(p) => p as f64,
        ReturnValue::Void => 0.0,
    }
}

macro_rules! int_types {
    ($($ty:ty),*) => {$(
        impl HookArg for $ty {
            const CLASS: ArgClass = ArgClass::Int;
            fn from_arg(value: ArgValue) -> Self {
                int_bits(value) as $ty
            }
            fn into_arg(self) -> ArgValue {
                ArgValue::Int(self as u64)
            }
        }
        impl HookReturn for $ty {
            const CLASS: ReturnClass = ReturnClass::Int;
            fn into_return(self) -> ReturnValue {
                ReturnValue::Int(self as u64)
            }
            fn from_return(value: ReturnValue) -> Self {
                return_bits(value) as $ty
            }
        }
    )*};
}
int_types!(u8, u16, u32, u64, i8, i16, i32, i64);

macro_rules! pointer_sized_types {
    ($($ty:ty),*) => {$(
        impl HookArg for $ty {
            const CLASS: ArgClass = ArgClass::Ptr;
            fn from_arg(value: ArgValue) -> Self {
                int_bits(value) as $ty
            }
            fn into_arg(self) -> ArgValue {
                ArgValue::Ptr(self as usize)
            }
        }
        impl HookReturn for $ty {
            const CLASS: ReturnClass = ReturnClass::Ptr;
            fn into_return(self) -> ReturnValue {
                ReturnValue::Ptr(self as usize)
            }
            fn from_return(value: ReturnValue) -> Self {
                return_bits(value) as $ty
            }
        }
    )*};
}
pointer_sized_types!(usize, isize);

macro_rules! pointer_types {
    ($($ptr:ident),*) => {$(
        impl<T> HookArg for *$ptr T {
            const CLASS: ArgClass = ArgClass::Ptr;
            fn from_arg(value: ArgValue) -> Self {
                int_bits(value) as usize as *$ptr T
            }
            fn into_arg(self) -> ArgValue {
                ArgValue::Ptr(self as usize)
            }
        }
        impl<T> HookReturn for *$ptr T {
            const CLASS: ReturnClass = ReturnClass::Ptr;
            fn into_return(self) -> ReturnValue {
                ReturnValue::Ptr(self as usize)
            }
            fn from_return(value: ReturnValue) -> Self {
                return_bits(value) as usize as *$ptr T
            }
        }
    )*};
}
pointer_types!(const, mut);

impl HookArg for bool {
    const CLASS: ArgClass = ArgClass::Int;
    fn from_arg(value: ArgValue) -> Self {
        int_bits(value) as u8 != 0
    }
    fn into_arg(self) -> ArgValue {
        ArgValue::Int(self as u64)
    }
}

impl HookReturn for bool {
    const CLASS: ReturnClass = ReturnClass::Int;
    fn into_return(self) -> ReturnValue {
        ReturnValue::Int(self as u64)
    }
    fn from_return(value: ReturnValue) -> Self {
        return_bits(value) as u8 != 0
    }
}

impl HookArg for f32 {
    const CLASS: ArgClass = ArgClass::F32;
    fn from_arg(value: ArgValue) -> Self {
        match value {
            ArgValue::F32(f) => f,
            other => float_value(other) as f32,
        }
    }
    fn into_arg(self) -> ArgValue {
        ArgValue::F32(self)
    }
}

impl HookReturn for f32 {
    const CLASS: ReturnClass = ReturnClass::F32;
    fn into_return(self) -> ReturnValue {
        ReturnValue::F32(self)
    }
    fn from_return(value: ReturnValue) -> Self {
        match value {
            ReturnValue::F32(f) => f,
            other => return_float(other) as f32,
        }
    }
}

impl HookArg for f64 {
    const CLASS: ArgClass = ArgClass::F64;
    fn from_arg(value: ArgValue) -> Self {
        float_value(value)
    }
    fn into_arg(self) -> ArgValue {
        ArgValue::F64(self)
    }
}

impl HookReturn for f64 {
    const CLASS: ReturnClass = ReturnClass::F64;
    fn into_return(self) -> ReturnValue {
        ReturnValue::F64(self)
    }
    fn from_return(value: ReturnValue) -> Self {
        return_float(value)
    }
}

impl HookArg for [u64; 2] {
    const CLASS: ArgClass = ArgClass::IntPair;
    fn from_arg(value: ArgValue) -> Self {
        match value {
            ArgValue::IntPair(pair) => pair,
            other => [int_bits(other), 0],
        }
    }
    fn into_arg(self) -> ArgValue {
        ArgValue::IntPair(self)
    }
}

impl HookReturn for () {
    const CLASS: ReturnClass = ReturnClass::Void;
    fn into_return(self) -> ReturnValue {
        ReturnValue::Void
    }
    fn from_return(_: ReturnValue) -> Self {}
}

/// Marks a [`TypedDetour`] that takes only the hooked function's arguments.
pub struct ArgsOnly;

/// Marks a [`TypedDetour`] that takes the [`Call`] before the arguments.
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
/// use hooking::Call;
/// # #[inline(never)] extern "C" fn add(a: u64, b: u64) -> u64 { a + b }
/// // Arguments only: double every sum.
/// let mut hook = unsafe { hooking::detour(add as *mut u8, |a: u64, b: u64| Some((a + b) * 2)) }
///     .unwrap();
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
/// The signature is built from the types with [`Signature::new`], and the hook
/// is a [`HookBuilder::save_registers_call`] hook: everything a [`Call`] does
/// (typed arguments in the platform's registers, the original run at most
/// once) applies.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a typed detour",
    note = "a typed detour is a closure `|[call: &Call,] arg: A, ...| -> Option<R>` whose \
            argument types implement `HookArg` and whose `R` implements `HookReturn`; \
            annotate every parameter's type"
)]
pub trait TypedDetour<Marker>: Send + Sync + 'static {
    /// The hooked function's signature, from the closure's types.
    fn signature() -> Signature;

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
            fn signature() -> Signature {
                Signature::new([$(<$arg as HookArg>::CLASS),*], R::CLASS)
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
            fn signature() -> Signature {
                Signature::new([$(<$arg as HookArg>::CLASS),*], R::CLASS)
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

/// A whole argument list for [`Call::call_original`]: a tuple of [`HookArg`]s,
/// from `()` up to 8 elements. A one-argument list is written `(value,)`.
pub trait HookArgs {
    /// The arguments, in order.
    fn into_args(self) -> Vec<ArgValue>;
}

macro_rules! hook_args {
    ($($arg:ident $index:tt),*) => {
        impl<$($arg: HookArg),*> HookArgs for ($($arg,)*) {
            fn into_args(self) -> Vec<ArgValue> {
                vec![$(self.$index.into_arg()),*]
            }
        }
    };
}

hook_args!();
hook_args!(A0 0);
hook_args!(A0 0, A1 1);
hook_args!(A0 0, A1 1, A2 2);
hook_args!(A0 0, A1 1, A2 2, A3 3);
hook_args!(A0 0, A1 1, A2 2, A3 3, A4 4);
hook_args!(A0 0, A1 1, A2 2, A3 3, A4 4, A5 5);
hook_args!(A0 0, A1 1, A2 2, A3 3, A4 4, A5 5, A6 6);
hook_args!(A0 0, A1 1, A2 2, A3 3, A4 4, A5 5, A6 6, A7 7);

/// `D`'s signature, if every argument is passed in a register (the saved
/// registers are all a detour can read).
fn register_signature<M, D: TypedDetour<M>>() -> Result<Signature> {
    let signature = D::signature();
    match signature
        .slots()
        .iter()
        .position(|slot| matches!(slot, ArgSlot::Stack))
    {
        Some(index) => Err(HookingError::Signature(ArgError::OnStack { index })),
        None => Ok(signature),
    }
}

impl<'w> HookBuilder<'_, 'w> {
    /// Install a save-registers hook whose detour is a [`TypedDetour`]: a
    /// closure taking the hooked function's arguments (optionally after the
    /// [`&Call`](Call)) and returning `Option` of its return type. `Some`
    /// returns that value, `None` lets the original run.
    ///
    /// ```no_run
    /// use hooking::HookBuilder;
    /// # #[inline(never)] extern "C" fn add(a: u64, b: u64) -> u64 { a + b }
    /// let bias = 100;
    /// let mut hook = unsafe {
    ///     HookBuilder::at(add as *mut u8).typed_detour(move |a: u64, b: u64| Some(a + b + bias))
    /// }
    /// .unwrap();
    /// unsafe { hook.apply_hook().unwrap() };
    /// ```
    ///
    /// Fails with [`HookingError::Signature`] if an argument would be passed on
    /// the stack (more than 6 integer or 8 float arguments on Linux, more than
    /// 4 arguments on Windows).
    ///
    /// # Safety
    /// The target must point to the start of a function, and the closure's
    /// types must match its signature.
    pub unsafe fn typed_detour<M, D: TypedDetour<M>>(
        self,
        detour: D,
    ) -> Result<SavedRegisterHook<'w>> {
        let signature = register_signature::<M, D>()?;
        unsafe { self.save_registers_call(signature, move |call| detour.invoke(call)) }
    }
}

impl SavedRegisterHook<'_> {
    /// Replace the detour with a [`TypedDetour`], as
    /// [`HookBuilder::typed_detour`] installs. Takes effect on the next call.
    ///
    /// # Safety
    /// The closure's types must match the hooked function's signature, and the
    /// function must not be called concurrently during the swap.
    pub unsafe fn set_typed_detour<M, D: TypedDetour<M>>(&mut self, detour: D) -> Result<()> {
        let signature = register_signature::<M, D>()?;
        unsafe { self.set_call_detour(signature, move |call| detour.invoke(call)) }
    }
}

impl Call<'_> {
    /// Runs the original with `args`, a tuple of the hooked function's argument
    /// types, and returns its result as `R`.
    ///
    /// ```no_run
    /// use hooking::Call;
    /// # #[inline(never)] extern "C" fn add(a: u64, b: u64) -> u64 { a + b }
    /// // Run the original on each half of the arguments, and sum the results.
    /// let hook = unsafe {
    ///     hooking::detour(add as *mut u8, |call: &Call, a: u64, b: u64| -> Option<u64> {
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
        self.call_original_raw(&args.into_args())
            .map(R::from_return)
    }

    /// Runs the original with the caller's arguments, at most once, as
    /// [`call_original_forwarded_raw`](Self::call_original_forwarded_raw)
    /// does, and returns its result as `R`.
    pub fn call_original_forwarded<R: HookReturn>(&self) -> R {
        R::from_return(self.call_original_forwarded_raw())
    }
}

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
