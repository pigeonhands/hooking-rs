//! Signature-aware save-registers detours: the detour gets a [`Call`] with
//! typed arguments and a once-only call of the original, and returns an
//! [`Outcome`] that this module turns into the trampoline's
//! [`DispatchResult`] by the return class.
//!
//! ```no_run
//! use std::ffi::c_void;
//! use std::ptr::NonNull;
//!
//! use hooking::{ArgClass, ArgValue, HookBuilder, Outcome, ReturnClass, ReturnValue, Signature};
//! # #[inline(never)] extern "C" fn scale(a: u64, x: f32) -> f32 { a as f32 * x }
//! let sig = Signature::new([ArgClass::Int, ArgClass::F32], ReturnClass::F32);
//! let scale = NonNull::new(scale as *mut c_void).unwrap();
//! let mut hook = unsafe {
//!     HookBuilder::at(scale).detour_save_registers_call(sig, |call| {
//!         if let Some(ArgValue::F32(x)) = call.arg(1) {
//!             call.set_arg(1, ArgValue::F32(x * 2.0)).unwrap(); // double x
//!         }
//!         match call.call_original_forwarded_raw() {
//!             ReturnValue::F32(r) => Outcome::Return(ReturnValue::F32(r + 1.0)),
//!             _ => Outcome::Passthrough,
//!         }
//!     })
//! }
//! .unwrap();
//! unsafe { hook.apply_hook().unwrap() };
//! ```

use std::cell::Cell;
use std::ffi::c_void;
use std::ptr::NonNull;

use super::Dispatch;
use super::convention::{MAX_INT_ARG_REGS, MAX_SSE_ARG_REGS};
use super::signature::{ArgClass, ArgSlot, ReturnClass, Signature};
use super::{CallResult, DispatchResult, SavedRegs, call_with_saved_regs_as};

/// One argument's value, in its [`ArgClass`].
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
#[repr(C, u8)]
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub enum ArgValue {
    /// An [`ArgClass::Int`] register, all 64 bits.
    Int(u64),
    /// An [`ArgClass::Ptr`] register.
    Ptr(usize),
    /// An [`ArgClass::F32`] register's low 32 bits.
    F32(f32),
    /// An [`ArgClass::F64`] register's low 64 bits.
    F64(f64),
    /// An [`ArgClass::IntPair`]'s 16 bytes, as two little-endian halves.
    IntPair([u64; 2]),
}

/// A function's return value, in its [`ReturnClass`].
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
#[repr(C, u8)]
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub enum ReturnValue {
    /// No value.
    Void,
    /// `rax`.
    Int(u64),
    /// `rax`, as a pointer.
    Ptr(usize),
    /// The low 32 bits of `xmm0`.
    F32(f32),
    /// `xmm0`.
    F64(f64),
}

impl ReturnValue {
    /// The [`DispatchResult`] that makes the hooked call return this value.
    pub fn into_dispatch(self) -> DispatchResult {
        match self {
            ReturnValue::Void => DispatchResult::OverrideInt(0),
            ReturnValue::Int(n) => DispatchResult::OverrideInt(n),
            ReturnValue::Ptr(p) => DispatchResult::OverrideInt(p as u64),
            // The trampoline moves the payload's bits into xmm0 unchanged, and
            // an f32 caller reads only the low 32 of them.
            ReturnValue::F32(f) => {
                DispatchResult::OverrideFloat(f64::from_bits(f.to_bits() as u64))
            }
            ReturnValue::F64(f) => DispatchResult::OverrideFloat(f),
        }
    }

    /// What a [`call_with_saved_regs`](crate::call_with_saved_regs) call
    /// returned, read as `class`.
    ///
    /// ```
    /// use hooking::{CallResult, ReturnClass, ReturnValue};
    /// let raw = CallResult { int_val: 7, float_val: f64::from_bits(1.5f32.to_bits() as u64) };
    /// assert_eq!(ReturnValue::from_call_result(&raw, ReturnClass::Int), ReturnValue::Int(7));
    /// assert_eq!(ReturnValue::from_call_result(&raw, ReturnClass::F32), ReturnValue::F32(1.5));
    /// ```
    pub fn from_call_result(result: &CallResult, class: ReturnClass) -> Self {
        match class {
            ReturnClass::Void => ReturnValue::Void,
            ReturnClass::Int => ReturnValue::Int(result.int_val),
            ReturnClass::Ptr => ReturnValue::Ptr(result.int_val as usize),
            ReturnClass::F32 => ReturnValue::F32(f32::from_bits(result.float_val.to_bits() as u32)),
            ReturnClass::F64 => ReturnValue::F64(result.float_val),
        }
    }
}

/// What a [`Call`] detour decides.
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
#[repr(C, u8)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Outcome {
    /// Let the original run with the current arguments. If the detour already
    /// ran it with [`Call::call_original_forwarded_raw`] or
    /// [`Call::call_original_raw`], return that (latest) result instead.
    Passthrough,
    /// Return this value without running the original (again).
    Return(ReturnValue),
    /// Jump to this address with the current arguments, in place of the
    /// original: [`DispatchResult::ResumeAt`]. The code there returns to the
    /// caller itself, so a result the detour already got from the original
    /// is dropped.
    ResumeAt(usize),
}

impl Outcome {
    /// The [`DispatchResult`] for this outcome of `call`.
    pub fn into_dispatch(self, call: &Call<'_>) -> DispatchResult {
        match (self, call.result.get()) {
            (Outcome::Passthrough, None) => DispatchResult::Passthrough,
            (Outcome::Passthrough, Some(returned)) => returned.into_dispatch(),
            (Outcome::Return(value), _) => value.into_dispatch(),
            (Outcome::ResumeAt(address), _) => DispatchResult::ResumeAt(address),
        }
    }
}

/// Why [`Call::set_arg`] couldn't write an argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ArgError {
    /// The signature has fewer arguments.
    OutOfRange {
        /// The argument asked for.
        index: usize,
        /// How many arguments the signature has.
        count: usize,
    },
    /// The argument is passed on the stack, which isn't saved.
    OnStack {
        /// The argument asked for.
        index: usize,
    },
    /// The value doesn't fit the argument's class (an int into an SSE register).
    Mismatch {
        /// The argument asked for.
        index: usize,
        /// The class the signature gives it.
        class: ArgClass,
    },
    /// [`Call::call_original_raw`] got a different number of arguments than
    /// the signature has.
    Count {
        /// How many arguments the signature has.
        expected: usize,
        /// How many were passed.
        given: usize,
    },
}

impl std::fmt::Display for ArgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ArgError::OutOfRange { index, count } => {
                write!(f, "argument {index} is out of range ({count} arguments)")
            }
            ArgError::OnStack { index } => {
                write!(
                    f,
                    "argument {index} is passed on the stack, which isn't saved"
                )
            }
            ArgError::Mismatch { index, class } => {
                write!(
                    f,
                    "the value doesn't fit argument {index}'s class ({class:?})"
                )
            }
            ArgError::Count { expected, given } => {
                write!(f, "expected {expected} arguments, got {given}")
            }
        }
    }
}

impl std::error::Error for ArgError {}

/// One call of a hooked function, as a [`Signature`] describes it: read and
/// rewrite its arguments, and run the original.
#[derive(Debug)]
pub struct Call<'a> {
    original: NonNull<c_void>,
    regs: &'a SavedRegs,
    signature: &'a Signature,
    result: Cell<Option<ReturnValue>>,
}

impl<'a> Call<'a> {
    /// A call of the hooked function whose original stub is `original`, its
    /// arguments in `regs`.
    ///
    /// # Safety
    /// `original` and `regs` must be those of a save-registers dispatch that
    /// is still running, and `signature` must describe the hooked function,
    /// in the convention `regs` were saved by.
    pub unsafe fn from_saved_regs(
        original: NonNull<c_void>,
        regs: &'a SavedRegs,
        signature: &'a Signature,
    ) -> Self {
        Self {
            original,
            regs,
            signature,
            result: Cell::new(None),
        }
    }

    /// The hook's original function.
    pub fn original(&self) -> NonNull<c_void> {
        self.original
    }

    /// The saved registers, for anything the signature doesn't cover.
    pub fn regs(&self) -> &SavedRegs {
        self.regs
    }

    /// The signature this call is read by.
    pub fn signature(&self) -> &Signature {
        self.signature
    }

    /// Argument `index`, in the variant its class gives; `None` when out of
    /// range or passed on the stack.
    pub fn arg(&self, index: usize) -> Option<ArgValue> {
        let class = *self.signature.args().get(index)?;
        let regs = self.regs;
        Some(match self.signature.slots()[index] {
            ArgSlot::Int(n) if class == ArgClass::Ptr => ArgValue::Ptr(regs.read_int(n) as usize),
            ArgSlot::Int(n) => ArgValue::Int(regs.read_int(n)),
            ArgSlot::Sse(n) if class == ArgClass::F32 => ArgValue::F32(regs.read_f32(n)),
            ArgSlot::Sse(n) => ArgValue::F64(regs.read_f64(n)),
            ArgSlot::IntPair(n) => ArgValue::IntPair([regs.read_int(n), regs.read_int(n + 1)]),
            ArgSlot::IntPairByRef(n) => {
                let copy = regs.read_int(n) as *const [u64; 2];
                // The caller's copy, which it passes for exactly this call.
                ArgValue::IntPair(unsafe { copy.read_unaligned() })
            }
            ArgSlot::Stack => return None,
        })
    }

    /// Every argument, `None` for those on the stack.
    pub fn args(&self) -> Vec<Option<ArgValue>> {
        (0..self.signature.args().len())
            .map(|i| self.arg(i))
            .collect()
    }

    /// Rewrite argument `index` before the original runs. `Int` and `Ptr` fit
    /// either integer class (it is the same register); `F32` and `F64` are
    /// converted to the float class the signature declares.
    pub fn set_arg(&self, index: usize, value: ArgValue) -> Result<(), ArgError> {
        self.write_arg(self.regs, index, value)
    }

    /// Check `value` against argument `index` and write it into `regs`, which
    /// holds this call's registers or a copy of them.
    fn write_arg(&self, regs: &SavedRegs, index: usize, value: ArgValue) -> Result<(), ArgError> {
        let count = self.signature.args().len();
        let class = *self
            .signature
            .args()
            .get(index)
            .ok_or(ArgError::OutOfRange { index, count })?;
        let mismatch = ArgError::Mismatch { index, class };
        match (self.signature.slots()[index], value) {
            (ArgSlot::Stack, _) => return Err(ArgError::OnStack { index }),
            (ArgSlot::Int(n), ArgValue::Int(v)) => regs.write_int(n, v),
            (ArgSlot::Int(n), ArgValue::Ptr(p)) => regs.write_int(n, p as u64),
            (ArgSlot::Sse(n), ArgValue::F32(f)) if class == ArgClass::F32 => regs.write_f32(n, f),
            (ArgSlot::Sse(n), ArgValue::F64(d)) if class == ArgClass::F32 => {
                regs.write_f32(n, d as f32)
            }
            (ArgSlot::Sse(n), ArgValue::F64(d)) => regs.write_f64(n, d),
            (ArgSlot::Sse(n), ArgValue::F32(f)) => regs.write_f64(n, f as f64),
            (ArgSlot::IntPair(n), ArgValue::IntPair([lo, hi])) => {
                regs.write_int(n, lo);
                regs.write_int(n + 1, hi);
            }
            (ArgSlot::IntPairByRef(n), ArgValue::IntPair(pair)) => {
                let copy = regs.read_int(n) as *mut [u64; 2];
                unsafe { copy.write_unaligned(pair) }
            }
            (
                ArgSlot::Int(_) | ArgSlot::Sse(_) | ArgSlot::IntPair(_) | ArgSlot::IntPairByRef(_),
                ArgValue::Int(_)
                | ArgValue::Ptr(_)
                | ArgValue::F32(_)
                | ArgValue::F64(_)
                | ArgValue::IntPair(_),
            ) => return Err(mismatch),
        }
        Ok(())
    }

    /// Run the original with the arguments the caller passed (as rewritten by
    /// [`set_arg`](Self::set_arg)) and return its result. It runs once per
    /// call: later calls return the same result.
    pub fn call_original_forwarded_raw(&self) -> ReturnValue {
        if let Some(returned) = self.result.get() {
            return returned;
        }
        // The registers are the convention's, saved for this call.
        let raw = unsafe {
            call_with_saved_regs_as(
                self.regs.convention(),
                self.original,
                self.regs.int_regs(),
                self.regs.sse_regs(),
            )
        };
        let returned = ReturnValue::from_call_result(&raw, self.signature.return_class());
        self.result.set(Some(returned));
        returned
    }

    /// Run the original with `args` in place of this call's arguments, and
    /// return its result. The call's own arguments aren't changed: [`arg`](Self::arg)
    /// still reads what the caller passed. Each value is checked against the
    /// signature, as [`set_arg`](Self::set_arg) checks it, and the original
    /// doesn't run if one doesn't fit or the count is wrong.
    ///
    /// Unlike [`call_original_forwarded_raw`](Self::call_original_forwarded_raw),
    /// this runs the original every time it's called. The latest result is the
    /// call's result: `call_original_forwarded_raw` and [`Outcome::Passthrough`]
    /// then return it without running the original again.
    pub fn call_original_raw(&self, args: &[ArgValue]) -> Result<ReturnValue, ArgError> {
        let expected = self.signature.args().len();
        if args.len() != expected {
            return Err(ArgError::Count {
                expected,
                given: args.len(),
            });
        }
        // A copy of the saved registers, so a register outside the signature
        // (such as `al` for a variadic function) keeps the caller's value.
        let convention = self.regs.convention();
        let mut int_regs = [0u64; MAX_INT_ARG_REGS];
        let mut sse_regs = [[0u8; 16]; MAX_SSE_ARG_REGS];
        // The saved registers hold this many of each, while the dispatch runs.
        unsafe {
            int_regs
                .as_mut_ptr()
                .copy_from_nonoverlapping(self.regs.int_regs(), convention.int_arg_regs());
            sse_regs
                .as_mut_ptr()
                .copy_from_nonoverlapping(self.regs.sse_regs(), convention.sse_arg_regs());
        }
        // A 16-byte argument passed by reference points at a copy of its own
        // here, so the caller's copy isn't written either.
        let mut pair_copies = [[0u64; 2]; MAX_INT_ARG_REGS];
        for slot in self.signature.slots() {
            if let &ArgSlot::IntPairByRef(n) = slot {
                int_regs[n as usize] = pair_copies[n as usize].as_mut_ptr() as u64;
            }
        }
        // Both arrays hold every register of the convention, and outlive the
        // copy.
        let copy = unsafe {
            SavedRegs::from_raw_with_convention(
                convention,
                int_regs.as_mut_ptr(),
                sse_regs.as_mut_ptr(),
            )
        };
        // Writes go to the copy only, so an error leaves nothing behind.
        for (index, &value) in args.iter().enumerate() {
            self.write_arg(&copy, index, value)?;
        }
        // The copy holds every argument register the original reads.
        let raw = unsafe {
            call_with_saved_regs_as(convention, self.original, copy.int_regs(), copy.sse_regs())
        };
        let returned = ReturnValue::from_call_result(&raw, self.signature.return_class());
        self.result.set(Some(returned));
        Ok(returned)
    }

    /// Whether the original has run, by
    /// [`call_original_forwarded_raw`](Self::call_original_forwarded_raw) or
    /// [`call_original_raw`](Self::call_original_raw).
    pub fn called_original(&self) -> bool {
        self.result.get().is_some()
    }
}

/// Refuse a signature with an argument on the stack: a detour only has the
/// saved registers, so it could neither read that argument nor pass it to
/// the original.
pub(in crate::hooks) fn registers_only(signature: &Signature) -> crate::error::Result<()> {
    match signature
        .slots()
        .iter()
        .position(|slot| matches!(slot, ArgSlot::Stack))
    {
        Some(index) => Err(crate::error::HookingError::Signature(ArgError::OnStack {
            index,
        })),
        None => Ok(()),
    }
}

/// Wraps a [`Call`] detour as the [`Dispatch`] closure the hook runs.
pub(in crate::hooks) fn call_detour<F>(
    signature: Signature,
    detour: F,
) -> impl Fn(Dispatch) -> DispatchResult + Send + Sync + 'static
where
    F: Fn(&Call) -> Outcome + Send + Sync + 'static,
{
    move |dispatch: Dispatch| {
        // The dispatch is running, and `signature` is the hook's own.
        let call = unsafe { Call::from_saved_regs(dispatch.original, dispatch.regs, &signature) };
        detour(&call).into_dispatch(&call)
    }
}
