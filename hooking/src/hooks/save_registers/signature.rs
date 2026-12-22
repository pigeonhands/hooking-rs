//! A hooked function's argument and return classes, and the saved register
//! each argument arrives in under its calling convention.
//!
//! A save-registers hook sees only raw registers. A [`Signature`] says what
//! they hold: give it each argument's [`ArgClass`] and the [`ReturnClass`], and
//! it assigns every argument its [`ArgSlot`] once, by the convention's rule.
//! The rule is `native`'s: the classes are planned as a call of that
//! convention, and each argument's place in the plan is its slot.
//!
//! ```
//! use hooking::{ArgClass, ArgSlot, RegisterConvention, ReturnClass, Signature};
//!
//! // f(u64 a, double b, void* c) -> double
//! let args = [ArgClass::Int, ArgClass::F64, ArgClass::Ptr];
//! // System V numbers integer and SSE registers separately.
//! let sysv = Signature::with_convention(RegisterConvention::SysV64, args, ReturnClass::F64);
//! assert_eq!(sysv.slots(), [ArgSlot::Int(0), ArgSlot::Sse(0), ArgSlot::Int(1)]);
//! // Windows x64 gives argument N slot N of whichever set matches.
//! let win64 = Signature::with_convention(RegisterConvention::Win64, args, ReturnClass::F64);
//! assert_eq!(win64.slots(), [ArgSlot::Int(0), ArgSlot::Sse(1), ArgSlot::Int(2)]);
//! // `Signature::new` uses the convention of this process's own code.
//! assert_eq!(Signature::new(args, ReturnClass::F64).convention(), RegisterConvention::host());
//! ```

use native::abi::{ArgPlan, CallPlan, Loc, Piece};
use native::{Struct, Type};

use super::convention::RegisterConvention;

/// How one argument is passed.
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ArgClass {
    /// An integer (any width up to 64 bits, or a bool) in an integer register.
    Int,
    /// A pointer in an integer register. Passed exactly like [`Int`](Self::Int),
    /// but read back as a `usize`.
    Ptr,
    /// A 32-bit float in an SSE register.
    F32,
    /// A 64-bit float in an SSE register.
    F64,
    /// A 16-byte value passed by value, such as .NET's `System.Decimal`: two
    /// consecutive integer registers on System V, and on Windows x64 a pointer
    /// to a copy, in one integer register.
    IntPair,
}

/// What a function returns, and so which register holds it.
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ReturnClass {
    /// Nothing.
    Void,
    /// An integer, in `rax`.
    Int,
    /// A pointer, in `rax`.
    Ptr,
    /// A 32-bit float, in the low half of `xmm0`.
    F32,
    /// A 64-bit float, in `xmm0`.
    F64,
}

/// The saved register one argument arrives in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ArgSlot {
    /// Integer argument register `n` (an [`ArgClass::Int`] or [`ArgClass::Ptr`]).
    Int(u8),
    /// SSE argument register `n` (an [`ArgClass::F32`] or [`ArgClass::F64`]).
    Sse(u8),
    /// Integer argument registers `n` and `n + 1`: a System V [`ArgClass::IntPair`].
    IntPair(u8),
    /// Integer argument register `n` holds a pointer to the 16 bytes: a
    /// Windows x64 [`ArgClass::IntPair`].
    IntPairByRef(u8),
    /// Passed on the stack, which a save-registers hook doesn't save.
    Stack,
}

/// A hooked function's argument classes, each argument's [`ArgSlot`] and its
/// [`ReturnClass`], under one [`RegisterConvention`].
///
/// A method returning a large struct through a hidden pointer takes that
/// pointer as its first argument: list it as an [`ArgClass::Ptr`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Signature {
    convention: RegisterConvention,
    args: Vec<ArgClass>,
    slots: Vec<ArgSlot>,
    return_class: ReturnClass,
}

impl Signature {
    /// A signature with these argument classes and return class, its slots
    /// assigned by the convention of this process's own code
    /// ([`RegisterConvention::host`]).
    pub fn new(args: impl IntoIterator<Item = ArgClass>, return_class: ReturnClass) -> Self {
        Self::with_convention(RegisterConvention::host(), args, return_class)
    }

    /// A signature of a function that follows `convention`, which need not
    /// be the host's: [`RegisterConvention::Win64`] for Windows code hooked
    /// from a Linux process under Wine. A hook made from it
    /// ([`HookBuilder::detour_save_registers_call`](crate::HookBuilder::detour_save_registers_call))
    /// saves that convention's registers and calls the original by it.
    ///
    /// ```
    /// use hooking::{ArgClass, ArgSlot, RegisterConvention, ReturnClass, Signature};
    ///
    /// // A 16-byte value is two registers on System V, and a pointer to a
    /// // copy on Windows x64.
    /// let args = [ArgClass::Ptr, ArgClass::IntPair];
    /// let sysv = Signature::with_convention(RegisterConvention::SysV64, args, ReturnClass::Void);
    /// assert_eq!(sysv.slots()[1], ArgSlot::IntPair(1));
    /// let win64 = Signature::with_convention(RegisterConvention::Win64, args, ReturnClass::Void);
    /// assert_eq!(win64.slots()[1], ArgSlot::IntPairByRef(1));
    /// ```
    pub fn with_convention(
        convention: RegisterConvention,
        args: impl IntoIterator<Item = ArgClass>,
        return_class: ReturnClass,
    ) -> Self {
        let args: Vec<ArgClass> = args.into_iter().collect();
        let slots = assign(convention, &args);
        Self {
            convention,
            args,
            slots,
            return_class,
        }
    }

    /// The convention the slots were assigned by.
    pub fn convention(&self) -> RegisterConvention {
        self.convention
    }

    /// Each argument's class, in order.
    pub fn args(&self) -> &[ArgClass] {
        &self.args
    }

    /// Each argument's saved register, in order.
    pub fn slots(&self) -> &[ArgSlot] {
        &self.slots
    }

    /// What the function returns.
    pub fn return_class(&self) -> ReturnClass {
        self.return_class
    }
}

/// The native type an argument of `class` is passed as.
fn native_type(class: ArgClass) -> Type {
    match class {
        ArgClass::Int => Type::U64,
        ArgClass::Ptr => Type::Pointer,
        ArgClass::F32 => Type::F32,
        ArgClass::F64 => Type::F64,
        ArgClass::IntPair => Struct::builder()
            .fields([Type::U64, Type::U64])
            .build()
            .into(),
    }
}

/// Each argument's slot under `convention`: where `native` plans a call of
/// that convention to put it.
fn assign(convention: RegisterConvention, args: &[ArgClass]) -> Vec<ArgSlot> {
    let (conv, flavor) = convention.native();
    let signature = native::Signature::builder()
        .args(args.iter().copied().map(native_type))
        .conv(conv)
        .build()
        .expect("scalars and a 16-byte struct are valid arguments in a 64-bit convention");
    CallPlan::new(&signature, flavor)
        .args
        .iter()
        .map(slot_of)
        .collect()
}

/// The saved register a planned argument arrives in.
fn slot_of(plan: &ArgPlan) -> ArgSlot {
    match plan {
        ArgPlan::ByRef {
            loc: Loc::Gpr(n), ..
        } => ArgSlot::IntPairByRef(*n),
        ArgPlan::Value(pieces) => match pieces[..] {
            [
                Piece {
                    loc: Loc::Gpr(n), ..
                },
            ] => ArgSlot::Int(n),
            [
                Piece {
                    loc: Loc::Sse(n), ..
                },
            ] => ArgSlot::Sse(n),
            [
                Piece {
                    loc: Loc::Gpr(low), ..
                },
                Piece {
                    loc: Loc::Gpr(high),
                    ..
                },
            ] if high == low + 1 => ArgSlot::IntPair(low),
            // On the stack, whole or in part.
            _ => ArgSlot::Stack,
        },
        // By reference with the pointer on the stack, or a kind of plan
        // `native` adds later: not in a saved register either way.
        _ => ArgSlot::Stack,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ArgClass::*;

    #[test]
    fn sysv_numbers_each_register_set_separately() {
        assert_eq!(
            assign(RegisterConvention::SysV64, &[Int, F64, Ptr, F32]),
            [
                ArgSlot::Int(0),
                ArgSlot::Sse(0),
                ArgSlot::Int(1),
                ArgSlot::Sse(1)
            ]
        );
    }

    #[test]
    fn sysv_pair_takes_two_registers_or_the_stack() {
        assert_eq!(
            assign(RegisterConvention::SysV64, &[Int, IntPair, Int]),
            [ArgSlot::Int(0), ArgSlot::IntPair(1), ArgSlot::Int(3)]
        );
        // Five integers leave one register: the pair goes on the stack whole,
        // and the next integer still takes the free register.
        assert_eq!(
            assign(
                RegisterConvention::SysV64,
                &[Int, Int, Int, Int, Int, IntPair, Int]
            )[5..],
            [ArgSlot::Stack, ArgSlot::Int(5)]
        );
    }

    #[test]
    fn sysv_overflow_goes_on_the_stack() {
        let ints = assign(RegisterConvention::SysV64, &[Int; 7]);
        assert_eq!(ints[5], ArgSlot::Int(5));
        assert_eq!(ints[6], ArgSlot::Stack);
        let floats = assign(RegisterConvention::SysV64, &[F64; 9]);
        assert_eq!(floats[7], ArgSlot::Sse(7));
        assert_eq!(floats[8], ArgSlot::Stack);
    }

    #[test]
    fn win64_takes_the_slot_of_the_argument_position() {
        assert_eq!(
            assign(RegisterConvention::Win64, &[Int, F64, Ptr, IntPair, Int]),
            [
                ArgSlot::Int(0),
                ArgSlot::Sse(1),
                ArgSlot::Int(2),
                ArgSlot::IntPairByRef(3),
                ArgSlot::Stack,
            ]
        );
    }
}
