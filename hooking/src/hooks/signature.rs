//! A hooked function's argument and return classes, and the saved register
//! each argument arrives in under the platform's calling convention.
//!
//! A save-registers hook sees only raw registers. A [`Signature`] says what
//! they hold: give it each argument's [`ArgClass`] and the [`ReturnClass`], and
//! it assigns every argument its [`ArgSlot`] once, by the platform's rule.
//!
//! ```
//! use hooking::{ArgClass, ArgSlot, ReturnClass, Signature};
//!
//! // f(u64 a, double b, void* c) -> double
//! let sig = Signature::new([ArgClass::Int, ArgClass::F64, ArgClass::Ptr], ReturnClass::F64);
//! # #[cfg(not(windows))]
//! // System V numbers integer and SSE registers separately.
//! assert_eq!(sig.slots(), [ArgSlot::Int(0), ArgSlot::Sse(0), ArgSlot::Int(1)]);
//! # #[cfg(windows)]
//! // Windows x64 gives argument N slot N of whichever set matches.
//! assert_eq!(sig.slots(), [ArgSlot::Int(0), ArgSlot::Sse(1), ArgSlot::Int(2)]);
//! ```

use super::save_registers::{INT_ARG_REGS, SSE_ARG_REGS};

/// How one argument is passed.
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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
/// [`ReturnClass`].
///
/// A method returning a large struct through a hidden pointer takes that
/// pointer as its first argument: list it as an [`ArgClass::Ptr`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    args: Vec<ArgClass>,
    slots: Vec<ArgSlot>,
    return_class: ReturnClass,
}

impl Signature {
    /// A signature with these argument classes and return class, its slots
    /// assigned by this platform's calling convention.
    pub fn new(args: impl IntoIterator<Item = ArgClass>, return_class: ReturnClass) -> Self {
        let args: Vec<ArgClass> = args.into_iter().collect();
        #[cfg(not(windows))]
        let slots = assign_sysv(&args);
        #[cfg(windows)]
        let slots = assign_win64(&args);
        Self {
            args,
            slots,
            return_class,
        }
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

/// System V: integer and SSE arguments take the next free register of their
/// own set. A 16-byte pair needs two free integer registers, or it goes on the
/// stack whole (and later integer arguments still take the remaining ones).
#[cfg_attr(windows, allow(dead_code))]
fn assign_sysv(args: &[ArgClass]) -> Vec<ArgSlot> {
    let (mut int, mut sse) = (0usize, 0usize);
    args.iter()
        .map(|class| match class {
            ArgClass::Int | ArgClass::Ptr if int < INT_ARG_REGS_SYSV => {
                int += 1;
                ArgSlot::Int((int - 1) as u8)
            }
            ArgClass::F32 | ArgClass::F64 if sse < SSE_ARG_REGS_SYSV => {
                sse += 1;
                ArgSlot::Sse((sse - 1) as u8)
            }
            ArgClass::IntPair if int + 2 <= INT_ARG_REGS_SYSV => {
                int += 2;
                ArgSlot::IntPair((int - 2) as u8)
            }
            ArgClass::Int | ArgClass::Ptr | ArgClass::F32 | ArgClass::F64 | ArgClass::IntPair => {
                ArgSlot::Stack
            }
        })
        .collect()
}

/// Windows x64: argument N takes slot N of whichever set matches its class; a
/// 16-byte value is passed as a pointer to a copy.
#[cfg_attr(not(windows), allow(dead_code))]
fn assign_win64(args: &[ArgClass]) -> Vec<ArgSlot> {
    args.iter()
        .enumerate()
        .map(|(position, class)| {
            if position >= ARG_REGS_WIN64 {
                return ArgSlot::Stack;
            }
            let n = position as u8;
            match class {
                ArgClass::Int | ArgClass::Ptr => ArgSlot::Int(n),
                ArgClass::F32 | ArgClass::F64 => ArgSlot::Sse(n),
                ArgClass::IntPair => ArgSlot::IntPairByRef(n),
            }
        })
        .collect()
}

// Each ABI's register counts, so both rules build (and are tested) on either
// platform. The platform's own pair must agree with what its trampoline saves.
const INT_ARG_REGS_SYSV: usize = 6;
const SSE_ARG_REGS_SYSV: usize = 8;
const ARG_REGS_WIN64: usize = 4;
#[cfg(not(windows))]
const _: () = assert!(INT_ARG_REGS == INT_ARG_REGS_SYSV && SSE_ARG_REGS == SSE_ARG_REGS_SYSV);
#[cfg(windows)]
const _: () = assert!(INT_ARG_REGS == ARG_REGS_WIN64 && SSE_ARG_REGS == ARG_REGS_WIN64);

#[cfg(test)]
mod tests {
    use super::*;
    use ArgClass::*;

    #[test]
    fn sysv_numbers_each_register_set_separately() {
        assert_eq!(
            assign_sysv(&[Int, F64, Ptr, F32]),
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
            assign_sysv(&[Int, IntPair, Int]),
            [ArgSlot::Int(0), ArgSlot::IntPair(1), ArgSlot::Int(3)]
        );
        // Five integers leave one register: the pair goes on the stack whole,
        // and the next integer still takes the free register.
        assert_eq!(
            assign_sysv(&[Int, Int, Int, Int, Int, IntPair, Int])[5..],
            [ArgSlot::Stack, ArgSlot::Int(5)]
        );
    }

    #[test]
    fn sysv_overflow_goes_on_the_stack() {
        let ints = assign_sysv(&[Int; 7]);
        assert_eq!(ints[5], ArgSlot::Int(5));
        assert_eq!(ints[6], ArgSlot::Stack);
        let floats = assign_sysv(&[F64; 9]);
        assert_eq!(floats[7], ArgSlot::Sse(7));
        assert_eq!(floats[8], ArgSlot::Stack);
    }

    #[test]
    fn win64_takes_the_slot_of_the_argument_position() {
        assert_eq!(
            assign_win64(&[Int, F64, Ptr, IntPair, Int]),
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
