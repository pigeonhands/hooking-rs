//! The Rust types a typed detour can take and return: [`HookArg`],
//! [`HookReturn`] and [`HookArgs`].

use crate::hooks::save_registers::call::{ArgValue, ReturnValue};
use crate::hooks::save_registers::signature::{ArgClass, ReturnClass};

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

/// A whole argument list for [`Call::call_original`](crate::Call::call_original): a tuple of [`HookArg`]s,
/// from `()` up to 8 elements. A one-argument list is written `(value,)`.
pub trait HookArgs {
    /// The arguments in an array, one per tuple element.
    type Array: AsRef<[ArgValue]>;

    /// The arguments, in order.
    fn into_args(self) -> Self::Array;
}

/// 1, for counting a macro repetition.
macro_rules! one {
    ($arg:ident) => {
        1
    };
}

macro_rules! hook_args {
    ($($arg:ident $index:tt),*) => {
        impl<$($arg: HookArg),*> HookArgs for ($($arg,)*) {
            type Array = [ArgValue; 0 $(+ one!($arg))*];

            fn into_args(self) -> Self::Array {
                [$(self.$index.into_arg()),*]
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
