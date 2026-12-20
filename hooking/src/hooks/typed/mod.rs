//! Typed detours: the closure's own parameter and return types are the hooked
//! function's signature.
//!
//! See [`TypedDetour`].

mod convert;
mod detour;

pub use self::convert::{HookArg, HookArgs, HookReturn};
pub use self::detour::{ArgsOnly, TypedDetour, WithCall};
