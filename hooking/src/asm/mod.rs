//! x86 assembly and disassembly used to build trampolines and relocate the
//! instructions overwritten by a hook, backed by `iced-x86`. This is internal
//! plumbing; hooking goes through [`Hook`](crate::Hook) /
//! [`HookWriter`](crate::HookWriter), not these primitives.
//!
//! ```
//! use hooking::asm::MAX_PATCH_LEN;
//! // The most bytes a hook's jump overwrites at the start of a target.
//! assert!(MAX_PATCH_LEN >= 5);
//! ```

/// Errors from assembling, disassembling, or relocating instructions.
pub mod error;
mod x86;

pub use error::{AssemblyError, Result};
pub use x86::*;
