//! The code hooking generates: the jump patched over a target, the
//! trampoline that passes a hook its original function, and the relocated
//! start of the original. All of it is written with stubbing's portable
//! assembler and arch-generic patch helpers, so none of it is specific to
//! one instruction set. This is internal plumbing; hooking goes through
//! [`Hook`](crate::Hook) / [`HookWriter`](crate::HookWriter), not these
//! primitives.
//!
//! ```
//! use hooking::asm::MAX_PATCH_LEN;
//! // The most bytes a hook's jump overwrites at the start of a target.
//! assert!(MAX_PATCH_LEN >= 5);
//! ```

/// Errors from assembling, disassembling, or relocating instructions.
pub mod error;
mod trampoline;

pub use error::{AssemblyError, Result};
pub use trampoline::*;
