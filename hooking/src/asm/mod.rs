//! x86-64 assembly and disassembly used to build trampolines and relocate the
//! instructions overwritten by a hook, backed by `iced-x86`.

/// Errors from assembling, disassembling, or relocating instructions.
pub mod error;
mod x86;

pub use error::{AssemblyError, Result};
pub use x86::*;
