//! The code hooking generates: the jump patched over a target, the
//! trampoline that passes a hook its original function, and the relocated
//! start of the original. All of it is written with stubbing's portable
//! assembler and arch-generic patch helpers, so none of it is specific to
//! one instruction set. Internal: hooks are made through
//! [`Hook`](crate::Hook) / [`HookWriter`](crate::HookWriter).

mod trampoline;

pub(crate) use trampoline::*;

/// Result alias for the code generators, which fail with stubbing's errors.
pub(crate) type Result<T> = std::result::Result<T, stubbing::Error>;
