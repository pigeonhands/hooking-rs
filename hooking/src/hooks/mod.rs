//! Function hooking: the [`Hook`] handle, the [`HookWriter`] that builds hooks
//! into an arena, the [`MiniHook`] variant, and (on x86-64) the save-registers
//! dispatch API.

mod hook;
mod kind;
mod mini;
mod patch_state;
mod writer;

#[cfg(target_arch = "x86_64")]
mod save_registers;

#[cfg(target_arch = "x86_64")]
pub use self::save_registers::*;

pub use self::hook::{Hook, HookData};
pub use self::kind::HookKind;
pub use self::mini::{MiniHook, MiniHookData};
pub use self::writer::HookWriter;
