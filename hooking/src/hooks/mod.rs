//! Function hooking: the [`Hook`] handle, the [`HookWriter`] that builds hooks
//! into an arena, the [`MiniHook`] variant, and (on x86-64) the save-registers
//! dispatch API.
//!
//! ```no_run
//! use hooking::Hook;
//! # extern "C" fn target(a: u64) -> u64 { a }
//! # extern "C" fn detour(a: u64) -> u64 { a + 1 }
//! let mut hook = unsafe { Hook::create(target as *mut u8, detour as *mut u8) }.unwrap();
//! unsafe { hook.apply_hook().unwrap() };
//! ```

mod builder;
mod detour;
mod guard;
mod hook;
mod kind;
mod mini;
mod original;
mod placed_code;
mod slot;
mod transaction;
mod writer;

#[cfg(target_arch = "x86_64")]
mod call;
#[cfg(target_arch = "x86_64")]
mod save_registers;
#[cfg(target_arch = "x86_64")]
mod signature;
#[cfg(target_arch = "x86_64")]
mod typed;

#[cfg(target_arch = "x86_64")]
pub use self::call::{ArgError, ArgValue, Call, Outcome, ReturnValue};
#[cfg(target_arch = "x86_64")]
pub use self::detour::{detour, detour_by_name, save_registers, save_registers_by_name};
pub use self::detour::{detour_raw, detour_raw_by_name, mini_detour, mini_detour_by_name};
#[cfg(target_arch = "x86_64")]
pub use self::save_registers::*;
#[cfg(target_arch = "x86_64")]
pub use self::signature::{ArgClass, ArgSlot, ReturnClass, Signature};
#[cfg(target_arch = "x86_64")]
pub use self::typed::{ArgsOnly, HookArg, HookArgs, HookReturn, TypedDetour, WithCall};

pub use self::builder::HookBuilder;
pub use self::guard::{Guard, HookGuard};
pub use self::hook::{Hook, HookData};
pub use self::kind::HookKind;
pub use self::mini::{MiniHook, MiniHookData};
pub use self::original::{Original, OriginalSlot};
pub use self::placed_code::PlacedCode;
pub use self::slot::SlotHook;
pub use self::transaction::{apply_all, remove_all};
pub use self::writer::HookWriter;

/// The address of `symbol`, in the module `module` names or in any loaded
/// module.
fn find_symbol(
    module: Option<&core::ffi::CStr>,
    symbol: &core::ffi::CStr,
) -> crate::error::Result<core::ptr::NonNull<core::ffi::c_void>> {
    let module = module.map(module_name).transpose()?;
    Ok(stubbing::module::Module::find_symbol(module, symbol)?)
}

/// A module name as text.
fn module_name(name: &core::ffi::CStr) -> crate::error::Result<&str> {
    Ok(name.to_str().map_err(|_| {
        stubbing::mem::MemoryError::InvalidName(name.to_string_lossy().into_owned())
    })?)
}
