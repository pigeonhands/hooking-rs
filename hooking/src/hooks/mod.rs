//! Function hooking: the [`Hook`] handle, the [`HookWriter`] that builds hooks
//! into an arena, the [`MiniHook`] variant, and (on x86-64) the save-registers
//! dispatch API.
//!
//! ```no_run
//! use std::ffi::c_void;
//! use std::ptr::NonNull;
//!
//! use hooking::Hook;
//! # extern "C" fn target(a: u64) -> u64 { a }
//! # extern "C" fn detour(a: u64) -> u64 { a + 1 }
//! let target = NonNull::new(target as *mut c_void).unwrap();
//! let detour = NonNull::new(detour as *mut c_void).unwrap();
//! let mut hook = unsafe { Hook::create(target, detour) }.unwrap();
//! unsafe { hook.apply_hook().unwrap() };
//! ```

mod build;
mod context;
mod guard;
mod hook;
mod kind;
mod mini;
#[cfg(feature = "native")]
mod native_hook;
#[cfg(all(feature = "native", target_arch = "x86_64"))]
mod native_resume;
mod original;
mod slot;
mod transaction;

#[cfg(target_arch = "x86_64")]
mod save_registers;
#[cfg(target_arch = "x86_64")]
mod typed;

pub use self::build::free_fns::{detour_mini, detour_mini_by_name, detour_raw, detour_raw_by_name};
#[cfg(target_arch = "x86_64")]
pub use self::build::free_fns::{
    detour_save_registers, detour_save_registers_by_name, detour_typed, detour_typed_by_name,
};
#[cfg(target_arch = "x86_64")]
pub use self::save_registers::call::{ArgError, ArgValue, Call, Outcome, ReturnValue};
#[cfg(target_arch = "x86_64")]
pub use self::save_registers::signature::{ArgClass, ArgSlot, ReturnClass, Signature};
#[cfg(target_arch = "x86_64")]
pub use self::save_registers::*;
#[cfg(target_arch = "x86_64")]
pub use self::typed::{ArgsOnly, HookArg, HookArgs, HookReturn, TypedDetour, WithCall};

pub use self::build::builder::HookBuilder;
pub use self::build::writer::HookWriter;
pub use self::context::hook_context;
pub use self::guard::{Guard, HookGuard};
pub use self::hook::{Hook, HookData};
pub use self::kind::{CreateHook, HookKind};
pub use self::mini::MiniHook;
#[cfg(feature = "native")]
pub use self::native_hook::{
    NativeCall, NativeDetour, NativeHook, NativeOutcome, detour_native_typed,
    detour_native_typed_by_name,
};
pub use self::original::{Original, OriginalSlot};
pub use self::slot::SlotHook;
pub use self::transaction::{BatchChange, apply_all, apply_batch, remove_all, remove_batch};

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
