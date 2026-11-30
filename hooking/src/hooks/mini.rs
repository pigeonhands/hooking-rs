//! Hooks that replace a function outright, with no way to call the original.

use std::ffi::{CStr, c_void};
use std::ptr::NonNull;

use super::patch_state::PatchState;
use super::{HookWriter, decodable_code};
use crate::asm;
use crate::error::{HookingError, Result};
use crate::sys;

/// A hook that only patches the target with a jump to the destination.
///
/// Unlike [`Hook`](super::Hook), it has no trampoline and doesn't relocate the
/// target's first instructions, so the original function can't be called
/// while it is applied, and `original_function_ptr` returns `None` in its
/// destination. In exchange it works on functions whose first instructions
/// can't be relocated, such as very short functions or ones that branch back
/// into their first few bytes.
#[derive(Debug)]
pub struct MiniHook<'a> {
    pub data: MiniHookData<'a>,
    state: PatchState<'a>,
}

#[derive(Debug)]
pub struct MiniHookData<'a> {
    pub symbol_address: NonNull<c_void>,
    /// A jump to the destination, placed in the arena near the target when
    /// the destination is out of rel32 range of it. `None` when the target
    /// jumps straight to the destination.
    pub thunk_data: Option<&'a [u8]>,
    /// The jump written over the target.
    pub patch_data: Vec<u8>,
    /// The bytes the patch overwrites.
    pub original_instructions: Vec<u8>,
}

impl MiniHook<'static> {
    /// Create a mini hook on `symbol` in `module`, or in any loaded module
    /// when `module` is `None`, using the default arena and patcher.
    ///
    /// # Safety
    /// As for [`MiniHook::create`], with `symbol` naming the target.
    pub unsafe fn by_name(
        module: Option<&CStr>,
        symbol: &CStr,
        destination: *mut u8,
    ) -> Result<Self> {
        let hook_writer = HookWriter::from_static();
        unsafe { hook_writer.create_mini_hook_by_name(module, symbol, destination) }
    }

    /// Create a mini hook on `target` using the default arena and patcher.
    ///
    /// # Safety
    /// `target` must point to the start of a function with at least as many
    /// bytes as the patch: at most 5 (2 when `destination` is within 128
    /// bytes), or 14 if no arena memory is near the target,
    /// and no code may jump into the middle of those bytes. `destination`
    /// must be a function with the same signature and calling convention as
    /// `target`.
    pub unsafe fn create(target: *mut u8, destination: *mut u8) -> Result<Self> {
        let hook_writer = HookWriter::from_static();
        unsafe {
            hook_writer.create_mini_hook(
                NonNull::new(target as *mut _)
                    .ok_or(HookingError::InvalidTarget(target as *const _))?,
                NonNull::new(destination as *mut _)
                    .ok_or(HookingError::InvalidDestination(destination as *const _))?,
            )
        }
    }
}

impl<'a> MiniHook<'a> {
    /// Patch the target so calls to it run the destination. Does nothing if
    /// the hook is already applied.
    ///
    /// # Safety
    /// The target must still be the function the hook was created for, and
    /// nothing else may patch the same bytes while this hook is applied.
    pub unsafe fn apply_hook(&mut self) -> Result<()> {
        unsafe {
            self.state
                .apply(self.data.symbol_address, &self.data.patch_data)
        }
    }

    /// Restore the target's original bytes. Does nothing if the hook isn't
    /// applied.
    ///
    /// # Safety
    /// The target's patched bytes must not have been changed by anything
    /// else since the hook was applied.
    pub unsafe fn remove_hook(&mut self) -> Result<()> {
        unsafe {
            self.state
                .remove(self.data.symbol_address, &self.data.original_instructions)
        }
    }
}

impl<'a> HookWriter<'a> {
    /// Like [`MiniHook::by_name`], but uses this writer's arena and patcher.
    ///
    /// # Safety
    /// As for [`MiniHook::create`], with `symbol` naming the target.
    pub unsafe fn create_mini_hook_by_name(
        &self,
        module: Option<&CStr>,
        symbol: &CStr,
        destination: *mut u8,
    ) -> Result<MiniHook<'a>> {
        let destination = NonNull::new(destination as *mut c_void).ok_or_else(|| {
            HookingError::NoDestination(symbol.to_str().unwrap_or("<invalid-symbol-name>").into())
        })?;

        unsafe {
            let symbol_address = sys::find_symbol(module, symbol)?;
            self.create_mini_hook(symbol_address, destination)
        }
    }

    /// Like [`MiniHook::create`], but uses this writer's arena and patcher.
    /// The arena is only used when `destination` is out of rel32 range of
    /// `target`.
    ///
    /// # Safety
    /// As for [`MiniHook::create`].
    pub unsafe fn create_mini_hook(
        &self,
        target: NonNull<c_void>,
        destination: NonNull<c_void>,
    ) -> Result<MiniHook<'a>> {
        let target_address = target.as_ptr() as usize;
        let destination = destination.as_ptr() as usize;

        let (jump_to, thunk_data) = if sys::in_rel32_range(target_address, destination) {
            (destination, None)
        } else {
            // Too far for a rel32 jump: jump to a thunk near the target that
            // jumps on to the destination, so the patch can stay short.
            let mut len = 0;
            let thunk = self.arena.place(Some(target_address), &mut |at| {
                let code = asm::patch(at, destination)?;
                len = code.len();
                Ok(code)
            })?;
            let thunk_data = unsafe { std::slice::from_raw_parts(thunk.as_ptr(), len) };
            (thunk.as_ptr() as usize, Some(thunk_data))
        };

        let patch_data = asm::patch(target_address, jump_to)?;
        let original_instructions = unsafe { decodable_code(target) }[..patch_data.len()].to_vec();

        Ok(MiniHook {
            data: MiniHookData {
                symbol_address: target,
                thunk_data,
                patch_data,
                original_instructions,
            },
            state: PatchState::new(self.patcher),
        })
    }
}
