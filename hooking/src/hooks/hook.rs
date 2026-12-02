//! The [`Hook`] handle and its placed-code metadata ([`HookData`]).

use core::ffi;
use core::ffi::CStr;
use core::ptr::NonNull;
use std::ffi::c_void;

use crate::error::{HookingError, Result};
use crate::patch::PatchWriter;

#[cfg(target_arch = "x86_64")]
use super::SavedRegsDispatch;
use super::patch_state::PatchState;
use super::writer::HookWriter;

#[derive(Debug)]
pub struct Hook<'a> {
    pub data: HookData<'a>,
    state: PatchState<'a>,
}

impl Hook<'static> {
    /// Create a hook on `symbol` in `module`, or in any loaded module when
    /// `module` is `None`, using the default arena and patcher.
    ///
    /// # Safety
    /// `symbol` must name a function, and `destination` must be a function
    /// with the same signature and calling convention as it.
    pub unsafe fn by_name(
        module: Option<&CStr>,
        symbol: &CStr,
        destination: *mut u8,
    ) -> Result<Self> {
        let hook_writer = HookWriter::from_static();
        unsafe { hook_writer.create_hook_by_name(module, symbol, destination) }
    }

    /// Create a hook on `target` using the default arena and patcher.
    ///
    /// # Safety
    /// `target` must point to the start of a function that is at least as
    /// long as the patch, and `destination` must be a function with the same
    /// signature and calling convention as `target`.
    pub unsafe fn create(target: *mut u8, destination: *mut u8) -> Result<Self> {
        let hook_writer = HookWriter::from_static();
        unsafe {
            hook_writer.create_hook(
                NonNull::new(target as *mut _)
                    .ok_or(HookingError::InvalidTarget(target as *const _))?,
                NonNull::new(destination as *mut _)
                    .ok_or(HookingError::InvalidDestination(destination as *const _))?,
            )
        }
    }

    /// Like [`Hook::create`], but the trampoline saves all argument registers
    /// (integer and SSE) before calling `dispatch` with pointers to the saved
    /// state. The caller doesn't need to know the target's signature — the
    /// dispatch function reads and writes arguments through
    /// [`SavedRegs`](super::SavedRegs) and signals the outcome through
    /// [`DispatchResult`](super::DispatchResult).
    ///
    /// `dispatch` receives the original-function stub address as its first
    /// argument; each hook stores its own dispatch, so several targets can be
    /// hooked independently. For a higher-level detour that takes (and owns) a
    /// Rust closure instead of a raw function, see
    /// [`HookBuilder::save_registers_fn`](super::HookBuilder::save_registers_fn).
    ///
    /// ```no_run
    /// # use hooking::hooks::{Hook, SavedRegs, DispatchResult};
    /// extern "C" fn my_dispatch(
    ///     original: usize,
    ///     int_regs: *mut u64,
    ///     sse_regs: *mut [u8; 16],
    /// ) -> DispatchResult {
    ///     let regs = SavedRegs { int_regs, sse_regs };
    ///     // Inspect regs.read_int(0) for the first integer argument, etc.
    ///     // Return Passthrough to call the original:
    ///     DispatchResult::passthrough()
    /// }
    ///
    /// # let target: *mut u8 = std::ptr::null_mut();
    /// let mut hook = unsafe { Hook::create_save_registers(target, my_dispatch) }.unwrap();
    /// unsafe { hook.apply_hook() }.unwrap();
    /// ```
    ///
    /// # Safety
    /// `target` must point to the start of a function.
    #[cfg(target_arch = "x86_64")]
    pub unsafe fn create_save_registers(
        target: *mut u8,
        dispatch: SavedRegsDispatch,
    ) -> Result<Self> {
        let hook_writer = HookWriter::from_static();
        unsafe { hook_writer.create_save_registers(target, dispatch) }
    }
}

impl<'a> Hook<'a> {
    /// Build a hook from freshly written table data and the patcher that will
    /// apply it. Used by [`HookWriter`](super::writer::HookWriter).
    pub(in crate::hooks) fn new(data: HookData<'a>, patcher: &'a dyn PatchWriter) -> Self {
        Self {
            data,
            state: PatchState::new(patcher),
        }
    }

    /// The hooked function's original code, relocated so it can still be
    /// called while the hook is applied.
    pub fn original_function(&self) -> NonNull<c_void> {
        NonNull::from(self.data.original_fn_call_stub_data).cast()
    }

    /// Whether the hook is currently applied.
    pub fn is_applied(&self) -> bool {
        self.state.is_applied()
    }

    /// Patch the target so calls to it run the hook. Does nothing if the
    /// hook is already applied.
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

    /// Restore the target's original instructions. Does nothing if the hook
    /// isn't applied.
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

#[derive(Debug)]
pub struct HookData<'a> {
    pub symbol_address: NonNull<ffi::c_void>,
    pub trampoline_data: &'a [u8],
    pub original_fn_call_stub_data: &'a [u8],
    pub patch_data: Vec<u8>,
    pub original_instructions: Vec<u8>,
}
