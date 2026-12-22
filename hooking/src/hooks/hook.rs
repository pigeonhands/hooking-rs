//! The [`Hook`] handle and its placed-code metadata ([`HookData`]).
//!
//! ```no_run
//! use hooking::Hook;
//! # extern "C" fn target(a: u64) -> u64 { a }
//! # extern "C" fn detour(a: u64) -> u64 { a + 1 }
//! let mut hook = unsafe { Hook::create(target as *mut u8, detour as *mut u8) }.unwrap();
//! unsafe { hook.apply_hook().unwrap() };
//! ```

use core::ffi;
use core::ffi::CStr;
use core::ptr::NonNull;
use std::ffi::c_void;

use super::PlacedCode;
use crate::error::Result;
use crate::patch::PatchWriter;

#[cfg(target_arch = "x86_64")]
use super::SavedRegsDispatch;
use super::build::builder::HookBuilder;
use crate::patch::Patch;

/// A function hook: patches a target so calls run a detour, with the original
/// still callable. Build one with [`Hook::create`] / [`Hook::by_name`] or
/// [`HookBuilder`], then [`apply_hook`](Self::apply_hook) it; or get it
/// already applied from [`detour_raw`](crate::detour_raw) /
/// [`detour_raw_by_name`](crate::detour_raw_by_name).
#[derive(Debug)]
pub struct Hook<'a> {
    /// The hook's placed code and patch (see [`HookData`]).
    pub data: HookData<'a>,
    patch: Patch<'a>,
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
        unsafe { HookBuilder::symbol(module, symbol).detour_raw(destination) }
    }

    /// Create a hook on `target` using the default arena and patcher.
    ///
    /// # Safety
    /// `target` must point to the start of a function that is at least as
    /// long as the patch, and `destination` must be a function with the same
    /// signature and calling convention as `target`.
    pub unsafe fn create(target: *mut u8, destination: *mut u8) -> Result<Self> {
        unsafe { HookBuilder::at(target).detour_raw(destination) }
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
    ) -> Result<super::SavedRegisterHook<'static>> {
        unsafe { HookBuilder::at(target).save_registers(dispatch) }
    }

    /// Like [`Hook::create_save_registers`], on the exported function
    /// `symbol` in `module`, or in any loaded module when `module` is `None`.
    ///
    /// # Safety
    /// `symbol` must name a function, and `dispatch` must handle its calling
    /// convention.
    #[cfg(target_arch = "x86_64")]
    pub unsafe fn create_save_registers_by_name(
        module: Option<&CStr>,
        symbol: &CStr,
        dispatch: SavedRegsDispatch,
    ) -> Result<super::SavedRegisterHook<'static>> {
        unsafe { HookBuilder::symbol(module, symbol).save_registers(dispatch) }
    }
}

impl<'a> Hook<'a> {
    /// Build a hook from already-written table data and the patcher that will
    /// apply and remove it. The hook starts un-applied — call
    /// [`apply_hook`](Self::apply_hook) to patch the target.
    ///
    /// This is the seam most callers don't need:
    /// [`HookWriter`](super::build::writer::HookWriter) and [`HookBuilder`] call it for
    /// you. Reach for it directly only when you obtained [`HookData`] yourself
    /// — e.g. from
    /// [`HookWriter::write_hook_table`](super::build::writer::HookWriter::write_hook_table),
    /// which writes the hook into the arena without patching — and want a
    /// [`Hook`] to manage applying it.
    ///
    /// The hook copies [`patch_data`](HookData::patch_data) and
    /// [`original_instructions`](HookData::original_instructions) now: later
    /// changes to those fields don't change what it writes.
    ///
    /// # Panics
    /// If `patch_data` and `original_instructions` differ in length; see
    /// [`try_new`](Self::try_new).
    pub fn new(data: HookData<'a>, patcher: &'a dyn PatchWriter) -> Self {
        match Self::try_new(data, patcher) {
            Ok(hook) => hook,
            Err(_) => panic!("patch_data and original_instructions differ in length"),
        }
    }

    /// Like [`new`](Self::new), but returns
    /// [`HookingError::PatchLengthMismatch`](crate::error::HookingError::PatchLengthMismatch)
    /// instead of panicking when `patch_data` and `original_instructions`
    /// differ in length (removing the hook must restore exactly the bytes
    /// applying it overwrote).
    pub fn try_new(data: HookData<'a>, patcher: &'a dyn PatchWriter) -> Result<Self> {
        if data.patch_data.len() != data.original_instructions.len() {
            return Err(crate::error::HookingError::PatchLengthMismatch {
                patch_len: data.patch_data.len(),
                original_len: data.original_instructions.len(),
            });
        }
        let patch = Patch::with_original(
            patcher,
            data.symbol_address.cast(),
            data.patch_data.clone(),
            data.original_instructions.clone(),
        );
        Ok(Self { data, patch })
    }

    /// The hooked function's original code, relocated so it can still be
    /// called while the hook is applied.
    pub fn original_function(&self) -> NonNull<c_void> {
        self.data.original_fn_call_stub_data.as_non_null()
    }

    /// The hooked function's original code as a function pointer of type
    /// `F`, such as `extern "C" fn(i32) -> i32`.
    ///
    /// # Safety
    /// `F` must be a function pointer with the hooked function's signature
    /// and calling convention.
    pub unsafe fn original_as<F: Copy>(&self) -> F {
        const {
            assert!(
                size_of::<F>() == size_of::<*const c_void>(),
                "the original is a function pointer"
            )
        };
        unsafe { std::mem::transmute_copy(&self.original_function().as_ptr()) }
    }

    /// Whether the hook is currently applied.
    pub fn is_applied(&self) -> bool {
        self.patch.is_applied()
    }

    /// Patch the target so calls to it run the hook. Does nothing if the
    /// hook is already applied.
    ///
    /// # Safety
    /// The target must still be the function the hook was created for, and
    /// nothing else may patch the same bytes while this hook is applied.
    pub unsafe fn apply_hook(&mut self) -> Result<()> {
        Ok(unsafe { self.patch.apply() }?)
    }

    /// Restore the target's original instructions. Does nothing if the hook
    /// isn't applied.
    ///
    /// # Safety
    /// The target's patched bytes must not have been changed by anything
    /// else since the hook was applied.
    pub unsafe fn remove_hook(&mut self) -> Result<()> {
        Ok(unsafe { self.patch.remove() }?)
    }

    /// The hook's patch, for a batch to apply or remove with others.
    pub(in crate::hooks) fn batch_change(&mut self) -> super::BatchChange<'_> {
        super::BatchChange::patch(&mut self.patch)
    }
}

/// The parts of a built hook: the code written into a
/// [`CodeArena`](crate::arena::CodeArena) (borrowed from it for `'a`) plus the
/// patch to apply. Returned by
/// [`HookWriter::write_hook_table`](super::build::writer::HookWriter::write_hook_table);
/// pair it with a patcher through [`Hook::new`] to get an applyable [`Hook`].
#[derive(Debug)]
pub struct HookData<'a> {
    /// Address of the hooked function — where [`patch_data`](Self::patch_data)
    /// is written to redirect calls, and restored from
    /// [`original_instructions`](Self::original_instructions) on removal.
    pub symbol_address: NonNull<ffi::c_void>,
    /// The hook's trampoline, placed in the arena: it records this hook's
    /// original-stub address and jumps to the detour.
    pub trampoline_data: PlacedCode<'a>,
    /// The target's overwritten instructions, relocated into the arena with a
    /// jump back to the rest of the target. Running this calls the original
    /// function while the hook is applied; [`Hook::original_function`] returns a
    /// pointer to it.
    pub original_fn_call_stub_data: PlacedCode<'a>,
    /// The bytes written over the start of the target to jump into the
    /// trampoline — what [`apply_hook`](Hook::apply_hook) installs. Copied by
    /// [`Hook::new`]: changing it afterwards has no effect on that hook.
    pub patch_data: Vec<u8>,
    /// The target's original bytes, saved so [`remove_hook`](Hook::remove_hook)
    /// can restore them; as long as `patch_data`. Copied by [`Hook::new`].
    pub original_instructions: Vec<u8>,
}

// The hooked function's address, which any thread may call or patch
// through the hook's patcher.
unsafe impl Send for HookData<'_> {}
unsafe impl Sync for HookData<'_> {}
