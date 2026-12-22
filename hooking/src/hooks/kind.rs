//! A trait over every kind of hook.

use std::ffi::{CStr, c_void};
use std::ptr::NonNull;

use super::{BatchChange, Hook, MiniHook, SlotHook};
use crate::error::Result;

/// Operations shared by every kind of hook, so code can work with any of
/// them.
///
/// It is dyn-compatible, so hooks of different kinds can be kept together:
///
/// ```no_run
/// # use hooking::{Hook, HookKind, MiniHook};
/// # let (a, b, hook_a, hook_b) = (std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut());
/// let mut hooks: Vec<Box<dyn HookKind>> = vec![
///     Box::new(unsafe { Hook::create(a, hook_a) }.unwrap()),
///     Box::new(unsafe { MiniHook::create(b, hook_b) }.unwrap()),
/// ];
/// for hook in &mut hooks {
///     unsafe { hook.apply_hook() }.unwrap();
/// }
/// ```
pub trait HookKind {
    /// Create a hook on `target` using the default arena and patcher.
    ///
    /// # Safety
    /// As for [`Hook::create`].
    unsafe fn create(target: *mut u8, destination: *mut u8) -> Result<Self>
    where
        Self: Sized;

    /// Create a hook on `symbol` in `module`, or in any loaded module when
    /// `module` is `None`, using the default arena and patcher.
    ///
    /// # Safety
    /// As for [`Hook::by_name`].
    unsafe fn by_name(module: Option<&CStr>, symbol: &CStr, destination: *mut u8) -> Result<Self>
    where
        Self: Sized;

    /// The hooked function.
    fn target(&self) -> NonNull<c_void>;

    /// The hooked function's original code, relocated so it can still be
    /// called while the hook is applied.
    fn original_function(&self) -> NonNull<c_void>;

    /// How many bytes at [`target`](Self::target) applying the hook
    /// overwrites.
    fn patch_len(&self) -> usize;

    /// Whether the hook is currently applied.
    fn is_applied(&self) -> bool;

    /// Patch the target so calls to it run the hook. Does nothing if the
    /// hook is already applied.
    ///
    /// # Safety
    /// The target must still be the function the hook was created for, and
    /// nothing else may patch the same bytes while this hook is applied.
    unsafe fn apply_hook(&mut self) -> Result<()>;

    /// Restore the target's original instructions. Does nothing if the hook
    /// isn't applied.
    ///
    /// # Safety
    /// The target's patched bytes must not have been changed by anything
    /// else since the hook was applied.
    unsafe fn remove_hook(&mut self) -> Result<()>;

    /// What applying or removing the hook changes, for
    /// [`apply_all`](crate::apply_all) and the other batches to write
    /// together with the other hooks' changes. A hook that doesn't say is
    /// applied and removed on its own.
    fn batch_change(&mut self) -> BatchChange<'_> {
        BatchChange::separate()
    }
}

// The default arena and patcher are static, so the hooks they create can be
// returned as hooks of any lifetime.
impl HookKind for Hook<'_> {
    unsafe fn create(target: *mut u8, destination: *mut u8) -> Result<Self> {
        unsafe { Hook::create(target, destination) }
    }

    unsafe fn by_name(module: Option<&CStr>, symbol: &CStr, destination: *mut u8) -> Result<Self> {
        unsafe { Hook::by_name(module, symbol, destination) }
    }

    fn target(&self) -> NonNull<c_void> {
        self.data.symbol_address
    }

    fn original_function(&self) -> NonNull<c_void> {
        Hook::original_function(self)
    }

    fn patch_len(&self) -> usize {
        self.data.patch_data.len()
    }

    fn is_applied(&self) -> bool {
        Hook::is_applied(self)
    }

    unsafe fn apply_hook(&mut self) -> Result<()> {
        unsafe { Hook::apply_hook(self) }
    }

    unsafe fn remove_hook(&mut self) -> Result<()> {
        unsafe { Hook::remove_hook(self) }
    }

    fn batch_change(&mut self) -> BatchChange<'_> {
        Hook::batch_change(self)
    }
}

impl HookKind for MiniHook<'_> {
    unsafe fn create(target: *mut u8, destination: *mut u8) -> Result<Self> {
        unsafe { MiniHook::create(target, destination) }
    }

    unsafe fn by_name(module: Option<&CStr>, symbol: &CStr, destination: *mut u8) -> Result<Self> {
        unsafe { MiniHook::by_name(module, symbol, destination) }
    }

    fn target(&self) -> NonNull<c_void> {
        self.data.symbol_address
    }

    fn original_function(&self) -> NonNull<c_void> {
        MiniHook::original_function(self)
    }

    fn patch_len(&self) -> usize {
        self.data.patch_data.len()
    }

    fn is_applied(&self) -> bool {
        MiniHook::is_applied(self)
    }

    unsafe fn apply_hook(&mut self) -> Result<()> {
        unsafe { MiniHook::apply_hook(self) }
    }

    unsafe fn remove_hook(&mut self) -> Result<()> {
        unsafe { MiniHook::remove_hook(self) }
    }

    fn batch_change(&mut self) -> BatchChange<'_> {
        MiniHook::batch_change(self)
    }
}

/// A save-registers hook as a [`HookKind`]: `destination` is a
/// [`SavedRegsDispatch`](super::SavedRegsDispatch).
#[cfg(target_arch = "x86_64")]
impl HookKind for super::SavedRegisterHook<'_> {
    /// Create a save-registers hook on `target` whose dispatch is
    /// `destination`.
    ///
    /// # Safety
    /// As for [`Hook::create_save_registers`], with `destination` a
    /// [`SavedRegsDispatch`](super::SavedRegsDispatch).
    unsafe fn create(target: *mut u8, destination: *mut u8) -> Result<Self> {
        let dispatch = unsafe { dispatch_at(destination)? };
        unsafe { Hook::create_save_registers(target, dispatch) }
    }

    /// As [`create`](Self::create), on `symbol`.
    ///
    /// # Safety
    /// As for [`Hook::create_save_registers_by_name`], with `destination` a
    /// [`SavedRegsDispatch`](super::SavedRegsDispatch).
    unsafe fn by_name(module: Option<&CStr>, symbol: &CStr, destination: *mut u8) -> Result<Self> {
        let dispatch = unsafe { dispatch_at(destination)? };
        unsafe { Hook::create_save_registers_by_name(module, symbol, dispatch) }
    }

    fn target(&self) -> NonNull<c_void> {
        self.data.symbol_address
    }

    fn original_function(&self) -> NonNull<c_void> {
        Hook::original_function(self)
    }

    fn patch_len(&self) -> usize {
        self.data.patch_data.len()
    }

    fn is_applied(&self) -> bool {
        Hook::is_applied(self)
    }

    unsafe fn apply_hook(&mut self) -> Result<()> {
        unsafe { Hook::apply_hook(self) }
    }

    unsafe fn remove_hook(&mut self) -> Result<()> {
        unsafe { Hook::remove_hook(self) }
    }

    fn batch_change(&mut self) -> BatchChange<'_> {
        Hook::batch_change(self)
    }
}

/// `destination` as a dispatch function.
///
/// # Safety
/// `destination`, if not null, must be a `SavedRegsDispatch`.
#[cfg(target_arch = "x86_64")]
unsafe fn dispatch_at(destination: *mut u8) -> Result<super::SavedRegsDispatch> {
    if destination.is_null() {
        return Err(crate::error::HookingError::InvalidDestination(
            destination as *const c_void,
        ));
    }
    Ok(unsafe { std::mem::transmute::<*mut u8, super::SavedRegsDispatch>(destination) })
}

/// A pointer-slot hook as a [`HookKind`]: `create`'s `target` is the slot's
/// address, and `by_name` hooks the main program's import of `symbol` from
/// `module`. It overwrites no code, so its [`patch_len`](HookKind::patch_len)
/// is 0.
impl HookKind for SlotHook {
    /// # Safety
    /// As for [`SlotHook::create`], with `target` the slot's address.
    unsafe fn create(target: *mut u8, destination: *mut u8) -> Result<Self> {
        let slot = NonNull::new(target.cast::<*const c_void>()).ok_or(
            crate::error::HookingError::InvalidTarget(target.cast_const().cast()),
        )?;
        unsafe { SlotHook::create(slot, destination) }
    }

    /// # Safety
    /// As for [`SlotHook::import`] into the main program.
    unsafe fn by_name(module: Option<&CStr>, symbol: &CStr, destination: *mut u8) -> Result<Self> {
        unsafe { SlotHook::import(None, module, symbol, destination) }
    }

    fn target(&self) -> NonNull<c_void> {
        self.slot().cast()
    }

    fn original_function(&self) -> NonNull<c_void> {
        SlotHook::original_function(self)
    }

    fn patch_len(&self) -> usize {
        0
    }

    fn is_applied(&self) -> bool {
        SlotHook::is_applied(self)
    }

    unsafe fn apply_hook(&mut self) -> Result<()> {
        unsafe { SlotHook::apply_hook(self) }
    }

    unsafe fn remove_hook(&mut self) -> Result<()> {
        unsafe { SlotHook::remove_hook(self) }
    }

    fn batch_change(&mut self) -> BatchChange<'_> {
        SlotHook::batch_change(self)
    }
}
