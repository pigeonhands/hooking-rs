//! A trait over every kind of hook.

use std::ffi::c_void;
use std::ptr::NonNull;

use super::{Hook, MiniHook};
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
    /// The hooked function.
    fn target(&self) -> NonNull<c_void>;

    /// The hooked function's original code, relocated so it can still be
    /// called while the hook is applied.
    fn original_function(&self) -> NonNull<c_void>;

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
}

impl HookKind for Hook<'_> {
    fn target(&self) -> NonNull<c_void> {
        self.data.symbol_address
    }

    fn original_function(&self) -> NonNull<c_void> {
        Hook::original_function(self)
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
}

impl HookKind for MiniHook<'_> {
    fn target(&self) -> NonNull<c_void> {
        self.data.symbol_address
    }

    fn original_function(&self) -> NonNull<c_void> {
        MiniHook::original_function(self)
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
}
