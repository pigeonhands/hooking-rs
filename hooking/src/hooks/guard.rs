//! [`HookGuard`]: an applied hook that is removed when the guard is dropped.
//!
//! [`Guard::guard`] applies any hook and hands back its guard:
//!
//! ```
//! use std::ffi::c_void;
//! use std::ptr::NonNull;
//!
//! use hooking::{Guard, Hook};
//! #[inline(never)]
//! extern "C" fn target(a: u64) -> u64 { std::hint::black_box(a) }
//! extern "C" fn detour(a: u64) -> u64 { a + 1 }
//! let call = std::hint::black_box(target as extern "C" fn(u64) -> u64);
//! {
//!     let target = NonNull::new(target as *mut c_void).unwrap();
//!     let detour = NonNull::new(detour as *mut c_void).unwrap();
//!     let hook = unsafe { Hook::create(target, detour) }.unwrap();
//!     let _guard = unsafe { hook.guard() }.unwrap();
//!     assert_eq!(call(1), 2); // `target` runs `detour`
//! } // the guard is dropped: the hook is removed
//! assert_eq!(call(1), 1);
//! ```

use std::mem::ManuallyDrop;
use std::ops::{Deref, DerefMut};

use super::HookKind;
use crate::error::{HookingError, Result};

/// Applies a hook and guards it: the returned [`HookGuard`] removes the hook
/// when dropped. Implemented for every [`HookKind`].
pub trait Guard: Sized {
    /// Applies the hook (if it isn't already) and returns a guard that removes
    /// it when dropped.
    ///
    /// # Safety
    /// As for applying and removing the hook: the target must still be the
    /// function it was created for, and nothing else may patch the same bytes
    /// while it is applied. A hook applied over this one must be removed
    /// before the guard is dropped, or the guard can't remove its own.
    unsafe fn guard(self) -> Result<HookGuard<Self>>;
}

impl<T: HookKind> Guard for T {
    unsafe fn guard(self) -> Result<HookGuard<Self>> {
        unsafe { HookGuard::apply_with(self, T::apply_hook, T::remove_hook) }
    }
}

/// How a guard removes the hook it holds.
type Remove<H> = unsafe fn(&mut H) -> Result<()>;

/// An applied hook, removed when the guard is dropped.
///
/// Made by [`Guard::guard`]. It derefs, and derefs mutably, to the hook,
/// so the hook's own methods work through it (such as swapping a
/// [`SavedRegisterHook`](super::SavedRegisterHook)'s detour while guarded).
/// [`unguard`](Self::unguard) takes the hook back still applied, so it
/// is no longer removed on drop; [`remove`](Self::remove) removes it now and
/// reports an error, which dropping can't.
///
/// Dropping the guard removes the hook, then drops it. If removal fails the
/// error is ignored and the hook is dropped still applied, as dropping an
/// applied hook would.
pub struct HookGuard<H> {
    hook: ManuallyDrop<H>,
    remove: Remove<H>,
}

impl<H> HookGuard<H> {
    /// Applies `hook` with `apply` and guards it: dropping the guard runs
    /// `remove`. [`Guard::guard`] is this with the hook's own `apply_hook` and
    /// `remove_hook`; call it directly to guard a value that holds a hook, such
    /// as a shared handle to one.
    ///
    /// ```
    /// use std::ffi::c_void;
    /// use std::ptr::NonNull;
    /// use std::sync::{Arc, Mutex};
    ///
    /// use hooking::{Hook, HookGuard};
    /// #[inline(never)]
    /// extern "C" fn target(a: u64) -> u64 { std::hint::black_box(a) }
    /// extern "C" fn detour(a: u64) -> u64 { a + 1 }
    /// let call = std::hint::black_box(target as extern "C" fn(u64) -> u64);
    ///
    /// let target = NonNull::new(target as *mut c_void).unwrap();
    /// let detour = NonNull::new(detour as *mut c_void).unwrap();
    /// let shared = Arc::new(Mutex::new(unsafe { Hook::create(target, detour) }.unwrap()));
    /// let guard = unsafe {
    ///     HookGuard::apply_with(
    ///         shared.clone(),
    ///         |h| h.lock().unwrap().apply_hook(),
    ///         |h| h.lock().unwrap().remove_hook(),
    ///     )
    /// }
    /// .unwrap();
    /// assert_eq!(call(1), 2);
    /// drop(guard);
    /// assert_eq!(call(1), 1);
    /// assert!(!shared.lock().unwrap().is_applied());
    /// ```
    ///
    /// # Safety
    /// As for applying and removing the hook `apply` and `remove` act on.
    pub unsafe fn apply_with(
        mut hook: H,
        apply: unsafe fn(&mut H) -> Result<()>,
        remove: Remove<H>,
    ) -> Result<Self> {
        unsafe { apply(&mut hook)? };
        Ok(Self {
            hook: ManuallyDrop::new(hook),
            remove,
        })
    }

    /// Takes the hook back without removing it: it stays applied.
    pub fn unguard(self) -> H {
        let mut guard = ManuallyDrop::new(self);
        // SAFETY: `guard` is never dropped, so the hook is taken exactly once.
        unsafe { ManuallyDrop::take(&mut guard.hook) }
    }

    /// Removes the hook now, returning it (no longer applied).
    ///
    /// If removal fails, the hook comes back with the error, still applied
    /// and no longer guarded, so it can be removed again later or kept.
    ///
    /// # Safety
    /// As for the hook's `remove_hook`.
    pub unsafe fn remove(self) -> std::result::Result<H, (HookingError, H)> {
        let remove = self.remove;
        let mut hook = self.unguard();
        match unsafe { remove(&mut hook) } {
            Ok(()) => Ok(hook),
            Err(error) => Err((error, hook)),
        }
    }
}

impl<H> Deref for HookGuard<H> {
    type Target = H;

    fn deref(&self) -> &H {
        &self.hook
    }
}

impl<H> DerefMut for HookGuard<H> {
    fn deref_mut(&mut self) -> &mut H {
        &mut self.hook
    }
}

impl<H> Drop for HookGuard<H> {
    fn drop(&mut self) {
        // A failed removal leaves the hook applied; there is nowhere to
        // report it from a drop. Call `remove` to see the error.
        let _ = unsafe { (self.remove)(&mut self.hook) };
        // SAFETY: dropped once, here; the guard isn't used after.
        unsafe { ManuallyDrop::drop(&mut self.hook) }
    }
}

impl<H: std::fmt::Debug> std::fmt::Debug for HookGuard<H> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("HookGuard").field(&*self.hook).finish()
    }
}
