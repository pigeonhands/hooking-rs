//! The [`Hook`] handle and the parts it is made from ([`HookData`]).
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

use core::ffi::CStr;
use core::ptr::NonNull;
use std::ffi::c_void;

use stubbing::stub::{Part, Placed};

use super::build::builder::HookBuilder;
use super::build::target::HookTarget;
use super::original::function_pointer;
use crate::error::{HookingError, Result};
use crate::patch::{Patch, PatchWriter};

/// A function hook: patches a target so calls run a detour, with the original
/// still callable. Build one with [`Hook::create`] / [`Hook::create_by_name`]
/// or [`HookBuilder`], then [`apply_hook`](Self::apply_hook) it; or get it
/// already applied from [`detour_raw`](crate::detour_raw) /
/// [`detour_raw_by_name`](crate::detour_raw_by_name).
///
/// # Dropping
///
/// Every hook type follows one rule: dropping a hook changes nothing. An
/// applied hook stays applied and keeps running its detour, and the hook's
/// code and detour stay allocated, as a call may be running them at any
/// time. [`leak`](Self::leak) is that, said out loud;
/// [`remove_hook`](Self::remove_hook) undoes the patch; and
/// [`release_quiescent`](Self::release_quiescent) also frees what the hook
/// allocated, for a caller that knows no call is inside it.
#[derive(Debug)]
#[must_use = "a dropped hook stays as it is, applied or not, and can no longer be removed; keep it, or call `leak`"]
pub struct Hook<'a> {
    code: HookCode<'a>,
    patch: Patch<'a>,
}

/// A hook's code in its arena: the trampoline, and the relocated start of
/// the original.
#[derive(Debug)]
pub(in crate::hooks) struct HookCode<'a> {
    pub(in crate::hooks) placed: Placed<'a>,
    pub(in crate::hooks) trampoline: Part,
    pub(in crate::hooks) original: Part,
}

impl Hook<'static> {
    /// Create a hook on `symbol` in `module`, or in any loaded module when
    /// `module` is `None`, using the default arena and patcher.
    ///
    /// # Safety
    /// `symbol` must name a function, and `destination` must be a function
    /// with the same signature and calling convention as it.
    pub unsafe fn create_by_name(
        module: Option<&CStr>,
        symbol: &CStr,
        destination: NonNull<c_void>,
    ) -> Result<Self> {
        // SAFETY: the caller's contract, for the function the symbol names.
        unsafe { Self::create(HookTarget::symbol(module, symbol)?, destination) }
    }

    /// Create a hook on `target` using the default arena and patcher.
    ///
    /// # Safety
    /// `target` must point to the start of a function that is at least as
    /// long as the patch, and `destination` must be a function with the same
    /// signature and calling convention as `target`.
    pub unsafe fn create(
        target: impl Into<HookTarget>,
        destination: NonNull<c_void>,
    ) -> Result<Self> {
        unsafe { HookBuilder::at(target).detour_raw(destination) }
    }
}

impl<'a> Hook<'a> {
    /// Build a hook from already-written code and the patcher that will
    /// apply and remove it. The hook starts un-applied — call
    /// [`apply_hook`](Self::apply_hook) to patch the target.
    ///
    /// This is the seam most callers don't need:
    /// [`HookWriter`](super::HookWriter) and [`HookBuilder`] call it for
    /// you. Reach for it directly only when you obtained [`HookData`]
    /// yourself — from
    /// [`HookWriter::write_hook_table`](super::HookWriter::write_hook_table),
    /// which writes the hook into the arena without patching — and want a
    /// [`Hook`] to manage applying it.
    ///
    /// # Panics
    /// If the data's patch and saved original bytes differ in length; see
    /// [`try_new`](Self::try_new).
    pub fn new(data: HookData<'a>, patcher: &'a dyn PatchWriter) -> Self {
        match Self::try_new(data, patcher) {
            Ok(hook) => hook,
            Err(error) => panic!("{error}"),
        }
    }

    /// Like [`new`](Self::new), but returns
    /// [`HookingError::PatchLengthMismatch`] instead of panicking when the
    /// data's patch and saved original bytes differ in length (removing the
    /// hook must restore exactly the bytes applying it overwrote).
    pub fn try_new(data: HookData<'a>, patcher: &'a dyn PatchWriter) -> Result<Self> {
        if data.patch_bytes.len() != data.original_bytes.len() {
            return Err(HookingError::PatchLengthMismatch {
                patch_len: data.patch_bytes.len(),
                original_len: data.original_bytes.len(),
            });
        }
        let patch = Patch::with_original(
            patcher,
            data.target.cast(),
            data.patch_bytes,
            data.original_bytes,
        );
        Ok(Self {
            code: data.code,
            patch,
        })
    }

    /// The hooked function.
    pub fn target(&self) -> NonNull<c_void> {
        self.patch.target().cast()
    }

    /// How many bytes at [`target`](Self::target) applying the hook
    /// overwrites.
    pub fn patch_len(&self) -> usize {
        self.patch.bytes().len()
    }

    /// The jump applying the hook writes over the start of the target.
    pub fn patch_bytes(&self) -> &[u8] {
        self.patch.bytes()
    }

    /// The target's own bytes, which removing the hook writes back.
    pub fn original_bytes(&self) -> &[u8] {
        self.patch.original()
    }

    /// The hook's trampoline, placed in its arena: the patch jumps to it,
    /// and it passes the detour this hook's original before jumping on to
    /// the detour.
    pub fn trampoline(&self) -> NonNull<c_void> {
        self.code.placed.part_ptr(self.code.trampoline).cast()
    }

    /// How many bytes of code the [`trampoline`](Self::trampoline) is.
    pub fn trampoline_len(&self) -> usize {
        self.code.placed.part_len(self.code.trampoline)
    }

    /// The hooked function's original code, relocated so it can still be
    /// called while the hook is applied.
    pub fn original_function(&self) -> NonNull<c_void> {
        self.code.placed.part_ptr(self.code.original).cast()
    }

    /// How many bytes of code the relocated
    /// [`original_function`](Self::original_function) is, its jump back to
    /// the rest of the target included.
    pub fn original_function_len(&self) -> usize {
        self.code.placed.part_len(self.code.original)
    }

    /// The hooked function's original code as a function pointer of type
    /// `F`, such as `extern "C" fn(i32) -> i32`.
    ///
    /// # Safety
    /// `F` must be a function pointer with the hooked function's signature
    /// and calling convention.
    pub unsafe fn original_as<F: Copy>(&self) -> F {
        unsafe { function_pointer(self.original_function()) }
    }

    /// Whether the hook is currently applied.
    pub fn is_applied(&self) -> bool {
        self.patch.is_applied()
    }

    /// Patch the target so calls to it run the hook. Does nothing if the
    /// hook is already applied.
    ///
    /// Fails with [`HookingError::PatchChanged`](crate::error::HookingError::PatchChanged),
    /// writing nothing, if the target no longer holds the code this hook was
    /// made for, which is what its original runs and what removing it puts
    /// back. To hook a function twice, apply the first hook before making
    /// the second. A hook made over another can't be applied again without
    /// it: make a new one.
    ///
    /// # Safety
    /// The target must still be the function the hook was created for, and
    /// nothing else may patch the same bytes while this hook is applied, but
    /// for a hook applied over this one and removed before it (see
    /// [several hooks on one function](crate#several-hooks-on-one-function)).
    pub unsafe fn apply_hook(&mut self) -> Result<()> {
        Ok(unsafe { self.patch.apply_checked() }?)
    }

    /// Restore the target's original bytes. Does nothing if the hook isn't
    /// applied.
    ///
    /// Fails with [`HookingError::PatchChanged`](crate::error::HookingError::PatchChanged),
    /// leaving the target and the hook as they are, if the target no longer
    /// holds the bytes this hook wrote: something else patched it since,
    /// such as a second hook applied over this one. Remove that one first.
    ///
    /// # Safety
    /// The target must still be mapped, and nothing else may write to its
    /// patched bytes during the call.
    pub unsafe fn remove_hook(&mut self) -> Result<()> {
        Ok(unsafe { self.patch.remove_checked() }?)
    }

    /// Give the hook up for good, as dropping it does: if it is applied,
    /// calls keep running the detour for the rest of the process, and its
    /// code stays in the arena. Says so at the call site, where a bare drop
    /// or `mem::forget` doesn't.
    pub fn leak(self) {}

    /// Remove the hook if it is applied, then give its code back to the
    /// arena for reuse.
    ///
    /// If removing it fails, nothing is freed and the hook stays applied, as
    /// if it had been [leaked](Self::leak).
    ///
    /// ```
    /// use std::ffi::c_void;
    /// use std::ptr::NonNull;
    ///
    /// use hooking::Hook;
    /// #[inline(never)]
    /// extern "C" fn target(a: u64) -> u64 { std::hint::black_box(a) }
    /// extern "C" fn detour(a: u64) -> u64 { a + 1 }
    /// let call = std::hint::black_box(target as extern "C" fn(u64) -> u64);
    ///
    /// let target = NonNull::new(target as *mut c_void).unwrap();
    /// let detour = NonNull::new(detour as *mut c_void).unwrap();
    /// let mut hook = unsafe { Hook::create(target, detour) }.unwrap();
    /// unsafe { hook.apply_hook().unwrap() };
    /// assert_eq!(call(1), 2);
    /// // No other thread calls `target`, and no call is inside the hook.
    /// unsafe { hook.release_quiescent().unwrap() };
    /// assert_eq!(call(1), 1);
    /// ```
    ///
    /// # Safety
    /// As for [`remove_hook`](Self::remove_hook). And no thread may be
    /// running the hook's trampoline or original function, or run them
    /// later: every call that entered the hook must have returned, and
    /// nothing may keep [`original_function`](Self::original_function) to
    /// call.
    pub unsafe fn release_quiescent(mut self) -> Result<()> {
        unsafe { self.remove_hook()? };
        Ok(unsafe { self.code.placed.release() }?)
    }

    /// The code between the target and the detour, as every kind of hook
    /// gives it.
    pub(in crate::hooks) fn placed_before_detour(&self) -> Option<NonNull<c_void>> {
        Some(self.trampoline())
    }

    /// Whether the hook's code is off the stack when the original runs: it
    /// jumps to the detour, or (saving registers) to the original.
    pub(in crate::hooks) fn adds_no_frame(&self) -> bool {
        true
    }

    /// The hook's patch, for a batch to apply or remove with others.
    pub(in crate::hooks) fn batch_change(&mut self) -> super::BatchChange<'_> {
        super::BatchChange::patch(&mut self.patch)
    }
}

/// The parts of a built hook: its code, written into a
/// [`CodeArena`](crate::arena::CodeArena) (borrowed for `'a`), plus the
/// patch to apply. Returned by
/// [`HookWriter::write_hook_table`](super::HookWriter::write_hook_table);
/// pair it with a patcher through [`Hook::new`] to get an applyable [`Hook`].
///
/// ```
/// use std::ffi::c_void;
/// use std::ptr::NonNull;
///
/// use hooking::{Hook, HookWriter, patch::ProtectPatcher};
///
/// #[inline(never)]
/// extern "C" fn target(a: u64) -> u64 { std::hint::black_box(a) * 3 }
/// extern "C" fn detour(a: u64) -> u64 { a + 1 }
///
/// static PATCHER: ProtectPatcher = ProtectPatcher::new();
/// let writer = HookWriter::from_static();
/// let data = unsafe {
///     writer.write_hook_table(
///         NonNull::new(target as *mut c_void).unwrap(),
///         NonNull::new(detour as *mut c_void).unwrap(),
///     )
/// }
/// .unwrap();
/// // Nothing is patched yet: the code is only placed.
/// assert_eq!(data.patch_bytes().len(), data.original_bytes().len());
/// let original: extern "C" fn(u64) -> u64 =
///     unsafe { std::mem::transmute(data.original_function().as_ptr()) };
/// assert_eq!(original(2), 6);
///
/// let mut hook = Hook::new(data, &PATCHER);
/// unsafe { hook.apply_hook().unwrap() };
/// assert_eq!(std::hint::black_box(target as extern "C" fn(u64) -> u64)(2), 3);
/// unsafe { hook.remove_hook().unwrap() };
/// ```
#[derive(Debug)]
pub struct HookData<'a> {
    pub(in crate::hooks) target: NonNull<c_void>,
    pub(in crate::hooks) code: HookCode<'a>,
    pub(in crate::hooks) patch_bytes: Vec<u8>,
    pub(in crate::hooks) original_bytes: Vec<u8>,
}

// The hooked function's address, which any thread may call or patch
// through the hook's patcher.
unsafe impl Send for HookData<'_> {}
unsafe impl Sync for HookData<'_> {}

impl HookData<'_> {
    /// The hooked function: where the patch is written.
    pub fn target(&self) -> NonNull<c_void> {
        self.target
    }

    /// The hook's trampoline, placed in the arena: it passes the detour the
    /// hook's original and jumps to the detour.
    pub fn trampoline(&self) -> NonNull<c_void> {
        self.code.placed.part_ptr(self.code.trampoline).cast()
    }

    /// The target's overwritten instructions, relocated into the arena with
    /// a jump back to the rest of the target: calling it runs the original
    /// function whether or not the patch is written.
    pub fn original_function(&self) -> NonNull<c_void> {
        self.code.placed.part_ptr(self.code.original).cast()
    }

    /// The jump to the trampoline that is written over the start of the
    /// target.
    pub fn patch_bytes(&self) -> &[u8] {
        &self.patch_bytes
    }

    /// The target's own bytes the patch replaces, as long as it.
    pub fn original_bytes(&self) -> &[u8] {
        &self.original_bytes
    }

    /// Write `patch_bytes` over the target instead, restoring
    /// `original_bytes` on removal: for a patch of your own that still
    /// reaches the trampoline (padded to an instruction boundary, say).
    /// [`Hook::try_new`] refuses the two when they differ in length.
    pub fn with_patch(mut self, patch_bytes: Vec<u8>, original_bytes: Vec<u8>) -> Self {
        self.patch_bytes = patch_bytes;
        self.original_bytes = original_bytes;
        self
    }
}
