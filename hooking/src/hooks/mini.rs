//! Hooks without a trampoline: the target jumps straight to the destination.
//!
//! ```no_run
//! use std::ffi::c_void;
//! use std::ptr::NonNull;
//!
//! use hooking::MiniHook;
//! # extern "C" fn target(a: u64) -> u64 { a }
//! # extern "C" fn detour(a: u64) -> u64 { a + 1 }
//! let target = NonNull::new(target as *mut c_void).unwrap();
//! let detour = NonNull::new(detour as *mut c_void).unwrap();
//! let mut hook = unsafe { MiniHook::create(target, detour) }.unwrap();
//! unsafe { hook.apply_hook().unwrap() };
//! ```

use std::ffi::{CStr, c_void};
use std::ptr::NonNull;

use super::HookWriter;
use super::build::builder::HookBuilder;
use super::build::target::HookTarget;
use super::build::writer::decodable_code;
use super::context::{HookWords, original_after_words};
use super::original::function_pointer;
use crate::asm;
use crate::error::{HookingError, Result};
use crate::patch::Patch;
use stubbing::arch::HostArch;
use stubbing::os::in_near_range;
use stubbing::stub::{Part, Placed, Stub};

/// A [`Hook`](super::Hook) without a trampoline: the target jumps straight
/// to the destination.
///
/// r10 and r11 are left untouched, so `original_function_ptr` returns `None`
/// in the destination. Use [`MiniHook::original_function`] to call the
/// original instead.
///
/// Prefer it over a `Hook` when the caller passes values in r10 or r11
/// (such as GCC's static chain pointer, or hidden arguments in JIT runtimes),
/// which a `Hook`'s trampoline would overwrite, or to save the trampoline's
/// jump and memory when `original_function_ptr` isn't needed.
///
/// Dropping it changes nothing, as for every hook: see
/// [`Hook`](super::Hook#dropping).
#[derive(Debug)]
#[must_use = "a dropped hook stays as it is, applied or not, and can no longer be removed; keep it, or call `leak`"]
pub struct MiniHook<'a> {
    placed: Placed<'a>,
    /// A jump to the destination, when the patch can't reach it itself.
    thunk: Option<Part>,
    original: Part,
    patch: Patch<'a>,
    /// Whether the hook's code is off the stack when the original runs. Not
    /// where the destination is a native hook's callback, which returns to
    /// the caller itself.
    frameless: bool,
}

impl MiniHook<'static> {
    /// Create a mini hook on `symbol` in `module`, or in any loaded module
    /// when `module` is `None`, using the default arena and patcher.
    ///
    /// # Safety
    /// As for [`MiniHook::create`], with `symbol` naming the target.
    pub unsafe fn create_by_name(
        module: Option<&CStr>,
        symbol: &CStr,
        destination: NonNull<c_void>,
    ) -> Result<Self> {
        // SAFETY: the caller's contract, for the function the symbol names.
        unsafe { Self::create(HookTarget::symbol(module, symbol)?, destination) }
    }

    /// Create a mini hook on `target` using the default arena and patcher.
    ///
    /// # Safety
    /// As for [`Hook::create`](super::Hook::create).
    pub unsafe fn create(
        target: impl Into<HookTarget>,
        destination: NonNull<c_void>,
    ) -> Result<Self> {
        unsafe { HookBuilder::at(target).detour_mini(destination) }
    }
}

impl<'a> MiniHook<'a> {
    /// A mini hook over code laid out as a [`Hook`](super::Hook)'s: its
    /// patch jumps to that code's trampoline, which stands where a mini
    /// hook's thunk does.
    #[cfg(all(feature = "native", target_arch = "x86_64"))]
    pub(in crate::hooks) fn over_hook_code(
        data: super::HookData<'a>,
        patcher: &'a dyn crate::patch::PatchWriter,
    ) -> Self {
        Self {
            placed: data.code.placed,
            thunk: Some(data.code.trampoline),
            original: data.code.original,
            patch: Patch::with_original(
                patcher,
                data.target.cast(),
                data.patch_bytes,
                data.original_bytes,
            ),
            frameless: true,
        }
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

    /// The jump to the destination placed in the arena near the target,
    /// when the destination is out of the patch's reach. `None` when the
    /// target jumps straight to the destination.
    ///
    /// For a native hook that resumes calls with no frame
    /// ([`is_frameless`](super::HookKind::is_frameless)) it is
    /// the code that hands the call to the register-saving trampoline.
    pub fn thunk(&self) -> Option<NonNull<c_void>> {
        self.thunk
            .map(|thunk| self.placed.part_ptr(thunk).cast::<c_void>())
    }

    /// The hooked function's original code, relocated so it can still be
    /// called while the hook is applied.
    pub fn original_function(&self) -> NonNull<c_void> {
        self.placed.part_ptr(self.original).cast()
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

    /// Patch the target so calls to it run the destination. Does nothing if
    /// the hook is already applied.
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
    /// arena for reuse. If removing it fails, nothing is freed and the hook
    /// stays applied, as if it had been [leaked](Self::leak).
    ///
    /// # Safety
    /// As for [`remove_hook`](Self::remove_hook). And no thread may be
    /// running the hook's code or original function, or run them later:
    /// every call that entered the hook must have returned, and nothing may
    /// keep [`original_function`](Self::original_function) to call.
    pub unsafe fn release_quiescent(mut self) -> Result<()> {
        unsafe { self.remove_hook()? };
        Ok(unsafe { self.placed.release() }?)
    }

    /// The code between the target and the detour, as every kind of hook
    /// gives it.
    pub(in crate::hooks) fn placed_before_detour(&self) -> Option<NonNull<c_void>> {
        self.thunk()
    }

    /// Whether the hook's code is off the stack when the original runs.
    pub(in crate::hooks) fn adds_no_frame(&self) -> bool {
        self.frameless
    }

    /// This hook, whose destination stays on the stack while the original
    /// runs.
    #[cfg(feature = "native")]
    pub(in crate::hooks) fn with_frame(self) -> Self {
        Self {
            frameless: false,
            ..self
        }
    }

    /// The hook's patch, for a batch to apply or remove with others.
    pub(in crate::hooks) fn batch_change(&mut self) -> super::BatchChange<'_> {
        super::BatchChange::patch(&mut self.patch)
    }
}

impl<'a> HookWriter<'a> {
    /// Like [`MiniHook::create`], but uses this writer's arena and patcher.
    ///
    /// # Safety
    /// As for [`MiniHook::create`].
    pub unsafe fn create_mini(
        &self,
        target: NonNull<c_void>,
        destination: NonNull<c_void>,
    ) -> Result<MiniHook<'a>> {
        unsafe { self.create_mini_with_words(target, destination, HookWords::default()) }
    }

    /// As [`create_mini`](Self::create_mini), with `words` before the
    /// original.
    pub(in crate::hooks) unsafe fn create_mini_with_words(
        &self,
        target: NonNull<c_void>,
        destination: NonNull<c_void>,
        words: HookWords,
    ) -> Result<MiniHook<'a>> {
        let target_address = target.as_ptr() as usize;
        let target_code = unsafe { decodable_code(target) };
        let destination = destination.as_ptr() as usize;
        let near = in_near_range(target_address, destination);

        // [thunk jumping on to the destination, when the patch can't reach
        // it] | words | relocated original
        let mut stub = Stub::<HostArch, HookingError>::new().near_ptr(target.cast());
        let thunk = (!near).then(|| stub.code_part());
        let original = original_after_words(&mut stub, words);
        if let Some(thunk) = thunk {
            // A jump laid out like the patch: never padded, and the thunk
            // starts the stub.
            stub.define_portable(thunk, move |a| {
                let jump = asm::patch(a.base() as usize, destination)?;
                a.emit_bytes(&jump)?;
                Ok(())
            });
        }
        stub.define_portable(original, move |a| {
            let at = a.base() as usize;
            let patch_len = asm::patch(target_address, if near { destination } else { at })?.len();
            unsafe { asm::relocate(a, target_code, target_address, at, patch_len)? };
            Ok(())
        });

        let placed = stub.place(self.arena)?;
        let jump_to = thunk.map_or(destination, |thunk| placed.addr(thunk));
        let patch_bytes = asm::patch(target_address, jump_to)?;
        let original_bytes = target_code[..patch_bytes.len()].to_vec();
        let patch = Patch::with_original(self.patcher, target.cast(), patch_bytes, original_bytes);
        Ok(MiniHook {
            placed,
            thunk,
            original,
            patch,
            frameless: true,
        })
    }
}
