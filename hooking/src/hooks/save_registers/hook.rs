//! [`SavedRegisterHook`]: a save-registers hook whose dispatch, a raw
//! function or a Rust closure it owns, can be swapped while it is live.

use std::ffi::c_void;
use std::ops::{Deref, DerefMut};

use crate::arena::CodeArena;
use crate::error::Result;
use crate::hooks::call::{Call, Outcome, call_detour};
use crate::hooks::hook::Hook;
use crate::hooks::signature::Signature;

use super::{DispatchResult, SaveRegsEntry, SavedRegs, SavedRegsDispatch, raw_entry};

/// The saved argument registers of one hooked call, handed to a closure detour.
pub struct Dispatch<'a> {
    /// The original-function stub address (stable per hook).
    pub original: usize,
    /// The saved integer and SSE argument registers, readable and writable.
    pub regs: &'a SavedRegs,
}

pub(in crate::hooks) type BoxedDetour =
    Box<dyn Fn(Dispatch) -> DispatchResult + Send + Sync + 'static>;

/// The [`SaveRegsEntry`] for a closure detour: `data` is a `*mut BoxedDetour`.
pub(in crate::hooks) extern "C" fn closure_entry(
    original: usize,
    int_regs: *mut u64,
    sse_regs: *mut [u8; 16],
    data: *mut c_void,
) -> DispatchResult {
    let detour = unsafe { &*(data as *const BoxedDetour) };
    let regs = SavedRegs { int_regs, sse_regs };
    detour(Dispatch {
        original,
        regs: &regs,
    })
}

/// Box a detour closure down to a thin pointer for the context data slot: that
/// slot holds one pointer, but `dyn Fn` is a fat pointer, so box the boxed
/// trait object and store the (thin) pointer to it.
pub(in crate::hooks) fn box_detour<F>(detour: F) -> *mut BoxedDetour
where
    F: Fn(Dispatch) -> DispatchResult + Send + Sync + 'static,
{
    let detour: BoxedDetour = Box::new(detour);
    Box::into_raw(Box::new(detour))
}

/// A save-registers hook, as returned by [`HookBuilder::save_registers`](crate::HookBuilder::save_registers) (a raw
/// dispatch — no allocation, `detour` is `None`) and
/// [`HookBuilder::save_registers_fn`](crate::HookBuilder::save_registers_fn) (a closure it owns).
///
/// Dropping it doesn't remove the hook. A closure is freed on drop only if
/// the hook isn't applied; if it is, later calls pass straight through to
/// the original and the closure is leaked, as a call may still be running
/// it. Call [`remove_hook`](Hook::remove_hook) first to free it.
///
/// It derefs to the underlying [`Hook`], so `apply_hook` / `remove_hook` /
/// `original_function` work directly; converts to a bare [`Hook`] with
/// `.into()`; and its dispatch can be swapped while the hook is live with
/// [`set_dispatch`](Self::set_dispatch) / [`set_detour`](Self::set_detour).
///
/// ```no_run
/// use hooking::{Dispatch, DispatchResult, HookBuilder};
/// # extern "C" fn target(a: u64) -> u64 { a }
/// let mut hook = unsafe {
///     HookBuilder::at(target as *mut u8)
///         .save_registers_fn(|d: Dispatch| DispatchResult::OverrideInt(d.regs.read_int(0) + 1))
/// }
/// .unwrap();
/// unsafe { hook.apply_hook().unwrap() }; // via Deref to Hook
/// // Swap the detour without re-creating the hook:
/// unsafe { hook.set_detour(|_| DispatchResult::Passthrough).unwrap() };
/// ```
pub struct SavedRegisterHook<'a> {
    hook: Hook<'a>,
    /// Address of this hook's context slot (`original - 16`).
    context_at: usize,
    /// The arena the hook's code lives in, used to rewrite the context slot.
    arena: &'a dyn CodeArena,
    /// The owned closure, if the detour is one; `None` for a raw `fn`.
    detour: Option<*mut BoxedDetour>,
}

// The detour is `Send + Sync`, so the hook that owns it is too.
unsafe impl Send for SavedRegisterHook<'_> {}
unsafe impl Sync for SavedRegisterHook<'_> {}

impl<'a> SavedRegisterHook<'a> {
    pub(in crate::hooks) fn new(
        hook: Hook<'a>,
        arena: &'a dyn CodeArena,
        detour: Option<*mut BoxedDetour>,
    ) -> Self {
        let context_at =
            hook.original_function().as_ptr() as usize - 2 * std::mem::size_of::<usize>();
        Self {
            hook,
            context_at,
            arena,
            detour,
        }
    }

    /// Overwrite this hook's `[entry_fn, data]` context slot through the arena
    /// (which writes via its writable view of the hook's code).
    unsafe fn write_context(&self, context: [usize; 2]) -> Result<()> {
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&context[0].to_ne_bytes());
        bytes[8..].copy_from_slice(&context[1].to_ne_bytes());
        Ok(unsafe { self.arena.write_at(self.context_at, &bytes) }?)
    }

    fn free_detour(&mut self) {
        if let Some(ptr) = self.detour.take() {
            drop(unsafe { Box::from_raw(ptr) });
        }
    }

    /// Replace the detour with a raw dispatch function, freeing any previously
    /// owned closure. Takes effect on the next call to the hooked function.
    ///
    /// # Safety
    /// `dispatch` must handle the target's calling convention (as for
    /// [`HookBuilder::save_registers`](crate::HookBuilder::save_registers)), and the hooked function must not be
    /// called concurrently during the swap.
    pub unsafe fn set_dispatch(&mut self, dispatch: SavedRegsDispatch) -> Result<()> {
        unsafe { self.write_context([raw_entry as SaveRegsEntry as usize, dispatch as usize])? };
        self.free_detour();
        Ok(())
    }

    /// Replace the detour with a [`Call`] detour reading calls through
    /// `signature`, as [`HookBuilder::save_registers_call`](crate::HookBuilder::save_registers_call) installs. The hook
    /// owns it, freeing any previously owned closure; takes effect on the next
    /// call.
    ///
    /// # Safety
    /// `signature` must describe the hooked function, and the function must not
    /// be called concurrently during the swap.
    pub unsafe fn set_call_detour<F>(&mut self, signature: Signature, detour: F) -> Result<()>
    where
        F: Fn(&Call) -> Outcome + Send + Sync + 'static,
    {
        unsafe { self.set_detour(call_detour(signature, detour)) }
    }

    /// Replace the detour with a Rust closure, which this hook now owns, freeing
    /// any previously owned closure. Takes effect on the next call.
    ///
    /// # Safety
    /// The hooked function must not be called concurrently during the swap.
    pub unsafe fn set_detour<F>(&mut self, detour: F) -> Result<()>
    where
        F: Fn(Dispatch) -> DispatchResult + Send + Sync + 'static,
    {
        let detour_ptr = box_detour(detour);
        match unsafe {
            self.write_context([closure_entry as SaveRegsEntry as usize, detour_ptr as usize])
        } {
            Ok(()) => {
                self.free_detour();
                self.detour = Some(detour_ptr);
                Ok(())
            }
            Err(e) => {
                drop(unsafe { Box::from_raw(detour_ptr) });
                Err(e)
            }
        }
    }
}

impl<'a> Deref for SavedRegisterHook<'a> {
    type Target = Hook<'a>;
    fn deref(&self) -> &Hook<'a> {
        &self.hook
    }
}

impl<'a> DerefMut for SavedRegisterHook<'a> {
    fn deref_mut(&mut self) -> &mut Hook<'a> {
        &mut self.hook
    }
}

/// Converts into a bare [`Hook`], **leaking** any owned closure so the hook
/// keeps working without the wrapper (the dispatch can then no longer be
/// swapped). A raw-`fn` hook owns no closure, so nothing leaks.
impl<'a> From<SavedRegisterHook<'a>> for Hook<'a> {
    fn from(hook: SavedRegisterHook<'a>) -> Hook<'a> {
        // The `Drop` frees the closure, so move the inner hook out without
        // running it; the closure (if any) is deliberately leaked.
        let hook = std::mem::ManuallyDrop::new(hook);
        unsafe { std::ptr::read(&hook.hook) }
    }
}

impl Drop for SavedRegisterHook<'_> {
    fn drop(&mut self) {
        // Dropping doesn't remove the hook (as with a raw `Hook`). While it is
        // applied, calls still reach the context, so the closure can't be
        // freed: a call may be running it, or about to. Point the context at
        // nothing instead, so later calls pass straight through to the
        // original, and leak the closure. Remove the hook first to free it.
        if self.detour.is_some() && self.hook.is_applied() {
            // If the context can't be rewritten, the closure is still in use.
            let _ = unsafe { self.write_context([0, 0]) };
            self.detour = None;
            return;
        }
        self.free_detour();
    }
}
