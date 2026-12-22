//! [`SavedRegisterHook`]: a save-registers hook whose dispatch, a raw
//! function or a Rust closure it owns, can be swapped while it is live.

use std::ffi::c_void;
use std::ops::{Deref, DerefMut};
use std::panic::AssertUnwindSafe;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicPtr, Ordering};

use crate::error::Result;
use crate::hooks::HookWriter;
use crate::hooks::build::builder::HookBuilder;
use crate::hooks::hook::Hook;
use crate::hooks::save_registers::call::{Call, Outcome, call_detour, registers_only};
use crate::hooks::save_registers::signature::Signature;

use super::{DispatchResult, SaveRegsEntry, SavedRegs, SavedRegsDispatch, raw_entry};

/// The saved argument registers of one hooked call, handed to a closure detour.
pub struct Dispatch<'a> {
    /// The hook's original function, to call or to tell hooks apart by.
    pub original: NonNull<c_void>,
    /// The saved integer and SSE argument registers, readable and writable.
    pub regs: &'a SavedRegs,
}

/// A detour the hook's cell points at: the entry the dispatch shim calls,
/// its data, and how to free that data.
pub(in crate::hooks) struct Detour {
    entry: SaveRegsEntry,
    data: *mut c_void,
    /// Frees `data`, or does nothing for a raw dispatch.
    free: unsafe fn(*mut c_void),
}

impl Detour {
    /// A raw dispatch function.
    pub(in crate::hooks) fn raw(dispatch: SavedRegsDispatch) -> Self {
        unsafe fn keep(_: *mut c_void) {}
        Self {
            entry: raw_entry,
            data: dispatch as *mut c_void,
            free: keep,
        }
    }

    /// A closure, boxed once and called through an entry made for its type.
    pub(in crate::hooks) fn closure<F>(detour: F) -> Self
    where
        F: Fn(Dispatch) -> DispatchResult + Send + Sync + 'static,
    {
        unsafe fn free<F>(data: *mut c_void) {
            drop(unsafe { Box::from_raw(data.cast::<F>()) });
        }
        Self {
            entry: closure_entry::<F>,
            data: Box::into_raw(Box::new(detour)).cast(),
            free: free::<F>,
        }
    }
}

/// The [`SaveRegsEntry`] for a closure detour of type `F`: `data` is a
/// `*const F`. A panic in the closure passes the call through to the
/// original, as it can't unwind into the hooked code.
extern "C" fn closure_entry<F>(
    original: NonNull<c_void>,
    int_regs: *mut u64,
    sse_regs: *mut [u8; 16],
    data: *mut c_void,
) -> DispatchResult
where
    F: Fn(Dispatch) -> DispatchResult + Send + Sync + 'static,
{
    std::panic::catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: the cell points at this entry only with an `F` as data,
        // which stays alive while the hook can reach it.
        let detour = unsafe { &*data.cast::<F>() };
        let regs = SavedRegs { int_regs, sse_regs };
        detour(Dispatch {
            original,
            regs: &regs,
        })
    }))
    .unwrap_or(DispatchResult::Passthrough)
}

/// Where a [`SavedRegisterHook`]'s code finds its detour: written into the
/// code once, as the context's data, and never freed, as the code can reach
/// it for as long as the hook may be applied.
struct DetourCell {
    current: AtomicPtr<Detour>,
}

/// The [`SaveRegsEntry`] the code of every [`SavedRegisterHook`] calls:
/// `data` is its `DetourCell`, which names the detour to run (or none, to
/// pass through).
extern "C" fn cell_entry(
    original: NonNull<c_void>,
    int_regs: *mut u64,
    sse_regs: *mut [u8; 16],
    data: *mut c_void,
) -> DispatchResult {
    // SAFETY: the cell is never freed, and a detour it points at is only
    // freed once no call can be running it.
    let cell = unsafe { &*data.cast::<DetourCell>() };
    let detour = cell.current.load(Ordering::Acquire);
    match unsafe { detour.as_ref() } {
        Some(detour) => (detour.entry)(original, int_regs, sse_regs, detour.data),
        None => DispatchResult::Passthrough,
    }
}

/// A save-registers hook, as returned by
/// [`HookBuilder::detour_save_registers`](crate::HookBuilder::detour_save_registers)
/// (a raw dispatch) and
/// [`HookBuilder::detour_save_registers_fn`](crate::HookBuilder::detour_save_registers_fn)
/// (a closure it owns).
///
/// The hook's code reaches its detour through a cell, so swapping the
/// detour ([`set_detour`](Self::set_detour), [`set_dispatch`](Self::set_dispatch))
/// is a single atomic store, safe while the function is being called on
/// other threads. A call that read the old detour may still be running it,
/// though, even after the hook is removed, so a replaced closure is not
/// freed: the hook keeps it until it is dropped, and then leaks it.
/// [`free_detour_quiescent`](Self::free_detour_quiescent) frees them all,
/// for a caller that knows no call is in flight.
///
/// Dropping it doesn't remove the hook: if it is still applied, later
/// calls pass straight through to the original.
///
/// It derefs to the underlying [`Hook`], so `apply_hook` / `remove_hook` /
/// `original_function` work directly; converts to a bare [`Hook`] with
/// `.into()`; and its dispatch can be swapped while the hook is live with
/// [`set_dispatch`](Self::set_dispatch) / [`set_detour`](Self::set_detour).
///
/// ```no_run
/// use std::ffi::c_void;
/// use std::ptr::NonNull;
///
/// use hooking::{Dispatch, DispatchResult, HookBuilder};
/// # extern "C" fn target(a: u64) -> u64 { a }
/// let target = NonNull::new(target as *mut c_void).unwrap();
/// let mut hook = unsafe {
///     HookBuilder::at(target).detour_save_registers_fn(|d: Dispatch| {
///         DispatchResult::OverrideInt(d.regs.read_int(0) + 1)
///     })
/// }
/// .unwrap();
/// unsafe { hook.apply_hook().unwrap() }; // via Deref to Hook
/// // Swap the detour without re-creating the hook:
/// unsafe { hook.set_detour(|_| DispatchResult::Passthrough).unwrap() };
/// ```
pub struct SavedRegisterHook<'a> {
    hook: Hook<'a>,
    /// Where the hook's code finds its detour.
    cell: &'static DetourCell,
    /// Detours replaced while the hook lived: a call may still be running
    /// them.
    retired: Vec<*mut Detour>,
}

impl std::fmt::Debug for SavedRegisterHook<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SavedRegisterHook")
            .field("hook", &self.hook)
            .field("retired_detours", &self.retired.len())
            .finish_non_exhaustive()
    }
}

// The detours are `Send + Sync`, so the hook that owns them is too.
unsafe impl Send for SavedRegisterHook<'_> {}
unsafe impl Sync for SavedRegisterHook<'_> {}

impl<'a> SavedRegisterHook<'a> {
    /// Place a save-registers hook on `target` that runs `detour`.
    pub(in crate::hooks) unsafe fn install(
        writer: &HookWriter<'a>,
        target: NonNull<c_void>,
        detour: Detour,
    ) -> Result<Self> {
        let detour = Box::into_raw(Box::new(detour));
        let cell: &'static DetourCell = Box::leak(Box::new(DetourCell {
            current: AtomicPtr::new(detour),
        }));
        let context = [
            cell_entry as SaveRegsEntry as usize,
            cell as *const _ as usize,
        ];
        match unsafe { writer.install_save_registers(target, context) } {
            Ok(hook) => Ok(Self {
                hook,
                cell,
                retired: Vec::new(),
            }),
            Err(error) => {
                // Nothing can reach the detour; the cell stays leaked.
                unsafe { free_detour(detour) };
                Err(error)
            }
        }
    }

    /// Point the hook at `detour`, keeping the one it replaces.
    fn swap(&mut self, detour: Detour) {
        let new = Box::into_raw(Box::new(detour));
        let old = self.cell.current.swap(new, Ordering::AcqRel);
        if !old.is_null() {
            self.retired.push(old);
        }
    }

    /// Replace the detour with a raw dispatch function. Takes effect on the
    /// next call, and may be done while the function is called on other
    /// threads; the replaced detour is kept (see [`SavedRegisterHook`]).
    ///
    /// # Safety
    /// `dispatch` must handle the target's calling convention (as for
    /// [`HookBuilder::detour_save_registers`](crate::HookBuilder::detour_save_registers)).
    pub unsafe fn set_dispatch(&mut self, dispatch: SavedRegsDispatch) -> Result<()> {
        self.swap(Detour::raw(dispatch));
        Ok(())
    }

    /// Replace the detour with a [`Call`] detour reading calls through
    /// `signature`, as [`HookBuilder::detour_save_registers_call`](crate::HookBuilder::detour_save_registers_call)
    /// installs. Takes effect on the next call, as
    /// [`set_dispatch`](Self::set_dispatch) does. Fails, keeping the current
    /// detour, if an argument is passed on the stack.
    ///
    /// # Safety
    /// `signature` must describe the hooked function.
    pub unsafe fn set_call_detour<F>(&mut self, signature: Signature, detour: F) -> Result<()>
    where
        F: Fn(&Call) -> Outcome + Send + Sync + 'static,
    {
        registers_only(&signature)?;
        unsafe { self.set_detour(call_detour(signature, detour)) }
    }

    /// Replace the detour with a Rust closure, which this hook now owns.
    /// Takes effect on the next call, as [`set_dispatch`](Self::set_dispatch)
    /// does.
    ///
    /// # Safety
    /// The closure must handle the hooked function's calls (as for
    /// [`HookBuilder::detour_save_registers_fn`](crate::HookBuilder::detour_save_registers_fn)).
    pub unsafe fn set_detour<F>(&mut self, detour: F) -> Result<()>
    where
        F: Fn(Dispatch) -> DispatchResult + Send + Sync + 'static,
    {
        self.swap(Detour::closure(detour));
        Ok(())
    }

    /// The hook as a plain [`Hook`] whose current detour stays installed for
    /// good: it can no longer be swapped, and dropping the `Hook` leaves it
    /// in place rather than passing calls through. The detours it has had
    /// are leaked.
    ///
    /// ```no_run
    /// # #[cfg(target_arch = "x86_64")] {
    /// use std::ffi::c_void;
    /// use std::ptr::NonNull;
    ///
    /// use hooking::{DispatchResult, Hook};
    /// # extern "C" fn target(a: u64) -> u64 { a }
    /// # extern "C" fn dispatch(_: NonNull<c_void>, _: *mut u64, _: *mut [u8; 16]) -> DispatchResult {
    /// #     DispatchResult::Passthrough
    /// # }
    /// let target = NonNull::new(target as *mut c_void).unwrap();
    /// let hook: Hook<'static> =
    ///     unsafe { Hook::create_save_registers(target, dispatch) }.unwrap().into_hook();
    /// # }
    /// ```
    pub fn into_hook(self) -> Hook<'a> {
        let this = std::mem::ManuallyDrop::new(self);
        // SAFETY: `this` is never used or dropped again, so each field is
        // moved out once; `retired` only frees its buffer, leaking the
        // detours, and the cell keeps the current one.
        unsafe {
            drop(std::ptr::read(&this.retired));
            std::ptr::read(&this.hook)
        }
    }

    /// Drop the hook and free every detour it has had, the current one
    /// included. Later calls, if the hook is still applied, pass straight
    /// through to the original.
    ///
    /// # Safety
    /// No call to the hooked function may be running a detour of this hook,
    /// nor start one while this runs: remove the hook, then make sure every
    /// call that entered it has returned.
    pub unsafe fn free_detour_quiescent(mut self) {
        let current = self
            .cell
            .current
            .swap(std::ptr::null_mut(), Ordering::AcqRel);
        for detour in self
            .retired
            .drain(..)
            .chain((!current.is_null()).then_some(current))
        {
            unsafe { free_detour(detour) };
        }
    }
}

/// Free a detour and its data.
///
/// # Safety
/// Nothing may be running it, or reach it again.
unsafe fn free_detour(detour: *mut Detour) {
    let detour = unsafe { Box::from_raw(detour) };
    unsafe { (detour.free)(detour.data) };
}

crate::hooks::kind::hook_kind_by_inherent_methods!(SavedRegisterHook<'_>, field hook);

impl Hook<'static> {
    /// Like [`Hook::create`], but the trampoline saves all argument registers
    /// (integer and SSE) before calling `dispatch` with pointers to the saved
    /// state. The caller doesn't need to know the target's signature — the
    /// dispatch function reads and writes arguments through
    /// [`SavedRegs`] and signals the outcome through [`DispatchResult`].
    ///
    /// `dispatch` receives the hook's original function as its first
    /// argument; each hook stores its own dispatch, so several targets can be
    /// hooked independently. For a higher-level detour that takes (and owns) a
    /// Rust closure instead of a raw function, see
    /// [`HookBuilder::detour_save_registers_fn`].
    ///
    /// ```no_run
    /// # use std::ffi::c_void;
    /// # use std::ptr::NonNull;
    /// # use hooking::hooks::{Hook, SavedRegs, DispatchResult};
    /// extern "C" fn my_dispatch(
    ///     original: NonNull<c_void>,
    ///     int_regs: *mut u64,
    ///     sse_regs: *mut [u8; 16],
    /// ) -> DispatchResult {
    ///     let regs = SavedRegs { int_regs, sse_regs };
    ///     // Inspect regs.read_int(0) for the first integer argument, etc.
    ///     // Return Passthrough to call the original:
    ///     DispatchResult::passthrough()
    /// }
    ///
    /// # let target = NonNull::dangling();
    /// let mut hook = unsafe { Hook::create_save_registers(target, my_dispatch) }.unwrap();
    /// unsafe { hook.apply_hook() }.unwrap();
    /// ```
    ///
    /// # Safety
    /// `target` must point to the start of a function.
    pub unsafe fn create_save_registers(
        target: NonNull<c_void>,
        dispatch: SavedRegsDispatch,
    ) -> Result<SavedRegisterHook<'static>> {
        unsafe { HookBuilder::at(target).detour_save_registers(dispatch) }
    }

    /// Like [`Hook::create_save_registers`], on the exported function
    /// `symbol` in `module`, or in any loaded module when `module` is `None`.
    ///
    /// # Safety
    /// `symbol` must name a function, and `dispatch` must handle its calling
    /// convention.
    pub unsafe fn create_save_registers_by_name(
        module: Option<&std::ffi::CStr>,
        symbol: &std::ffi::CStr,
        dispatch: SavedRegsDispatch,
    ) -> Result<SavedRegisterHook<'static>> {
        unsafe { HookBuilder::symbol(module, symbol).detour_save_registers(dispatch) }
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

/// Converts into a bare [`Hook`], **leaking** its detours so the hook keeps
/// working without the wrapper (the detour can then no longer be swapped).
impl<'a> From<SavedRegisterHook<'a>> for Hook<'a> {
    fn from(hook: SavedRegisterHook<'a>) -> Hook<'a> {
        // Skip the `Drop`, which would make calls pass through; the detours
        // (and the retired list) are deliberately leaked.
        let mut hook = std::mem::ManuallyDrop::new(hook);
        std::mem::take(&mut hook.retired);
        unsafe { std::ptr::read(&hook.hook) }
    }
}

impl Drop for SavedRegisterHook<'_> {
    fn drop(&mut self) {
        // Dropping doesn't remove the hook (as with a raw `Hook`). Point the
        // cell at nothing, so later calls pass straight through, and leak
        // the detours: a call may still be running one.
        self.cell
            .current
            .store(std::ptr::null_mut(), Ordering::Release);
    }
}
