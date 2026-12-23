//! [`SavedRegisterHook`]: a save-registers hook whose dispatch, a raw
//! function or a Rust closure it owns, can be swapped while it is live.

use std::ffi::c_void;
use std::ops::{Deref, DerefMut};
use std::panic::AssertUnwindSafe;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicPtr, Ordering};

use crate::error::{HookingError, Result};
use crate::hooks::HookWriter;
use crate::hooks::build::builder::HookBuilder;
use crate::hooks::build::target::HookTarget;
use crate::hooks::hook::Hook;
use crate::hooks::save_registers::call::{Call, Outcome, call_detour, registers_only};
use crate::hooks::save_registers::signature::Signature;

use super::{DispatchResult, RegisterConvention, SavedRegs, SavedRegsDispatch};
use crate::hooks::context::{self, HookWords};

/// The saved argument registers of one hooked call, handed to a closure detour.
#[derive(Debug)]
pub struct Dispatch<'a> {
    /// The hook's original function, to call or to tell hooks apart by.
    pub original: NonNull<c_void>,
    /// The saved integer and SSE argument registers, readable and writable.
    pub regs: &'a SavedRegs,
}

/// How the dispatch shim calls a detour: with the call's registers and the
/// detour's data.
type DetourEntry = extern "C-unwind" fn(
    NonNull<c_void>,
    RegisterConvention,
    *mut u64,
    *mut [u8; 16],
    *mut c_void,
) -> DispatchResult;

/// The entry for a raw [`SavedRegsDispatch`]: `data` is the dispatch.
extern "C-unwind" fn raw_entry(
    original: NonNull<c_void>,
    _convention: RegisterConvention,
    int_regs: *mut u64,
    sse_regs: *mut [u8; 16],
    data: *mut c_void,
) -> DispatchResult {
    let dispatch: SavedRegsDispatch = unsafe { std::mem::transmute(data) };
    dispatch(original, int_regs, sse_regs)
}

/// A detour the hook's cell points at: the entry the dispatch shim calls,
/// its data, and how to free that data.
pub(in crate::hooks) struct Detour {
    entry: DetourEntry,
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

/// The [`DetourEntry`] for a closure detour of type `F`: `data` is a
/// `*const F`.
extern "C-unwind" fn closure_entry<F>(
    original: NonNull<c_void>,
    convention: RegisterConvention,
    int_regs: *mut u64,
    sse_regs: *mut [u8; 16],
    data: *mut c_void,
) -> DispatchResult
where
    F: Fn(Dispatch) -> DispatchResult + Send + Sync + 'static,
{
    // SAFETY: the cell points at this entry only with an `F` as data, which
    // stays alive while the hook can reach it.
    let detour = unsafe { &*data.cast::<F>() };
    // SAFETY: the registers the hook's trampoline saved, by the hook's
    // convention, for this call only.
    let regs = unsafe { SavedRegs::from_raw_with_convention(convention, int_regs, sse_regs) };
    detour(Dispatch {
        original,
        regs: &regs,
    })
}

/// Where a [`SavedRegisterHook`]'s code finds its detour: its address is
/// the hook's detour cell word, and it is freed only with the code.
struct DetourCell {
    current: AtomicPtr<Detour>,
    /// The hooked function's convention, by which the registers were saved.
    convention: RegisterConvention,
}

/// A detour in a cell of its own, for a hook that isn't a
/// [`SavedRegisterHook`] but whose code enters a save-registers trampoline:
/// the cell's [`word`](Self::word) goes before the hook's original function.
#[cfg(feature = "native")]
pub(in crate::hooks) struct DetourInCell {
    cell: NonNull<DetourCell>,
    detour: NonNull<Detour>,
}

// SAFETY: the detour is `Send + Sync`, and the cell is only read.
#[cfg(feature = "native")]
unsafe impl Send for DetourInCell {}
// SAFETY: as above.
#[cfg(feature = "native")]
unsafe impl Sync for DetourInCell {}

#[cfg(feature = "native")]
impl DetourInCell {
    /// A cell holding `detour`, for a function of `convention`.
    pub(in crate::hooks) fn new(convention: RegisterConvention, detour: Detour) -> Self {
        let detour = NonNull::from(Box::leak(Box::new(detour)));
        let cell = NonNull::from(Box::leak(Box::new(DetourCell {
            current: AtomicPtr::new(detour.as_ptr()),
            convention,
        })));
        Self { cell, detour }
    }

    /// The hook's detour cell word.
    pub(in crate::hooks) fn word(&self) -> usize {
        self.cell.as_ptr() as usize
    }

    /// Free the cell and the detour.
    ///
    /// # Safety
    /// No code that reads the cell may be running, or run later.
    pub(in crate::hooks) unsafe fn free(self) {
        // SAFETY: `new` leaked the cell, and nothing reads it any more.
        drop(unsafe { Box::from_raw(self.cell.as_ptr()) });
        // SAFETY: `new` leaked the detour, which only the cell led to.
        unsafe { free_detour(self.detour.as_ptr()) };
    }
}

/// What every save-registers trampoline calls with the registers it saved:
/// runs the detour of the hook whose original function is `original`.
///
/// A panic in the detour passes the call through to the original, as it
/// can't unwind into the hooked code. This is the only place one is caught.
///
/// A System V function on every host, so each convention's trampoline is
/// written once, whatever it runs on.
pub(super) extern "sysv64" fn save_registers_dispatch_shim(
    original: NonNull<c_void>,
    int_regs: *mut u64,
    sse_regs: *mut [u8; 16],
) -> DispatchResult {
    // SAFETY: the trampoline passes the original of its own hook, whose cell
    // (and a detour it points at) are only freed once no call can be here.
    let cell = unsafe { context::detour_cell(original) } as *const DetourCell;
    let Some(cell) = (unsafe { cell.as_ref() }) else {
        return DispatchResult::Passthrough;
    };
    let Some(detour) = (unsafe { cell.current.load(Ordering::Acquire).as_ref() }) else {
        return DispatchResult::Passthrough;
    };
    std::panic::catch_unwind(AssertUnwindSafe(|| {
        (detour.entry)(original, cell.convention, int_regs, sse_regs, detour.data)
    }))
    .unwrap_or(DispatchResult::Passthrough)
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
/// though, even after the hook is removed, so a replaced closure is kept.
///
/// Dropping it changes nothing, as for every hook (see
/// [`Hook`](Hook#dropping)): an applied hook keeps running its detour, and
/// every detour it has had stays allocated.
/// [`release_quiescent`](Self::release_quiescent) removes the hook and
/// frees them all, for a caller that knows no call is in flight.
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
/// unsafe { hook.set_detour(|_| DispatchResult::Passthrough) };
/// ```
#[must_use = "a dropped hook stays as it is, applied or not, and can no longer be removed; keep it, or call `leak`"]
pub struct SavedRegisterHook<'a> {
    hook: Hook<'a>,
    /// Where the hook's code finds its detour: a leaked box.
    cell: NonNull<DetourCell>,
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
        context: usize,
        convention: RegisterConvention,
        detour: Detour,
    ) -> Result<Self> {
        let detour = Box::into_raw(Box::new(detour));
        let cell = NonNull::from(Box::leak(Box::new(DetourCell {
            current: AtomicPtr::new(detour),
            convention,
        })));
        let words = HookWords {
            context,
            detour_cell: cell.as_ptr() as usize,
        };
        match unsafe { writer.install_save_registers(target, words, convention) } {
            Ok(hook) => Ok(Self {
                hook,
                cell,
                retired: Vec::new(),
            }),
            Err(error) => {
                // No code was placed, so nothing can reach either.
                unsafe { free_detour(detour) };
                drop(unsafe { Box::from_raw(cell.as_ptr()) });
                Err(error)
            }
        }
    }

    /// The hooked function's calling convention, by which its argument
    /// registers are saved: the host's, unless the hook was made with
    /// [`HookBuilder::register_convention`] or from a
    /// [`Signature::with_convention`].
    pub fn convention(&self) -> RegisterConvention {
        // SAFETY: the cell lives until `release_quiescent` consumes the hook.
        unsafe { self.cell.as_ref() }.convention
    }

    /// Point the hook at `detour`, keeping the one it replaces.
    fn swap(&mut self, detour: Detour) {
        let new = Box::into_raw(Box::new(detour));
        // SAFETY: the cell lives until `release_quiescent` consumes the hook.
        let old = unsafe { self.cell.as_ref() }
            .current
            .swap(new, Ordering::AcqRel);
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
    pub unsafe fn set_dispatch(&mut self, dispatch: SavedRegsDispatch) {
        self.swap(Detour::raw(dispatch));
    }

    /// Replace the detour with a [`Call`] detour reading calls through
    /// `signature`, as [`HookBuilder::detour_save_registers_call`](crate::HookBuilder::detour_save_registers_call)
    /// installs. Takes effect on the next call, as
    /// [`set_dispatch`](Self::set_dispatch) does. Fails, keeping the current
    /// detour, if an argument is passed on the stack, or if `signature` is
    /// of another convention than the hook saves registers by.
    ///
    /// # Safety
    /// `signature` must describe the hooked function.
    pub unsafe fn set_call_detour<F>(&mut self, signature: Signature, detour: F) -> Result<()>
    where
        F: Fn(&Call) -> Outcome + Send + Sync + 'static,
    {
        registers_only(&signature)?;
        if signature.convention() != self.convention() {
            return Err(HookingError::ConventionMismatch {
                hook: self.convention(),
                signature: signature.convention(),
            });
        }
        unsafe { self.set_detour(call_detour(signature, detour)) };
        Ok(())
    }

    /// Replace the detour with a Rust closure, which this hook now owns.
    /// Takes effect on the next call, as [`set_dispatch`](Self::set_dispatch)
    /// does.
    ///
    /// # Safety
    /// The closure must handle the hooked function's calls (as for
    /// [`HookBuilder::detour_save_registers_fn`](crate::HookBuilder::detour_save_registers_fn)).
    pub unsafe fn set_detour<F>(&mut self, detour: F)
    where
        F: Fn(Dispatch) -> DispatchResult + Send + Sync + 'static,
    {
        self.swap(Detour::closure(detour));
    }

    /// The hook as a plain [`Hook`] running its current detour, which can
    /// no longer be swapped. The detours it has had stay allocated, also
    /// after the `Hook`'s own `release_quiescent`.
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
        self.hook
    }

    /// Give the hook up for good, as dropping it does: if it is applied,
    /// calls keep running the detour for the rest of the process, and its
    /// code and detours stay allocated. Says so at the call site, where a
    /// bare drop or `mem::forget` doesn't.
    pub fn leak(self) {}

    /// Remove the hook if it is applied, then free every detour it has had
    /// and give its code back to the arena.
    ///
    /// If removing it fails, nothing is freed and the hook stays applied, as
    /// if it had been [leaked](Self::leak).
    ///
    /// # Safety
    /// As for [`Hook::release_quiescent`]: no call to the hooked function
    /// may be inside the hook (its trampoline, a detour, or the original
    /// function a detour called), nor enter it while this runs.
    pub unsafe fn release_quiescent(mut self) -> Result<()> {
        unsafe { self.hook.remove_hook()? };
        // SAFETY: nothing runs the hook's code, the only reader of the cell.
        let cell = unsafe { Box::from_raw(self.cell.as_ptr()) };
        let current = cell.current.load(Ordering::Acquire);
        for detour in self
            .retired
            .drain(..)
            .chain((!current.is_null()).then_some(current))
        {
            unsafe { free_detour(detour) };
        }
        unsafe { self.hook.release_quiescent() }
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
    ///     // The pointers are the ones this dispatch was called with.
    ///     let regs = unsafe { SavedRegs::from_raw(int_regs, sse_regs) };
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
        target: impl Into<HookTarget>,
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
        // SAFETY: the caller's contract, for the function the symbol names.
        unsafe { Self::create_save_registers(HookTarget::symbol(module, symbol)?, dispatch) }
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

/// As [`SavedRegisterHook::into_hook`].
impl<'a> From<SavedRegisterHook<'a>> for Hook<'a> {
    fn from(hook: SavedRegisterHook<'a>) -> Hook<'a> {
        hook.into_hook()
    }
}
