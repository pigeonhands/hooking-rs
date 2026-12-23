//! Hooks that swap a function pointer instead of patching code: an import
//! slot (GOT / IAT entry) or a vtable entry. See [`SlotHook`].

use std::ffi::{CStr, c_void};
use std::ptr::NonNull;

use stubbing::module::Module;

use crate::error::{HookingError, Result};

/// A hook on a function pointer: calls made through the slot go to the
/// destination while the hook is applied. The function itself isn't
/// changed, so calls that don't go through this slot still reach it.
///
/// Applying and removing swap the pointer with one atomic store (making the
/// slot's page writable for the moment, if it isn't), so a thread reading it
/// sees either function, never a mix. A swap only happens while the slot
/// still holds the pointer this hook expects; otherwise it fails with
/// [`HookingError::SlotChanged`].
///
/// Where a function can be hooked either way, see
/// [code hook or slot hook](crate#code-hook-or-slot-hook) for which to use.
///
/// - [`import`](Self::import): a module's import of a function from another
///   (its GOT entry on Linux, its IAT entry on Windows).
/// - [`vtable`](Self::vtable): an entry of an object's virtual function
///   table, shared by every object of that class.
/// - [`create`](Self::create): any other slot.
///
/// Dropping it changes nothing, as for every hook: see
/// [`Hook`](super::Hook#dropping).
///
/// ```no_run
/// use std::ffi::c_void;
/// use std::ptr::NonNull;
///
/// use hooking::SlotHook;
///
/// extern "C" fn fake_getpid() -> i32 {
///     4242
/// }
/// // The main program's own calls to `getpid` go to `fake_getpid`.
/// let fake_getpid = NonNull::new(fake_getpid as *mut c_void).unwrap();
/// let mut hook = unsafe { SlotHook::import(None, None, c"getpid", fake_getpid) }.unwrap();
/// unsafe { hook.apply_hook() }.unwrap();
/// assert_eq!(std::process::id(), 4242);
/// unsafe { hook.remove_hook() }.unwrap();
/// ```
#[derive(Debug)]
#[must_use = "a dropped hook stays as it is, applied or not, and can no longer be removed; keep it, or call `leak`"]
pub struct SlotHook {
    slot: NonNull<*const c_void>,
    original: NonNull<c_void>,
    destination: NonNull<c_void>,
    applied: bool,
}

// The slot is only written atomically, and the pointers are functions any
// thread may call.
unsafe impl Send for SlotHook {}
unsafe impl Sync for SlotHook {}

impl SlotHook {
    /// A hook that points `slot` at `destination`. The function `slot`
    /// holds now is the original.
    ///
    /// # Safety
    /// `slot` must be a function pointer that stays mapped while the hook
    /// exists, and `destination` must have that function's signature and
    /// calling convention.
    pub unsafe fn create(
        slot: NonNull<*const c_void>,
        destination: NonNull<c_void>,
    ) -> Result<Self> {
        if !slot.as_ptr().is_aligned() {
            return Err(HookingError::InvalidTarget(slot.as_ptr() as usize));
        }
        let current = unsafe { slot.as_ptr().read() };
        let original = NonNull::new(current.cast_mut())
            .ok_or(HookingError::InvalidTarget(slot.as_ptr() as usize))?;
        Ok(Self {
            slot,
            original,
            destination,
            applied: false,
        })
    }

    /// A hook on `importing_module`'s import of `symbol` (from
    /// `imported_from`, or from whichever module provides it for `None`).
    /// `importing_module` is matched as [`Module::find`] matches names; `None`
    /// is the main program.
    ///
    /// An import that isn't bound yet is bound first. On Linux a module
    /// loaded with lazy binding has the dynamic linker's stub in the slot
    /// until its first call of the function; this writes the function's
    /// address there, as that call would, so that the
    /// [original](Self::original_function) is the function itself. It fails
    /// if nothing loaded has the function. A first call that another thread
    /// is making meanwhile may still write the address after the hook is
    /// applied, and so over it.
    ///
    /// # Safety
    /// As for [`create`](Self::create): `destination` must have `symbol`'s
    /// signature and calling convention.
    pub unsafe fn import(
        importing_module: Option<&CStr>,
        imported_from: Option<&CStr>,
        symbol: &CStr,
        destination: NonNull<c_void>,
    ) -> Result<Self> {
        let importing = match importing_module {
            Some(name) => Module::find(super::module_name(name)?)?,
            None => Module::current()?,
        };
        let imported_from = imported_from.map(super::module_name).transpose()?;
        let symbol_name = super::module_name(symbol)?;
        // `importing` keeps the module loaded meanwhile.
        let slot = unsafe { importing.info()?.import_slot(imported_from, symbol_name)? };
        // SAFETY: the slot was found as this import's.
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        unsafe {
            super::lazy_import::bind(&importing, slot, symbol)?
        };
        unsafe { Self::create(slot, destination) }
    }

    /// A hook on entry `index` of `object`'s virtual function table: the
    /// table its first pointer-sized field points to. Every object sharing
    /// that table (normally every object of its class) is hooked. Fails with
    /// [`HookingError::InvalidTarget`] if the object's table is null.
    ///
    /// # Safety
    /// `object` (which may be unaligned) must start with a pointer, null or
    /// to a table of at least `index + 1` function pointers that outlives
    /// the hook, and
    /// `destination` must have entry `index`'s signature and calling
    /// convention (including the object pointer it is passed).
    pub unsafe fn vtable(
        object: NonNull<c_void>,
        index: usize,
        destination: NonNull<c_void>,
    ) -> Result<Self> {
        // SAFETY: the object starts with a pointer; nothing says it is
        // aligned.
        let table = unsafe { object.cast::<*mut *const c_void>().read_unaligned() };
        let table = NonNull::new(table).ok_or(HookingError::InvalidTarget(0))?;
        // SAFETY: the table has more than `index` entries.
        let slot = unsafe { table.add(index) };
        // SAFETY: the caller's contract, for the table's entry.
        unsafe { Self::create(slot, destination) }
    }

    /// The function pointer this hook swaps.
    pub fn slot(&self) -> NonNull<*const c_void> {
        self.slot
    }

    /// The slot, as the address this hook changes.
    pub fn target(&self) -> NonNull<c_void> {
        self.slot.cast()
    }

    /// How many bytes of code the hook overwrites: none.
    pub fn patch_len(&self) -> usize {
        0
    }

    /// The function applying the hook points the slot at.
    pub fn destination(&self) -> NonNull<c_void> {
        self.destination
    }

    /// The function the slot held when the hook was made: what calls
    /// through it reach when the hook isn't applied.
    pub fn original_function(&self) -> NonNull<c_void> {
        self.original
    }

    /// The original function as a function pointer of type `F`.
    ///
    /// # Safety
    /// `F` must be a function pointer with the original's signature and
    /// calling convention.
    pub unsafe fn original_as<F: Copy>(&self) -> F {
        unsafe { super::original::function_pointer(self.original) }
    }

    /// Whether the slot points at the destination (through this hook).
    pub fn is_applied(&self) -> bool {
        self.applied
    }

    /// Point the slot at the destination. Does nothing if the hook is
    /// applied.
    ///
    /// # Safety
    /// The slot must still be mapped, and nothing else may write it while
    /// the hook is applied, but for a slot hook applied over this one and
    /// removed before it.
    pub unsafe fn apply_hook(&mut self) -> Result<()> {
        if !self.applied {
            unsafe { self.exchange(self.original, self.destination)? };
            self.applied = true;
        }
        Ok(())
    }

    /// Point the slot back at the original. Does nothing if the hook isn't
    /// applied.
    ///
    /// # Safety
    /// The slot must still be mapped.
    pub unsafe fn remove_hook(&mut self) -> Result<()> {
        if self.applied {
            unsafe { self.exchange(self.destination, self.original)? };
            self.applied = false;
        }
        Ok(())
    }

    /// Give the hook up for good, as dropping it does: if it is applied,
    /// the slot keeps pointing at the destination.
    pub fn leak(self) {}

    /// Remove the hook if it is applied. A slot hook allocates nothing, so
    /// there is nothing more to free; this is the same call every hook type
    /// has.
    ///
    /// # Safety
    /// As for [`remove_hook`](Self::remove_hook).
    pub unsafe fn release_quiescent(mut self) -> Result<()> {
        unsafe { self.remove_hook() }
    }

    /// The hook's pointer swap, for a batch to make with others.
    pub(in crate::hooks) fn batch_change(&mut self) -> super::BatchChange<'_> {
        // The slot is mapped while the hook exists, and holds a pointer.
        unsafe {
            super::BatchChange::pointer(
                self.slot,
                self.original,
                self.destination,
                &mut self.applied,
            )
        }
    }

    /// Swap the slot from `expected` to `new`.
    ///
    /// # Safety
    /// The slot must still be mapped.
    unsafe fn exchange(&self, expected: NonNull<c_void>, new: NonNull<c_void>) -> Result<()> {
        let swapped =
            unsafe { stubbing::mem::exchange_pointer(self.slot, expected.as_ptr(), new.as_ptr())? };
        swapped.map_err(|found| HookingError::SlotChanged {
            slot: self.slot.as_ptr() as usize,
            expected: expected.as_ptr() as usize,
            found: found as usize,
        })
    }
}
