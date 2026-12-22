//! Hooks that swap a function pointer instead of patching code: an import
//! slot (GOT / IAT entry) or a vtable entry. See [`SlotHook`].

use std::ffi::{CStr, c_void};
use std::ptr::NonNull;

use stubbing::module::{Module, ModuleInfo};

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
/// - [`import`](Self::import): a module's import of a function from another
///   (its GOT entry on Linux, its IAT entry on Windows).
/// - [`vtable`](Self::vtable): an entry of an object's virtual function
///   table, shared by every object of that class.
/// - [`create`](Self::create): any other slot.
///
/// ```no_run
/// use hooking::SlotHook;
///
/// extern "C" fn fake_getpid() -> i32 {
///     4242
/// }
/// // The main program's own calls to `getpid` go to `fake_getpid`.
/// let mut hook =
///     unsafe { SlotHook::import(None, None, c"getpid", fake_getpid as *mut u8) }.unwrap();
/// unsafe { hook.apply_hook() }.unwrap();
/// assert_eq!(std::process::id(), 4242);
/// unsafe { hook.remove_hook() }.unwrap();
/// ```
#[derive(Debug)]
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
    pub unsafe fn create(slot: NonNull<*const c_void>, destination: *mut u8) -> Result<Self> {
        if !slot.as_ptr().is_aligned() {
            return Err(HookingError::InvalidTarget(slot.as_ptr().cast()));
        }
        let destination = NonNull::new(destination.cast::<c_void>()).ok_or(
            HookingError::InvalidDestination(destination.cast_const().cast()),
        )?;
        let current = unsafe { slot.as_ptr().read() };
        let original = NonNull::new(current.cast_mut())
            .ok_or(HookingError::InvalidTarget(slot.as_ptr().cast()))?;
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
    /// # Safety
    /// As for [`create`](Self::create): `destination` must have `symbol`'s
    /// signature and calling convention.
    pub unsafe fn import(
        importing_module: Option<&CStr>,
        imported_from: Option<&CStr>,
        symbol: &CStr,
        destination: *mut u8,
    ) -> Result<Self> {
        let importing = match importing_module {
            Some(name) => Module::find(super::module_name(name)?)?.info()?,
            None => ModuleInfo::main_program()?,
        };
        let imported_from = imported_from.map(super::module_name).transpose()?;
        let symbol = super::module_name(symbol)?;
        // `importing` describes a module that is loaded now.
        let slot = unsafe { importing.import_slot(imported_from, symbol)? };
        unsafe { Self::create(slot, destination) }
    }

    /// A hook on entry `index` of `object`'s virtual function table: the
    /// table its first pointer-sized field points to. Every object sharing
    /// that table (normally every object of its class) is hooked.
    ///
    /// # Safety
    /// `object` must start with a pointer to a table of at least
    /// `index + 1` function pointers that outlives the hook, and
    /// `destination` must have entry `index`'s signature and calling
    /// convention (including the object pointer it is passed).
    pub unsafe fn vtable(
        object: *const c_void,
        index: usize,
        destination: *mut u8,
    ) -> Result<Self> {
        let object = NonNull::new(object.cast_mut())
            .ok_or(HookingError::InvalidTarget(object))?
            .cast::<*mut *const c_void>();
        let table = unsafe { object.as_ptr().read() };
        let slot = NonNull::new(unsafe { table.add(index) })
            .ok_or(HookingError::InvalidTarget(table.cast_const().cast()))?;
        unsafe { Self::create(slot, destination) }
    }

    /// The function pointer this hook swaps.
    pub fn slot(&self) -> NonNull<*const c_void> {
        self.slot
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
        const {
            assert!(
                size_of::<F>() == size_of::<*const c_void>(),
                "the original is a function pointer"
            )
        };
        unsafe { std::mem::transmute_copy(&self.original.as_ptr()) }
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
    /// the hook is applied.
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
