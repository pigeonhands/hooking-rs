//! Writing hook tables into the arena: [`HookWriter`] and the low-level
//! `create_hook` / `write_hook_table` machinery.

use core::ffi;
use core::ptr::NonNull;
use std::ffi::c_void;

use crate::arena::{CodeArena, DefaultArena};
use crate::asm;
use crate::error::{HookingError, Result};
use crate::patch::{DefaultPatcher, PatchWriter};
use stubbing::arch::HostArch;
use stubbing::stub::{Ptr, Stub};

use crate::hooks::PlacedCode;
use crate::hooks::hook::{Hook, HookData};
#[cfg(target_arch = "x86_64")]
use crate::hooks::save_registers::save_registers_trampoline;

static DEFAULT_ARENA: DefaultArena = DefaultArena::new();
static DEFAULT_PATCHER: DefaultPatcher = DefaultPatcher::new();

/// Where hooks are built and how they are applied: a [`CodeArena`] for their
/// code and a [`PatchWriter`] for their targets.
/// [`from_static`](Self::from_static) uses the crate's shared default arena
/// and patcher; [`new`](Self::new) / [`with_patcher`](Self::with_patcher) pick
/// your own.
///
/// Hand it to [`HookBuilder::with_writer`](crate::HookBuilder::with_writer)
/// for every kind of hook and target. The writer's own methods are the
/// primitives underneath, on an already-resolved target:
/// [`create_hook`](Self::create_hook), [`create_mini_hook`](Self::create_mini_hook)
/// and [`write_hook_table`](Self::write_hook_table).
///
/// ```no_run
/// use hooking::{HookBuilder, HookWriter, arena::SealedArena, patch::ProtectPatcher};
/// # extern "C" fn target(a: u64) -> u64 { a }
/// # extern "C" fn detour(a: u64) -> u64 { a + 1 }
/// let (arena, patcher) = (SealedArena::new(), ProtectPatcher::new());
/// let writer = HookWriter::new(&arena).with_patcher(&patcher);
/// let mut hook = unsafe {
///     HookBuilder::by_name(c"labs").with_writer(writer).detour_raw(detour as *mut u8)
/// }
/// .unwrap();
/// ```
///
/// ```no_run
/// use core::ptr::NonNull;
/// use hooking::{HookWriter, arena::SealedArena};
///
/// # extern "C" fn target(a: u64) -> u64 { a }
/// # extern "C" fn detour(a: u64) -> u64 { a + 1 }
/// // Build hooks into a chosen arena instead of the shared default one.
/// let arena = SealedArena::new();
/// let writer = HookWriter::new(&arena);
/// let mut hook = unsafe {
///     writer.create_hook(
///         NonNull::new(target as *mut _).unwrap(),
///         NonNull::new(detour as *mut _).unwrap(),
///     )
/// }
/// .unwrap();
/// unsafe { hook.apply_hook().unwrap() };
/// ```
#[derive(Clone, Copy)]
pub struct HookWriter<'a> {
    pub(in crate::hooks) arena: &'a dyn CodeArena,
    pub(in crate::hooks) patcher: &'a dyn PatchWriter,
}

impl HookWriter<'static> {
    /// A writer over the crate's shared default arena and patcher.
    pub const fn from_static() -> Self {
        Self::new(&DEFAULT_ARENA)
    }
}

impl<'a> HookWriter<'a> {
    /// A writer over `arena`, using the default patcher.
    pub const fn new(arena: &'a dyn CodeArena) -> Self {
        Self {
            arena,
            patcher: &DEFAULT_PATCHER,
        }
    }

    /// Use `patcher` to write hooks into their target functions.
    pub const fn with_patcher(self, patcher: &'a dyn PatchWriter) -> Self {
        Self {
            arena: self.arena,
            patcher,
        }
    }

    /// Installs a save-registers hook on an already-resolved `target`, baking in
    /// the per-hook `[entry_fn, data]` context the dispatch shim reads at
    /// `original - 16`. Shared by the raw and closure-based constructors.
    #[cfg(target_arch = "x86_64")]
    pub(in crate::hooks) unsafe fn install_save_registers(
        &self,
        target: NonNull<c_void>,
        context: [usize; 2],
    ) -> Result<Hook<'a>> {
        let destination = NonNull::new(save_registers_trampoline as *mut c_void)
            .expect("function pointer is not null");
        unsafe { self.create_hook_ctx(target, destination, Some(context)) }
    }

    /// Like [`Hook::create`], but uses this writer's arena and patcher.
    ///
    /// # Safety
    /// `target` must point to the start of a function that is at least as
    /// long as the patch, and `destination` must be a function with the same
    /// signature and calling convention as `target`.
    pub unsafe fn create_hook(
        &self,
        target: NonNull<c_void>,
        destination: NonNull<c_void>,
    ) -> Result<Hook<'a>> {
        unsafe { self.create_hook_ctx(target, destination, None) }
    }

    /// Like [`create_hook`](Self::create_hook), with an optional per-hook
    /// save-registers context (entry-fn + data pointers) baked into the table.
    unsafe fn create_hook_ctx(
        &self,
        target: NonNull<c_void>,
        destination: NonNull<c_void>,
        context: Option<[usize; 2]>,
    ) -> Result<Hook<'a>> {
        let hook_data = unsafe { self.write_hook_table_ctx(target, destination, context)? };
        Ok(Hook::new(hook_data, self.patcher))
    }

    /// Write a hook's trampoline and relocated original instructions into
    /// the arena, without patching the target.
    ///
    /// # Safety
    /// `target` must point to the start of a function that is at least as
    /// long as the patch, and `destination_fn` must be a function with the same
    /// signature and calling convention as `target`.
    pub unsafe fn write_hook_table(
        &self,
        target: NonNull<ffi::c_void>,
        destination_fn: NonNull<ffi::c_void>,
    ) -> Result<HookData<'a>> {
        unsafe { self.write_hook_table_ctx(target, destination_fn, None) }
    }

    /// Like [`write_hook_table`](Self::write_hook_table), but bakes an optional
    /// per-hook context (entry-fn + data pointers) in just before the relocated
    /// original, reachable from a save-registers dispatch at `original - 16`.
    unsafe fn write_hook_table_ctx(
        &self,
        target: NonNull<ffi::c_void>,
        destination_fn: NonNull<ffi::c_void>,
        context: Option<[usize; 2]>,
    ) -> Result<HookData<'a>> {
        let target_address = target.as_ptr() as usize;
        let target_code = unsafe { decodable_code(target) };
        let destination = destination_fn.as_ptr() as usize;

        // trampoline | [context: entry, data] | original | address of original
        //
        // A save-registers dispatch reads the context just before the
        // relocated original (`original - 16`), and the trampoline reads the
        // original's address from the last slot.
        let mut stub = Stub::<HostArch, HookingError>::new().near(target_address as u64);
        let trampoline = stub.code_part();
        if let Some([entry_fn, data]) = context {
            stub.data(Ptr(entry_fn as u64));
            stub.data(Ptr(data as u64));
        }
        let original = stub.code_part();
        let original_slot = stub.pointer_to(original);

        stub.define_portable(trampoline, move |a| {
            Ok(asm::trampoline(a, original_slot, destination)?)
        });
        stub.define_portable(original, move |a| {
            // The trampoline starts the stub, so that is where the patch jumps.
            let at = a.base() as usize;
            let patch_len = asm::patch(target_address, at)?.len();
            unsafe { asm::relocate(a, target_code, target_address, at, patch_len)? };
            Ok(())
        });

        let placed = stub.place(self.arena)?;
        let patch_data = asm::patch(target_address, placed.addr(trampoline))?;
        Ok(HookData {
            symbol_address: target,
            trampoline_data: PlacedCode::of(&placed, trampoline),
            original_fn_call_stub_data: PlacedCode::of(&placed, original),
            original_instructions: target_code[..patch_data.len()].to_vec(),
            patch_data,
        })
    }
}

/// The code at the start of `target` that relocation may decode: the
/// longest patch, plus one more instruction that may start inside it,
/// without touching a page the patch wouldn't.
pub(in crate::hooks) unsafe fn decodable_code<'a>(target: NonNull<c_void>) -> &'a [u8] {
    unsafe { asm::decodable_code(target.cast()) }
}
