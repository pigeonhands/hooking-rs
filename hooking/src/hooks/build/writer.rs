//! Writing hooks into an arena: [`HookWriter`].

use core::ptr::NonNull;
use std::ffi::c_void;

use crate::arena::{CodeArena, DefaultArena};
use crate::asm;
use crate::error::{HookingError, Result};
use crate::patch::{DefaultPatcher, PatchWriter, ProtectPatcher};
use stubbing::arch::HostArch;
use stubbing::stub::Stub;

use crate::hooks::context::{HookWords, original_after_words};
use crate::hooks::hook::{Hook, HookCode, HookData};
#[cfg(target_arch = "x86_64")]
use crate::hooks::save_registers::{RegisterConvention, save_registers_trampoline};

static DEFAULT_ARENA: DefaultArena = DefaultArena::new();
static DEFAULT_PATCHER: DefaultPatcher = DefaultPatcher::new();
static IN_PLACE_PATCHER: ProtectPatcher = ProtectPatcher::new();

/// Where hooks are built and how they are applied: a [`CodeArena`] for their
/// code and a [`PatchWriter`] for their targets.
/// [`from_static`](Self::from_static) uses the crate's shared default arena
/// and patcher; [`in_place`](Self::in_place) patches targets without
/// remapping them; [`new`](Self::new) / [`with_patcher`](Self::with_patcher)
/// pick your own.
///
/// Hand it to [`HookBuilder::with_writer`](crate::HookBuilder::with_writer)
/// for every kind of hook and target. The writer's own methods are the
/// primitives underneath, on an already-resolved target:
/// [`create`](Self::create), [`create_mini`](Self::create_mini) and
/// [`write_hook_table`](Self::write_hook_table).
///
/// ```no_run
/// use std::ffi::c_void;
/// use std::ptr::NonNull;
///
/// use hooking::{HookBuilder, HookTarget, HookWriter, arena::SealedArena, patch::ProtectPatcher};
/// # extern "C" fn detour(a: i64) -> i64 { a + 1 }
/// let (arena, patcher) = (SealedArena::new(), ProtectPatcher::new());
/// let writer = HookWriter::new(&arena).with_patcher(&patcher);
/// let detour = NonNull::new(detour as *mut c_void).unwrap();
/// let labs = HookTarget::symbol(None, c"labs")?;
/// let hook = unsafe { HookBuilder::at(labs).with_writer(writer).detour_raw(detour)? };
/// # Ok::<(), hooking::HookingError>(())
/// ```
///
/// ```no_run
/// use std::ffi::c_void;
/// use std::ptr::NonNull;
///
/// use hooking::{HookWriter, arena::SealedArena};
///
/// # extern "C" fn target(a: u64) -> u64 { a }
/// # extern "C" fn detour(a: u64) -> u64 { a + 1 }
/// // Build hooks into a chosen arena instead of the shared default one.
/// let arena = SealedArena::new();
/// let writer = HookWriter::new(&arena);
/// let mut hook = unsafe {
///     writer.create(
///         NonNull::new(target as *mut c_void).unwrap(),
///         NonNull::new(detour as *mut c_void).unwrap(),
///     )
/// }
/// .unwrap();
/// unsafe { hook.apply_hook().unwrap() };
/// ```
#[derive(Debug, Clone, Copy)]
pub struct HookWriter<'a> {
    pub(in crate::hooks) arena: &'a dyn CodeArena,
    pub(in crate::hooks) patcher: &'a dyn PatchWriter,
}

impl HookWriter<'static> {
    /// A writer over the crate's shared default arena and patcher.
    pub const fn from_static() -> Self {
        Self::new(&DEFAULT_ARENA)
    }

    /// A writer over the default arena that patches targets in place, with
    /// a shared [`ProtectPatcher`]: the target's pages are made writable for
    /// the write and get their protection back after it. No page is swapped
    /// for a copy or mapped a second time, as the default patcher on Linux
    /// does.
    ///
    /// For targets whose pages should stay the mapping they are: code a JIT
    /// compiler or a managed runtime owns and maps views of itself, or code
    /// that must stay file-backed for a debugger or profiler to name.
    ///
    /// ```
    /// use std::ffi::c_void;
    /// use std::ptr::NonNull;
    ///
    /// use hooking::{HookBuilder, HookWriter};
    /// #[inline(never)]
    /// extern "C" fn target(a: u64) -> u64 { std::hint::black_box(a) }
    /// extern "C" fn detour(a: u64) -> u64 { a + 1 }
    /// let call = std::hint::black_box(target as extern "C" fn(u64) -> u64);
    ///
    /// let target = NonNull::new(target as *mut c_void).unwrap();
    /// let detour = NonNull::new(detour as *mut c_void).unwrap();
    /// let mut hook = unsafe {
    ///     HookBuilder::at(target).with_writer(HookWriter::in_place()).detour_raw(detour)
    /// }
    /// .unwrap();
    /// unsafe { hook.apply_hook().unwrap() };
    /// assert_eq!(call(1), 2);
    /// unsafe { hook.remove_hook().unwrap() };
    /// ```
    pub const fn in_place() -> Self {
        Self::from_static().with_patcher(&IN_PLACE_PATCHER)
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

    /// Places a save-registers hook's code on `target`: a trampoline into
    /// the entry that saves `convention`'s registers, with `words` before
    /// the original.
    #[cfg(target_arch = "x86_64")]
    pub(in crate::hooks) unsafe fn install_save_registers(
        &self,
        target: NonNull<c_void>,
        words: HookWords,
        convention: RegisterConvention,
    ) -> Result<Hook<'a>> {
        let destination = save_registers_trampoline(convention);
        let data = unsafe { self.write_hook_table_with_words(target, destination, words)? };
        Ok(Hook::new(data, self.patcher))
    }

    /// As [`install_save_registers`](Self::install_save_registers), with the
    /// same code held by a [`MiniHook`].
    #[cfg(all(feature = "native", target_arch = "x86_64"))]
    pub(in crate::hooks) unsafe fn install_save_registers_mini(
        &self,
        target: NonNull<c_void>,
        words: HookWords,
        convention: RegisterConvention,
    ) -> Result<crate::hooks::MiniHook<'a>> {
        let destination = save_registers_trampoline(convention);
        // SAFETY: the caller's contract; the trampoline takes any function
        // of its convention.
        let data = unsafe { self.write_hook_table_with_words(target, destination, words)? };
        Ok(crate::hooks::MiniHook::over_hook_code(data, self.patcher))
    }

    /// Like [`Hook::create`], but uses this writer's arena and patcher.
    ///
    /// # Safety
    /// `target` must point to the start of a function that is at least as
    /// long as the patch, and `destination` must be a function with the same
    /// signature and calling convention as `target`.
    pub unsafe fn create(
        &self,
        target: NonNull<c_void>,
        destination: NonNull<c_void>,
    ) -> Result<Hook<'a>> {
        let data = unsafe { self.write_hook_table(target, destination)? };
        Ok(Hook::new(data, self.patcher))
    }

    /// Write a hook's trampoline and relocated original instructions into
    /// the arena, without patching the target.
    ///
    /// # Safety
    /// `target` must point to the start of a function that is at least as
    /// long as the patch, and `destination` must be a function with the same
    /// signature and calling convention as `target`.
    pub unsafe fn write_hook_table(
        &self,
        target: NonNull<c_void>,
        destination: NonNull<c_void>,
    ) -> Result<HookData<'a>> {
        unsafe { self.write_hook_table_with_words(target, destination, HookWords::default()) }
    }

    /// As [`create`](Self::create), with `words` before the original.
    pub(in crate::hooks) unsafe fn create_with_words(
        &self,
        target: NonNull<c_void>,
        destination: NonNull<c_void>,
        words: HookWords,
    ) -> Result<Hook<'a>> {
        let data = unsafe { self.write_hook_table_with_words(target, destination, words)? };
        Ok(Hook::new(data, self.patcher))
    }

    /// As [`write_hook_table`](Self::write_hook_table), with `words` before
    /// the original.
    unsafe fn write_hook_table_with_words(
        &self,
        target: NonNull<c_void>,
        destination: NonNull<c_void>,
        words: HookWords,
    ) -> Result<HookData<'a>> {
        let target_address = target.as_ptr() as usize;
        let target_code = unsafe { decodable_code(target) };
        let destination = destination.as_ptr() as usize;

        // trampoline | words | original | address of original
        //
        // The trampoline reads the original's address from the last slot.
        let mut stub = Stub::<HostArch, HookingError>::new().near_ptr(target.cast());
        let trampoline = stub.code_part();
        let original = original_after_words(&mut stub, words);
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
        let patch_bytes = asm::patch(target_address, placed.addr(trampoline))?;
        Ok(HookData {
            target,
            original_bytes: target_code[..patch_bytes.len()].to_vec(),
            patch_bytes,
            code: HookCode {
                placed,
                trampoline,
                original,
            },
        })
    }
}

/// The code at the start of `target` that relocation may decode: the
/// longest patch, plus one more instruction that may start inside it,
/// without touching a page the patch wouldn't.
pub(in crate::hooks) unsafe fn decodable_code<'a>(target: NonNull<c_void>) -> &'a [u8] {
    unsafe { asm::decodable_code(target.cast()) }
}
