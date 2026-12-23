//! Binding an import the dynamic linker hasn't bound yet.
//!
//! In a module loaded with lazy binding, the slot of an imported function
//! starts out holding a stub of the module's own. The first call through the
//! slot runs it: it has the linker find the function, write its address in
//! the slot and jump to it. Only glibc binds this way; other linkers bind
//! every import as they load a module.

use std::ffi::{CStr, c_void};
use std::ptr::NonNull;

use stubbing::arch::x86::iced::{Decoder, DecoderOptions, FlowControl, Instruction, Register};
use stubbing::arch::{Arch, HostArch};
use stubbing::mem::MemoryError;
use stubbing::module::{Module, ModuleInfo};
use stubbing::os::{Host, Os};

use crate::error::Result;

#[cfg(target_pointer_width = "32")]
use libc::Elf32_Sym as ElfSymbol;
#[cfg(target_pointer_width = "64")]
use libc::Elf64_Sym as ElfSymbol;

const DT_NULL: usize = 0;
const DT_PLTRELSZ: usize = 2;
const DT_PLTGOT: usize = 3;
const DT_STRTAB: usize = 5;
const DT_JMPREL: usize = 23;
const DT_VERSYM: usize = 0x6FFF_FFF0;
const DT_VERNEED: usize = 0x6FFF_FFFE;

const WORD: usize = size_of::<usize>();
/// `Elf64_Rela` on x86_64, `Elf32_Rel` on x86.
const RELOCATION_SIZE: usize = if WORD == 8 { 24 } else { 8 };
/// How far the symbol's index is shifted in a relocation's `r_info`.
const SYMBOL_INDEX_SHIFT: u32 = if WORD == 8 { 32 } else { 8 };

/// Write the address of the function `symbol` in `slot`, `importing`'s import
/// of it, if the slot still holds the stub that would. Does nothing to a slot
/// that is bound.
///
/// # Safety
/// `slot` must be `importing`'s import slot for `symbol`.
pub(super) unsafe fn bind(
    importing: &Module,
    slot: NonNull<*const c_void>,
    symbol: &CStr,
) -> Result<()> {
    let image = importing.info()?;
    // SAFETY: an import slot is a mapped, aligned pointer.
    let held = unsafe { slot.read() };
    if !image.contains(held as usize) {
        return Ok(());
    }
    // SAFETY: `importing` is loaded.
    let Some(dynamic) = (unsafe { DynamicSection::of(importing) }) else {
        return Ok(());
    };
    // SAFETY: an import points at a function or variable, here of the image.
    if !unsafe { is_linker_stub(held as usize, dynamic.linker_slots, &image) } {
        return Ok(());
    }
    // SAFETY: the tables of a loaded module.
    let version = unsafe { dynamic.version_wanted(slot.as_ptr() as usize) };
    let function = find_function(importing, symbol, version)?;
    // Another thread may be making the first call, and then the linker has
    // written the same address already.
    // SAFETY: the slot is mapped, and calling the function is what calling
    // the stub comes to.
    let _ = unsafe { stubbing::mem::exchange_pointer(slot, held, function.as_ptr())? };
    Ok(())
}

/// Whether the code at `address` is a stub that has the linker bind an
/// import: it leads to the jump through the third of the `linker_slots`,
/// where the linker keeps the address of its resolver.
///
/// # Safety
/// `address` must be mapped, in `image`, a loaded module's.
unsafe fn is_linker_stub(address: usize, linker_slots: usize, image: &ModuleInfo) -> bool {
    /// More than a stub, or the code all of them jump to, takes.
    const STUB_LEN: usize = 32;

    let mut at = address;
    // The stub, and then the code they share.
    for _ in 0..2 {
        if !image.contains(at) {
            return false;
        }
        let page_size = Host::page_size();
        let len = STUB_LEN.min(page_size - at % page_size);
        // SAFETY: `at` is mapped, so the rest of its page is.
        let code = unsafe { std::slice::from_raw_parts(at as *const u8, len) };
        let jump = Decoder::with_ip(HostArch::BITNESS, code, at as u64, DecoderOptions::NONE)
            .into_iter()
            .find(|instruction| instruction.flow_control() != FlowControl::Next);
        match jump {
            Some(jump) if jump.flow_control() == FlowControl::UnconditionalBranch => {
                at = jump.near_branch_target() as usize;
            }
            Some(jump) if jump.flow_control() == FlowControl::IndirectBranch => {
                return jumps_through(&jump, linker_slots, 2 * WORD);
            }
            Some(_) | None => return false,
        }
    }
    false
}

/// Whether `jump` reads its target from `offset` bytes into `linker_slots`.
fn jumps_through(jump: &Instruction, linker_slots: usize, offset: usize) -> bool {
    let displacement = jump.memory_displacement64() as usize;
    match jump.memory_base() {
        // The displacement of an instruction relative to its own address is
        // given as the address.
        Register::None | Register::RIP => displacement == linker_slots + offset,
        // Position independent x86 code keeps the table's address here.
        Register::EBX => displacement == offset,
        _ => false,
    }
}

/// What a loaded module's dynamic section says of its imports.
struct DynamicSection {
    load_bias: usize,
    /// The slots of the imports. The first three are the linker's own.
    linker_slots: usize,
    /// The relocations of the lazily bound imports, and their length.
    relocations: (usize, usize),
    strings: usize,
    /// For each symbol, the number of the version wanted.
    version_numbers: Option<usize>,
    /// What those numbers mean.
    versions_needed: Option<usize>,
}

impl DynamicSection {
    /// `None` for a module without lazily bound imports.
    ///
    /// # Safety
    /// `module` must be loaded.
    unsafe fn of(module: &Module) -> Option<Self> {
        /// The start of the linker's `struct link_map`.
        #[repr(C)]
        struct LinkMap {
            load_bias: usize,
            name: *const std::ffi::c_char,
            dynamic: *const [usize; 2],
        }
        let mut link_map: *const LinkMap = std::ptr::null();
        let handle = module.handle().0.as_ptr();
        // SAFETY: this request writes one pointer.
        let failed =
            unsafe { libc::dlinfo(handle, libc::RTLD_DI_LINKMAP, (&raw mut link_map).cast()) };
        if failed != 0 || link_map.is_null() {
            return None;
        }
        // SAFETY: the linker's record of a loaded module.
        let (load_bias, dynamic) = unsafe { ((*link_map).load_bias, (*link_map).dynamic) };

        let mut found = [None; 6];
        const TAGS: [usize; 6] = [
            DT_PLTGOT,
            DT_JMPREL,
            DT_PLTRELSZ,
            DT_STRTAB,
            DT_VERSYM,
            DT_VERNEED,
        ];
        for index in 0.. {
            // SAFETY: the section ends with a `DT_NULL` entry.
            let [tag, value] = unsafe { dynamic.add(index).read() };
            if tag == DT_NULL {
                break;
            }
            if let Some(place) = TAGS.iter().position(|&wanted| wanted == tag) {
                found[place] = Some(value);
            }
        }
        // The linker makes some of the addresses absolute where they are, and
        // leaves others relative to where the module is loaded.
        let absolute = |address: usize| {
            if address >= load_bias {
                address
            } else {
                load_bias + address
            }
        };
        let [
            linker_slots,
            relocations,
            relocations_len,
            strings,
            numbers,
            needed,
        ] = found;
        Some(Self {
            load_bias,
            linker_slots: absolute(linker_slots?),
            relocations: (absolute(relocations?), relocations_len?),
            strings: absolute(strings?),
            version_numbers: numbers.map(absolute),
            versions_needed: needed.map(absolute),
        })
    }

    /// The version of the symbol that is wanted in the import slot at `slot`,
    /// if a version is.
    ///
    /// # Safety
    /// The module must still be loaded.
    unsafe fn version_wanted(&self, slot: usize) -> Option<&CStr> {
        /// `Elf64_Verneed`, the versions needed of one library. The same on
        /// x86, as is the next.
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct Library {
            _revision: u16,
            _version_count: u16,
            _file_name: u32,
            first_version_offset: u32,
            next_offset: u32,
        }
        /// `Elf64_Vernaux`.
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct Version {
            _hash: u32,
            _flags: u16,
            number: u16,
            name: u32,
            next_offset: u32,
        }

        let (relocations, len) = self.relocations;
        // SAFETY (of all that follows): the module's own tables, laid out as
        // the linker that loaded it reads them.
        let symbol_index = (relocations..relocations + len)
            .step_by(RELOCATION_SIZE)
            .map(|at| unsafe { (at as *const [usize; 2]).read() })
            .find(|[offset, _]| self.load_bias.wrapping_add(*offset) == slot)
            .map(|[_, info]| info >> SYMBOL_INDEX_SHIFT)?;
        let number = unsafe {
            (self.version_numbers? as *const u16)
                .add(symbol_index)
                .read()
        };
        // The top bit marks a hidden version.
        let number = number & 0x7FFF;

        let mut library_at = self.versions_needed?;
        loop {
            let library = unsafe { (library_at as *const Library).read() };
            let mut version_at = library_at + library.first_version_offset as usize;
            loop {
                let version = unsafe { (version_at as *const Version).read() };
                if version.number & 0x7FFF == number {
                    let name = self.strings + version.name as usize;
                    return Some(unsafe { CStr::from_ptr(name as *const _) });
                }
                if version.next_offset == 0 {
                    break;
                }
                version_at += version.next_offset as usize;
            }
            if library.next_offset == 0 {
                return None;
            }
            library_at += library.next_offset as usize;
        }
    }
}

/// The function the linker binds `importing`'s import of `symbol` to: the
/// first in the main program and the libraries loaded for everyone, or else
/// in `importing` and the libraries it needs.
fn find_function(
    importing: &Module,
    symbol: &CStr,
    version: Option<&CStr>,
) -> Result<NonNull<c_void>> {
    let main_program = Module::current()?;
    let found = look_up(&main_program, symbol, version);
    if let Some(function) = found.filter(|&function| !is_import_stub(function)) {
        return Ok(function);
    }
    if found.is_some() {
        // The main program has a stub for the function's address, and the
        // libraries it searches come after it.
        for info in Module::list_loaded()?.iter().skip(1) {
            let function = Module::from_info(info)
                .ok()
                .and_then(|module| look_up(&module, symbol, version))
                .filter(|&function| !is_import_stub(function));
            if let Some(function) = function {
                return Ok(function);
            }
        }
    }
    look_up(importing, symbol, version)
        .filter(|&function| !is_import_stub(function))
        .ok_or_else(|| MemoryError::CantFindSymbol(symbol.to_string_lossy().into_owned()).into())
}

/// `symbol`, in `version` if one is given, as a search from `module` finds it.
fn look_up(module: &Module, symbol: &CStr, version: Option<&CStr>) -> Option<NonNull<c_void>> {
    let handle = module.handle().0.as_ptr();
    // SAFETY: the handle of a loaded module, and strings that end.
    let address = unsafe {
        match version {
            Some(version) => libc::dlvsym(handle, symbol.as_ptr(), version.as_ptr()),
            None => libc::dlsym(handle, symbol.as_ptr()),
        }
    };
    NonNull::new(address)
}

/// Whether `function` is a program's stub for calling an import, which a
/// program that isn't position independent uses as the function's address.
/// Its symbol has an address and no definition.
fn is_import_stub(function: NonNull<c_void>) -> bool {
    const RTLD_DL_SYMENT: libc::c_int = 1;
    let mut info = std::mem::MaybeUninit::<libc::Dl_info>::uninit();
    let mut symbol: *const ElfSymbol = std::ptr::null();
    // SAFETY: `dladdr1` only compares the address, and this request writes
    // one pointer to a symbol of a loaded module.
    unsafe {
        let found = libc::dladdr1(
            function.as_ptr(),
            info.as_mut_ptr(),
            (&raw mut symbol).cast(),
            RTLD_DL_SYMENT,
        );
        found != 0
            && !symbol.is_null()
            && info.assume_init().dli_saddr == function.as_ptr()
            && (*symbol).st_shndx == 0
    }
}
