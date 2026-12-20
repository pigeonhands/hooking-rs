//! The code hooking generates: the jump patched over a target, the
//! trampoline that passes a hook its original function, and the relocated
//! start of the original. Relocation and the patch jump are stubbing's
//! arch-generic patch helpers; the trampoline is written with its portable
//! assembler, so nothing here names one instruction set. Internal: hooks are
//! made through [`Hook`](crate::Hook) / [`HookBuilder`](crate::HookBuilder).

use std::ptr::NonNull;

use stubbing::asm::{Asm, Ext, Reg, Width};
use stubbing::patch::{self, PatchArch, RelocateOptions};
use stubbing::stub::{Ptr, Slot};

/// Result alias for the code generators, which fail with stubbing's errors.
pub(crate) type Result<T> = std::result::Result<T, stubbing::Error>;

/// The most bytes a hook's jump overwrites at the start of a target: the
/// longest jump [`patch`] writes.
pub(crate) const MAX_PATCH_LEN: usize = patch::max_jump_len();

/// The jump written over the start of the hooked function. It is kept as
/// short as possible, as every byte of it overwrites the target.
pub(crate) fn patch(ip: usize, trampoline: usize) -> Result<Vec<u8>> {
    patch::jump(ip as u64, trampoline as u64)
}

/// Emit a jump to `destination_fn` that first passes it the original
/// function where the instruction set allows: the original's address, read
/// from `original_fn_slot`, goes in the first scratch register with a
/// checksum of it in the second (r10 and r11 on x86_64), for
/// [`original_function_ptr`](crate::original_function_ptr).
///
/// Where there are no scratch registers (x86, whose arguments are on the
/// stack, and a hook's prologue is free to use any register to copy them
/// before its body runs), nothing would reliably reach the hook, so
/// `original_fn_slot` isn't read.
pub(crate) fn trampoline<A: PatchArch>(
    a: &mut Asm<A>,
    original_fn_slot: Slot<Ptr>,
    destination_fn: usize,
) -> Result<()> {
    if a.scratch_count() >= 2 {
        let (original, checksum) = (Reg::Scratch(0), Reg::Scratch(1));
        let original_fn = a.slot(original_fn_slot);
        a.load(original, original_fn, Width::Pointer, Ext::Zero)?;
        a.mov_imm(checksum, crate::ORIGINAL_FN_CHECKSUM_MAGIC)?;
        a.xor(checksum, original)?;
    }
    a.jump_absolute(destination_fn as u64)?;
    Ok(())
}

/// Emit whole instructions copied from the start of `code` (which runs at
/// `from`) until at least `min_len` bytes are covered, adjusted to run at
/// about `to`, then a jump back to the first instruction that wasn't copied.
/// Returns how many bytes were copied. See [`stubbing::patch::relocate`].
///
/// The code is this process's, so the host's [`RelocateOptions`] apply.
///
/// # Safety
/// The targets of calls in the copied instructions must be readable, as on
/// x86 they are checked for `__x86.get_pc_thunk.*`.
pub(crate) unsafe fn relocate<A: PatchArch>(
    a: &mut Asm<A>,
    code: &[u8],
    from: usize,
    to: usize,
    min_len: usize,
) -> Result<usize> {
    let options = unsafe { RelocateOptions::host() };
    patch::relocate(a, code, from as u64, to as u64, min_len, &options)
}

/// The code at the start of `target` that relocation may decode: the
/// longest patch, plus one more instruction that may start inside it,
/// without touching a page the patch wouldn't.
///
/// # Safety
/// The pages covering the first [`MAX_PATCH_LEN`] bytes of `target` must be
/// readable.
pub(crate) unsafe fn decodable_code<'a>(target: NonNull<u8>) -> &'a [u8] {
    unsafe { patch::code_window(target, MAX_PATCH_LEN) }
}

#[cfg(test)]
mod tests {
    use stubbing::arch::x86::iced::{Decoder, DecoderOptions, Instruction};
    use stubbing::arch::{Arch, HostArch};
    use stubbing::stub::Stub;

    use super::*;
    use crate::error::HookingError;

    const AT: u64 = 0x1000_0000;
    const DESTINATION: usize = 0x1000_8000;

    #[test]
    fn trampoline_passes_original_then_jumps() {
        let mut stub = Stub::<HostArch, HookingError>::new();
        let entry = stub.code_part();
        let slot = stub.data(Ptr(0x1234));
        stub.define_portable(entry, move |a| Ok(trampoline(a, slot, DESTINATION)?));

        let out = stub.assemble(AT).unwrap();
        let code: Vec<Instruction> =
            Decoder::with_ip(HostArch::BITNESS, out.part(entry), AT, DecoderOptions::NONE)
                .into_iter()
                .collect();
        assert_eq!(
            code.last().unwrap().near_branch_target(),
            DESTINATION as u64
        );

        #[cfg(target_arch = "x86_64")]
        {
            use stubbing::arch::x86::iced::Register;
            assert_eq!(code[0].op0_register(), Register::R10);
            assert_eq!(code[0].ip_rel_memory_address(), out.addr(slot));
            assert_eq!(code[1].op0_register(), Register::R11);
            assert_eq!(code[1].immediate64(), crate::ORIGINAL_FN_CHECKSUM_MAGIC);
        }
        #[cfg(target_arch = "x86")]
        assert_eq!(code.len(), 1);
    }
}
