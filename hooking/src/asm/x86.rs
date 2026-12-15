//! hooking's own code: the trampoline that passes a hook its original
//! function. Relocation and the patch jump are stubbing's generic x86
//! helpers, for the host instruction set.

use stubbing::arch::HostArch;
use stubbing::x86::X86Family;
use stubbing::x86::asm::*;
use stubbing::x86::jump::jump;
use stubbing::x86::relocate::RelocateOptions;

use super::*;

/// The most bytes a hook's jump overwrites at the start of a target: the
/// longest jump [`patch`] writes.
pub const MAX_PATCH_LEN: usize = HostArch::MAX_JUMP_LEN;

/// The jump written over the start of the hooked function. It is kept as
/// short as possible, as every byte of it overwrites the target.
pub fn patch(ip: usize, trampoline: usize) -> Result<Vec<u8>> {
    Ok(jump::<HostArch>(ip as u64, trampoline as u64)?)
}

/// Emit a jump to `destination_fn` that first passes it the original
/// function where the architecture allows: on x86_64 its address, read from
/// the memory operand `original_fn_slot` gives, goes in r10 with a checksum
/// of it in r11, for [`original_function_ptr`](crate::original_function_ptr).
///
/// x86 passes arguments on the stack, and a hook's prologue is free to use
/// any scratch register to copy them before its body runs, so there is no
/// register that would reliably reach the hook; `original_fn_slot` isn't
/// called there.
pub fn trampoline(
    a: &mut CodeAssembler,
    original_fn_slot: impl FnOnce() -> AsmMemoryOperand,
    destination_fn: usize,
) -> Result<()> {
    #[cfg(target_arch = "x86_64")]
    {
        let checksum = crate::ORIGINAL_FN_CHECKSUM_MAGIC as u64;
        a.mov(r10, qword_ptr(original_fn_slot()))?;
        a.mov(r11, checksum)?;
        a.xor(r11, r10)?;
    }
    #[cfg(target_arch = "x86")]
    let _ = original_fn_slot;
    a.jmp(destination_fn as u64)?;
    Ok(())
}

/// Emit whole instructions copied from the start of `code` (which runs at
/// `from`) until at least `min_len` bytes are covered, adjusted to run at
/// about `to`, then a jump back to the first instruction that wasn't copied.
/// Returns how many bytes were copied. See [`stubbing::x86::relocate`].
///
/// # Safety
/// The targets of calls in the copied instructions must be readable, as on
/// x86 they are checked for `__x86.get_pc_thunk.*`.
pub unsafe fn relocate(
    a: &mut CodeAssembler,
    code: &[u8],
    from: usize,
    to: usize,
    min_len: usize,
) -> Result<usize> {
    let options = unsafe { RelocateOptions::host() };
    Ok(stubbing::x86::relocate::relocate::<HostArch>(
        a,
        code,
        from as u64,
        to as u64,
        min_len,
        &options,
    )?)
}

#[cfg(test)]
mod tests {
    use stubbing::arch::Arch;
    use stubbing::stub::{Ptr, Stub};
    use stubbing::x86::iced::{Decoder, DecoderOptions, Instruction};

    use super::*;
    use crate::error::HookingError;

    const AT: u64 = 0x1000_0000;
    const DESTINATION: usize = 0x1000_8000;

    #[test]
    fn trampoline_passes_original_then_jumps() {
        let mut stub = Stub::<HostArch, HookingError>::new();
        let entry = stub.code_part();
        let slot = stub.data(Ptr(0x1234));
        stub.define(entry, move |a, l| {
            Ok(trampoline(a, || l.mem(slot), DESTINATION)?)
        });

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
            use stubbing::x86::iced::Register;
            assert_eq!(code[0].op0_register(), Register::R10);
            assert_eq!(code[0].ip_rel_memory_address(), out.addr(slot));
            assert_eq!(
                code[1].immediate64(),
                crate::ORIGINAL_FN_CHECKSUM_MAGIC as u64
            );
        }
        #[cfg(target_arch = "x86")]
        assert_eq!(code.len(), 1);
    }
}
