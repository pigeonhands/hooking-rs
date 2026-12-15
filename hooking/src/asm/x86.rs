//! hooking's own code: the trampoline that passes a hook its original
//! function. Relocation and the patch jump are stubbing's generic x86
//! helpers, for the host instruction set.

use stubbing::arch::{Arch, HostArch};
use stubbing::x86::X86Family;
use stubbing::x86::asm::*;
use stubbing::x86::iced::{BlockEncoder, BlockEncoderOptions, Instruction, InstructionBlock};
use stubbing::x86::jump::jump;
use stubbing::x86::relocate::RelocateOptions;

use super::*;

use arch::*;

/// The most bytes a hook's jump overwrites at the start of a target: the
/// longest jump [`patch`] writes.
pub const MAX_PATCH_LEN: usize = HostArch::MAX_JUMP_LEN;

#[cfg(target_arch = "x86_64")]
mod arch {
    use stubbing::x86::iced::{Code, Instruction, MemoryOperand, Register};

    use super::Result;
    use crate::ORIGINAL_FN_CHECKSUM_MAGIC;

    pub const JMP_REL32: Code = Code::Jmp_rel32_64;

    /// Pass the original function's address, read from `original_fn_slot`,
    /// in r10 with a checksum of it in r11, for `original_function_ptr`.
    pub fn pass_original_fn(original_fn_slot: usize) -> Result<Vec<Instruction>> {
        let slot = MemoryOperand::with_base_displ(Register::RIP, original_fn_slot as i64);
        let checksum = ORIGINAL_FN_CHECKSUM_MAGIC as u64;
        Ok(vec![
            Instruction::with2(Code::Mov_r64_rm64, Register::R10, slot)?,
            Instruction::with2(Code::Mov_r64_imm64, Register::R11, checksum)?,
            Instruction::with2(Code::Xor_r64_rm64, Register::R11, Register::R10)?,
        ])
    }
}

#[cfg(target_arch = "x86")]
mod arch {
    use stubbing::x86::iced::{Code, Instruction};

    use super::Result;

    pub const JMP_REL32: Code = Code::Jmp_rel32_32;

    /// x86 passes arguments on the stack, and a hook's prologue is free to
    /// use any scratch register to copy them before its body runs, so there
    /// is no register that would reliably reach `original_function_ptr`.
    pub fn pass_original_fn(_original_fn_slot: usize) -> Result<Vec<Instruction>> {
        Ok(Vec::new())
    }
}

/// Encode `instructions` to run at `ip`.
fn encode(ip: usize, instructions: &[Instruction]) -> Result<Vec<u8>> {
    let block = InstructionBlock::new(instructions, ip as u64);
    let result = BlockEncoder::encode(HostArch::BITNESS, block, BlockEncoderOptions::NONE)?;
    Ok(result.code_buffer)
}

/// The jump written over the start of the hooked function. It is kept as
/// short as possible, as every byte of it overwrites the target.
pub fn patch(ip: usize, trampoline: usize) -> Result<Vec<u8>> {
    Ok(jump::<HostArch>(ip as u64, trampoline as u64)?)
}

/// Jumps to `destination_fn`, first passing it the original function where
/// the architecture allows (see `pass_original_fn`).
pub fn trampoline(ip: usize, destination_fn: usize, original_fn_slot: usize) -> Result<Vec<u8>> {
    let mut instructions = pass_original_fn(original_fn_slot)?;
    instructions.push(Instruction::with_branch(JMP_REL32, destination_fn as u64)?);
    encode(ip, &instructions)
}

/// Copy whole instructions from the start of `code` (which runs at `from`)
/// until at least `min_len` bytes are covered, adjusted to run at `to`, then
/// jump back to the first instruction that wasn't copied. See
/// [`stubbing::x86::relocate`].
///
/// # Safety
/// The targets of calls in the copied instructions must be readable, as on
/// x86 they are checked for `__x86.get_pc_thunk.*`.
pub unsafe fn relocate(code: &[u8], from: usize, to: usize, min_len: usize) -> Result<Vec<u8>> {
    let mut a = CodeAssembler::new(HostArch::BITNESS)?;
    let options = unsafe { RelocateOptions::host() };
    stubbing::x86::relocate::relocate::<HostArch>(
        &mut a,
        code,
        from as u64,
        to as u64,
        min_len,
        &options,
    )?;
    Ok(a.assemble(to as u64)?)
}

#[cfg(test)]
mod tests {
    use stubbing::x86::iced::{Decoder, DecoderOptions};

    use super::*;

    fn decode(bytes: &[u8], ip: usize) -> Vec<Instruction> {
        Decoder::with_ip(HostArch::BITNESS, bytes, ip as u64, DecoderOptions::NONE)
            .into_iter()
            .collect()
    }

    const AT: usize = 0x1000_0000;
    const DESTINATION: usize = 0x1000_8000;

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn trampoline_passes_original_then_jumps() {
        use stubbing::x86::iced::Register;
        let slot = AT - 8;
        let out = decode(&trampoline(AT, DESTINATION, slot).unwrap(), AT);
        assert_eq!(out[0].op0_register(), Register::R10);
        assert_eq!(out[0].ip_rel_memory_address(), slot as u64);
        assert_eq!(
            out[1].immediate64(),
            crate::ORIGINAL_FN_CHECKSUM_MAGIC as u64
        );
        assert_eq!(out[3].near_branch_target(), DESTINATION as u64);
    }

    #[cfg(target_arch = "x86")]
    #[test]
    fn trampoline_only_jumps() {
        let out = decode(&trampoline(AT, DESTINATION, AT - 4).unwrap(), AT);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].near_branch_target(), DESTINATION as u64);
    }
}
