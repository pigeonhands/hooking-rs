//! The trampolines for the System V AMD64 ABI, used everywhere but Windows.

use super::CallResult;
use crate::ORIGINAL_FN_CHECKSUM_MAGIC;

/// Integer argument registers: `[rdi, rsi, rdx, rcx, r8, r9]`.
pub const INT_ARG_REGS: usize = 6;
/// SSE argument registers: `[xmm0, ..., xmm7]`.
pub const SSE_ARG_REGS: usize = 8;

/// Naked trampoline for [`Hook::create_save_registers`]. Saves all
/// System V AMD64 argument registers, calls the dispatch function, and
/// either restores them for a tail-call to the original or returns an
/// override value.
#[unsafe(naked)]
pub(in crate::hooks) unsafe extern "C" fn save_registers_trampoline() {
    core::arch::naked_asm!(
        // Save callee-saved registers for the original pointer and frame.
        "push rbx",
        "push rbp",
        "mov rbp, rsp",

        // Verify r10/r11 checksum from hooking's redirect stub.
        "mov rbx, r10",
        "movabs rax, {magic}",
        "xor rax, r10",
        "cmp rax, r11",
        "jne 9f",

        // Save integer argument registers: [rdi, rsi, rdx, rcx, r8, r9].
        // Pushed so that rsp points to rdi (index 0) after all pushes.
        "push r9",
        "push r8",
        "push rcx",
        "push rdx",
        "push rsi",
        "push rdi",

        // Save SSE argument registers (8 × 16 = 128 bytes).
        "sub rsp, 128",
        "movdqu [rsp+0x00], xmm0",
        "movdqu [rsp+0x10], xmm1",
        "movdqu [rsp+0x20], xmm2",
        "movdqu [rsp+0x30], xmm3",
        "movdqu [rsp+0x40], xmm4",
        "movdqu [rsp+0x50], xmm5",
        "movdqu [rsp+0x60], xmm6",
        "movdqu [rsp+0x70], xmm7",

        // Allocate DispatchResult (24 bytes, rounded to 32 for alignment).
        "sub rsp, 32",

        // Call dispatch(original, &int_regs, &sse_regs, &result).
        "mov rdi, rbx",              // original stub address
        "lea rsi, [rsp + 32 + 128]", // int_regs: past result + sse
        "lea rdx, [rsp + 32]",       // sse_regs: past result
        "mov rcx, rsp",              // result: bottom of stack

        // Stack: ret(8) + rbx(8) + rbp(8) + ints(48) + sse(128) + result(32) = 232
        // 232 % 16 = 8, so subtract 8 to align for the call.
        "sub rsp, 8",
        "call {dispatch}",
        "add rsp, 8",

        // Read result.action
        "mov rax, [rsp]",
        "test rax, rax",
        "jnz 2f",

        // action=0: Passthrough — restore all regs and tail-call original.
        "add rsp, 32",
        "movdqu xmm0, [rsp+0x00]",
        "movdqu xmm1, [rsp+0x10]",
        "movdqu xmm2, [rsp+0x20]",
        "movdqu xmm3, [rsp+0x30]",
        "movdqu xmm4, [rsp+0x40]",
        "movdqu xmm5, [rsp+0x50]",
        "movdqu xmm6, [rsp+0x60]",
        "movdqu xmm7, [rsp+0x70]",
        "add rsp, 128",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop rcx",
        "pop r8",
        "pop r9",
        "mov rax, rbx",
        "mov rsp, rbp",
        "pop rbp",
        "pop rbx",
        "jmp rax",

        "2:",
        // action=1 or 2: override return value.
        "cmp rax, 2",
        "je 3f",
        // action=1: int override — load int_val into rax.
        "mov rax, [rsp + 8]",
        "jmp 4f",
        "3:",
        // action=2: float override — load float_val into xmm0.
        "movsd xmm0, [rsp + 16]",
        "xor eax, eax",
        "4:",
        // Clean up frame and return with the override.
        "mov rsp, rbp",
        "pop rbp",
        "pop rbx",
        "ret",

        "9:",
        // r10/r11 checksum mismatch — not called from a hook, bail.
        "pop rbp",
        "pop rbx",
        "ret",

        magic = const ORIGINAL_FN_CHECKSUM_MAGIC,
        dispatch = sym super::save_registers_dispatch_shim,
    );
}

/// Naked trampoline that loads all System V argument registers from
/// the saved arrays, calls the original function, and writes rax +
/// xmm0 to the output struct.
///
/// Args (System V ABI):
///   rdi = original fn ptr
///   rsi = int_regs ptr
///   rdx = sse_regs ptr
///   rcx = result ptr (CallResult)
#[unsafe(naked)]
pub(super) unsafe extern "C" fn call_original_trampoline(
    _original: usize,
    _int_regs: *const u64,
    _sse_regs: *const [u8; 16],
    _result: *mut CallResult,
) {
    core::arch::naked_asm!(
        // Called with rsp 8 past a 16-byte boundary, so after these two
        // pushes rbp is 8 past one too.
        "push rbx",
        "push rbp",
        "mov rbp, rsp",
        // Save original fn ptr and result ptr (they'll be clobbered
        // when we load the target's argument registers). Pushing the
        // result ptr leaves rsp 16-byte aligned for the call.
        "mov rbx, rdi", // original
        "push rcx",     // result ptr at [rbp-8]
        // Load SSE registers from rdx.
        "movdqu xmm0, [rdx+0x00]",
        "movdqu xmm1, [rdx+0x10]",
        "movdqu xmm2, [rdx+0x20]",
        "movdqu xmm3, [rdx+0x30]",
        "movdqu xmm4, [rdx+0x40]",
        "movdqu xmm5, [rdx+0x50]",
        "movdqu xmm6, [rdx+0x60]",
        "movdqu xmm7, [rdx+0x70]",
        // Load integer registers from rsi (do this last — clobbers
        // rsi and rdi which we were using for our own args).
        "mov r9,  [rsi+40]",
        "mov r8,  [rsi+32]",
        "mov rcx, [rsi+24]",
        "mov rdx, [rsi+16]",
        "mov rax, rsi", // save rsi ptr before clobbering
        "mov rsi, [rax+8]",
        "mov rdi, [rax+0]",
        "call rbx",
        // Write return values to CallResult.
        "mov rcx, [rbp-8]",    // result ptr
        "mov [rcx], rax",      // int_val = rax
        "movsd [rcx+8], xmm0", // float_val = xmm0
        "mov rsp, rbp",
        "pop rbp",
        "pop rbx",
        "ret",
    );
}
