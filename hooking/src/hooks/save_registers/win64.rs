//! The trampolines for functions that follow the Windows x64 convention.
//!
//! The first four arguments are passed in `rcx, rdx, r8, r9`, or in
//! `xmm0-xmm3` for floats: the Nth argument uses slot N of whichever set
//! matches its type. Every call needs 32 bytes of shadow space below the
//! return address, and `rsi`, `rdi` and `xmm6-xmm15` are callee-saved.

use super::CallResult;
use crate::ORIGINAL_FN_CHECKSUM_MAGIC;

/// How far past the saved integer registers the hooked function's stack
/// pointer at entry is: the four registers, then the saved `rbp` and `rbx`
/// the trampoline pushed after it was entered.
pub(super) const ENTRY_STACK_PAST_INT_REGS: usize = (4 + 2) * 8;

/// Where a hook on a Windows x64 function sends its calls: saves the
/// argument registers, calls the dispatch shim, and either restores them and
/// jumps to the original (or to the address the dispatch names) or returns
/// the override.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn save_registers_trampoline() {
    core::arch::naked_asm!(
        // Jumped to from the hook's trampoline, so rsp is 8 past a 16-byte
        // boundary, as at the start of any function.
        "push rbx",
        "push rbp",
        "mov rbp, rsp",
        // Verify the r10/r11 checksum from the hook's trampoline.
        "mov rbx, r10",
        "movabs rax, {magic}",
        "xor rax, r10",
        "cmp rax, r11",
        "jne 9f",
        // Save integer argument registers: [rcx, rdx, r8, r9], with rsp
        // pointing at rcx (index 0) after the pushes.
        "push r9",
        "push r8",
        "push rdx",
        "push rcx",
        // Save SSE argument registers (4 x 16 = 64 bytes).
        "sub rsp, 64",
        "movdqu [rsp+0x00], xmm0",
        "movdqu [rsp+0x10], xmm1",
        "movdqu [rsp+0x20], xmm2",
        "movdqu [rsp+0x30], xmm3",
        // The dispatch shim is a System V function, which may use registers
        // a Windows x64 caller expects back: rsi, rdi and xmm6-xmm15.
        "push rsi",
        "push rdi",
        // Stack so far: ret(8) + rbx(8) + rbp(8) + ints(32) + sse(64)
        // + rsi, rdi(16) = 136. 160 for the ten registers and 8 more make
        // it a multiple of 16 for the call.
        "sub rsp, 168",
        "movdqu [rsp+0x00], xmm6",
        "movdqu [rsp+0x10], xmm7",
        "movdqu [rsp+0x20], xmm8",
        "movdqu [rsp+0x30], xmm9",
        "movdqu [rsp+0x40], xmm10",
        "movdqu [rsp+0x50], xmm11",
        "movdqu [rsp+0x60], xmm12",
        "movdqu [rsp+0x70], xmm13",
        "movdqu [rsp+0x80], xmm14",
        "movdqu [rsp+0x90], xmm15",
        // Call dispatch(original, int_regs, sse_regs) -> DispatchResult, by
        // the System V convention: arguments in rdi, rsi, rdx, and the
        // 16-byte result in rax:rdx (rax = discriminant, rdx = payload).
        "mov rdi, rbx",                    // the hook's original function
        "lea rsi, [rsp + 168 + 16 + 64]",  // int_regs
        "lea rdx, [rsp + 168 + 16]",       // sse_regs
        "call {dispatch}",
        "movdqu xmm6, [rsp+0x00]",
        "movdqu xmm7, [rsp+0x10]",
        "movdqu xmm8, [rsp+0x20]",
        "movdqu xmm9, [rsp+0x30]",
        "movdqu xmm10, [rsp+0x40]",
        "movdqu xmm11, [rsp+0x50]",
        "movdqu xmm12, [rsp+0x60]",
        "movdqu xmm13, [rsp+0x70]",
        "movdqu xmm14, [rsp+0x80]",
        "movdqu xmm15, [rsp+0x90]",
        "add rsp, 168",
        "pop rdi",
        "pop rsi",
        // rax = discriminant (0 = passthrough, 1 = int, 2 = float,
        // 3 = resume at an address), rdx = payload.
        "test rax, rax",
        "jnz 2f",
        // Passthrough: restore every argument register and jump to the
        // original.
        "movdqu xmm0, [rsp+0x00]",
        "movdqu xmm1, [rsp+0x10]",
        "movdqu xmm2, [rsp+0x20]",
        "movdqu xmm3, [rsp+0x30]",
        "add rsp, 64",
        "pop rcx",
        "pop rdx",
        "pop r8",
        "pop r9",
        "mov rax, rbx",
        "mov rsp, rbp",
        "pop rbp",
        "pop rbx",
        "jmp rax",
        "2:",
        // Override the return value (payload in rdx).
        "cmp rax, 2",
        "je 3f",
        "ja 5f",
        // An integer: payload into rax.
        "mov rax, rdx",
        "jmp 4f",
        "3:",
        // A float: payload bits into xmm0.
        "movq xmm0, rdx",
        "xor eax, eax",
        "4:",
        "mov rsp, rbp",
        "pop rbp",
        "pop rbx",
        "ret",
        "5:",
        // Resume at the address in rdx: restore every argument register as
        // a passthrough does, and enter that address as the hook's
        // trampoline enters a detour, with the original in r10 and its
        // checksum in r11. The address goes through rax, which is neither
        // an argument nor the caller's to keep.
        "mov rax, rdx",
        "movdqu xmm0, [rsp+0x00]",
        "movdqu xmm1, [rsp+0x10]",
        "movdqu xmm2, [rsp+0x20]",
        "movdqu xmm3, [rsp+0x30]",
        "add rsp, 64",
        "pop rcx",
        "pop rdx",
        "pop r8",
        "pop r9",
        "mov r10, rbx",
        "movabs r11, {magic}",
        "xor r11, r10",
        "mov rsp, rbp",
        "pop rbp",
        "pop rbx",
        "jmp rax",
        "9:",
        // r10/r11 checksum mismatch: not reached through a hook.
        "mov rsp, rbp",
        "pop rbp",
        "pop rbx",
        "ret",
        magic = const ORIGINAL_FN_CHECKSUM_MAGIC,
        dispatch = sym super::save_registers_dispatch_shim,
    );
}

/// Loads the Windows x64 argument registers from the saved arrays, calls
/// the original with shadow space, and writes `rax` and `xmm0` to the
/// result.
///
/// Itself a System V function on every host:
///   rdi = original function
///   rsi = int_regs
///   rdx = sse_regs
///   rcx = result
///
/// The original keeps every register a System V caller expects back, as the
/// Windows x64 convention keeps those and more.
#[unsafe(naked)]
pub(super) unsafe extern "sysv64" fn call_original_trampoline(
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
        // Keep the original and the result pointer, which loading the
        // argument registers overwrites. Pushing the result pointer leaves
        // rsp 16-byte aligned.
        "mov rbx, rdi", // original
        "push rcx",     // result pointer at [rbp-8]
        // Load SSE registers from rdx.
        "movdqu xmm0, [rdx+0x00]",
        "movdqu xmm1, [rdx+0x10]",
        "movdqu xmm2, [rdx+0x20]",
        "movdqu xmm3, [rdx+0x30]",
        // Load integer registers from rsi.
        "mov rcx, [rsi+0]",
        "mov rdx, [rsi+8]",
        "mov r8,  [rsi+16]",
        "mov r9,  [rsi+24]",
        // Shadow space for the callee; rsp stays 16-byte aligned.
        "sub rsp, 32",
        "call rbx",
        "add rsp, 32",
        "mov rcx, [rbp-8]",    // result pointer
        "mov [rcx], rax",      // int_val = rax
        "movsd [rcx+8], xmm0", // float_val = xmm0
        "mov rsp, rbp",
        "pop rbp",
        "pop rbx",
        "ret",
    );
}
