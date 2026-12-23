//! The trampolines for functions that follow the System V AMD64 convention.
//!
//! Integer arguments are passed in `rdi, rsi, rdx, rcx, r8, r9` and floats
//! in `xmm0` to `xmm7`, each set numbered separately, and `al` holds how
//! many vector registers a variadic call uses.

use super::CallResult;
use crate::ORIGINAL_FN_CHECKSUM_MAGIC;

/// How far past the saved integer registers the hooked function's stack
/// pointer at entry is: the six registers, then the saved `rax`, `rbp` and
/// `rbx` the trampoline pushed after it was entered.
pub(super) const ENTRY_STACK_PAST_INT_REGS: usize = (6 + 3) * 8;

/// Where a hook on a System V function sends its calls: saves the argument
/// registers, calls the dispatch shim, and either restores them and jumps to
/// the original (or to the address the dispatch names) or returns the
/// override.
#[unsafe(naked)]
pub(super) unsafe extern "C" fn save_registers_trampoline() {
    core::arch::naked_asm!(
        // Save callee-saved registers for the original pointer and frame.
        "push rbx",
        "push rbp",
        "mov rbp, rsp",
        // Save the caller's rax: for a variadic callee, al holds how many
        // vector registers carry arguments, so passthrough must restore it.
        "push rax", // at [rbp-8]

        // Verify the r10/r11 checksum from the hook's trampoline.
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

        // Call dispatch(original, int_regs, sse_regs) -> DispatchResult, a
        // System V function on every host. DispatchResult is a 16-byte
        // #[repr(C, u64)] enum, returned in rax:rdx (rax = discriminant,
        // rdx = payload).
        "mov rdi, rbx",         // the hook's original function
        "lea rsi, [rsp + 128]", // int_regs: past the saved SSE block
        "mov rdx, rsp",         // sse_regs: bottom of stack

        // Stack: ret(8) + rbx(8) + rbp(8) + rax(8) + ints(48) + sse(128)
        // = 208, a multiple of 16: aligned for the call.
        "call {dispatch}",

        // rax = discriminant (0 = passthrough, 1 = int, 2 = float,
        // 3 = resume at an address), rdx = payload.
        "test rax, rax",
        "jnz 2f",

        // Passthrough: restore every register and jump to the original.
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
        // Jump through r11 (scratch, never an argument), with the caller's
        // rax back in place.
        "mov r11, rbx",
        "mov rax, [rbp-8]",
        "mov rsp, rbp",
        "pop rbp",
        "pop rbx",
        "jmp r11",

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
        // Resume at the address in rdx: restore every register as a
        // passthrough does, and enter that address as the hook's trampoline
        // enters a detour, with the original in r10 and its checksum in r11.
        "mov r11, rdx",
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
        "mov rax, [rbp-8]",
        "mov r10, rbx",
        "mov rsp, rbp",
        "pop rbp",
        "pop rbx",
        // No register is left for the address: it waits just below the stack
        // pointer, in the red zone, which the convention keeps intact until
        // the jump has read it.
        "mov [rsp-8], r11",
        "movabs r11, {magic}",
        "xor r11, r10",
        "jmp [rsp-8]",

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

/// Loads the System V argument registers from the saved arrays, calls the
/// original, and writes `rax` and `xmm0` to the result.
///
/// Itself a System V function on every host:
///   rdi = original function
///   rsi = int_regs
///   rdx = sse_regs
///   rcx = result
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
        // rsp 16-byte aligned for the call.
        "mov rbx, rdi", // original
        "push rcx",     // result pointer at [rbp-8]
        // Load SSE registers from rdx.
        "movdqu xmm0, [rdx+0x00]",
        "movdqu xmm1, [rdx+0x10]",
        "movdqu xmm2, [rdx+0x20]",
        "movdqu xmm3, [rdx+0x30]",
        "movdqu xmm4, [rdx+0x40]",
        "movdqu xmm5, [rdx+0x50]",
        "movdqu xmm6, [rdx+0x60]",
        "movdqu xmm7, [rdx+0x70]",
        // Load integer registers from rsi, last: it overwrites rsi and rdi,
        // which hold this function's own arguments.
        "mov r9,  [rsi+40]",
        "mov r8,  [rsi+32]",
        "mov rcx, [rsi+24]",
        "mov rdx, [rsi+16]",
        "mov r11, rsi",
        "mov rsi, [r11+8]",
        "mov rdi, [r11+0]",
        // al: the most vector registers a variadic callee may need to save
        // (all eight are loaded), as the real count is unknown here.
        "mov eax, 8",
        "call rbx",
        "mov rcx, [rbp-8]",    // result pointer
        "mov [rcx], rax",      // int_val = rax
        "movsd [rcx+8], xmm0", // float_val = xmm0
        "mov rsp, rbp",
        "pop rbp",
        "pop rbx",
        "ret",
    );
}
