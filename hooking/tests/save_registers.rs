//! Tests for the `create_save_registers` hook path, including functions
//! with JIT-style prologues (push rbp; sub rsp, imm32; lea rbp, ...).
#![cfg(target_arch = "x86_64")]

use std::ffi::c_void;
use std::ptr::NonNull;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use hooking::{DispatchResult, HookWriter};

/// Held by each test while it runs. The tests patch the same functions and
/// share `OVERRIDE_VALUE`, so they can't run in parallel.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    // A failed test poisons the lock; the next test can still run.
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// A dispatch function that either passes through or overrides based on
/// a global flag.
static OVERRIDE_VALUE: AtomicU64 = AtomicU64::new(u64::MAX);

extern "C" fn test_dispatch(
    _original: NonNull<c_void>,
    _int_regs: *mut u64,
    _sse_regs: *mut [u8; 16],
) -> DispatchResult {
    let val = OVERRIDE_VALUE.load(Ordering::Relaxed);
    if val == u64::MAX {
        DispatchResult::passthrough()
    } else {
        DispatchResult::override_int(val)
    }
}

/// A function with a JIT-style prologue: push rbp; sub rsp, 0xa0;
/// lea rbp, [rsp+0xa0]; then does some work and returns.
/// Assembled by hand so the prologue matches real CoreCLR JIT output.
#[cfg(not(windows))]
#[unsafe(naked)]
extern "C" fn jit_style_function(a: u64, b: u64) -> u64 {
    core::arch::naked_asm!(
        "push rbp",
        "sub rsp, 0xa0",
        "lea rbp, [rsp+0xa0]",
        // Store args in the frame.
        "mov [rbp-8], rdi",
        "mov [rbp-16], rsi",
        // Compute a + b + 42.
        "mov rax, [rbp-8]",
        "add rax, [rbp-16]",
        "add rax, 42",
        // Epilogue.
        "add rsp, 0xa0",
        "pop rbp",
        "ret",
    );
}

/// Windows x64 version of the function above: arguments in rcx and rdx.
#[cfg(windows)]
#[unsafe(naked)]
extern "C" fn jit_style_function(a: u64, b: u64) -> u64 {
    core::arch::naked_asm!(
        "push rbp",
        "sub rsp, 0xa0",
        "lea rbp, [rsp+0xa0]",
        // Store args in the frame.
        "mov [rbp-8], rcx",
        "mov [rbp-16], rdx",
        // Compute a + b + 42.
        "mov rax, [rbp-8]",
        "add rax, [rbp-16]",
        "add rax, 42",
        // Epilogue.
        "add rsp, 0xa0",
        "pop rbp",
        "ret",
    );
}

/// Same pattern with sub rsp, 0x80 (matching DamageBlockInternal).
#[cfg(not(windows))]
#[unsafe(naked)]
extern "C" fn jit_style_function_80(a: u64, b: u64) -> u64 {
    core::arch::naked_asm!(
        "push rbp",
        "sub rsp, 0x80",
        "lea rbp, [rsp+0x80]",
        "mov [rbp-8], rdi",
        "mov [rbp-16], rsi",
        "mov rax, [rbp-8]",
        "add rax, [rbp-16]",
        "add rax, 100",
        "add rsp, 0x80",
        "pop rbp",
        "ret",
    );
}

/// Windows x64 version of the function above: arguments in rcx and rdx.
#[cfg(windows)]
#[unsafe(naked)]
extern "C" fn jit_style_function_80(a: u64, b: u64) -> u64 {
    core::arch::naked_asm!(
        "push rbp",
        "sub rsp, 0x80",
        "lea rbp, [rsp+0x80]",
        "mov [rbp-8], rcx",
        "mov [rbp-16], rdx",
        "mov rax, [rbp-8]",
        "add rax, [rbp-16]",
        "add rax, 100",
        "add rsp, 0x80",
        "pop rbp",
        "ret",
    );
}

#[test]
fn passthrough_preserves_arguments_and_return() {
    let _serial = serial();
    OVERRIDE_VALUE.store(u64::MAX, Ordering::Relaxed);

    let target = NonNull::new(jit_style_function as *mut c_void).unwrap();
    let mut hook = unsafe { hooking::Hook::create_save_registers(target, test_dispatch).unwrap() };

    // Before hook: verify function works.
    assert_eq!(jit_style_function(10, 20), 72);

    unsafe { hook.apply_hook().unwrap() };

    // Passthrough: function should still work with all registers preserved.
    assert_eq!(jit_style_function(10, 20), 72);
    assert_eq!(jit_style_function(0, 0), 42);
    assert_eq!(jit_style_function(100, 200), 342);

    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(jit_style_function(10, 20), 72);
}

#[test]
fn override_replaces_return_value() {
    let _serial = serial();
    OVERRIDE_VALUE.store(u64::MAX, Ordering::Relaxed);

    let target = NonNull::new(jit_style_function as *mut c_void).unwrap();
    let mut hook = unsafe { hooking::Hook::create_save_registers(target, test_dispatch).unwrap() };
    unsafe { hook.apply_hook().unwrap() };

    // Passthrough first.
    assert_eq!(jit_style_function(10, 20), 72);

    // Override with a fixed value.
    OVERRIDE_VALUE.store(999, Ordering::Relaxed);
    assert_eq!(jit_style_function(10, 20), 999);
    assert_eq!(jit_style_function(0, 0), 999);

    // Back to passthrough.
    OVERRIDE_VALUE.store(u64::MAX, Ordering::Relaxed);
    assert_eq!(jit_style_function(10, 20), 72);

    unsafe { hook.remove_hook().unwrap() };
}

#[test]
fn smaller_frame_function_works() {
    let _serial = serial();
    OVERRIDE_VALUE.store(u64::MAX, Ordering::Relaxed);

    let target = NonNull::new(jit_style_function_80 as *mut c_void).unwrap();
    let mut hook = unsafe { hooking::Hook::create_save_registers(target, test_dispatch).unwrap() };
    unsafe { hook.apply_hook().unwrap() };

    assert_eq!(jit_style_function_80(10, 20), 130);

    OVERRIDE_VALUE.store(0, Ordering::Relaxed);
    assert_eq!(jit_style_function_80(10, 20), 0);

    OVERRIDE_VALUE.store(u64::MAX, Ordering::Relaxed);
    assert_eq!(jit_style_function_80(10, 20), 130);

    unsafe { hook.remove_hook().unwrap() };
}

#[test]
fn works_with_hookwriter_and_protect_patcher() {
    let _serial = serial();
    OVERRIDE_VALUE.store(u64::MAX, Ordering::Relaxed);

    let patcher = hooking::patch::ProtectPatcher::new();
    let writer = HookWriter::from_static().with_patcher(&patcher);

    let target = NonNull::new(jit_style_function as *mut c_void).unwrap();
    let mut hook = unsafe {
        hooking::HookBuilder::at(target)
            .with_writer(writer)
            .detour_save_registers(test_dispatch)
            .unwrap()
    };
    unsafe { hook.apply_hook().unwrap() };

    assert_eq!(jit_style_function(10, 20), 72);

    OVERRIDE_VALUE.store(7, Ordering::Relaxed);
    assert_eq!(jit_style_function(10, 20), 7);

    OVERRIDE_VALUE.store(u64::MAX, Ordering::Relaxed);
    unsafe { hook.remove_hook().unwrap() };
}

/// Like `jit_style_function`, but executes `ud2` if called with a stack that
/// isn't 16-byte aligned, as the System V ABI requires.
#[cfg(not(windows))]
#[unsafe(naked)]
extern "C" fn alignment_checking_function(a: u64, b: u64) -> u64 {
    core::arch::naked_asm!(
        "push rbp",
        "sub rsp, 0xa0",
        "lea rbp, [rsp+0xa0]",
        // After the call's return address and `push rbp`, an aligned caller
        // leaves rsp 16-byte aligned here.
        "test spl, 15",
        "jz 2f",
        "ud2",
        "2:",
        "mov rax, rdi",
        "add rax, rsi",
        "add rax, 42",
        "add rsp, 0xa0",
        "pop rbp",
        "ret",
    );
}

/// Windows x64 version of the function above: arguments in rcx and rdx.
#[cfg(windows)]
#[unsafe(naked)]
extern "C" fn alignment_checking_function(a: u64, b: u64) -> u64 {
    core::arch::naked_asm!(
        "push rbp",
        "sub rsp, 0xa0",
        "lea rbp, [rsp+0xa0]",
        // After the call's return address and `push rbp`, an aligned caller
        // leaves rsp 16-byte aligned here.
        "test spl, 15",
        "jz 2f",
        "ud2",
        "2:",
        "mov rax, rcx",
        "add rax, rdx",
        "add rax, 42",
        "add rsp, 0xa0",
        "pop rbp",
        "ret",
    );
}

/// Calls the original with `call_with_saved_regs` and returns its result
/// plus 1000.
extern "C" fn call_original_dispatch(
    original: NonNull<c_void>,
    int_regs: *mut u64,
    sse_regs: *mut [u8; 16],
) -> DispatchResult {
    let returned = unsafe { hooking::call_with_saved_regs(original, int_regs, sse_regs) };
    DispatchResult::override_int(returned.int_val + 1000)
}

#[test]
fn call_with_saved_regs_calls_the_original() {
    let _serial = serial();

    let target = NonNull::new(alignment_checking_function as *mut c_void).unwrap();
    assert_eq!(alignment_checking_function(10, 20), 72);

    let mut hook =
        unsafe { hooking::Hook::create_save_registers(target, call_original_dispatch).unwrap() };
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(alignment_checking_function(10, 20), 1072);
    unsafe { hook.remove_hook().unwrap() };
}

/// `mixed(a, b, c)`'s arguments, by the slot each is saved in. System V
/// numbers integer and SSE registers separately; Windows x64 gives the Nth
/// argument slot N of whichever set matches its type.
#[cfg(not(windows))]
mod mixed_slots {
    pub const A_INT: u8 = 0;
    pub const B_SSE: u8 = 0;
    pub const C_INT: u8 = 1;
}
#[cfg(windows)]
mod mixed_slots {
    pub const A_INT: u8 = 0;
    pub const B_SSE: u8 = 1;
    pub const C_INT: u8 = 2;
}

#[inline(never)]
extern "C" fn mixed(a: u64, b: f64, c: u64) -> f64 {
    std::hint::black_box(a) as f64 + std::hint::black_box(b) + std::hint::black_box(c) as f64
}

/// The arguments `mixed_dispatch` saw, as `[a, b's bits, c]`.
static SEEN: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];

/// Records `mixed`'s arguments, multiplies `c` by 10, then passes through.
extern "C" fn mixed_dispatch(
    _original: NonNull<c_void>,
    int_regs: *mut u64,
    sse_regs: *mut [u8; 16],
) -> DispatchResult {
    let regs = hooking::SavedRegs { int_regs, sse_regs };
    let c = regs.read_int(mixed_slots::C_INT);
    SEEN[0].store(regs.read_int(mixed_slots::A_INT), Ordering::Relaxed);
    SEEN[1].store(
        regs.read_f64(mixed_slots::B_SSE).to_bits(),
        Ordering::Relaxed,
    );
    SEEN[2].store(c, Ordering::Relaxed);
    regs.write_int(mixed_slots::C_INT, c * 10);
    DispatchResult::passthrough()
}

#[test]
fn arguments_are_saved_in_the_platform_order() {
    let _serial = serial();
    let call = || {
        mixed(
            std::hint::black_box(1),
            std::hint::black_box(2.5),
            std::hint::black_box(3),
        )
    };
    assert_eq!(call(), 6.5);

    let mut hook = unsafe {
        hooking::Hook::create_save_registers(
            NonNull::new(mixed as *mut c_void).unwrap(),
            mixed_dispatch,
        )
        .unwrap()
    };
    unsafe { hook.apply_hook().unwrap() };
    let hooked = call();
    unsafe { hook.remove_hook().unwrap() };

    let seen: Vec<u64> = SEEN.iter().map(|s| s.load(Ordering::Relaxed)).collect();
    assert_eq!(seen, [1, 2.5f64.to_bits(), 3]);
    assert_eq!(
        hooked,
        1.0 + 2.5 + 30.0,
        "c was rewritten before the original ran"
    );
    assert_eq!(call(), 6.5);
}

#[inline(never)]
extern "C" fn dropped_while_applied(a: u64) -> u64 {
    std::hint::black_box(a) + 1
}

#[inline(never)]
extern "C" fn dropped_after_removal(a: u64) -> u64 {
    std::hint::black_box(a) + 2
}

/// Dropping an applied closure hook changes nothing: calls keep running
/// the closure, which stays allocated.
#[test]
fn dropping_an_applied_closure_hook_keeps_its_detour() {
    let _serial = serial();
    let captured = std::sync::Arc::new(vec![7u64; 64]);
    let held = captured.clone();
    let mut hook = unsafe {
        hooking::HookBuilder::at(NonNull::new(dropped_while_applied as *mut c_void).unwrap())
            .detour_save_registers_fn(move |_| DispatchResult::OverrideInt(held[0]))
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    let call = std::hint::black_box(dropped_while_applied as extern "C" fn(u64) -> u64);
    assert_eq!(call(1), 7);

    drop(hook);
    // Reuse any memory the drop freed.
    let _churn: Vec<Vec<u8>> = (0..64).map(|_| vec![0xAB; 64]).collect();
    assert_eq!(call(1), 7);
    assert_eq!(std::sync::Arc::strong_count(&captured), 2);
}

/// `release_quiescent` removes an applied hook, frees every closure it has
/// had, and gives its code back to the arena.
#[test]
fn releasing_a_closure_hook_frees_its_detours_and_code() {
    let _serial = serial();
    let arena = hooking::arena::DualMappedArena::new();
    let writer = hooking::HookWriter::new(&arena);
    let target = NonNull::new(dropped_after_removal as *mut c_void).unwrap();
    let call = std::hint::black_box(dropped_after_removal as extern "C" fn(u64) -> u64);
    let first = std::sync::Arc::new(());
    let second = std::sync::Arc::new(());

    let make = |held: std::sync::Arc<()>| {
        unsafe {
            hooking::HookBuilder::at(target)
                .with_writer(writer)
                .detour_save_registers_fn(move |_| {
                    let _ = &held;
                    DispatchResult::OverrideInt(0)
                })
        }
        .unwrap()
    };
    let mut hook = make(first.clone());
    let code = hook.trampoline();
    unsafe { hook.apply_hook().unwrap() };
    let held = second.clone();
    unsafe {
        hook.set_detour(move |_| {
            let _ = &held;
            DispatchResult::OverrideInt(1)
        })
        .unwrap()
    };
    assert_eq!(call(1), 1);
    assert_eq!(
        std::sync::Arc::strong_count(&first),
        2,
        "a replaced detour is kept"
    );

    unsafe { hook.release_quiescent().unwrap() };
    assert_eq!(call(1), 3);
    assert_eq!(std::sync::Arc::strong_count(&first), 1);
    assert_eq!(std::sync::Arc::strong_count(&second), 1);

    // The arena hands the same room to the next hook.
    let again = make(first.clone());
    assert_eq!(again.trampoline(), code);
    unsafe { again.release_quiescent().unwrap() };
}

/// Returns the `al` it was called with: for a variadic System V callee, the
/// number of vector registers holding arguments. Padded so the hook's jump
/// fits without copying the `ret`.
#[cfg(not(windows))]
#[unsafe(naked)]
extern "C" fn returns_al() -> u64 {
    core::arch::naked_asm!("movzx eax, al", ".rept 16", "nop", ".endr", "ret",);
}

/// Call `f` with `al` set, as a caller of a variadic function does.
#[cfg(not(windows))]
fn call_with_al(f: extern "C" fn() -> u64, al: u8) -> u64 {
    let out: u64;
    unsafe {
        core::arch::asm!(
            "call {f}",
            f = in(reg) f,
            inout("rax") al as u64 => out,
            clobber_abi("C"),
        );
    }
    out
}

#[cfg(not(windows))]
extern "C" fn returns_al_via_original(
    original: NonNull<c_void>,
    int_regs: *mut u64,
    sse_regs: *mut [u8; 16],
) -> DispatchResult {
    let returned = unsafe { hooking::call_with_saved_regs(original, int_regs, sse_regs) };
    DispatchResult::override_int(returned.int_val)
}

/// Passing through must hand the original the caller's `al`; calling the
/// original from a dispatch must give it an `al` covering every vector
/// register loaded.
#[cfg(not(windows))]
#[test]
fn variadic_vector_count_reaches_the_original() {
    let _serial = serial();
    OVERRIDE_VALUE.store(u64::MAX, Ordering::Relaxed);
    let target = NonNull::new(returns_al as *mut c_void).unwrap();
    assert_eq!(call_with_al(returns_al, 3), 3);

    let mut hook = unsafe { hooking::Hook::create_save_registers(target, test_dispatch).unwrap() };
    unsafe { hook.apply_hook().unwrap() };
    for al in [0, 3, 8] {
        assert_eq!(call_with_al(returns_al, al), al as u64);
    }
    unsafe { hook.remove_hook().unwrap() };

    let mut hook =
        unsafe { hooking::Hook::create_save_registers(target, returns_al_via_original).unwrap() };
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(call_with_al(returns_al, 0), 8);
    unsafe { hook.remove_hook().unwrap() };
}

#[inline(never)]
extern "C" fn panics_in_detour(a: u64) -> u64 {
    std::hint::black_box(a) + 3
}

/// A panic in a closure detour passes the call through to the original
/// instead of aborting the process.
#[test]
fn a_panicking_closure_detour_passes_through() {
    let _serial = serial();
    let mut hook = unsafe {
        hooking::HookBuilder::at(NonNull::new(panics_in_detour as *mut c_void).unwrap())
            .detour_save_registers_fn(|_| panic!("detour failed"))
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    let call = std::hint::black_box(panics_in_detour as extern "C" fn(u64) -> u64);
    assert_eq!(call(1), 4);
    unsafe { hook.remove_hook().unwrap() };
}

#[inline(never)]
extern "C" fn swapped_while_called(a: u64) -> u64 {
    std::hint::black_box(a)
}

/// Detours swapped and the hook removed while other threads call the hooked
/// function: each call sees a whole detour (old, new, or none).
#[test]
fn detours_swap_while_the_function_is_called() {
    use std::sync::atomic::AtomicBool;
    let _serial = serial();
    let mut hook = unsafe {
        hooking::HookBuilder::at(NonNull::new(swapped_while_called as *mut c_void).unwrap())
            .detour_save_registers_fn(|_| DispatchResult::OverrideInt(1_000))
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let callers: Vec<_> = (0..4)
        .map(|_| {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let call = std::hint::black_box(swapped_while_called as extern "C" fn(u64) -> u64);
                while !stop.load(Ordering::Relaxed) {
                    let got = call(5);
                    assert!(matches!(got, 5 | 1_000 | 2_000), "got {got}");
                }
            })
        })
        .collect();
    for round in 0..200u64 {
        let value = if round % 2 == 0 { 2_000 } else { 1_000 };
        unsafe {
            hook.set_detour(move |_| DispatchResult::OverrideInt(value))
                .unwrap()
        };
    }
    unsafe { hook.remove_hook().unwrap() };
    std::thread::sleep(std::time::Duration::from_millis(20));
    stop.store(true, Ordering::Relaxed);
    for caller in callers {
        caller.join().unwrap();
    }
    assert_eq!(swapped_while_called(5), 5);
    // Every caller has returned, so nothing is inside the hook.
    unsafe { hook.release_quiescent().unwrap() };
}

#[inline(never)]
extern "C" fn kept_as_hook(a: u64) -> u64 {
    std::hint::black_box(a) + 3
}

/// `into_hook` keeps the detour installed, even once the `Hook` is dropped.
#[test]
fn into_hook_keeps_the_detour() {
    let _serial = serial();
    let mut hook = unsafe {
        hooking::HookBuilder::at(NonNull::new(kept_as_hook as *mut c_void).unwrap())
            .detour_save_registers_fn(|_| DispatchResult::OverrideInt(99))
    }
    .unwrap()
    .into_hook();
    unsafe { hook.apply_hook().unwrap() };
    let call = std::hint::black_box(kept_as_hook as extern "C" fn(u64) -> u64);
    assert_eq!(call(1), 99);
    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(call(1), 4);
    unsafe { hook.apply_hook().unwrap() };
    drop(hook);
    assert_eq!(call(1), 99);
}
