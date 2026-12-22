//! Save-registers hooks on functions of either x86-64 calling convention,
//! whichever the host's is: the functions are assembled here, so both
//! conventions run on every host.
#![cfg(target_arch = "x86_64")]

use std::ffi::c_void;
use std::hint::black_box;
use std::ptr::NonNull;
use std::sync::{Mutex, MutexGuard};

use hooking::arena::{CodeArena, DefaultArena};
use hooking::error::HookingError;
use hooking::{
    ArgClass, ArgSlot, ArgValue, Call, DispatchResult, HookBuilder, Outcome, RegisterConvention,
    ReturnClass, ReturnValue, SavedRegs, Signature,
};
use stubbing::arch::x86::asm::*;

static ARENA: DefaultArena = DefaultArena::new();

/// The assembled functions are shared, so the tests that hook them run one
/// at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// Assemble a function into the arena.
fn assemble(code: impl Fn(&mut CodeAssembler) -> Result<(), IcedError>) -> NonNull<c_void> {
    ARENA
        .place(None, &mut |at| {
            let mut a = CodeAssembler::new(64).unwrap();
            code(&mut a).unwrap();
            Ok(a.assemble(at as u64).unwrap())
        })
        .unwrap()
        .cast()
}

type Win64Mixed = extern "win64" fn(u64, f64, u64, u64) -> u64;
type SysVMixed = extern "sysv64" fn(u64, f64, u64, u64) -> u64;

/// `a + 2 * c + 3 * d + (b as u64)`, in Windows x64: `a` in rcx, `b` in
/// xmm1, `c` in r8, `d` in r9. It stores its register arguments in the
/// shadow space its caller must provide, as unoptimized code does, so a
/// call made without that space overwrites the caller's own stack.
fn win64_mixed() -> NonNull<c_void> {
    assemble(|a| {
        a.mov(qword_ptr(rsp + 8), rcx)?;
        a.mov(qword_ptr(rsp + 16), rdx)?;
        a.mov(qword_ptr(rsp + 24), r8)?;
        a.mov(qword_ptr(rsp + 32), r9)?;
        a.mov(rax, qword_ptr(rsp + 8))?;
        a.mov(rdx, qword_ptr(rsp + 24))?;
        a.lea(rax, rax + rdx * 2)?;
        a.mov(rdx, qword_ptr(rsp + 32))?;
        a.lea(rdx, rdx + rdx * 2)?;
        a.add(rax, rdx)?;
        a.cvttsd2si(rdx, xmm1)?;
        a.add(rax, rdx)?;
        a.ret()
    })
}

/// The same sum in System V: `a` in rdi, `b` in xmm0, `c` in rsi, `d` in
/// rdx.
fn sysv_mixed() -> NonNull<c_void> {
    assemble(|a| {
        a.mov(rax, rdi)?;
        a.lea(rax, rax + rsi * 2)?;
        a.lea(rdx, rdx + rdx * 2)?;
        a.add(rax, rdx)?;
        a.cvttsd2si(rdx, xmm0)?;
        a.add(rax, rdx)?;
        a.ret()
    })
}

fn mixed_sum(a: u64, b: f64, c: u64, d: u64) -> u64 {
    a + 2 * c + 3 * d + b as u64
}

/// A typed detour on a function of `convention`: it sees the arguments the
/// caller passed, runs the original with others, and overrides the result.
fn typed_detour_on(
    target: NonNull<c_void>,
    convention: RegisterConvention,
    call_target: &dyn Fn(u64, f64, u64, u64) -> u64,
) {
    assert_eq!(call_target(1, 4.0, 10, 100), mixed_sum(1, 4.0, 10, 100));

    let mut hook = unsafe {
        HookBuilder::at(target)
            .register_convention(convention)
            .detour_typed(|call: &Call, a: u64, b: f64, c: u64, d: u64| {
                if a == 0 {
                    return None; // the original runs with the caller's arguments
                }
                let doubled: u64 = call.call_original((a + 1, b * 2.0, c, d)).ok()?;
                Some(doubled + 1000)
            })
    }
    .unwrap();
    assert_eq!(hook.convention(), convention);
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(
        call_target(1, 4.0, 10, 100),
        mixed_sum(2, 8.0, 10, 100) + 1000
    );
    assert_eq!(call_target(0, 4.0, 10, 100), mixed_sum(0, 4.0, 10, 100));

    // A replacement detour is read in the hook's convention too.
    unsafe { hook.set_typed_detour(|_: u64, b: f64, _: u64, d: u64| Some(b as u64 + d)) }.unwrap();
    assert_eq!(call_target(1, 4.0, 10, 100), 104);

    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(call_target(1, 4.0, 10, 100), mixed_sum(1, 4.0, 10, 100));
}

#[test]
fn a_typed_detour_on_a_windows_x64_function() {
    let _serial = serial();
    let target = win64_mixed();
    let function: Win64Mixed = unsafe { std::mem::transmute(target.as_ptr()) };
    typed_detour_on(target, RegisterConvention::Win64, &|a, b, c, d| {
        black_box(function)(a, b, c, d)
    });
}

#[test]
fn a_typed_detour_on_a_system_v_function() {
    let _serial = serial();
    let target = sysv_mixed();
    let function: SysVMixed = unsafe { std::mem::transmute(target.as_ptr()) };
    typed_detour_on(target, RegisterConvention::SysV64, &|a, b, c, d| {
        black_box(function)(a, b, c, d)
    });
}

/// A raw dispatch on a Windows x64 function reads the convention's four
/// integer and four SSE registers, and calls the original by it.
#[test]
fn a_raw_dispatch_reads_windows_x64_registers() {
    extern "C" fn dispatch(
        original: NonNull<c_void>,
        int_regs: *mut u64,
        sse_regs: *mut [u8; 16],
    ) -> DispatchResult {
        let convention = RegisterConvention::Win64;
        // The registers this dispatch was called with, saved by that
        // convention.
        let regs = unsafe { SavedRegs::from_raw_with_convention(convention, int_regs, sse_regs) };
        // rcx, xmm1, r8, r9.
        let seen = (
            regs.read_int(0),
            regs.read_f64(1),
            regs.read_int(2),
            regs.read_int(3),
        );
        if seen != (1, 4.0, 10, 100) {
            return DispatchResult::OverrideInt(u64::MAX);
        }
        regs.write_int(0, 5);
        let result =
            unsafe { hooking::call_with_saved_regs_as(convention, original, int_regs, sse_regs) };
        DispatchResult::OverrideInt(result.int_val + 7)
    }

    let _serial = serial();
    let target = win64_mixed();
    let function: Win64Mixed = unsafe { std::mem::transmute(target.as_ptr()) };
    let mut hook = unsafe {
        HookBuilder::at(target)
            .register_convention(RegisterConvention::Win64)
            .detour_save_registers(dispatch)
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(
        black_box(function)(1, 4.0, 10, 100),
        mixed_sum(5, 4.0, 10, 100) + 7
    );
    unsafe { hook.remove_hook().unwrap() };
}

/// A float return of a Windows x64 function is overridden in xmm0, and a
/// passed-through call still returns the original's.
#[test]
fn a_windows_x64_float_return_is_overridden() {
    // a (xmm0) + b (rdx) as a double.
    let target = assemble(|a| {
        a.cvtsi2sd(xmm1, rdx)?;
        a.addsd(xmm0, xmm1)?;
        a.nop()?;
        a.nop()?;
        a.ret()
    });
    let function: extern "win64" fn(f64, u64) -> f64 =
        unsafe { std::mem::transmute(target.as_ptr()) };
    let signature = Signature::with_convention(
        RegisterConvention::Win64,
        [ArgClass::F64, ArgClass::Int],
        ReturnClass::F64,
    );
    assert_eq!(signature.slots(), [ArgSlot::Sse(0), ArgSlot::Int(1)]);
    let mut hook = unsafe {
        HookBuilder::at(target).detour_save_registers_call(signature, |call| {
            match (call.arg(0), call.arg(1)) {
                (Some(ArgValue::F64(a)), Some(ArgValue::Int(1))) => {
                    Outcome::Return(ReturnValue::F64(a * 100.0))
                }
                _ => Outcome::Passthrough,
            }
        })
    }
    .unwrap();
    assert_eq!(hook.convention(), RegisterConvention::Win64);
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(black_box(function)(1.5, 1), 150.0);
    assert_eq!(black_box(function)(1.5, 2), 3.5);
    unsafe { hook.remove_hook().unwrap() };
}

/// Windows x64 passes a 16-byte value as a pointer to a copy: the detour
/// reads the value, and the original gets a rewritten one.
#[test]
fn a_windows_x64_sixteen_byte_argument_is_read_through_its_pointer() {
    // The sum of the two halves rcx points at.
    let target = assemble(|a| {
        a.mov(rax, qword_ptr(rcx))?;
        a.add(rax, qword_ptr(rcx + 8))?;
        a.nop()?;
        a.ret()
    });
    let function: extern "win64" fn(*const [u64; 2]) -> u64 =
        unsafe { std::mem::transmute(target.as_ptr()) };
    let signature = Signature::with_convention(
        RegisterConvention::Win64,
        [ArgClass::IntPair],
        ReturnClass::Int,
    );
    assert_eq!(signature.slots(), [ArgSlot::IntPairByRef(0)]);
    let mut hook = unsafe {
        HookBuilder::at(target).detour_save_registers_call(signature, |call| {
            let Some(ArgValue::IntPair([low, high])) = call.arg(0) else {
                return Outcome::Passthrough;
            };
            match call.call_original_raw(&[ArgValue::IntPair([low * 10, high * 10])]) {
                Ok(returned) => Outcome::Return(returned),
                Err(_) => Outcome::Passthrough,
            }
        })
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    let pair = [3u64, 4];
    assert_eq!(black_box(function)(&pair), 70);
    assert_eq!(pair, [3, 4], "the caller's copy is left alone");
    unsafe { hook.remove_hook().unwrap() };
}

/// A Windows x64 caller keeps values in rsi, rdi and xmm6-xmm15 across a
/// call. They survive a hooked call whose detour uses them all.
#[test]
fn a_hooked_windows_x64_call_keeps_the_callers_saved_registers() {
    let _serial = serial();
    let target = win64_mixed();
    let mut hook = unsafe {
        HookBuilder::at(target)
            .register_convention(RegisterConvention::Win64)
            .detour_save_registers_fn(|_| {
                // Registers the host's convention may not keep, which the
                // hooked function's caller relies on.
                core::arch::asm!(
                    "xor esi, esi",
                    "xor edi, edi",
                    "xorps xmm6, xmm6",
                    "xorps xmm15, xmm15",
                    out("rsi") _,
                    out("rdi") _,
                    out("xmm6") _,
                    out("xmm15") _,
                );
                DispatchResult::Passthrough
            })
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };

    let (returned, kept_rsi, kept_rdi): (u64, u64, u64);
    let (kept_xmm6, kept_xmm15): (f64, f64);
    unsafe {
        core::arch::asm!(
            "sub rsp, 32",
            "call {target}",
            "add rsp, 32",
            target = in(reg) target.as_ptr(),
            in("rcx") 1u64,
            in("xmm1") 4.0f64,
            in("r8") 10u64,
            in("r9") 100u64,
            inout("rsi") 0x5151_5151_5151_5151u64 => kept_rsi,
            inout("rdi") 0xD1D1_D1D1_D1D1_D1D1u64 => kept_rdi,
            inout("xmm6") 6.5f64 => kept_xmm6,
            inout("xmm15") 15.5f64 => kept_xmm15,
            lateout("rax") returned,
            clobber_abi("win64"),
        )
    };
    assert_eq!(returned, mixed_sum(1, 4.0, 10, 100));
    assert_eq!(
        (kept_rsi, kept_rdi),
        (0x5151_5151_5151_5151, 0xD1D1_D1D1_D1D1_D1D1)
    );
    assert_eq!((kept_xmm6, kept_xmm15), (6.5, 15.5));
    unsafe { hook.remove_hook().unwrap() };
}

/// A signature of one convention is refused by a hook that saves another's
/// registers, when the hook is made and when its detour is replaced.
#[test]
fn a_signature_of_another_convention_is_refused() {
    let _serial = serial();
    let target = sysv_mixed();
    let win64 =
        || Signature::with_convention(RegisterConvention::Win64, [ArgClass::Int], ReturnClass::Int);
    let refused = unsafe {
        HookBuilder::at(target)
            .register_convention(RegisterConvention::SysV64)
            .detour_save_registers_call(win64(), |_| Outcome::Passthrough)
    };
    assert!(matches!(
        refused,
        Err(HookingError::ConventionMismatch {
            hook: RegisterConvention::SysV64,
            signature: RegisterConvention::Win64,
        })
    ));

    let mut hook = unsafe {
        HookBuilder::at(target)
            .register_convention(RegisterConvention::SysV64)
            .detour_save_registers_fn(|_| DispatchResult::Passthrough)
    }
    .unwrap();
    let refused = unsafe { hook.set_call_detour(win64(), |_| Outcome::Passthrough) };
    assert!(matches!(
        refused,
        Err(HookingError::ConventionMismatch { .. })
    ));
}

#[test]
#[should_panic(expected = "integer register index out of range")]
fn windows_x64_saved_registers_have_four_integer_registers() {
    let mut ints = [0u64; 4];
    let mut sses = [[0u8; 16]; 4];
    let regs = unsafe {
        SavedRegs::from_raw_with_convention(
            RegisterConvention::Win64,
            ints.as_mut_ptr(),
            sses.as_mut_ptr(),
        )
    };
    regs.read_int(4);
}
