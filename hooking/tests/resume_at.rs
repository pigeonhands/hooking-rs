//! `DispatchResult::ResumeAt`: a save-registers dispatch sends the call on to
//! an address of its choosing, entered as the hooked function itself was,
//! with no frame of the hook's on the stack.
#![cfg(target_arch = "x86_64")]

mod common;

use std::ffi::c_void;
use std::hint::black_box;
use std::panic::catch_unwind;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use hooking::{
    ArgClass, ArgValue, Dispatch, DispatchResult, HookBuilder, Outcome, RegisterConvention,
    ReturnClass, Signature,
};

/// The tests patch the same functions, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// What a probe function saw when it was entered.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq)]
struct Entry {
    return_address: usize,
    stack_pointer: usize,
    r10: usize,
    integer: u64,
    float: f64,
}

/// Defines a System V and a Windows x64 function `(entry, integer, float)`
/// that records how it was entered and returns `integer + $bias`.
macro_rules! probes {
    ($sysv:ident, $win64:ident, $bias:literal) => {
        #[unsafe(naked)]
        extern "sysv64" fn $sysv(entry: *mut Entry, integer: u64, float: f64) -> u64 {
            core::arch::naked_asm!(
                "mov rax, [rsp]",
                "mov [rdi], rax",
                "mov [rdi + 8], rsp",
                "mov [rdi + 16], r10",
                "mov [rdi + 24], rsi",
                "movsd [rdi + 32], xmm0",
                concat!("lea rax, [rsi + ", $bias, "]"),
                "ret",
            );
        }

        #[unsafe(naked)]
        extern "win64" fn $win64(entry: *mut Entry, integer: u64, float: f64) -> u64 {
            core::arch::naked_asm!(
                "mov rax, [rsp]",
                "mov [rcx], rax",
                "mov [rcx + 8], rsp",
                "mov [rcx + 16], r10",
                "mov [rcx + 24], rdx",
                "movsd [rcx + 32], xmm2",
                concat!("lea rax, [rdx + ", $bias, "]"),
                "ret",
            );
        }
    };
}

probes!(target_sysv, target_win64, 1);
probes!(elsewhere_sysv, elsewhere_win64, 1000);

/// The probes of one convention, and how to call them from one call site.
struct Probes {
    convention: RegisterConvention,
    target: NonNull<c_void>,
    elsewhere: NonNull<c_void>,
    call: fn(NonNull<c_void>, u64, f64) -> (Entry, u64),
}

#[inline(never)]
fn call_sysv(function: NonNull<c_void>, integer: u64, float: f64) -> (Entry, u64) {
    let function: extern "sysv64" fn(*mut Entry, u64, f64) -> u64 =
        unsafe { std::mem::transmute(function.as_ptr()) };
    let mut entry = Entry::default();
    let returned = black_box(function)(&mut entry, integer, float);
    (entry, returned)
}

#[inline(never)]
fn call_win64(function: NonNull<c_void>, integer: u64, float: f64) -> (Entry, u64) {
    let function: extern "win64" fn(*mut Entry, u64, f64) -> u64 =
        unsafe { std::mem::transmute(function.as_ptr()) };
    let mut entry = Entry::default();
    let returned = black_box(function)(&mut entry, integer, float);
    (entry, returned)
}

fn pointer<F>(function: F) -> NonNull<c_void>
where
    F: Copy,
{
    assert_eq!(size_of::<F>(), size_of::<usize>());
    // A function pointer, as every caller passes.
    NonNull::new(unsafe { std::mem::transmute_copy::<F, *mut c_void>(&function) }).unwrap()
}

fn probes() -> [Probes; 2] {
    type SysV = extern "sysv64" fn(*mut Entry, u64, f64) -> u64;
    type Win64 = extern "win64" fn(*mut Entry, u64, f64) -> u64;
    [
        Probes {
            convention: RegisterConvention::SysV64,
            target: pointer(target_sysv as SysV),
            elsewhere: pointer(elsewhere_sysv as SysV),
            call: call_sysv,
        },
        Probes {
            convention: RegisterConvention::Win64,
            target: pointer(target_win64 as Win64),
            elsewhere: pointer(elsewhere_win64 as Win64),
            call: call_win64,
        },
    ]
}

/// What the dispatch of [`the_resume_address_is_entered_as_the_function_was`]
/// does with the next call.
const PASS: u64 = 0;
const RESUME: u64 = 1;
const RESUME_REWRITTEN: u64 = 2;

/// The hooked function entered through a passthrough, and another function
/// entered through `ResumeAt`, both see the caller's return address at the
/// stack pointer an unhooked call has: nothing of the hook is on the stack.
/// The resume address also gets the hook's original in r10, and the
/// arguments as the dispatch left them.
#[test]
fn the_resume_address_is_entered_as_the_function_was() {
    let _serial = serial();
    for probes in probes() {
        let Probes {
            convention,
            target,
            elsewhere,
            call,
        } = probes;
        let (unhooked, returned) = call(target, 5, 1.5);
        assert_eq!(returned, 6, "{convention}");

        let mode = Arc::new(AtomicU64::new(PASS));
        let seen_stack = Arc::new(AtomicUsize::new(0));
        let seen_return = Arc::new(AtomicUsize::new(0));
        let (in_mode, in_stack, in_return) = (
            Arc::clone(&mode),
            Arc::clone(&seen_stack),
            Arc::clone(&seen_return),
        );
        let resume_at = elsewhere.as_ptr() as usize;
        let detour = move |dispatch: Dispatch| {
            // The registers are this dispatch's own.
            let stack = unsafe { dispatch.regs.entry_stack_pointer() };
            in_stack.store(stack as usize, Ordering::SeqCst);
            in_return.store(unsafe { stack.read() }, Ordering::SeqCst);
            match in_mode.load(Ordering::SeqCst) {
                PASS => DispatchResult::Passthrough,
                RESUME => DispatchResult::ResumeAt(resume_at),
                _ => {
                    dispatch.regs.write_int(1, 70);
                    // The float is argument 2 of a Windows x64 function, and
                    // the first float of a System V one.
                    let float = match dispatch.regs.convention() {
                        RegisterConvention::Win64 => 2,
                        _ => 0,
                    };
                    dispatch.regs.write_f64(float, -8.25);
                    DispatchResult::ResumeAt(resume_at)
                }
            }
        };
        let mut hook = unsafe {
            HookBuilder::at(target)
                .register_convention(convention)
                .detour_save_registers_fn(detour)
        }
        .unwrap();
        unsafe { hook.apply_hook().unwrap() };
        let original = hook.original_function().as_ptr() as usize;

        let (passed, returned) = call(target, 5, 1.5);
        assert_eq!(returned, 6, "{convention}");
        assert_eq!(passed.return_address, unhooked.return_address);
        assert_eq!(passed.stack_pointer, unhooked.stack_pointer);
        assert_eq!((passed.integer, passed.float), (5, 1.5));
        // The dispatch saw the same stack pointer, and the return address on it.
        assert_eq!(seen_stack.load(Ordering::SeqCst), unhooked.stack_pointer);
        assert_eq!(seen_return.load(Ordering::SeqCst), unhooked.return_address);

        mode.store(RESUME, Ordering::SeqCst);
        let (resumed, returned) = call(target, 5, 1.5);
        assert_eq!(returned, 1005, "{convention}: the other function ran");
        assert_eq!(resumed.return_address, unhooked.return_address);
        assert_eq!(resumed.stack_pointer, unhooked.stack_pointer);
        assert_eq!(resumed.r10, original, "{convention}");
        assert_eq!((resumed.integer, resumed.float), (5, 1.5));

        mode.store(RESUME_REWRITTEN, Ordering::SeqCst);
        let (rewritten, returned) = call(target, 5, 1.5);
        assert_eq!(returned, 1070, "{convention}");
        assert_eq!(rewritten.return_address, unhooked.return_address);
        assert_eq!(rewritten.stack_pointer, unhooked.stack_pointer);
        assert_eq!((rewritten.integer, rewritten.float), (70, -8.25));

        unsafe { hook.remove_hook().unwrap() };
        let (removed, returned) = call(target, 5, 1.5);
        assert_eq!(returned, 6, "{convention}");
        assert_eq!(removed.return_address, unhooked.return_address);
        assert_eq!(removed.stack_pointer, unhooked.stack_pointer);
    }
}

/// `(a, b, c, d, e, f, g)`: the last is on the stack in both conventions.
#[inline(never)]
extern "sysv64" fn weigh_sysv(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64) -> u64 {
    black_box(a) + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * black_box(g)
}

#[inline(never)]
extern "win64" fn weigh_win64(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64) -> u64 {
    black_box(a) + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * black_box(g)
}

/// Calls the function in r10 with the arguments it was entered with, the
/// stack one included, and adds 100 to what it returns.
#[unsafe(naked)]
extern "sysv64" fn call_r10_sysv() {
    core::arch::naked_asm!(
        "push qword ptr [rsp + 8]",
        "call r10",
        "add rsp, 8",
        "add rax, 100",
        "ret",
    );
}

type WeighSysV = extern "sysv64" fn(u64, u64, u64, u64, u64, u64, u64) -> u64;
type WeighWin64 = extern "win64" fn(u64, u64, u64, u64, u64, u64, u64) -> u64;

/// Entered in place of [`weigh_sysv`]: runs the original, which it is handed
/// as a raw detour is, and adds 100 to what it returns.
#[rustfmt::skip]
extern "sysv64" fn weigh_sysv_plus_hundred(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64) -> u64 {
    let original = hooking::original_function_ptr().expect("entered from a hook");
    let original: WeighSysV = unsafe { std::mem::transmute(original.as_ptr()) };
    original(a, b, c, d, e, f, g) + 100
}

/// As [`weigh_sysv_plus_hundred`], in place of [`weigh_win64`].
#[rustfmt::skip]
extern "win64" fn weigh_win64_plus_hundred(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64) -> u64 {
    let original = hooking::original_function_ptr().expect("entered from a hook");
    let original: WeighWin64 = unsafe { std::mem::transmute(original.as_ptr()) };
    original(a, b, c, d, e, f, g) + 100
}

/// The shape of a detour that runs the original and changes its result,
/// with the call made by code at the resume address instead of inside the
/// dispatch: that code is handed the original as a raw detour is.
#[test]
fn code_at_the_resume_address_is_handed_the_original() {
    let _serial = serial();
    let sysv = black_box(weigh_sysv as WeighSysV);
    let win64 = black_box(weigh_win64 as WeighWin64);
    let cases: [(RegisterConvention, _, _, &dyn Fn() -> u64); 2] = [
        (
            RegisterConvention::SysV64,
            pointer(sysv),
            pointer(weigh_sysv_plus_hundred as WeighSysV),
            &|| sysv(1, 2, 3, 4, 5, 6, 7),
        ),
        (
            RegisterConvention::Win64,
            pointer(win64),
            pointer(weigh_win64_plus_hundred as WeighWin64),
            &|| win64(1, 2, 3, 4, 5, 6, 7),
        ),
    ];
    for (convention, target, adapter, call) in cases {
        let expected = call();
        let adapter = adapter.as_ptr() as usize;
        let mut hook = unsafe {
            HookBuilder::at(target)
                .register_convention(convention)
                .detour_save_registers_fn(move |dispatch: Dispatch| {
                    // a = 1 becomes 11.
                    dispatch.regs.write_int(0, 11);
                    DispatchResult::ResumeAt(adapter)
                })
        }
        .unwrap();
        unsafe { hook.apply_hook().unwrap() };
        assert_eq!(call(), expected + 10 + 100, "{convention}");
        unsafe { hook.remove_hook().unwrap() };
        assert_eq!(call(), expected, "{convention}");
    }
}

#[inline(never)]
extern "C" fn scale(a: u64, x: f64) -> f64 {
    black_box(a) as f64 * black_box(x)
}

#[inline(never)]
extern "C" fn scale_negated(a: u64, x: f64) -> f64 {
    -(black_box(a) as f64 * black_box(x))
}

/// A `Call` detour resumes at an address too, with the arguments it set.
#[test]
fn a_call_detour_resumes_at_an_address() {
    let _serial = serial();
    let call = || black_box(scale as extern "C" fn(u64, f64) -> f64)(3, 0.5);
    let signature = Signature::new([ArgClass::Int, ArgClass::F64], ReturnClass::F64);
    let mut hook = unsafe {
        HookBuilder::at(NonNull::new(scale as *mut c_void).unwrap()).detour_save_registers_call(
            signature,
            |call| {
                call.set_arg(1, ArgValue::F64(4.0)).unwrap();
                Outcome::ResumeAt(scale_negated as *const () as usize)
            },
        )
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(call(), -12.0);
    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(call(), 1.5);
}

#[inline(never)]
extern "C-unwind" fn fallible(a: u64) -> u64 {
    if black_box(a) == 13 {
        panic!("thrown by the original");
    }
    black_box(a) * 3
}

#[inline(never)]
extern "C-unwind" fn always_throws(a: u64) -> u64 {
    panic!("thrown at the resume address with {}", black_box(a));
}

fn call_fallible(a: u64) -> u64 {
    black_box(fallible as extern "C-unwind" fn(u64) -> u64)(a)
}

fn panic_message(caught: Box<dyn std::any::Any + Send>) -> String {
    match caught.downcast::<String>() {
        Ok(message) => *message,
        Err(caught) => caught
            .downcast::<&str>()
            .map(|message| message.to_string())
            .unwrap_or_default(),
    }
}

/// Entered in place of [`fallible`]: runs the original, which it is handed as
/// a raw detour is, and adds 100 to what it returns.
extern "C-unwind" fn fallible_plus_hundred(a: u64) -> u64 {
    let original = hooking::original_function_ptr().expect("entered from a hook");
    let original: extern "C-unwind" fn(u64) -> u64 =
        unsafe { std::mem::transmute(original.as_ptr()) };
    original(a) + 100
}

/// A panic thrown by the original, or by the code at a resume address, or by
/// the original that code called, unwinds to the hooked function's caller:
/// there is no frame of the hook's in between for the unwinder to stop at.
#[test]
fn a_panic_unwinds_through_a_passthrough_and_a_resume() {
    let _serial = serial();
    let resume = Arc::new(AtomicU64::new(0));
    let in_detour = Arc::clone(&resume);
    let mut hook = unsafe {
        HookBuilder::at(NonNull::new(fallible as *mut c_void).unwrap()).detour_save_registers_fn(
            move |_| match in_detour.load(Ordering::SeqCst) {
                0 => DispatchResult::Passthrough,
                1 => DispatchResult::ResumeAt(always_throws as *const () as usize),
                _ => DispatchResult::ResumeAt(fallible_plus_hundred as *const () as usize),
            },
        )
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };

    assert_eq!(call_fallible(2), 6);
    let caught = catch_unwind(|| call_fallible(13)).unwrap_err();
    assert_eq!(panic_message(caught), "thrown by the original");

    resume.store(1, Ordering::SeqCst);
    let caught = catch_unwind(|| call_fallible(2)).unwrap_err();
    assert_eq!(panic_message(caught), "thrown at the resume address with 2");

    // The code at the resume address calls the original and changes its
    // result; when the original throws instead, the caller still catches it.
    resume.store(2, Ordering::SeqCst);
    assert_eq!(call_fallible(2), 106);
    let caught = catch_unwind(|| call_fallible(13)).unwrap_err();
    assert_eq!(panic_message(caught), "thrown by the original");
    unsafe { hook.remove_hook().unwrap() };
}

#[inline(never)]
extern "C-unwind" fn fallible_called_inside(a: u64) -> u64 {
    if black_box(a) == 13 {
        panic!("thrown by an original the dispatch called");
    }
    black_box(a) * 5
}

/// The other shape, for contrast: a dispatch that calls the original itself
/// has the hook's frames under it, which the unwinder can't cross, so a
/// panic in the original ends the process. Run in a child process.
#[test]
fn a_panic_in_an_original_called_inside_the_dispatch_aborts() {
    const NAME: &str = "a_panic_in_an_original_called_inside_the_dispatch_aborts";
    if !common::in_child() {
        common::assert_child_aborts(NAME, "thrown by an original the dispatch called");
        return;
    }
    let detour = |dispatch: Dispatch| {
        // The registers are this dispatch's own, and the original takes one
        // argument, in a register.
        let returned = unsafe {
            hooking::call_with_saved_regs(
                dispatch.original,
                dispatch.regs.int_regs(),
                dispatch.regs.sse_regs(),
            )
        };
        DispatchResult::OverrideInt(returned.int_val)
    };
    let mut hook = unsafe {
        HookBuilder::at(NonNull::new(fallible_called_inside as *mut c_void).unwrap())
            .detour_save_registers_fn(detour)
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    let call = black_box(fallible_called_inside as extern "C-unwind" fn(u64) -> u64);
    assert_eq!(call(2), 10);
    let _ = catch_unwind(|| call(13));
    common::child_survived();
}

#[inline(never)]
extern "sysv64" fn weigh_shared(a: u64, b: u64, c: u64, d: u64, e: u64, f: u64, g: u64) -> u64 {
    black_box(a) + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * black_box(g)
}

/// Several threads resume at an address at once, each with its own
/// arguments.
#[test]
fn threads_resume_at_an_address_at_once() {
    let _serial = serial();
    type Weigh = extern "sysv64" fn(u64, u64, u64, u64, u64, u64, u64) -> u64;
    let adapter = pointer(call_r10_sysv as extern "sysv64" fn()).as_ptr() as usize;
    let mut hook = unsafe {
        HookBuilder::at(pointer(weigh_shared as Weigh))
            .register_convention(RegisterConvention::SysV64)
            .detour_save_registers_fn(move |dispatch: Dispatch| {
                // Odd calls pass through; even ones double `b` and resume.
                if dispatch.regs.read_int(0) % 2 == 1 {
                    return DispatchResult::Passthrough;
                }
                dispatch.regs.write_int(1, dispatch.regs.read_int(1) * 2);
                DispatchResult::ResumeAt(adapter)
            })
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };

    let plain = |a: u64, b: u64, g: u64| a + 2 * b + 3 * 3 + 4 * 4 + 5 * 5 + 6 * 6 + 7 * g;
    std::thread::scope(|scope| {
        for thread in 0..8u64 {
            scope.spawn(move || {
                let weigh = black_box(weigh_shared as Weigh);
                for call in 0..2000u64 {
                    let (a, b, g) = (call, thread * 1000 + call, thread + 7);
                    let expected = if a % 2 == 1 {
                        plain(a, b, g)
                    } else {
                        plain(a, b * 2, g) + 100
                    };
                    assert_eq!(weigh(a, b, 3, 4, 5, 6, g), expected);
                }
            });
        }
    });
    unsafe { hook.remove_hook().unwrap() };
}

/// The layout a trampoline reads: the discriminant, then the address.
#[test]
fn resume_at_is_discriminant_three_then_the_address() {
    let result = DispatchResult::resume_at(NonNull::new(0x1234 as *mut c_void).unwrap());
    assert_eq!(result, DispatchResult::ResumeAt(0x1234));
    let words: [u64; 2] = unsafe { std::mem::transmute(result) };
    assert_eq!(words, [3, 0x1234]);
}
