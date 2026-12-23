//! `HookBuilder::detour_save_registers_call`: detours that read a call through a
//! `Signature` and return an `Outcome`.
#![cfg(target_arch = "x86_64")]

use std::ffi::c_void;
use std::ptr::NonNull;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use hooking::{
    ArgClass, ArgError, ArgValue, HookBuilder, Outcome, ReturnClass, ReturnValue, Signature,
};

/// The tests patch code pages, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// How many times `scale`'s original body ran.
static SCALE_RUNS: AtomicU64 = AtomicU64::new(0);

#[inline(never)]
extern "C" fn scale(a: u64, x: f32) -> f32 {
    SCALE_RUNS.fetch_add(1, Ordering::SeqCst);
    std::hint::black_box(a) as f32 * std::hint::black_box(x)
}

fn call_scale(a: u64, x: f32) -> f32 {
    let f = std::hint::black_box(scale as extern "C" fn(u64, f32) -> f32);
    f(a, x)
}

fn scale_signature() -> Signature {
    Signature::new([ArgClass::Int, ArgClass::F32], ReturnClass::F32)
}

/// Hooks `scale` with `detour`, runs `body`, then removes the hook.
fn with_scale_hook(
    detour: impl Fn(&hooking::Call) -> Outcome + Send + Sync + 'static,
    body: impl FnOnce(),
) {
    let mut hook = unsafe {
        HookBuilder::at(NonNull::new(scale as *mut c_void).unwrap())
            .detour_save_registers_call(scale_signature(), detour)
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    body();
    unsafe { hook.remove_hook().unwrap() };
}

#[test]
fn reads_typed_arguments_and_passes_through_with_a_rewrite() {
    let _serial = serial();
    static SEEN: Mutex<Vec<Option<ArgValue>>> = Mutex::new(Vec::new());
    with_scale_hook(
        |call| {
            *SEEN.lock().unwrap() = call.args();
            call.set_arg(1, ArgValue::F32(10.0)).unwrap();
            Outcome::Passthrough
        },
        || assert_eq!(call_scale(3, 2.0), 30.0),
    );
    assert_eq!(
        *SEEN.lock().unwrap(),
        [Some(ArgValue::Int(3)), Some(ArgValue::F32(2.0))]
    );
}

#[test]
fn returns_an_f32_without_running_the_original() {
    let _serial = serial();
    let before = SCALE_RUNS.load(Ordering::SeqCst);
    with_scale_hook(
        |_| Outcome::Return(ReturnValue::F32(1.5)),
        || assert_eq!(call_scale(3, 2.0), 1.5),
    );
    assert_eq!(SCALE_RUNS.load(Ordering::SeqCst), before);
}

#[test]
fn passthrough_after_calling_the_original_does_not_run_it_again() {
    let _serial = serial();
    let before = SCALE_RUNS.load(Ordering::SeqCst);
    with_scale_hook(
        |call| {
            assert!(!call.called_original());
            assert_eq!(call.call_original_forwarded_raw(), ReturnValue::F32(6.0));
            // A second call returns the same result without running it.
            assert_eq!(call.call_original_forwarded_raw(), ReturnValue::F32(6.0));
            Outcome::Passthrough
        },
        || assert_eq!(call_scale(3, 2.0), 6.0),
    );
    assert_eq!(SCALE_RUNS.load(Ordering::SeqCst), before + 1);
}

#[test]
fn wraps_the_original_result() {
    let _serial = serial();
    with_scale_hook(
        |call| {
            call.set_arg(0, ArgValue::Int(4)).unwrap();
            match call.call_original_forwarded_raw() {
                ReturnValue::F32(r) => Outcome::Return(ReturnValue::F32(r + 0.5)),
                other => panic!("unexpected {other:?}"),
            }
        },
        || assert_eq!(call_scale(3, 2.0), 8.5),
    );
}

#[test]
fn set_arg_reports_what_it_cannot_write() {
    let _serial = serial();
    static ERRORS: Mutex<Vec<ArgError>> = Mutex::new(Vec::new());
    with_scale_hook(
        |call| {
            let mut errors = ERRORS.lock().unwrap();
            errors.push(call.set_arg(2, ArgValue::Int(0)).unwrap_err());
            errors.push(call.set_arg(1, ArgValue::Int(0)).unwrap_err());
            // A float converts to the declared width.
            call.set_arg(1, ArgValue::F64(5.0)).unwrap();
            Outcome::Passthrough
        },
        || assert_eq!(call_scale(2, 1.0), 10.0),
    );
    assert_eq!(
        *ERRORS.lock().unwrap(),
        [
            ArgError::OutOfRange { index: 2, count: 2 },
            ArgError::Mismatch {
                index: 1,
                class: ArgClass::F32
            },
        ]
    );
}

#[test]
fn swaps_the_detour_while_applied() {
    let _serial = serial();
    let mut hook = unsafe {
        HookBuilder::at(NonNull::new(scale as *mut c_void).unwrap())
            .detour_save_registers_call(scale_signature(), |_| {
                Outcome::Return(ReturnValue::F32(1.0))
            })
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(call_scale(3, 2.0), 1.0);
    unsafe {
        hook.set_call_detour(scale_signature(), |_| {
            Outcome::Return(ReturnValue::F32(2.0))
        })
        .unwrap()
    };
    assert_eq!(call_scale(3, 2.0), 2.0);
    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(call_scale(3, 2.0), 6.0);
}

#[inline(never)]
extern "C" fn offset(base: *const u8, by: usize) -> *const u8 {
    std::hint::black_box(base).wrapping_add(std::hint::black_box(by))
}

#[test]
fn pointers_read_and_return_as_usize() {
    let _serial = serial();
    let sig = Signature::new([ArgClass::Ptr, ArgClass::Int], ReturnClass::Ptr);
    let mut hook =
        unsafe {
            HookBuilder::at(NonNull::new(offset as *mut c_void).unwrap())
                .detour_save_registers_call(sig, |call| {
                    let Some(ArgValue::Ptr(base)) = call.arg(0) else {
                        panic!("not a pointer");
                    };
                    Outcome::Return(ReturnValue::Ptr(base + 100))
                })
        }
        .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    let f = std::hint::black_box(offset as extern "C" fn(*const u8, usize) -> *const u8);
    assert_eq!(f(0x1000 as *const u8, 1) as usize, 0x1064);
    unsafe { hook.remove_hook().unwrap() };
}

/// A 16-byte value passed by value: two integer registers on System V, a
/// pointer to a copy on Windows x64.
#[repr(C)]
#[derive(Clone, Copy)]
struct Pair {
    lo: u64,
    hi: u64,
}

#[inline(never)]
extern "C" fn pair_sum(scale: u64, pair: Pair) -> u64 {
    std::hint::black_box(scale) * (std::hint::black_box(pair.lo) + std::hint::black_box(pair.hi))
}

#[test]
fn int_pairs_read_and_rewrite_on_either_abi() {
    let _serial = serial();
    static SEEN: Mutex<Option<ArgValue>> = Mutex::new(None);
    let sig = Signature::new([ArgClass::Int, ArgClass::IntPair], ReturnClass::Int);
    let mut hook =
        unsafe {
            HookBuilder::at(NonNull::new(pair_sum as *mut c_void).unwrap())
                .detour_save_registers_call(sig, |call| {
                    *SEEN.lock().unwrap() = call.arg(1);
                    call.set_arg(1, ArgValue::IntPair([10, 20])).unwrap();
                    Outcome::Passthrough
                })
        }
        .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    let f = std::hint::black_box(pair_sum as extern "C" fn(u64, Pair) -> u64);
    assert_eq!(f(2, Pair { lo: 1, hi: 2 }), 60);
    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(*SEEN.lock().unwrap(), Some(ArgValue::IntPair([1, 2])));
}

#[test]
fn call_original_raw_runs_with_given_arguments_and_leaves_the_call_alone() {
    let _serial = serial();
    static SEEN: Mutex<Vec<Option<ArgValue>>> = Mutex::new(Vec::new());
    let before = SCALE_RUNS.load(Ordering::SeqCst);
    with_scale_hook(
        |call| {
            let Some(ArgValue::Int(a)) = call.arg(0) else {
                return Outcome::Passthrough;
            };
            let x = call.arg(1).unwrap();
            // The original runs once per half.
            let half = |n| match call.call_original_raw(&[ArgValue::Int(n), x]).unwrap() {
                ReturnValue::F32(r) => r,
                other => panic!("unexpected {other:?}"),
            };
            let sum = half(a / 2) + half(a - a / 2);
            *SEEN.lock().unwrap() = call.args();
            Outcome::Return(ReturnValue::F32(sum + 0.5))
        },
        || assert_eq!(call_scale(5, 2.0), 10.5),
    );
    assert_eq!(SCALE_RUNS.load(Ordering::SeqCst), before + 2);
    // The caller's arguments are unchanged.
    assert_eq!(
        *SEEN.lock().unwrap(),
        [Some(ArgValue::Int(5)), Some(ArgValue::F32(2.0))]
    );
}

#[test]
fn passing_through_returns_the_latest_call_original_raw_result() {
    let _serial = serial();
    let before = SCALE_RUNS.load(Ordering::SeqCst);
    with_scale_hook(
        |call| {
            call.call_original_raw(&[ArgValue::Int(1), ArgValue::F32(1.0)])
                .unwrap();
            call.call_original_raw(&[ArgValue::Int(7), ArgValue::F32(1.0)])
                .unwrap();
            Outcome::Passthrough
        },
        || assert_eq!(call_scale(3, 2.0), 7.0),
    );
    // Passing through didn't run the original a third time.
    assert_eq!(SCALE_RUNS.load(Ordering::SeqCst), before + 2);
}

#[test]
fn int_pairs_by_value_or_reference_are_passed_to_call_original_raw() {
    let _serial = serial();
    static SEEN: Mutex<Option<ArgValue>> = Mutex::new(None);
    let sig = Signature::new([ArgClass::Int, ArgClass::IntPair], ReturnClass::Int);
    let mut hook =
        unsafe {
            HookBuilder::at(NonNull::new(pair_sum as *mut c_void).unwrap())
                .detour_save_registers_call(sig, |call| {
                    let returned = call
                        .call_original_raw(&[ArgValue::Int(3), ArgValue::IntPair([10, 20])])
                        .unwrap();
                    // On Windows the pair is a pointer to the caller's copy: it's untouched.
                    *SEEN.lock().unwrap() = call.arg(1);
                    Outcome::Return(returned)
                })
        }
        .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    let f = std::hint::black_box(pair_sum as extern "C" fn(u64, Pair) -> u64);
    assert_eq!(f(2, Pair { lo: 1, hi: 2 }), 90);
    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(*SEEN.lock().unwrap(), Some(ArgValue::IntPair([1, 2])));
}

/// A Call detour has only the saved registers, so a signature with an
/// argument on the stack is refused before anything is hooked.
#[test]
fn signatures_with_stack_arguments_are_refused() {
    let _serial = serial();
    // One more integer argument than there are integer registers.
    let registers = if cfg!(windows) { 4 } else { 6 };
    let sig = Signature::new(vec![ArgClass::Int; registers + 1], ReturnClass::Int);
    let result = unsafe {
        HookBuilder::at(NonNull::new(scale as *mut c_void).unwrap())
            .detour_save_registers_call(sig, |_| Outcome::Passthrough)
    };
    assert!(matches!(
        result,
        Err(hooking::error::HookingError::Signature(ArgError::OnStack { index })) if index == registers
    ));
    assert_eq!(call_scale(2, 1.5), 3.0, "nothing was hooked");
}

/// A detour written against `native`'s types reads and answers calls through
/// the registers: the narrow argument keeps its sign, whatever the rest of
/// its register holds.
#[cfg(feature = "native")]
#[test]
fn a_native_signature_reads_and_answers_calls() {
    use hooking::native::{self, Type, Value};

    #[inline(never)]
    extern "C" fn mixed(small: i16, scale: f64, big: u64) -> i32 {
        std::hint::black_box(small) as i32 + (scale * big as f64) as i32
    }

    let _serial = serial();
    // As text, since a `Value` may be a pointer, which isn't `Send`.
    static SEEN: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let native = native::Signature::builder()
        .args([Type::I16, Type::F64, Type::U64])
        .ret(Type::I32)
        .build()
        .unwrap();
    let signature = Signature::from_native(&native).unwrap();
    let mut hook = unsafe {
        HookBuilder::at(NonNull::new(mixed as *mut c_void).unwrap()).detour_save_registers_call(
            signature,
            move |call| {
                let values = native.args().iter().enumerate().map(|(index, ty)| {
                    let register = call.arg(index).unwrap();
                    format!("{:?}", register.to_native(ty).unwrap())
                });
                SEEN.lock().unwrap().extend(values);
                let rewritten = ArgValue::from_native(&Value::I16(-6)).unwrap();
                call.set_arg(0, rewritten).unwrap();
                let returned = call.call_original_forwarded_raw();
                assert_eq!(returned.to_native(native.ret()), Some(Value::I32(4)));
                Outcome::Return(ReturnValue::from_native(&Value::I32(-7)).unwrap())
            },
        )
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    let call = std::hint::black_box(mixed as extern "C" fn(i16, f64, u64) -> i32);
    assert_eq!(call(-3, 2.5, 4), -7);
    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(call(-3, 2.5, 4), 7);
    assert_eq!(*SEEN.lock().unwrap(), ["I16(-3)", "F64(2.5)", "U64(4)"]);
}
