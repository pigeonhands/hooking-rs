//! `HookBuilder::save_registers_call`: detours that read a call through a
//! `Signature` and return an `Outcome`.
#![cfg(target_arch = "x86_64")]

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
    let mut hook =
        unsafe { HookBuilder::at(scale as *mut u8).save_registers_call(scale_signature(), detour) }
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
        HookBuilder::at(scale as *mut u8).save_registers_call(scale_signature(), |_| {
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
    let mut hook = unsafe {
        HookBuilder::at(offset as *mut u8).save_registers_call(sig, |call| {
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
    let mut hook = unsafe {
        HookBuilder::at(pair_sum as *mut u8).save_registers_call(sig, |call| {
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
