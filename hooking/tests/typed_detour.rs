//! Typed detours: `HookBuilder::detour_typed`, `Hook::create_typed`,
//! `Hook::create_typed_by_name`, `hooking::detour_typed` and
//! `hooking::detour_typed_by_name`, whose closure types are the hooked
//! signature.
#![cfg(target_arch = "x86_64")]

use std::ffi::c_void;
use std::ptr::NonNull;

use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use hooking::error::HookingError;
use hooking::{ArgError, ArgValue, Call, Hook, HookBuilder};

/// The tests patch code pages, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// How many times `add`'s original body ran.
static ADD_RUNS: AtomicU64 = AtomicU64::new(0);

#[inline(never)]
extern "C" fn add(a: u64, b: u64) -> u64 {
    ADD_RUNS.fetch_add(1, Ordering::SeqCst);
    black_box(a) + black_box(b)
}

fn call_add(a: u64, b: u64) -> u64 {
    black_box(add as extern "C" fn(u64, u64) -> u64)(a, b)
}

#[inline(never)]
extern "C" fn mix(a: i32, x: f32, y: f64) -> f64 {
    black_box(a) as f64 + black_box(x) as f64 * black_box(y)
}

fn call_mix(a: i32, x: f32, y: f64) -> f64 {
    black_box(mix as extern "C" fn(i32, f32, f64) -> f64)(a, x, y)
}

#[inline(never)]
extern "C" fn halve(x: f32) -> f32 {
    black_box(x) / 2.0
}

fn call_halve(x: f32) -> f32 {
    black_box(halve as extern "C" fn(f32) -> f32)(x)
}

#[inline(never)]
extern "C" fn first_byte(bytes: *const u8) -> *const u8 {
    black_box(bytes)
}

fn call_first_byte(bytes: *const u8) -> *const u8 {
    black_box(first_byte as extern "C" fn(*const u8) -> *const u8)(bytes)
}

static NOTED: AtomicU64 = AtomicU64::new(0);

#[inline(never)]
extern "C" fn note(value: u64) {
    NOTED.store(black_box(value), Ordering::SeqCst);
}

fn call_note(value: u64) {
    black_box(note as extern "C" fn(u64))(value)
}

#[test]
fn create_typed_returns_an_unapplied_hook() {
    let _serial = serial();
    let mut hook = unsafe {
        Hook::create_typed(
            NonNull::new(add as *mut c_void).unwrap(),
            |a: u64, b: u64| Some(a * b),
        )
    }
    .unwrap();
    assert!(!hook.is_applied());
    assert_eq!(call_add(6, 7), 13);
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(call_add(6, 7), 42);
    unsafe { hook.remove_hook().unwrap() };
}

#[test]
fn detour_returns_an_applied_hook() {
    let _serial = serial();
    let mut hook = unsafe {
        hooking::detour_typed(
            NonNull::new(add as *mut c_void).unwrap(),
            |a: u64, b: u64| Some(a * b),
        )
    }
    .unwrap();
    assert!(hook.is_applied());
    assert_eq!(call_add(6, 7), 42);
    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(call_add(6, 7), 13);
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(call_add(6, 7), 42);
    unsafe { hook.remove_hook().unwrap() };
}

#[test]
fn an_argument_only_detour_overrides_or_passes_through() {
    let _serial = serial();
    let bias = 100;
    let mut hook = unsafe {
        hooking::detour_typed(
            NonNull::new(add as *mut c_void).unwrap(),
            move |a: u64, b: u64| (a != 0).then_some(a + b + bias),
        )
    }
    .unwrap();
    assert_eq!(call_add(2, 3), 105);
    assert_eq!(call_add(0, 3), 3); // None: the original ran
    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(call_add(2, 3), 5);
}

#[test]
fn calling_the_original_then_passing_through_runs_it_once() {
    let _serial = serial();
    let mut hook = unsafe {
        HookBuilder::at(NonNull::new(add as *mut c_void).unwrap()).detour_typed(
            |call: &Call, a: u64, _b: u64| {
                let sum = call.call_original_forwarded::<u64>();
                // A second call returns the first result without running it again.
                assert_eq!(call.call_original_forwarded::<u64>(), sum);
                (a == 1).then_some(sum * 10)
            },
        )
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    ADD_RUNS.store(0, Ordering::SeqCst);
    assert_eq!(call_add(2, 3), 5);
    assert_eq!(ADD_RUNS.load(Ordering::SeqCst), 1);
    assert_eq!(call_add(1, 3), 40);
    assert_eq!(ADD_RUNS.load(Ordering::SeqCst), 2);
    unsafe { hook.remove_hook().unwrap() };
}

#[test]
fn reads_mixed_int_and_float_arguments() {
    let _serial = serial();
    static SEEN: Mutex<Option<(i32, f32, f64)>> = Mutex::new(None);
    let mut hook = unsafe {
        hooking::detour_typed(
            NonNull::new(mix as *mut c_void).unwrap(),
            |a: i32, x: f32, y: f64| -> Option<f64> {
                *SEEN.lock().unwrap() = Some((a, x, y));
                Some(-1.5)
            },
        )
    }
    .unwrap();
    assert_eq!(call_mix(-7, 2.5, 4.0), -1.5);
    assert_eq!(*SEEN.lock().unwrap(), Some((-7, 2.5, 4.0)));
    unsafe { hook.remove_hook().unwrap() };
}

#[test]
fn an_f32_return_keeps_its_width() {
    let _serial = serial();
    let mut hook = unsafe {
        hooking::detour_typed(
            NonNull::new(halve as *mut c_void).unwrap(),
            |call: &Call, x: f32| Some(call.call_original_forwarded::<f32>() + x),
        )
    }
    .unwrap();
    assert_eq!(call_halve(3.0), 4.5);
    unsafe { hook.remove_hook().unwrap() };
}

#[test]
fn pointer_arguments_and_returns() {
    let _serial = serial();
    let bytes = *b"hook";
    let mut hook = unsafe {
        hooking::detour_typed(
            NonNull::new(first_byte as *mut c_void).unwrap(),
            |p: *const u8| Some(p.wrapping_add(2)),
        )
    }
    .unwrap();
    let returned = call_first_byte(bytes.as_ptr());
    assert_eq!(unsafe { *returned }, b'o');
    unsafe { hook.remove_hook().unwrap() };
}

#[test]
fn a_void_function_is_skipped_with_some_unit() {
    let _serial = serial();
    let mut hook = unsafe {
        hooking::detour_typed(NonNull::new(note as *mut c_void).unwrap(), |value: u64| {
            (value == 13).then_some(())
        })
    }
    .unwrap();
    call_note(13);
    assert_eq!(NOTED.load(Ordering::SeqCst), 0); // skipped
    call_note(7);
    assert_eq!(NOTED.load(Ordering::SeqCst), 7);
    unsafe { hook.remove_hook().unwrap() };
}

#[test]
fn rewrites_an_argument_through_the_call() {
    let _serial = serial();
    let mut hook = unsafe {
        hooking::detour_typed(
            NonNull::new(add as *mut c_void).unwrap(),
            |call: &Call, a: u64, _b: u64| -> Option<u64> {
                call.set_arg(0, ArgValue::Int(a * 100)).unwrap();
                None
            },
        )
    }
    .unwrap();
    assert_eq!(call_add(2, 3), 203);
    unsafe { hook.remove_hook().unwrap() };
}

#[test]
fn swaps_the_typed_detour_while_applied() {
    let _serial = serial();
    let mut hook = unsafe {
        hooking::detour_typed(
            NonNull::new(add as *mut c_void).unwrap(),
            |a: u64, b: u64| Some(a * b),
        )
    }
    .unwrap();
    assert_eq!(call_add(2, 3), 6);
    unsafe { hook.set_typed_detour(|a: u64, b: u64| Some(a.pow(b as u32))) }.unwrap();
    assert_eq!(call_add(2, 3), 8);
    unsafe { hook.remove_hook().unwrap() };
}

#[test]
fn call_original_runs_with_tuple_arguments_each_time() {
    let _serial = serial();
    static SEEN: Mutex<Option<(u64, u64)>> = Mutex::new(None);
    let mut hook = unsafe {
        hooking::detour_typed(
            NonNull::new(add as *mut c_void).unwrap(),
            |call: &Call, a: u64, b: u64| -> Option<u64> {
                let first: u64 = call.call_original((a / 2, b / 2)).unwrap();
                let second: u64 = call.call_original((a - a / 2, b - b / 2)).unwrap();
                *SEEN.lock().unwrap() = Some((read(call, 0), read(call, 1)));
                Some(first * 100 + second)
            },
        )
    }
    .unwrap();
    ADD_RUNS.store(0, Ordering::SeqCst);
    assert_eq!(call_add(5, 9), 6 * 100 + 8);
    assert_eq!(ADD_RUNS.load(Ordering::SeqCst), 2);
    // The caller's arguments are unchanged.
    assert_eq!(*SEEN.lock().unwrap(), Some((5, 9)));
    unsafe { hook.remove_hook().unwrap() };
}

fn read(call: &Call, index: usize) -> u64 {
    match call.arg(index) {
        Some(ArgValue::Int(n)) => n,
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn passing_through_returns_the_latest_call_original_result() {
    let _serial = serial();
    let mut hook = unsafe {
        hooking::detour_typed(
            NonNull::new(add as *mut c_void).unwrap(),
            |call: &Call, _a: u64, _b: u64| -> Option<u64> {
                call.call_original::<u64>((1u64, 1u64)).unwrap();
                call.call_original::<u64>((20u64, 3u64)).unwrap();
                None
            },
        )
    }
    .unwrap();
    ADD_RUNS.store(0, Ordering::SeqCst);
    assert_eq!(call_add(2, 3), 23);
    assert_eq!(ADD_RUNS.load(Ordering::SeqCst), 2);
    unsafe { hook.remove_hook().unwrap() };
}

#[test]
fn call_original_refuses_arguments_that_dont_match_without_running() {
    let _serial = serial();
    static ERRORS: Mutex<Vec<ArgError>> = Mutex::new(Vec::new());
    let mut hook = unsafe {
        hooking::detour_typed(
            NonNull::new(add as *mut c_void).unwrap(),
            |call: &Call, _a: u64, _b: u64| -> Option<u64> {
                let mut errors = ERRORS.lock().unwrap();
                errors.push(call.call_original::<u64>((1u64,)).unwrap_err());
                errors.push(call.call_original::<u64>((1.5f64, 2u64)).unwrap_err());
                assert!(!call.called_original());
                Some(0)
            },
        )
    }
    .unwrap();
    ADD_RUNS.store(0, Ordering::SeqCst);
    assert_eq!(call_add(2, 3), 0);
    assert_eq!(ADD_RUNS.load(Ordering::SeqCst), 0);
    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(
        *ERRORS.lock().unwrap(),
        [
            ArgError::Count {
                expected: 2,
                given: 1
            },
            ArgError::Mismatch {
                index: 0,
                class: hooking::ArgClass::Int
            },
        ]
    );
}

#[test]
fn an_argument_on_the_stack_is_refused_at_install() {
    let _serial = serial();
    // 7 integer arguments: the 7th is on the stack on Linux (6 registers), the
    // 5th on Windows (4).
    let on_stack = if cfg!(windows) { 4 } else { 6 };
    let result = unsafe {
        hooking::detour_typed(
            NonNull::new(add as *mut c_void).unwrap(),
            |_: u64, _: u64, _: u64, _: u64, _: u64, _: u64, _: u64| -> Option<u64> { None },
        )
    };
    match result {
        Err(HookingError::Signature(ArgError::OnStack { index })) => assert_eq!(index, on_stack),
        Err(other) => panic!("wrong error: {other}"),
        Ok(_) => panic!("installed a detour that can't read its arguments"),
    }
}

#[cfg(target_os = "linux")]
#[test]
fn by_name_typed_returns_an_unapplied_hook() {
    let _serial = serial();
    let mut hook = unsafe {
        Hook::create_typed_by_name(None, c"labs", |n: i64| -> Option<i64> {
            (n == -5).then_some(55)
        })
    }
    .unwrap();
    let labs = black_box(libc::labs as unsafe extern "C" fn(i64) -> i64);
    assert!(!hook.is_applied());
    assert_eq!(unsafe { labs(-5) }, 5);
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(unsafe { labs(-5) }, 55);
    unsafe { hook.remove_hook().unwrap() };
}

#[cfg(target_os = "linux")]
#[test]
fn hooks_a_libc_symbol_by_name() {
    let _serial = serial();
    let mut hook = unsafe {
        hooking::detour_typed_by_name(None, c"labs", |n: i64| -> Option<i64> {
            (n == -5).then_some(55)
        })
    }
    .unwrap();
    let labs = black_box(libc::labs as unsafe extern "C" fn(i64) -> i64);
    assert_eq!(unsafe { labs(-5) }, 55);
    assert_eq!(unsafe { labs(-6) }, 6);
    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(unsafe { labs(-5) }, 5);
}
