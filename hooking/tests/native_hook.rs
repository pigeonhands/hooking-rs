//! Native-backed detours (`HookBuilder::detour_native`, `detour_native_raw`,
//! `detour_native_typed`, `hooking::detour_native_typed`): signatures the save-registers
//! layer can't hook — stack arguments, structs by value, structs returned
//! through a hidden pointer, and x86's conventions.
#![cfg(feature = "native")]

use std::ptr::NonNull;

use std::ffi::c_void;
use std::hint::black_box;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use hooking::native::{NativeType, Signature, Struct, StructValue, Type, TypedFunction, Value};
use hooking::{HookBuilder, HookKind, NativeCall, NativeHook, NativeOutcome};

/// The tests patch code pages, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// Eight integer arguments: past the six System V and four Win64 registers,
/// and all on the stack on x86.
#[inline(never)]
extern "C" fn sum8(a: i64, b: i64, c: i64, d: i64, e: i64, f: i64, g: i64, h: i64) -> i64 {
    black_box(a) + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + 8 * black_box(h)
}

type Sum8 = extern "C" fn(i64, i64, i64, i64, i64, i64, i64, i64) -> i64;

fn call_sum8() -> i64 {
    black_box(sum8 as Sum8)(1, 2, 3, 4, 5, 6, 7, 8)
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
struct Vector3 {
    x: f32,
    y: f32,
    z: f32,
}

// SAFETY: Vector3 is repr(C) with exactly these fields.
unsafe impl NativeType for Vector3 {
    fn native_type() -> Type {
        vector3().into()
    }
}

fn vector3() -> Struct {
    Struct::builder()
        .field(Type::F32)
        .field(Type::F32)
        .field(Type::F32)
        .build()
}

/// A 12-byte float struct by value (in two SSE registers on System V, by
/// reference on Win64, on the stack on x86), then floats and ints after it.
#[inline(never)]
extern "C" fn teleport(this: *const c_void, position: Vector3, yaw: f32, a: i32, b: i32) -> f32 {
    black_box(this);
    black_box(position.z) + black_box(yaw) + a as f32 + 10.0 * b as f32
}

type Teleport = extern "C" fn(*const c_void, Vector3, f32, i32, i32) -> f32;

fn call_teleport(z: f32) -> f32 {
    let position = Vector3 { x: 1.0, y: 2.0, z };
    black_box(teleport as Teleport)(std::ptr::null(), position, 0.5, 3, 4)
}

/// 24 bytes, returned through a hidden pointer on every host.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
struct Triple {
    a: i64,
    b: i64,
    c: i64,
}

#[inline(never)]
extern "C" fn make_triple(seed: i64) -> Triple {
    let seed = black_box(seed);
    Triple {
        a: seed,
        b: seed * 2,
        c: seed * 3,
    }
}

fn call_make_triple(seed: i64) -> Triple {
    black_box(make_triple as extern "C" fn(i64) -> Triple)(seed)
}

fn triple() -> Struct {
    Struct::builder()
        .field(Type::I64)
        .field(Type::I64)
        .field(Type::I64)
        .build()
}

static ADD_RUNS: AtomicU64 = AtomicU64::new(0);

#[inline(never)]
extern "C" fn add(a: i32, b: i32) -> i32 {
    ADD_RUNS.fetch_add(1, Ordering::SeqCst);
    black_box(a) + black_box(b)
}

fn call_add(a: i32, b: i32) -> i32 {
    black_box(add as extern "C" fn(i32, i32) -> i32)(a, b)
}

#[inline(never)]
extern "C" fn negate(a: i32) -> i32 {
    -black_box(a) ^ black_box(0x5a5a)
}

fn call_negate(a: i32) -> i32 {
    black_box(negate as extern "C" fn(i32) -> i32)(a)
}

fn sum8_signature() -> Signature {
    Signature::builder()
        .args(std::iter::repeat_n(Type::I64, 8))
        .ret(Type::I64)
        .build()
        .unwrap()
}

#[test]
fn stack_arguments_are_read_and_forwarded() {
    let _serial = serial();
    let expected = call_sum8();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = Arc::clone(&seen);
    let mut hook = unsafe {
        HookBuilder::at(NonNull::new(sum8 as *mut c_void).unwrap()).detour_native(
            sum8_signature(),
            move |call: &NativeCall| {
                let args = call.args();
                *record.lock().unwrap() = (0..8).map(|i| args.get::<i64>(i)).collect::<Vec<_>>();
                match call.call_original() {
                    Value::I64(sum) => Value::I64(sum + 1000),
                    other => other,
                }
            },
        )
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(call_sum8(), expected + 1000);
    assert_eq!(*seen.lock().unwrap(), [1, 2, 3, 4, 5, 6, 7, 8]);
    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(call_sum8(), expected);
}

#[test]
fn the_original_runs_with_rewritten_arguments() {
    let _serial = serial();
    let mut hook = unsafe {
        HookBuilder::at(NonNull::new(sum8 as *mut c_void).unwrap()).detour_native(
            sum8_signature(),
            |call: &NativeCall| {
                // Only the last argument changes: h = 8 becomes 0.
                let mut args: Vec<Value> = (0..8).map(|i| call.args().value(i)).collect();
                args[7] = Value::I64(0);
                call.call_original_with(&args).unwrap()
            },
        )
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(call_sum8(), sum8(1, 2, 3, 4, 5, 6, 7, 0));
    unsafe { hook.remove_hook().unwrap() };
}

/// A resumable detour lets the original run, with the caller's arguments or
/// with others, or answers the call itself: after the hook where the
/// signature allows it (see `native_resume.rs`), and from inside it
/// elsewhere.
#[test]
fn a_resumable_detour_lets_the_original_run() {
    let _serial = serial();
    let (as_called, rewritten) = (call_sum8(), sum8(1, 2, 3, 4, 5, 6, 7, 0));
    let outcome = Arc::new(AtomicU64::new(0));
    let in_detour = Arc::clone(&outcome);
    let mut hook = unsafe {
        HookBuilder::at(NonNull::new(sum8 as *mut c_void).unwrap()).detour_native_resumable(
            sum8_signature(),
            move |call: &NativeCall| match in_detour.load(Ordering::SeqCst) {
                0 => NativeOutcome::Resume,
                1 => {
                    let mut args: Vec<Value> = (0..8).map(|i| call.args().value(i)).collect();
                    args[7] = Value::I64(0);
                    NativeOutcome::ResumeWith(args)
                }
                _ => NativeOutcome::Return(Value::I64(-1)),
            },
        )
    }
    .unwrap();
    assert_eq!(hook.is_frameless(), cfg!(target_arch = "x86_64"));
    assert_eq!(
        hook.is_frameless(),
        NativeHook::is_frameless_for(&sum8_signature())
    );
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(call_sum8(), as_called);
    outcome.store(1, Ordering::SeqCst);
    assert_eq!(call_sum8(), rewritten);
    outcome.store(2, Ordering::SeqCst);
    assert_eq!(call_sum8(), -1);
    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(call_sum8(), as_called);
}

/// What a detour resumes `sum8` at: a function of its signature.
extern "C" fn last_two(_: i64, _: i64, _: i64, _: i64, _: i64, _: i64, g: i64, h: i64) -> i64 {
    black_box(g) * 100 + h
}

/// A resumable detour hands the call to a function of the hooked function's
/// signature, with the caller's arguments or with others.
#[test]
fn a_resumable_detour_resumes_at_a_function() {
    let _serial = serial();
    let as_called = call_sum8();
    let rewrite = Arc::new(AtomicU64::new(0));
    let in_detour = Arc::clone(&rewrite);
    let elsewhere = last_two as Sum8 as usize;
    let mut hook = unsafe {
        HookBuilder::at(NonNull::new(sum8 as *mut c_void).unwrap()).detour_native_resumable(
            sum8_signature(),
            move |call: &NativeCall| match in_detour.load(Ordering::SeqCst) {
                0 => NativeOutcome::ResumeAt(elsewhere),
                _ => {
                    let mut args: Vec<Value> = (0..8).map(|i| call.args().value(i)).collect();
                    args[7] = Value::I64(55);
                    NativeOutcome::ResumeAtWith(elsewhere, args)
                }
            },
        )
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(call_sum8(), 708);
    rewrite.store(1, Ordering::SeqCst);
    assert_eq!(call_sum8(), 755);
    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(call_sum8(), as_called);
}

#[test]
fn a_struct_by_value_and_the_arguments_after_it() {
    let _serial = serial();
    let signature = Signature::builder()
        .args([
            Type::Pointer,
            vector3().into(),
            Type::F32,
            Type::I32,
            Type::I32,
        ])
        .ret(Type::F32)
        .build()
        .unwrap();
    let seen = Arc::new(Mutex::new(None));
    let record = Arc::clone(&seen);
    let mut hook = unsafe {
        HookBuilder::at(NonNull::new(teleport as *mut c_void).unwrap()).detour_native(
            signature,
            move |call: &NativeCall| {
                let position: Vector3 = call.args().get(1);
                let yaw: f32 = call.args().get(2);
                *record.lock().unwrap() = Some((position, yaw));
                // Move the call to z = 100 and let the original run.
                let mut moved = StructValue::zeroed(vector3());
                moved.set_field(0, Value::F32(position.x)).unwrap();
                moved.set_field(1, Value::F32(position.y)).unwrap();
                moved.set_field(2, Value::F32(100.0)).unwrap();
                let mut args: Vec<Value> = (0..5).map(|i| call.args().value(i)).collect();
                args[1] = Value::Struct(moved);
                call.call_original_with(&args).unwrap()
            },
        )
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(call_teleport(7.0), 100.0 + 0.5 + 3.0 + 40.0);
    let (position, yaw) = seen.lock().unwrap().unwrap();
    assert_eq!(
        position,
        Vector3 {
            x: 1.0,
            y: 2.0,
            z: 7.0
        }
    );
    assert_eq!(yaw, 0.5);
    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(call_teleport(7.0), 7.0 + 0.5 + 3.0 + 40.0);
}

#[test]
fn a_struct_returned_through_a_hidden_pointer() {
    let _serial = serial();
    let signature = Signature::builder()
        .arg(Type::I64)
        .ret(triple())
        .build()
        .unwrap();
    let mut hook = unsafe {
        HookBuilder::at(NonNull::new(make_triple as *mut c_void).unwrap()).detour_native(
            signature,
            |call: &NativeCall| {
                let Value::Struct(mut returned) = call.call_original() else {
                    panic!("make_triple returns a struct");
                };
                returned.set_field(2, Value::I64(-1)).unwrap();
                Value::Struct(returned)
            },
        )
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(call_make_triple(5), Triple { a: 5, b: 10, c: -1 });
    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(call_make_triple(5), Triple { a: 5, b: 10, c: 15 });
}

#[test]
fn typed_detours_get_a_typed_original() {
    let _serial = serial();
    let detour = |original: &TypedFunction<(i32, i32), i32>, a: i32, b: i32| -> i32 {
        let sum = unsafe { original.call((a, b)) };
        sum * 10
    };
    let hook =
        unsafe { hooking::detour_native_typed(NonNull::new(add as *mut c_void).unwrap(), detour) }
            .unwrap();
    assert!(hook.is_applied());
    let runs = ADD_RUNS.load(Ordering::SeqCst);
    assert_eq!(call_add(2, 3), 50);
    assert_eq!(ADD_RUNS.load(Ordering::SeqCst), runs + 1);
    // Applied: releasing it removes it first.
    unsafe { hook.release_quiescent().unwrap() };
    assert_eq!(call_add(2, 3), 5);
}

#[test]
fn a_typed_struct_argument() {
    let _serial = serial();
    let detour = |original: &TypedFunction<(*const c_void, Vector3, f32, i32, i32), f32>,
                  this: *const c_void,
                  position: Vector3,
                  yaw: f32,
                  a: i32,
                  b: i32|
     -> f32 {
        let doubled = Vector3 {
            z: position.z * 2.0,
            ..position
        };
        unsafe { original.call((this, doubled, yaw, a, b)) }
    };
    let mut hook = unsafe {
        HookBuilder::at(NonNull::new(teleport as *mut c_void).unwrap()).detour_native_typed(detour)
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(call_teleport(7.0), 14.0 + 0.5 + 3.0 + 40.0);
    unsafe { hook.remove_hook().unwrap() };
}

#[test]
fn a_panicking_detour_passes_the_call_through() {
    let _serial = serial();
    let signature = Signature::builder()
        .arg(Type::I32)
        .ret(Type::I32)
        .build()
        .unwrap();
    let expected = call_negate(9);
    let mut hook = unsafe {
        HookBuilder::at(NonNull::new(negate as *mut c_void).unwrap())
            .detour_native(signature, |_: &NativeCall| -> Value {
                panic!("detour failed")
            })
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(call_negate(9), expected);
    unsafe { hook.remove_hook().unwrap() };
}

#[test]
fn a_wrong_return_type_passes_the_call_through() {
    let _serial = serial();
    let signature = Signature::builder()
        .arg(Type::I32)
        .ret(Type::I32)
        .build()
        .unwrap();
    let expected = call_negate(4);
    let mut hook = unsafe {
        HookBuilder::at(NonNull::new(negate as *mut c_void).unwrap())
            .detour_native(signature, |_: &NativeCall| Value::F64(1.0))
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(call_negate(4), expected);
    unsafe { hook.remove_hook().unwrap() };
}

#[inline(never)]
extern "C" fn dropped_while_applied(a: i32) -> i32 {
    -black_box(a) ^ black_box(0x3c3c)
}

/// Dropping an applied hook changes nothing: calls keep running the detour,
/// also on a thread that calls the function the whole time.
#[test]
fn dropping_an_applied_hook_keeps_its_detour() {
    let _serial = serial();
    let call = || black_box(dropped_while_applied as extern "C" fn(i32) -> i32)(11);
    let signature = Signature::builder()
        .arg(Type::I32)
        .ret(Type::I32)
        .build()
        .unwrap();
    let expected = call();
    let stop = Arc::new(AtomicBool::new(false));
    let hammer = {
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut calls = 0u64;
            while !stop.load(Ordering::Relaxed) {
                let result = call();
                assert!(result == expected || result == 7, "{result}");
                calls += 1;
            }
            calls
        })
    };
    let mut hook = unsafe {
        HookBuilder::at(NonNull::new(dropped_while_applied as *mut c_void).unwrap())
            .detour_native(signature, |_: &NativeCall| Value::I32(7))
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    std::thread::sleep(std::time::Duration::from_millis(20));
    assert_eq!(call(), 7);
    drop(hook);
    // Reuse any memory the drop freed.
    let _churn: Vec<Vec<u8>> = (0..64).map(|_| vec![0xAB; 64]).collect();
    assert_eq!(call(), 7);
    std::thread::sleep(std::time::Duration::from_millis(20));
    stop.store(true, Ordering::Relaxed);
    assert!(hammer.join().unwrap() > 0);
}

#[test]
fn into_hook_keeps_the_detour() {
    let _serial = serial();
    let signature = Signature::builder()
        .arg(Type::I32)
        .ret(Type::I32)
        .build()
        .unwrap();
    let expected = call_negate(3);
    let hook = unsafe {
        HookBuilder::at(NonNull::new(negate as *mut c_void).unwrap())
            .detour_native(signature, |_: &NativeCall| Value::I32(77))
    }
    .unwrap();
    let mut hook = hook.into_hook();
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(call_negate(3), 77);
    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(call_negate(3), expected);
}

#[test]
fn native_hooks_apply_together() {
    let _serial = serial();
    let mut sum = unsafe {
        HookBuilder::at(NonNull::new(sum8 as *mut c_void).unwrap())
            .detour_native(sum8_signature(), |_: &NativeCall| Value::I64(-8))
    }
    .unwrap();
    let mut negated = unsafe {
        HookBuilder::at(NonNull::new(negate as *mut c_void).unwrap()).detour_native(
            Signature::builder()
                .arg(Type::I32)
                .ret(Type::I32)
                .build()
                .unwrap(),
            |_: &NativeCall| Value::I32(-1),
        )
    }
    .unwrap();
    unsafe { hooking::apply_all(&mut [&mut sum, &mut negated]).unwrap() };
    assert_eq!((call_sum8(), call_negate(1)), (-8, -1));
    unsafe { hooking::remove_all(&mut [&mut sum, &mut negated]).unwrap() };
    assert!(!sum.is_applied() && !negated.is_applied());
}

/// x86's other conventions, which the save-registers layer doesn't cover.
#[cfg(target_arch = "x86")]
mod x86 {
    use super::*;
    use hooking::native::CallConv;

    #[inline(never)]
    extern "stdcall" fn scaled(a: i32, b: i32, c: i32) -> i32 {
        black_box(a) * 100 + black_box(b) * 10 + black_box(c)
    }

    #[inline(never)]
    extern "fastcall" fn mixed(a: i32, b: i32, c: i32) -> i32 {
        black_box(a) * 100 + black_box(b) * 10 + black_box(c)
    }

    #[inline(never)]
    extern "thiscall" fn method(this: *const i32, a: i32) -> i32 {
        let base = unsafe { *black_box(this) };
        base + black_box(a)
    }

    fn three(conv: CallConv) -> Signature {
        Signature::builder()
            .conv(conv)
            .args(std::iter::repeat_n(Type::I32, 3))
            .ret(Type::I32)
            .build()
            .unwrap()
    }

    /// Adds 1 to the first argument, then calls the original.
    fn bump_first(call: &NativeCall) -> Value {
        let mut args: Vec<Value> = (0..call.args().len())
            .map(|i| call.args().value(i))
            .collect();
        args[0] = Value::I32(call.args().get::<i32>(0) + 1);
        call.call_original_with(&args).unwrap()
    }

    #[test]
    fn stdcall() {
        let _serial = serial();
        let mut hook = unsafe {
            HookBuilder::at(NonNull::new(scaled as *mut c_void).unwrap())
                .detour_native(three(CallConv::Stdcall), bump_first)
        }
        .unwrap();
        unsafe { hook.apply_hook().unwrap() };
        let f = black_box(scaled as extern "stdcall" fn(i32, i32, i32) -> i32);
        assert_eq!(f(1, 2, 3), 223);
        unsafe { hook.remove_hook().unwrap() };
        assert_eq!(f(1, 2, 3), 123);
    }

    #[test]
    fn fastcall() {
        let _serial = serial();
        let mut hook = unsafe {
            HookBuilder::at(NonNull::new(mixed as *mut c_void).unwrap())
                .detour_native(three(CallConv::Fastcall), bump_first)
        }
        .unwrap();
        unsafe { hook.apply_hook().unwrap() };
        let f = black_box(mixed as extern "fastcall" fn(i32, i32, i32) -> i32);
        assert_eq!(f(1, 2, 3), 223);
        unsafe { hook.remove_hook().unwrap() };
        assert_eq!(f(1, 2, 3), 123);
    }

    #[test]
    fn thiscall() {
        let _serial = serial();
        let signature = Signature::builder()
            .conv(CallConv::Thiscall)
            .args([Type::Pointer, Type::I32])
            .ret(Type::I32)
            .build()
            .unwrap();
        let mut hook = unsafe {
            HookBuilder::at(NonNull::new(method as *mut c_void).unwrap()).detour_native(
                signature,
                |call: &NativeCall| match call.call_original() {
                    Value::I32(result) => Value::I32(result * 2),
                    other => other,
                },
            )
        }
        .unwrap();
        unsafe { hook.apply_hook().unwrap() };
        let value = 40;
        let f = black_box(method as extern "thiscall" fn(*const i32, i32) -> i32);
        assert_eq!(f(&value, 2), 84);
        unsafe { hook.remove_hook().unwrap() };
        assert_eq!(f(&value, 2), 42);
    }
}
