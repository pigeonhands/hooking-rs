//! A native detour that lets the original run *after* the hook
//! (`HookBuilder::detour_native_resumable`): with the caller's arguments,
//! or with rewritten ones, the one on the stack included.
//!
//! On x86_64 nothing of the hook is on the stack while the original runs,
//! so a panic it throws unwinds to the caller, which catches it. A detour
//! that called the original itself would have the hook's frames under it,
//! which nothing can unwind through.
//!
//! `cargo run -p hooking --features native --example native_resume`

use std::ffi::c_void;
use std::hint::black_box;
use std::panic::catch_unwind;
use std::ptr::NonNull;

use hooking::native::{Signature, Type, Value};
use hooking::{HookBuilder, NativeCall, NativeHook, NativeOutcome};

type Average = extern "C-unwind" fn(i64, i64, i64, i64, i64, i64, i64) -> i64;

/// The average of six numbers, in units of `unit`: the seventh argument,
/// which is passed on the stack.
#[inline(never)]
extern "C-unwind" fn average(a: i64, b: i64, c: i64, d: i64, e: i64, f: i64, unit: i64) -> i64 {
    if black_box(unit) == 0 {
        panic!("no unit");
    }
    (a + b + c + d + e + f) / 6 / unit
}

fn main() -> hooking::Result<()> {
    let call = black_box(average as Average);
    let signature = Signature::builder()
        .args(vec![Type::I64; 7])
        .ret(Type::I64)
        .build()?;
    println!(
        "resumed with no frame of the hook's: {}",
        NativeHook::is_frameless_for(&signature)
    );

    let target = NonNull::new(average as *mut c_void).unwrap();
    let mut hook = unsafe {
        HookBuilder::at(target).detour_native_resumable(signature, |call: &NativeCall| {
            let unit: i64 = call.args().get(6);
            match unit {
                // Answer the call here: the original doesn't run.
                -1 => NativeOutcome::Return(Value::I64(0)),
                // Let the original run with the arguments as they are.
                0 | 1 => NativeOutcome::Resume,
                // Let it run with others: the unit halved, in the caller's
                // stack slot, where the original reads it.
                _ => {
                    let mut arguments: Vec<Value> = (0..7).map(|i| call.args().value(i)).collect();
                    arguments[6] = Value::I64(unit / 2);
                    NativeOutcome::ResumeWith(arguments)
                }
            }
        })?
    };
    unsafe { hook.apply_hook()? };

    println!("unit -1: {}", call(60, 60, 60, 60, 60, 60, -1));
    assert_eq!(call(60, 60, 60, 60, 60, 60, -1), 0);
    println!("unit 1:  {}", call(60, 60, 60, 60, 60, 60, 1));
    assert_eq!(call(60, 60, 60, 60, 60, 60, 1), 60);
    println!(
        "unit 10: {} (run with unit 5)",
        call(60, 60, 60, 60, 60, 60, 10)
    );
    assert_eq!(call(60, 60, 60, 60, 60, 60, 10), 12);

    if hook.is_frameless() {
        // The original panics with only its caller under it.
        let caught = catch_unwind(|| call(60, 60, 60, 60, 60, 60, 0));
        println!("unit 0 panicked and was caught: {}", caught.is_err());
        assert!(caught.is_err());
    }

    unsafe { hook.remove_hook()? };
    assert_eq!(call(60, 60, 60, 60, 60, 60, 10), 6);
    println!("ok");
    Ok(())
}
