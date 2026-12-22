//! `Guard::guard` / `HookGuard`: a hook removed when its guard is dropped.

use std::ffi::c_void;
use std::ptr::NonNull;

use std::hint::black_box;
use std::sync::{Mutex, MutexGuard};

use hooking::{Guard, Hook, MiniHook};

/// The tests patch code pages, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

#[inline(never)]
extern "C" fn target(a: u64) -> u64 {
    black_box(a)
}

extern "C" fn plus_one(a: u64) -> u64 {
    a + 1
}

fn call(a: u64) -> u64 {
    black_box(target as extern "C" fn(u64) -> u64)(a)
}

fn hook() -> Hook<'static> {
    unsafe {
        Hook::create(
            NonNull::new(target as *mut c_void).unwrap(),
            NonNull::new(plus_one as *mut c_void).unwrap(),
        )
    }
    .unwrap()
}

#[test]
fn dropping_the_guard_removes_the_hook() {
    let _serial = serial();
    {
        let guard = unsafe { hook().guard() }.unwrap();
        assert!(guard.is_applied());
        assert_eq!(call(1), 2);
    }
    assert_eq!(call(1), 1);
}

#[test]
fn guarding_an_applied_hook_keeps_it_applied() {
    let _serial = serial();
    let mut applied = hook();
    unsafe { applied.apply_hook() }.unwrap();
    let guard = unsafe { applied.guard() }.unwrap();
    assert_eq!(call(1), 2);
    drop(guard);
    assert_eq!(call(1), 1);
}

#[test]
fn unguard_leaves_the_hook_applied() {
    let _serial = serial();
    let mut hook = unsafe { hook().guard() }.unwrap().unguard();
    assert!(hook.is_applied());
    assert_eq!(call(1), 2);
    unsafe { hook.remove_hook() }.unwrap();
    assert_eq!(call(1), 1);
}

#[test]
fn remove_returns_the_removed_hook() {
    let _serial = serial();
    let guard = unsafe { hook().guard() }.unwrap();
    let hook = unsafe { guard.remove() }.unwrap();
    assert!(!hook.is_applied());
    assert_eq!(call(1), 1);
}

#[test]
fn guards_any_hook_kind() {
    let _serial = serial();
    let mini = unsafe {
        MiniHook::create(
            NonNull::new(target as *mut c_void).unwrap(),
            NonNull::new(plus_one as *mut c_void).unwrap(),
        )
    }
    .unwrap();
    let guards: Vec<Box<dyn std::any::Any>> = vec![Box::new(unsafe { mini.guard() }.unwrap())];
    assert_eq!(call(1), 2);
    drop(guards);
    assert_eq!(call(1), 1);
}

#[cfg(target_arch = "x86_64")]
#[test]
fn a_guarded_closure_hook_is_removed_and_keeps_its_closure() {
    use hooking::{ArgClass, HookBuilder, Outcome, ReturnClass, ReturnValue, Signature};
    let _serial = serial();
    let captured = std::sync::Arc::new(());
    let held = captured.clone();
    let sig = Signature::new([ArgClass::Int], ReturnClass::Int);
    let guard = unsafe {
        HookBuilder::at(NonNull::new(target as *mut c_void).unwrap())
            .detour_save_registers_call(sig, move |_| {
                let _ = &held;
                Outcome::Return(ReturnValue::Int(7))
            })
            .unwrap()
            .guard()
    }
    .unwrap();
    assert_eq!(call(1), 7);
    let hook = unsafe { guard.remove() }.unwrap();
    assert_eq!(call(1), 1);
    // A call may still be running a removed hook's closure, so it is kept
    // until the caller says none is.
    assert_eq!(std::sync::Arc::strong_count(&captured), 2);
    unsafe { hook.release_quiescent().unwrap() };
    assert_eq!(std::sync::Arc::strong_count(&captured), 1);
}

/// The guard derefs mutably to its hook, so a guarded hook's detour can be
/// swapped while it is live.
#[cfg(target_arch = "x86_64")]
#[test]
fn a_guarded_hook_is_reachable_mutably() {
    use hooking::{ArgClass, HookBuilder, Outcome, ReturnClass, ReturnValue, Signature};
    let _serial = serial();
    let sig = || Signature::new([ArgClass::Int], ReturnClass::Int);
    let mut guard = unsafe {
        HookBuilder::at(NonNull::new(target as *mut c_void).unwrap())
            .detour_save_registers_call(sig(), |_| Outcome::Return(ReturnValue::Int(7)))
            .unwrap()
            .guard()
    }
    .unwrap();
    assert_eq!(call(1), 7);
    unsafe { guard.set_call_detour(sig(), |_| Outcome::Return(ReturnValue::Int(8))) }.unwrap();
    assert_eq!(call(1), 8);
    drop(guard);
    assert_eq!(call(1), 1);
}

/// A removal that fails hands the hook back, still applied, with the error.
#[test]
fn a_failed_remove_returns_the_hook() {
    let _serial = serial();
    let guard = unsafe { hook().guard() }.unwrap();
    // A second hook over the first changes the bytes the first wrote.
    let mut over = hook();
    unsafe { over.apply_hook().unwrap() };

    let (error, mut under) = unsafe { guard.remove() }.unwrap_err();
    assert!(matches!(
        error,
        hooking::error::HookingError::PatchChanged { .. }
    ));
    assert!(under.is_applied());

    unsafe { over.remove_hook().unwrap() };
    assert_eq!(call(1), 2);
    unsafe { under.remove_hook().unwrap() };
    assert_eq!(call(1), 1);
}
