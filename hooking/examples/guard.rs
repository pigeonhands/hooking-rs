//! Scope a hook with a **guard**: `Guard::guard` applies any hook and returns a
//! `HookGuard` that removes it when dropped — so a hook lives exactly as long
//! as a value, and an early return or a panic still unhooks.

use std::hint::black_box;

use hooking::{Guard, Hook};

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn add(a: u64, b: u64) -> u64 {
    black_box(a) + black_box(b)
}

extern "C" fn multiply(a: u64, b: u64) -> u64 {
    a * b
}

fn call() -> u64 {
    black_box(add as extern "C" fn(u64, u64) -> u64)(3, 4)
}

fn main() {
    println!("before:       add(3, 4) = {}", call());
    {
        let hook = unsafe { Hook::create(add as *mut u8, multiply as *mut u8) }.unwrap();
        let guard = unsafe { hook.guard() }.unwrap(); // applied
        println!("guarded:      add(3, 4) = {}", call());
        println!(
            "  (the guard derefs to the hook: applied = {})",
            guard.is_applied()
        );
    } // dropped: removed
    println!("guard gone:   add(3, 4) = {}", call());

    // `unguard` keeps the hook applied and hands it back, no longer guarded.
    let hook = unsafe { Hook::create(add as *mut u8, multiply as *mut u8) }.unwrap();
    let mut hook = unsafe { hook.guard() }.unwrap().unguard();
    println!("unguarded:    add(3, 4) = {}", call());
    unsafe { hook.remove_hook().unwrap() };
    println!("removed:      add(3, 4) = {}", call());
}
