//! Hook a function with a **closure** detour, using
//! `HookBuilder::save_registers_fn`. The closure captures state, reads the
//! saved argument registers through [`Dispatch`], and overrides the return —
//! no global dispatch table, and the hook owns the closure.

use std::hint::black_box;

use hooking::{Dispatch, DispatchResult, HookBuilder};

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn add(a: u64, b: u64) -> u64 {
    a + b
}

fn main() {
    let bias = 100u64; // captured by the detour

    // `save_registers_fn` returns a `SavedRegisterHook` that owns the closure
    // and derefs to `Hook`, so `apply_hook` / `remove_hook` work directly.
    let mut hook = unsafe {
        HookBuilder::at(add as *mut u8).save_registers_fn(move |d: Dispatch| {
            let a = d.regs.read_int(0);
            let b = d.regs.read_int(1);
            println!("  add({a}, {b}) hooked; returning a + b + {bias}");
            DispatchResult::OverrideInt(a + b + bias)
        })
    }
    .expect("install closure hook");

    unsafe { hook.apply_hook().unwrap() };
    let r = add(black_box(2), black_box(3));
    println!("add(2, 3) = {r}");
    assert_eq!(r, 2 + 3 + 100);

    unsafe { hook.remove_hook().unwrap() };
    let r = add(black_box(2), black_box(3));
    println!("unhooked: add(2, 3) = {r}");
    assert_eq!(r, 5);

    println!("ok");
}
