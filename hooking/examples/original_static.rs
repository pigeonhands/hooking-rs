//! A raw detour that calls the original through an `Original` static.
//!
//! `hooking::detour_raw` sets the `Original` before the hook is applied, so
//! the detour finds it from its very first call, on any thread. Reading it
//! is a single load, it works on x86 as well as x86_64, and it doesn't
//! depend on registers surviving the detour's entry code as
//! `original_function_ptr` does.

use std::ffi::c_void;
use std::hint::black_box;
use std::ptr::NonNull;

use hooking::Original;

type AddFn = extern "C" fn(u64, u64) -> u64;

/// The original `add`, for `add_twice` to call.
static ADD: Original<AddFn> = Original::new();

#[inline(never)]
extern "C" fn add(a: u64, b: u64) -> u64 {
    black_box(a) + black_box(b)
}

extern "C" fn add_twice(a: u64, b: u64) -> u64 {
    // Set before the hook was applied, so it is there for every call.
    let add = unsafe { ADD.get() };
    add(a, b) + add(a, b)
}

fn main() {
    let call = black_box(add as AddFn);
    println!("before hooking: add(6, 7) = {}", call(6, 7));

    let target = NonNull::new(add as *mut c_void).unwrap();
    let destination = NonNull::new(add_twice as *mut c_void).unwrap();
    // Creates the hook, stores its original in `ADD`, then applies it.
    let mut hook = unsafe { hooking::detour_raw(target, destination, Some(&ADD)) }.unwrap();
    println!("hooked: add(6, 7) = {}", call(6, 7));

    // The original is callable from outside the detour too.
    let original = unsafe { ADD.get() };
    println!("the original, called directly: {}", original(6, 7));

    unsafe { hook.remove_hook().unwrap() };
    println!("unhooked: add(6, 7) = {}", call(6, 7));
}
