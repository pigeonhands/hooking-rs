//! Hooks libc's `puts` with `Hook::by_name`.
//!
//! On x86_64 the hook reads the original `puts` with
//! `hooking::original_function_ptr`. x86 has no registers to spare for that,
//! so there the original is stored in a `OnceLock` when the hook is created.

use std::ffi::CStr;

use hooking::Hook;

type PutsFn = extern "C" fn(*const i8) -> std::ffi::c_int;

#[cfg(not(target_arch = "x86_64"))]
/// The original `puts`, set once the hook has been created.
static ORIGINAL_PUTS: std::sync::OnceLock<PutsFn> = std::sync::OnceLock::new();

/// The original `puts`. On x86_64 this must be called first thing in the hook,
/// and is inlined so nothing runs before it reads the registers.
#[inline(always)]
fn original_puts() -> PutsFn {
    #[cfg(target_arch = "x86_64")]
    {
        let original = hooking::original_function_ptr().expect("called from the hook");
        unsafe { std::mem::transmute(original.as_ptr()) }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        *ORIGINAL_PUTS.get().expect("set before the hook is applied")
    }
}

unsafe extern "C" fn hooked_puts(s: *const i8) -> std::ffi::c_int {
    let original_puts = original_puts();
    let param_s = unsafe { CStr::from_ptr(s) };

    println!(
        "Hooked function param: {:?} | Original fn restore jump: {:?}",
        param_s, original_puts
    );

    original_puts(c"Call original puts restore detour".as_ptr())
}

fn main() {
    let mut hook = unsafe { Hook::by_name(None, c"puts", hooked_puts as *mut u8).unwrap() };

    #[cfg(not(target_arch = "x86_64"))]
    {
        let original: PutsFn = unsafe { std::mem::transmute(hook.original_function().as_ptr()) };
        ORIGINAL_PUTS.set(original).unwrap();
    }

    unsafe {
        hook.apply_hook().unwrap();
    }

    #[cfg(target_os = "linux")]
    unsafe {
        libc::puts(c"Am i hooked?".as_ptr());
    }
}
