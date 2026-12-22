//! Reach the original function from inside a hook with
//! `hooking::original_function_ptr`, without storing it anywhere.
//!
//! On x86_64 the hook's trampoline passes the original function in r10 (with
//! a checksum in r11), so the hook can read it back. It must be read first
//! thing in the hook, before anything else can overwrite those registers.

// Hooks that pass the original in registers, and save-registers hooks,
// are x86_64 only.

#[cfg(target_arch = "x86_64")]
mod example {
    use std::ffi::c_void;
    use std::hint::black_box;
    use std::ptr::NonNull;

    use hooking::Hook;

    type MultiplyFn = extern "C" fn(u64, u64) -> u64;

    #[inline(never)]
    #[unsafe(no_mangle)]
    pub extern "C" fn multiply(a: u64, b: u64) -> u64 {
        println!("  multiply({a}, {b})");
        a * b
    }

    extern "C" fn hooked_multiply(a: u64, b: u64) -> u64 {
        // Read the original function before doing anything else.
        let original = hooking::original_function_ptr().expect("called from the hook");
        let original: MultiplyFn = unsafe { std::mem::transmute(original.as_ptr()) };

        println!("  hooked_multiply({a}, {b}), calling the original");
        let result = original(a, b);
        println!("  the original returned {result}, returning {}", result + 1);
        result + 1
    }

    pub fn main() {
        // Outside a hook, r10 and r11 don't hold a matching checksum.
        assert!(hooking::original_function_ptr().is_none());

        let mut hook = unsafe {
            Hook::create(
                NonNull::new(multiply as *mut c_void).unwrap(),
                NonNull::new(hooked_multiply as *mut c_void).unwrap(),
            )
            .unwrap()
        };

        println!("before hooking: {}", multiply(black_box(6), black_box(7)));

        unsafe { hook.apply_hook().unwrap() };
        println!("hooked: {}", multiply(black_box(6), black_box(7)));

        unsafe { hook.remove_hook().unwrap() };
        println!("unhooked: {}", multiply(black_box(6), black_box(7)));
    }
}

#[cfg(target_arch = "x86_64")]
fn main() {
    example::main();
}

#[cfg(not(target_arch = "x86_64"))]
fn main() {
    println!("original_function_ptr needs x86_64");
}
