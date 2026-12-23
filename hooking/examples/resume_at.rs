//! `DispatchResult::ResumeAt`: a save-registers detour that wants to run the
//! original and change its result, without calling it from inside the hook.
//!
//! The dispatch names a function to resume at. That function is entered as
//! the hooked one was (same arguments, same stack, the caller's return
//! address) and is handed the hook's original, which it calls itself. No
//! frame of the hook's is on the stack by then, so when the original
//! unwinds, here with a panic, it unwinds through ordinary code only and the
//! caller catches it. Had the dispatch called the original
//! (`call_with_saved_regs`), the hook's own frames would be in the way.

#[cfg(target_arch = "x86_64")]
mod example {
    use std::ffi::c_void;
    use std::hint::black_box;
    use std::panic::catch_unwind;
    use std::ptr::NonNull;

    use hooking::{Dispatch, DispatchResult, HookBuilder};

    type Divide = extern "C-unwind" fn(u64, u64) -> u64;

    #[inline(never)]
    extern "C-unwind" fn divide(a: u64, b: u64) -> u64 {
        if black_box(b) == 0 {
            panic!("{a} / 0");
        }
        a / b
    }

    /// Resumed at in place of `divide`: runs the original and rounds its
    /// result up.
    extern "C-unwind" fn divide_rounding_up(a: u64, b: u64) -> u64 {
        // First thing, as in a raw detour: the original is in r10.
        let original = hooking::original_function_ptr().expect("entered from the hook");
        let original: Divide = unsafe { std::mem::transmute(original.as_ptr()) };
        let quotient = original(a, b);
        quotient + u64::from(!a.is_multiple_of(b))
    }

    pub fn main() {
        let call = black_box(divide as Divide);
        let target = NonNull::new(divide as *mut c_void).unwrap();
        let mut hook = unsafe {
            HookBuilder::at(target).detour_save_registers_fn(|dispatch: Dispatch| {
                // Small numerators are left alone; the rest are rounded up.
                if dispatch.regs.read_int(0) < 10 {
                    return DispatchResult::Passthrough;
                }
                DispatchResult::ResumeAt(divide_rounding_up as *const () as usize)
            })
        }
        .unwrap();
        unsafe { hook.apply_hook().unwrap() };

        println!("divide(7, 2)  = {} (passed through)", call(7, 2));
        assert_eq!(call(7, 2), 3);
        println!("divide(17, 2) = {} (rounded up)", call(17, 2));
        assert_eq!(call(17, 2), 9);

        // The original panics under the function resumed at, and under
        // nothing of the hook's: the panic reaches this caller.
        let caught = catch_unwind(|| call(17, 0));
        println!("divide(17, 0) panicked and was caught: {}", caught.is_err());
        assert!(caught.is_err());

        unsafe { hook.remove_hook().unwrap() };
        assert_eq!(call(17, 2), 8);
        println!("ok");
    }
}

#[cfg(target_arch = "x86_64")]
fn main() {
    example::main();
}

#[cfg(not(target_arch = "x86_64"))]
fn main() {
    println!("resume_at needs x86_64");
}
