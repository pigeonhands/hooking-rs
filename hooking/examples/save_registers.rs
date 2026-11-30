//! Hook a function without writing a detour of its signature, using
//! `Hook::create_save_registers`.
//!
//! The trampoline saves every argument register and calls one dispatch
//! function with pointers to them. The dispatch function can read and
//! rewrite the arguments, then either pass through to the original, return
//! a value of its own, or call the original itself with
//! `call_with_saved_regs`.
//!
//! The saved registers are the System V ones (rdi, rsi, rdx, rcx, r8, r9 and
//! xmm0-xmm7), so this example only runs on linux x86_64. Only one dispatch
//! function is in use at a time; the `original` argument tells hooks apart.

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod example {
    use std::hint::black_box;

    use hooking::{DispatchResult, Hook, SavedRegs, call_with_saved_regs};

    /// `x` is passed in rdi (integer register 0) and `factor` in xmm0 (SSE
    /// register 0). The result is returned in xmm0.
    #[inline(never)]
    #[unsafe(no_mangle)]
    pub extern "C" fn scale(x: u64, factor: f64) -> f64 {
        println!("    scale({x}, {factor})");
        x as f64 * factor
    }

    extern "C" fn dispatch(
        original: usize,
        int_regs: *mut u64,
        sse_regs: *mut [u8; 16],
        result: *mut DispatchResult,
    ) {
        let regs = SavedRegs { int_regs, sse_regs };
        let x = regs.read_int(0);
        let factor = regs.read_f64(0);
        println!("  dispatch: scale({x}, {factor})");

        let outcome = match x {
            // Return a value of our own, without calling the original.
            0 => {
                println!("  returning -1 instead");
                DispatchResult::override_float(-1.0)
            }
            // Rewrite an argument, then let the original run.
            13 => {
                println!("  replacing 13 with 12, then passing through");
                regs.write_int(0, 12);
                DispatchResult::passthrough()
            }
            // Call the original ourselves and change what it returned.
            _ => {
                let returned = unsafe { call_with_saved_regs(original, int_regs, sse_regs) };
                println!("  the original returned {}, adding 0.5", returned.float_val);
                DispatchResult::override_float(returned.float_val + 0.5)
            }
        };
        unsafe { *result = outcome };
    }

    pub fn main() {
        let mut hook = unsafe { Hook::create_save_registers(scale as *mut u8, dispatch).unwrap() };

        let call = |x: u64| {
            let result = scale(black_box(x), black_box(2.0));
            println!("scale({x}, 2.0) = {result}\n");
        };

        unsafe { hook.apply_hook().unwrap() };
        call(0);
        call(13);
        call(5);

        unsafe { hook.remove_hook().unwrap() };
        println!("unhooked:");
        call(5);
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    example::main();
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    println!("this example needs linux on x86_64");
}
