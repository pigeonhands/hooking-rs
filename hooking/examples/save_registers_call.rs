//! Hook a function through a **signature**, with
//! `HookBuilder::detour_save_registers_call`.
//!
//! A `Signature` lists each argument's class and the return class; it works
//! out which saved register every argument is in, by the platform's calling
//! convention. The detour gets a `Call`: it reads and rewrites arguments by
//! position, can run the original once with `call_original_forwarded_raw`,
//! and returns an `Outcome` — pass through, or return a value of its own. A float return is
//! put in `xmm0`, an integer or pointer in `rax`.
//!
//! Compare `save_registers.rs`, which hooks the same `scale` with raw registers
//! and has to know which register `factor` is in on each platform.

// Hooks that pass the original in registers, and save-registers hooks,
// are x86_64 only.

#[cfg(target_arch = "x86_64")]
mod example {
    use std::ffi::c_void;
    use std::ffi::{CStr, c_char};
    use std::hint::black_box;
    use std::ptr::NonNull;
    use std::sync::atomic::{AtomicU32, Ordering};

    use hooking::{ArgClass, ArgValue, HookBuilder, Outcome, ReturnClass, ReturnValue, Signature};

    /// How many times `scale`'s own body ran.
    static SCALE_RUNS: AtomicU32 = AtomicU32::new(0);

    #[inline(never)]
    #[unsafe(no_mangle)]
    pub extern "C" fn scale(x: u64, factor: f64) -> f64 {
        SCALE_RUNS.fetch_add(1, Ordering::Relaxed);
        println!("    scale({x}, {factor})");
        x as f64 * factor
    }

    #[inline(never)]
    #[unsafe(no_mangle)]
    pub extern "C" fn greeting(polite: u64) -> *const c_char {
        if black_box(polite) != 0 {
            c"good day".as_ptr()
        } else {
            c"hi".as_ptr()
        }
    }

    fn call_scale(x: u64) {
        let before = SCALE_RUNS.load(Ordering::Relaxed);
        let result = scale(black_box(x), black_box(2.0));
        let runs = SCALE_RUNS.load(Ordering::Relaxed) - before;
        println!("scale({x}, 2.0) = {result}  (the original ran {runs} time(s))\n");
    }

    fn call_greeting(polite: u64) {
        let text = unsafe { CStr::from_ptr(greeting(black_box(polite))) };
        println!("greeting({polite}) = {text:?}\n");
    }

    pub fn main() {
        // scale(u64 x, double factor) -> double
        let sig = Signature::new([ArgClass::Int, ArgClass::F64], ReturnClass::F64);
        let mut scale_hook =
            unsafe {
                HookBuilder::at(NonNull::new(scale as *mut c_void).unwrap())
                    .detour_save_registers_call(sig, |call| {
                        let (Some(ArgValue::Int(x)), Some(ArgValue::F64(factor))) =
                            (call.arg(0), call.arg(1))
                        else {
                            return Outcome::Passthrough;
                        };
                        println!("  detour: scale({x}, {factor})");
                        match x {
                            // Return a value of our own, without running the original.
                            0 => {
                                println!("  returning -1 instead");
                                Outcome::Return(ReturnValue::F64(-1.0))
                            }
                            // Rewrite an argument, then let the original run.
                            13 => {
                                println!("  replacing 13 with 12, then passing through");
                                call.set_arg(0, ArgValue::Int(12)).unwrap();
                                Outcome::Passthrough
                            }
                            // Run the original ourselves and look at its result. Passing
                            // through afterwards returns that result: the original doesn't
                            // run a second time.
                            7 => {
                                let returned = call.call_original_forwarded_raw();
                                println!("  the original returned {returned:?}, keeping it");
                                Outcome::Passthrough
                            }
                            // Run the original and change what it returned.
                            _ => match call.call_original_forwarded_raw() {
                                ReturnValue::F64(r) => {
                                    println!("  the original returned {r}, adding 0.5");
                                    Outcome::Return(ReturnValue::F64(r + 0.5))
                                }
                                _ => Outcome::Passthrough,
                            },
                        }
                    })
            }
            .unwrap();

        // greeting(u64 polite) -> const char*: a pointer return, in rax.
        let sig = Signature::new([ArgClass::Int], ReturnClass::Ptr);
        let mut greeting_hook = unsafe {
            HookBuilder::at(NonNull::new(greeting as *mut c_void).unwrap())
                .detour_save_registers_call(sig, |call| match call.arg(0) {
                    Some(ArgValue::Int(0)) => {
                        println!("  detour: making greeting(0) polite");
                        Outcome::Return(ReturnValue::Ptr(c"how do you do".as_ptr() as usize))
                    }
                    _ => Outcome::Passthrough,
                })
        }
        .unwrap();

        unsafe { scale_hook.apply_hook().unwrap() };
        unsafe { greeting_hook.apply_hook().unwrap() };
        call_scale(0);
        call_scale(13);
        call_scale(7);
        call_scale(5);
        call_greeting(0);
        call_greeting(1);

        unsafe { scale_hook.remove_hook().unwrap() };
        unsafe { greeting_hook.remove_hook().unwrap() };
        println!("unhooked:");
        call_scale(5);
        call_greeting(0);
    }
}

#[cfg(target_arch = "x86_64")]
fn main() {
    example::main();
}

#[cfg(not(target_arch = "x86_64"))]
fn main() {
    println!("save_registers_call needs x86_64");
}
