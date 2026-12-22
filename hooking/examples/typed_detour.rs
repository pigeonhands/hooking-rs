//! Typed detours: the closure's parameter and return types are the hooked
//! function's signature, so arguments arrive as ordinary Rust values.
//!
//! - `hooking::detour_typed(target, |a: u64, b: u64| ...)` hooks by address and
//!   applies the hook.
//! - A leading `call: &Call` parameter gives the call itself: run the original
//!   with the caller's arguments (at most once) or with new ones
//!   (`call.call_original((a, b))`), or rewrite an argument.
//! - `Some(value)` returns `value`; `None` lets the original run, or returns
//!   what `call.call_original_forwarded()` already got.
//! - `hooking::detour_typed_by_name(None, c"symbol", ...)` hooks an exported function.

// Hooks that pass the original in registers, and save-registers hooks,
// are x86_64 only.

#[cfg(target_arch = "x86_64")]
mod example {
    use std::ffi::c_void;
    use std::hint::black_box;
    use std::ptr::NonNull;

    use hooking::{Call, Guard};

    #[inline(never)]
    extern "C" fn add(a: u64, b: u64) -> u64 {
        black_box(a) + black_box(b)
    }

    #[inline(never)]
    extern "C" fn area(width: f32, height: f32) -> f32 {
        black_box(width) * black_box(height)
    }

    fn call_add(a: u64, b: u64) -> u64 {
        black_box(add as extern "C" fn(u64, u64) -> u64)(a, b)
    }

    fn call_area(width: f32, height: f32) -> f32 {
        black_box(area as extern "C" fn(f32, f32) -> f32)(width, height)
    }

    pub fn main() {
        // Arguments only: answer some calls, and let the rest through.
        let bias = 100;
        let mut hook = unsafe {
            hooking::detour_typed(
                NonNull::new(add as *mut c_void).unwrap(),
                move |a: u64, b: u64| {
                    if a == 0 { None } else { Some(a + b + bias) }
                },
            )
        }
        .expect("hook add");
        println!("args only:     add(2, 3) = {}", call_add(2, 3));
        println!("passed through: add(0, 3) = {}", call_add(0, 3));
        assert_eq!(call_add(2, 3), 105);
        assert_eq!(call_add(0, 3), 3);

        // With the call: run the original, then keep or change its result. Swap
        // the detour in place, on the same hook.
        unsafe {
            hook.set_typed_detour(|call: &Call, a: u64, b: u64| -> Option<u64> {
                let sum = call.call_original_forwarded::<u64>();
                println!("  add({a}, {b}): the original returned {sum}");
                if sum > 10 { Some(10) } else { None } // None: return `sum`, without running it again
            })
        }
        .unwrap();
        println!("clamped:       add(2, 3) = {}", call_add(2, 3));
        let clamped = call_add(8, 9);
        println!("clamped:       add(8, 9) = {clamped}");
        assert_eq!(clamped, 10);

        // Run the original with arguments of our own: once per half, summed.
        unsafe {
            hook.set_typed_detour(|call: &Call, a: u64, b: u64| -> Option<u64> {
                let first: u64 = call.call_original((a / 2, b / 2)).ok()?;
                let second: u64 = call.call_original((a - a / 2, b - b / 2)).ok()?;
                Some(first * 100 + second)
            })
        }
        .unwrap();
        let halves = call_add(5, 9);
        println!("halves:        add(5, 9) = {halves}");
        assert_eq!(halves, 608);
        unsafe { hook.remove_hook().unwrap() };
        println!("removed:       add(8, 9) = {}", call_add(8, 9));

        // Floats arrive and return in SSE registers, at their own width. Guard the
        // hook so it's removed when the guard is dropped.
        {
            let _guard = unsafe {
                hooking::detour_typed(
                    NonNull::new(area as *mut c_void).unwrap(),
                    |width: f32, height: f32| Some(width * height * 2.0),
                )
                .unwrap()
                .guard()
            }
            .unwrap();
            println!("guarded:       area(1.5, 2) = {}", call_area(1.5, 2.0));
            assert_eq!(call_area(1.5, 2.0), 6.0);
        }
        println!("guard dropped: area(1.5, 2) = {}", call_area(1.5, 2.0));

        // An exported function, by name: hook libc's `labs`.
        #[cfg(target_os = "linux")]
        {
            let labs = black_box(libc::labs as unsafe extern "C" fn(i64) -> i64);
            let mut hook = unsafe {
                hooking::detour_typed_by_name(None, c"labs", |n: i64| -> Option<i64> {
                    if n == -1 { Some(1000) } else { None }
                })
            }
            .expect("hook labs");
            println!(
                "by name:       labs(-1) = {}, labs(-2) = {}",
                unsafe { labs(-1) },
                unsafe { labs(-2) }
            );
            unsafe { hook.remove_hook().unwrap() };
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn main() {
    example::main();
}

#[cfg(not(target_arch = "x86_64"))]
fn main() {
    println!("typed_detour needs x86_64");
}
