//! Hook a function with a **closure** detour, then **swap the detour** while the
//! hook is live — using `HookBuilder::save_registers_fn` and the returned
//! `SavedRegisterHook`'s `set_detour` / `set_dispatch`.

// Hooks that pass the original in registers, and save-registers hooks,
// are x86_64 only.

#[cfg(target_arch = "x86_64")]
mod example {
    use std::ffi::c_void;
    use std::hint::black_box;
    use std::ptr::NonNull;

    use hooking::{Dispatch, DispatchResult, HookBuilder};

    #[inline(never)]
    #[unsafe(no_mangle)]
    pub extern "C" fn add(a: u64, b: u64) -> u64 {
        a + b
    }

    /// A raw dispatch that lets the original run unchanged.
    extern "C" fn passthrough(_: NonNull<c_void>, _: *mut u64, _: *mut [u8; 16]) -> DispatchResult {
        DispatchResult::Passthrough
    }

    fn call() -> u64 {
        add(black_box(2), black_box(3))
    }

    pub fn main() {
        let bias = 100u64; // captured by the first detour

        // A closure detour. The returned `SavedRegisterHook` owns the closure and
        // derefs to `Hook`, so `apply_hook` works directly.
        let mut hook = unsafe {
            HookBuilder::at(NonNull::new(add as *mut c_void).unwrap()).detour_save_registers_fn(
                move |d: Dispatch| {
                    DispatchResult::OverrideInt(d.regs.read_int(0) + d.regs.read_int(1) + bias)
                },
            )
        }
        .expect("install closure hook");
        unsafe { hook.apply_hook().unwrap() };
        println!("closure #1 (a + b + 100): add(2, 3) = {}", call());
        assert_eq!(call(), 105);

        // Swap to a different closure — no re-create, same hook.
        unsafe {
            hook.set_detour(|d: Dispatch| {
                DispatchResult::OverrideInt(d.regs.read_int(0) * d.regs.read_int(1))
            })
            .unwrap()
        };
        println!("closure #2 (a * b):       add(2, 3) = {}", call());
        assert_eq!(call(), 6);

        // Swap to a raw passthrough dispatch (the closure is kept until the hook is dropped).
        unsafe { hook.set_dispatch(passthrough).unwrap() };
        println!("raw passthrough:          add(2, 3) = {}", call());
        assert_eq!(call(), 5);

        unsafe { hook.remove_hook().unwrap() };
        println!("unhooked:                 add(2, 3) = {}", call());
        assert_eq!(call(), 5);

        println!("ok");
    }
}

#[cfg(target_arch = "x86_64")]
fn main() {
    example::main();
}

#[cfg(not(target_arch = "x86_64"))]
fn main() {
    println!("save_registers_closure needs x86_64");
}
