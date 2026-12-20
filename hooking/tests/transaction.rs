//! `apply_all` / `remove_all`: hooks applied and removed together while other
//! threads call the hooked functions, and rolled back when one fails.

mod common;

use std::ffi::c_void;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use common::call;
use hooking::{HookKind, HookWriter, HookingError, Result};

hookable_functions!(first = 31, second = 32, rolled_back = 33);

#[test]
fn hooks_apply_and_remove_together_while_called() {
    static STOP: AtomicBool = AtomicBool::new(false);
    static CALLS: AtomicUsize = AtomicUsize::new(0);

    let expected = (
        call(first::HOOKABLE.function, 3, 20),
        call(second::HOOKABLE.function, 3, 20),
    );
    let callers: Vec<_> = (0..2)
        .map(|_| {
            std::thread::spawn(move || {
                while !STOP.load(Ordering::Relaxed) {
                    let results = (
                        call(first::HOOKABLE.function, 3, 20),
                        call(second::HOOKABLE.function, 3, 20),
                    );
                    // Each call runs either the original or the detour.
                    assert!(results.0 == expected.0 || results.0 == expected.0 + 1);
                    assert!(results.1 == expected.1 || results.1 == expected.1 + 1);
                    CALLS.fetch_add(1, Ordering::Relaxed);
                }
            })
        })
        .collect();
    while CALLS.load(Ordering::Relaxed) < 100 {
        std::hint::spin_loop();
    }

    // Every arena and patcher, as each writes the patches its own way.
    common::for_each_writer(|writer| {
        let mut hook_first = common::hook(writer, &first::HOOKABLE);
        let mut hook_second = common::hook(writer, &second::HOOKABLE);
        for _ in 0..5 {
            unsafe { hooking::apply_all(&mut [&mut hook_first, &mut hook_second]).unwrap() };
            assert!(hook_first.is_applied() && hook_second.is_applied());
            assert_eq!(call(first::HOOKABLE.function, 3, 20), expected.0 + 1);
            assert_eq!(call(second::HOOKABLE.function, 3, 20), expected.1 + 1);

            unsafe { hooking::remove_all(&mut [&mut hook_first, &mut hook_second]).unwrap() };
            assert!(!hook_first.is_applied() && !hook_second.is_applied());
            assert_eq!(call(first::HOOKABLE.function, 3, 20), expected.0);
        }
    });

    STOP.store(true, Ordering::Relaxed);
    for caller in callers {
        caller.join().unwrap();
    }
}

/// A hook that can't be applied.
struct Unappliable;

impl HookKind for Unappliable {
    unsafe fn create(_: *mut u8, _: *mut u8) -> Result<Self> {
        Ok(Self)
    }

    unsafe fn by_name(
        _: Option<&core::ffi::CStr>,
        _: &core::ffi::CStr,
        _: *mut u8,
    ) -> Result<Self> {
        Ok(Self)
    }

    fn target(&self) -> NonNull<c_void> {
        NonNull::dangling()
    }

    fn original_function(&self) -> NonNull<c_void> {
        NonNull::dangling()
    }

    fn patch_len(&self) -> usize {
        0
    }

    fn is_applied(&self) -> bool {
        false
    }

    unsafe fn apply_hook(&mut self) -> Result<()> {
        Err(HookingError::NotHooked)
    }

    unsafe fn remove_hook(&mut self) -> Result<()> {
        Ok(())
    }
}

#[test]
fn a_failed_apply_removes_the_hooks_it_applied() {
    let expected = call(rolled_back::HOOKABLE.function, 2, 5);
    let writer = HookWriter::from_static();
    let mut hook = common::hook(&writer, &rolled_back::HOOKABLE);

    let error = unsafe { hooking::apply_all(&mut [&mut hook, &mut Unappliable]) }.unwrap_err();
    assert!(matches!(error, HookingError::NotHooked), "{error}");
    assert!(!hook.is_applied());
    assert_eq!(call(rolled_back::HOOKABLE.function, 2, 5), expected);
}
