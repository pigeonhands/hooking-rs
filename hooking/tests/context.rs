//! A hook's context word: set through the builder, read back from the
//! hook's original function.

mod common;

use std::ffi::c_void;
use std::ptr::NonNull;

use common::BinaryFn;
#[cfg(target_arch = "x86_64")]
use common::call;
use hooking::{HookBuilder, hook_context};

hookable_functions!(first = 21, second = 22, mini = 23, plain = 24);

fn address(function: BinaryFn) -> NonNull<c_void> {
    NonNull::new(function as *mut c_void).unwrap()
}

#[test]
fn a_hook_made_without_a_context_has_zero() {
    let writer = hooking::HookWriter::from_static();
    let hook = common::hook(&writer, &plain::HOOKABLE);
    assert_eq!(unsafe { hook_context(hook.original_function()) }, 0);
}

#[test]
fn a_mini_hook_carries_a_context() {
    extern "C" fn detour(a: u64, b: u64) -> u64 {
        a + b
    }
    let hook = unsafe {
        HookBuilder::at(address(mini::function))
            .context(usize::MAX - 3)
            .detour_mini(address(detour))
    }
    .unwrap();
    assert_eq!(
        unsafe { hook_context(hook.original_function()) },
        usize::MAX - 3
    );
}

/// One detour on two functions tells its hooks apart by their context,
/// reached from the original function the trampoline passes it.
#[cfg(target_arch = "x86_64")]
#[test]
fn a_shared_raw_detour_reads_its_own_hooks_context() {
    #[inline(never)]
    extern "C" fn shared(a: u64, b: u64) -> u64 {
        let original = hooking::original_function_ptr().expect("called through a hook");
        let context = unsafe { hook_context(original) } as u64;
        let original: BinaryFn = unsafe { std::mem::transmute(original.as_ptr()) };
        original(a, b) + context
    }

    let unhooked = (call(first::function, 3, 10), call(second::function, 3, 10));
    let mut hooks: Vec<_> = [
        (first::function as BinaryFn, 1000),
        (second::function, 2000),
    ]
    .into_iter()
    .map(|(function, context)| {
        let mut hook = unsafe {
            HookBuilder::at(address(function))
                .context(context)
                .detour_raw(address(shared))
        }
        .unwrap();
        unsafe { hook.apply_hook().unwrap() };
        hook
    })
    .collect();
    assert_eq!(call(first::function, 3, 10), unhooked.0 + 1000);
    assert_eq!(call(second::function, 3, 10), unhooked.1 + 2000);
    for hook in &mut hooks {
        unsafe { hook.remove_hook().unwrap() };
    }
}

#[cfg(target_arch = "x86_64")]
mod save_registers {
    use super::*;
    use hooking::{Dispatch, DispatchResult};

    hookable_functions!(closure = 25, typed = 26);

    #[test]
    fn a_closure_detour_reads_the_context_from_its_dispatch() {
        let mut hook = unsafe {
            HookBuilder::at(address(closure::function))
                .context(77)
                .detour_save_registers_fn(|dispatch: Dispatch| {
                    DispatchResult::OverrideInt(hook_context(dispatch.original) as u64)
                })
        }
        .unwrap();
        unsafe { hook.apply_hook().unwrap() };
        assert_eq!(call(closure::function, 3, 10), 77);
        // Swapping the detour keeps the hook's context.
        unsafe {
            hook.set_detour(|dispatch: Dispatch| {
                DispatchResult::OverrideInt(hook_context(dispatch.original) as u64 + 1)
            })
        };
        assert_eq!(call(closure::function, 3, 10), 78);
        unsafe { hook.remove_hook().unwrap() };
    }

    #[test]
    fn a_typed_detour_reads_the_context_from_its_call() {
        let mut hook = unsafe {
            HookBuilder::at(address(typed::function))
                .context(5)
                .detour_typed(|call: &hooking::Call, _a: u64, _b: u64| {
                    Some(hook_context(call.original()) as u64)
                })
        }
        .unwrap();
        unsafe { hook.apply_hook().unwrap() };
        assert_eq!(call(typed::function, 3, 10), 5);
        unsafe { hook.remove_hook().unwrap() };
    }
}

#[cfg(feature = "native")]
mod native {
    use super::*;

    hookable_functions!(target = 27);

    #[test]
    fn a_native_hook_carries_a_context() {
        use hooking::native::{Signature, Type, Value};

        let signature = Signature::builder()
            .args([Type::U64, Type::U64])
            .ret(Type::U64)
            .build()
            .unwrap();
        let mut hook = unsafe {
            HookBuilder::at(address(target::function))
                .context(9)
                .detour_native(signature, |call: &hooking::NativeCall| {
                    let original = NonNull::new(call.original().as_ptr().cast_mut()).unwrap();
                    Value::U64(hook_context(original) as u64)
                })
        }
        .unwrap();
        assert_eq!(unsafe { hook_context(hook.original_function()) }, 9);
        unsafe { hook.apply_hook().unwrap() };
        assert_eq!(common::call(target::function, 3, 10), 9);
        unsafe { hook.remove_hook().unwrap() };
    }
}
