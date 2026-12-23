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
fn a_kind_that_does_not_describe_itself_says_nothing() {
    assert!(Unappliable.patch_bytes().is_empty());
    assert!(Unappliable.original_bytes().is_empty());
    assert_eq!(Unappliable.trampoline(), None);
    assert!(!Unappliable.is_frameless());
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

hookable_functions!(
    batched = 34,
    batched_mini = 35,
    changed = 36,
    unstoppable = 37
);

extern "C" fn one() -> u32 {
    1
}

extern "C" fn two() -> u32 {
    2
}

#[test]
fn a_batch_applies_and_removes_without_stopping_threads() {
    let expected = (
        call(batched::HOOKABLE.function, 2, 9),
        call(batched_mini::HOOKABLE.function, 2, 9),
    );
    let slot = NonNull::from(Box::leak(Box::new(one as *const c_void)));
    common::for_each_writer(|writer| {
        let mut hook = common::hook(writer, &batched::HOOKABLE);
        let mut mini = common::mini_hook(writer, &batched_mini::HOOKABLE);
        let mut pointer =
            unsafe { hooking::SlotHook::create(slot, NonNull::new(two as *mut c_void).unwrap()) }
                .unwrap();

        unsafe { hooking::apply_batch(&mut [&mut hook, &mut mini, &mut pointer]).unwrap() };
        assert!(hook.is_applied() && mini.is_applied() && pointer.is_applied());
        assert_eq!(call(batched::HOOKABLE.function, 2, 9), expected.0 + 1);
        assert_eq!(call(batched_mini::HOOKABLE.function, 2, 9), expected.1 + 1);
        assert_eq!(unsafe { slot.read() }, two as *const c_void);
        // Applying again changes nothing.
        unsafe { hooking::apply_batch(&mut [&mut hook, &mut mini, &mut pointer]).unwrap() };

        unsafe { hooking::remove_batch(&mut [&mut hook, &mut mini, &mut pointer]).unwrap() };
        assert!(!hook.is_applied() && !mini.is_applied() && !pointer.is_applied());
        assert_eq!(call(batched::HOOKABLE.function, 2, 9), expected.0);
        assert_eq!(call(batched_mini::HOOKABLE.function, 2, 9), expected.1);
        assert_eq!(unsafe { slot.read() }, one as *const c_void);
    });
}

#[test]
fn a_failed_batch_removes_the_hooks_it_applied() {
    let slot = NonNull::from(Box::leak(Box::new(one as *const c_void)));
    let mut pointer =
        unsafe { hooking::SlotHook::create(slot, NonNull::new(two as *mut c_void).unwrap()) }
            .unwrap();
    let error = unsafe { hooking::apply_batch(&mut [&mut pointer, &mut Unappliable]) }.unwrap_err();
    assert!(matches!(error, HookingError::NotHooked), "{error}");
    assert!(!pointer.is_applied());
    assert_eq!(unsafe { slot.read() }, one as *const c_void);
}

/// Code placed in a leaked arena: `bytes`, then enough `ret`s to hook it.
fn function_of(bytes: &[u8]) -> NonNull<c_void> {
    use hooking::arena::{CodeArena, SealedArena};
    let arena: &'static SealedArena = Box::leak(Box::new(SealedArena::new()));
    let mut code = bytes.to_vec();
    code.extend([0xC3; 32]);
    arena.place(None, &mut |_| Ok(code.clone())).unwrap().cast()
}

#[test]
fn a_patch_over_a_call_is_refused_while_threads_are_stopped() {
    extern "C" fn detour() {}
    // call +0 (to the next instruction, a `ret`), then `ret`s.
    let target = function_of(&[0xE8, 0, 0, 0, 0]);
    let writer = HookWriter::from_static();
    let destination = NonNull::new(detour as *mut c_void).unwrap();
    let mut hook = unsafe { writer.create_mini(target, destination) }.unwrap();
    if hook.patch_len() == 5 {
        // The call ends the patch: nothing returns into it.
        unsafe { hooking::apply_all(&mut [&mut hook]).unwrap() };
        unsafe { hooking::remove_all(&mut [&mut hook]).unwrap() };
    }

    // nop; call +0: the call now returns into any patch.
    let target = function_of(&[0x90, 0xE8, 0, 0, 0, 0, 0x90, 0x90, 0x90, 0x90]);
    let mut far = unsafe {
        // A destination out of near range makes the patch longer than the call.
        let patcher = hooking::patch::ProtectPatcher::new();
        let patcher: &'static hooking::patch::ProtectPatcher = Box::leak(Box::new(patcher));
        let replaced = std::slice::from_raw_parts(target.as_ptr().cast::<u8>(), 8).to_vec();
        let data = writer.write_hook_table(target, destination).unwrap();
        hooking::Hook::new(data.with_patch(vec![0x90; 8], replaced), patcher)
    };
    let error = unsafe { hooking::apply_all(&mut [&mut far]) }.unwrap_err();
    assert!(
        matches!(error, HookingError::CallInPatchedCode { target: at } if at == target.as_ptr() as usize),
        "{error}"
    );
    assert!(!far.is_applied());
    // Without stopping threads there is nothing to promise.
    unsafe { hooking::apply_batch(&mut [&mut far]).unwrap() };
    unsafe { hooking::remove_batch(&mut [&mut far]).unwrap() };
}

#[test]
fn code_changed_by_something_else_is_left_alone() {
    use hooking::patch::PatchWriter;
    let writer = HookWriter::from_static();
    let mut hook = common::hook(&writer, &changed::HOOKABLE);
    unsafe { hooking::apply_all(&mut [&mut hook]).unwrap() };

    // Something else patches the same bytes over the hook.
    let target = NonNull::new(changed::HOOKABLE.function as *mut u8).unwrap();
    let hooked = unsafe { target.read() };
    let patcher = hooking::patch::ProtectPatcher::new();
    unsafe { patcher.write(target, &[0xCC]).unwrap() };

    for remove in [hooking::remove_all, hooking::remove_batch] {
        let error = unsafe { remove(&mut [&mut hook]) }.unwrap_err();
        assert!(
            matches!(error, HookingError::PatchChanged { address } if address == target.as_ptr() as usize),
            "{error}"
        );
        assert!(hook.is_applied());
        assert_eq!(unsafe { target.read() }, 0xCC);
    }
    unsafe { patcher.write(target, &[hooked]).unwrap() };
    unsafe { hooking::remove_all(&mut [&mut hook]).unwrap() };
}
