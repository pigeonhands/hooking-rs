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

mod shared_targets {
    use super::*;
    use common::Hookable;

    hookable_functions!(
        overlapping = 41,
        overlapping_detour = 42,
        stack = 43,
        stack_second = 44,
        stack_third = 45,
        with_stranger = 46,
        under = 47,
        over = 48
    );

    type Batch = unsafe fn(&mut [&mut dyn HookKind]) -> Result<()>;
    const APPLY: [Batch; 2] = [hooking::apply_all, hooking::apply_batch];
    const REMOVE: [Batch; 2] = [hooking::remove_all, hooking::remove_batch];

    /// `target`'s function, with the detour of `detour`.
    fn with_detour(target: &Hookable, detour: &Hookable) -> Hookable {
        Hookable {
            function: target.function,
            detour: detour.detour,
            original: detour.original,
        }
    }

    fn code_of(hookable: &Hookable) -> [u8; 16] {
        unsafe { (hookable.function as *const [u8; 16]).read() }
    }

    fn new_slot() -> NonNull<*const c_void> {
        NonNull::from(Box::leak(Box::new(one as *const c_void)))
    }

    fn slot_hook(
        slot: NonNull<*const c_void>,
        destination: extern "C" fn() -> u32,
    ) -> hooking::SlotHook {
        let destination = NonNull::new(destination as *mut c_void).unwrap();
        unsafe { hooking::SlotHook::create(slot, destination) }.unwrap()
    }

    #[test]
    fn two_hooks_for_the_same_code_are_refused() {
        let target = &overlapping::HOOKABLE;
        let address = target.function as *const () as usize;
        let unhooked = code_of(target);
        let writer = HookWriter::from_static();
        let mut first = common::hook(&writer, target);
        let mut second = common::hook(&writer, &with_detour(target, &overlapping_detour::HOOKABLE));
        let mut pointer = slot_hook(new_slot(), two);
        for apply in APPLY {
            let refused = unsafe { apply(&mut [&mut pointer, &mut first, &mut second]) };
            assert!(
                matches!(refused, Err(HookingError::PatchChanged { address: at }) if at == address),
                "{refused:?}"
            );
            assert!(!first.is_applied() && !second.is_applied() && !pointer.is_applied());
            assert_eq!(code_of(target), unhooked);
        }
        // Either is fine without the other.
        for apply in APPLY {
            unsafe { apply(&mut [&mut second]).unwrap() };
            unsafe { second.remove_hook().unwrap() };
        }
    }

    #[test]
    fn two_hooks_for_one_slot_are_refused() {
        extern "C" fn three() -> u32 {
            3
        }
        let slot = new_slot();
        let (mut first, mut second) = (slot_hook(slot, two), slot_hook(slot, three));
        for apply in APPLY {
            let refused = unsafe { apply(&mut [&mut first, &mut second]) };
            assert!(
                matches!(refused, Err(HookingError::SlotChanged { slot: at, expected, found })
                    if at == slot.as_ptr() as usize
                        && expected == one as *const () as usize
                        && found == two as *const () as usize),
                "{refused:?}"
            );
            assert!(!first.is_applied() && !second.is_applied());
            assert_eq!(unsafe { slot.read() }, one as *const c_void);
        }
    }

    /// A hook that patches code itself, and says where but not how.
    struct Separate<'a>(hooking::Hook<'a>);

    impl HookKind for Separate<'_> {
        fn target(&self) -> NonNull<c_void> {
            self.0.target()
        }
        fn original_function(&self) -> NonNull<c_void> {
            self.0.original_function()
        }
        fn patch_len(&self) -> usize {
            self.0.patch_len()
        }
        fn is_applied(&self) -> bool {
            self.0.is_applied()
        }
        unsafe fn apply_hook(&mut self) -> Result<()> {
            unsafe { self.0.apply_hook() }
        }
        unsafe fn remove_hook(&mut self) -> Result<()> {
            unsafe { self.0.remove_hook() }
        }
    }

    /// Every order of a stack of three, over each arena and patcher, with the
    /// other threads stopped and not.
    #[test]
    fn a_whole_stack_is_removed_in_any_order() {
        let target = &stack::HOOKABLE;
        let unhooked = call(target.function, 3, 20);
        let code = code_of(target);
        common::for_each_writer(|writer| {
            for remove in REMOVE {
                for order in [
                    [0, 1, 2],
                    [0, 2, 1],
                    [1, 0, 2],
                    [1, 2, 0],
                    [2, 0, 1],
                    [2, 1, 0],
                ] {
                    let slot = new_slot();
                    let mut pointer = slot_hook(slot, two);
                    let mut hooks = Vec::new();
                    for detour in [target, &stack_second::HOOKABLE, &stack_third::HOOKABLE] {
                        let mut hook = common::hook(writer, &with_detour(target, detour));
                        unsafe { hook.apply_hook().unwrap() };
                        hooks.push(Some(hook));
                    }
                    unsafe { pointer.apply_hook().unwrap() };
                    assert_eq!(call(target.function, 3, 20), unhooked + 3);

                    let mut hooks = order.map(|index| hooks[index].take().unwrap());
                    let [first, second, third] = &mut hooks;
                    unsafe { remove(&mut [first, &mut pointer, second, third]).unwrap() };
                    assert!(hooks.iter().all(|hook| !hook.is_applied()));
                    assert!(!pointer.is_applied());
                    assert_eq!(code_of(target), code);
                    assert_eq!(call(target.function, 3, 20), unhooked);
                    assert_eq!(unsafe { slot.read() }, one as *const c_void);
                }
            }
        });
    }

    #[test]
    fn slot_hooks_on_one_slot_are_removed_in_any_order() {
        extern "C" fn three() -> u32 {
            3
        }
        for remove in REMOVE {
            for top_first in [false, true] {
                let slot = new_slot();
                let mut bottom = slot_hook(slot, two);
                unsafe { bottom.apply_hook().unwrap() };
                let mut top = slot_hook(slot, three);
                unsafe { top.apply_hook().unwrap() };
                let mut hooks: [&mut dyn HookKind; 2] = [&mut bottom, &mut top];
                if top_first {
                    hooks.reverse();
                }
                unsafe { remove(&mut hooks).unwrap() };
                assert!(!bottom.is_applied() && !top.is_applied());
                assert_eq!(unsafe { slot.read() }, one as *const c_void);
            }
        }
    }

    /// A hook the batch doesn't hold, between two that it does.
    #[test]
    fn a_stack_with_another_hook_in_it_stays() {
        let target = &with_stranger::HOOKABLE;
        let address = target.function as *const () as usize;
        let writer = HookWriter::from_static();
        let mut bottom = common::hook(&writer, target);
        unsafe { bottom.apply_hook().unwrap() };
        let mut stranger = common::hook(&writer, &with_detour(target, &under::HOOKABLE));
        unsafe { stranger.apply_hook().unwrap() };
        let mut top = common::mini_hook(&writer, &with_detour(target, &over::HOOKABLE));
        unsafe { top.apply_hook().unwrap() };
        let hooked = code_of(target);

        let slot = new_slot();
        let mut pointer = slot_hook(slot, two);
        unsafe { pointer.apply_hook().unwrap() };
        for remove in REMOVE {
            let refused = unsafe { remove(&mut [&mut pointer, &mut bottom, &mut top]) };
            assert!(
                matches!(refused, Err(HookingError::PatchChanged { address: at }) if at == address),
                "{refused:?}"
            );
            assert!(bottom.is_applied() && top.is_applied() && pointer.is_applied());
            assert_eq!(code_of(target), hooked);
            assert_eq!(unsafe { slot.read() }, two as *const c_void);
        }
        // One that changes itself comes off first, so the rest can follow.
        let mut top_alone = Separate({
            unsafe { top.remove_hook().unwrap() };
            let mut hook = common::hook(&writer, &with_detour(target, &over::HOOKABLE));
            unsafe { hook.apply_hook().unwrap() };
            hook
        });
        unsafe { hooking::remove_all(&mut [&mut bottom, &mut stranger, &mut top_alone]).unwrap() };
        assert!(!bottom.is_applied() && !stranger.is_applied() && !top_alone.is_applied());

        // And two for the same code are refused whether or not a hook says
        // how it changes it.
        let refused = unsafe { hooking::apply_all(&mut [&mut top_alone, &mut bottom]) };
        assert!(
            matches!(refused, Err(HookingError::PatchChanged { .. })),
            "{refused:?}"
        );
        assert!(!top_alone.is_applied() && !bottom.is_applied());
    }
}
