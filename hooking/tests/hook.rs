mod common;

use std::ffi::c_void;
use std::ptr::NonNull;

use common::{call, for_each_writer, hook};

hookable_functions!(target = 1);

#[test]
fn hooks_apply_and_remove() {
    let expected = call(target::function, 3, 10);

    // Combinations run one after another, as they all patch `target`.
    for_each_writer(|writer| {
        let mut hook = hook(writer, &target::HOOKABLE);
        assert_eq!(call(target::function, 3, 10), expected, "not applied yet");

        unsafe { hook.apply_hook().unwrap() };
        assert_eq!(call(target::function, 3, 10), expected + 1);

        unsafe { hook.remove_hook().unwrap() };
        assert_eq!(call(target::function, 3, 10), expected);
    });
}

/// The trampoline passes the original function in registers on x86_64.
#[cfg(target_arch = "x86_64")]
mod original_function_ptr {
    use super::common::{BinaryFn, call};
    use std::ffi::c_void;
    use std::ptr::NonNull;

    crate::hookable_functions!(target = 2);

    #[inline(never)]
    extern "C" fn detour(a: u64, b: u64) -> u64 {
        let original = hooking::original_function_ptr().expect("called from the hook");
        let original: BinaryFn = unsafe { std::mem::transmute(original.as_ptr()) };
        original(a, b) + 1
    }

    #[test]
    fn reaches_the_original_function() {
        let expected = call(target::function, 3, 10);
        let function = NonNull::new(target::function as *mut c_void).unwrap();
        let mut hook = unsafe {
            hooking::Hook::create(function, NonNull::new(detour as *mut c_void).unwrap()).unwrap()
        };

        unsafe { hook.apply_hook().unwrap() };
        assert_eq!(call(target::function, 3, 10), expected + 1);
        unsafe { hook.remove_hook().unwrap() };
    }

    #[test]
    fn is_none_outside_a_hook() {
        assert!(hooking::original_function_ptr().is_none());
    }
}

/// Position independent x86 code finds its own address through a call, and
/// must still see its original address once relocated.
#[cfg(target_arch = "x86")]
mod pc_capture {
    use std::ffi::c_void;
    use std::ptr::NonNull;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hooking::arena::{CodeArena, SealedArena};

    type AddressFn = extern "C" fn() -> usize;

    /// Returns its own address:
    ///     call $+5
    ///     pop eax
    ///     sub eax, 5
    ///     ret
    const CALL_NEXT: &[u8] = &[0xE8, 0, 0, 0, 0, 0x58, 0x83, 0xE8, 0x05, 0xC3];

    /// A `__x86.get_pc_thunk.ax`, then a function returning its own address:
    /// thunk:
    ///     mov eax, [esp]
    ///     ret
    /// function:
    ///     call thunk
    ///     sub eax, 5
    ///     ret
    const CALL_THUNK: &[u8] = &[
        0x8B, 0x04, 0x24, 0xC3, // thunk
        0xE8, 0xF7, 0xFF, 0xFF, 0xFF, 0x83, 0xE8, 0x05, 0xC3, // function
    ];
    const CALL_THUNK_FUNCTION_OFFSET: usize = 4;

    static ORIGINAL: AtomicUsize = AtomicUsize::new(0);

    extern "C" fn detour() -> usize {
        let original: AddressFn = unsafe { std::mem::transmute(ORIGINAL.load(Ordering::Acquire)) };
        original()
    }

    fn assert_original_sees_its_address(code: &[u8], function_offset: usize) {
        let arena = SealedArena::new();
        let placed = arena.place(None, &mut |_| Ok(code.to_vec())).unwrap();
        let function = unsafe { placed.add(function_offset) };
        let call: AddressFn = unsafe { std::mem::transmute(function.as_ptr()) };
        assert_eq!(call(), function.as_ptr() as usize);

        let mut hook = unsafe {
            hooking::Hook::create(
                function.cast(),
                NonNull::new(detour as *mut c_void).unwrap(),
            )
            .unwrap()
        };
        let original = hook.original_function().as_ptr() as usize;
        ORIGINAL.store(original, Ordering::Release);

        unsafe { hook.apply_hook().unwrap() };
        assert_eq!(call(), function.as_ptr() as usize, "through the hook");
        unsafe { hook.remove_hook().unwrap() };
    }

    // One test, as both use `ORIGINAL`.
    #[test]
    fn relocated_code_sees_original_address() {
        assert_original_sees_its_address(CALL_NEXT, 0);
        assert_original_sees_its_address(CALL_THUNK, CALL_THUNK_FUNCTION_OFFSET);
    }
}

/// `Hook::try_new` refuses data whose patch and saved bytes differ in
/// length, rather than panicking.
#[test]
fn mismatched_hook_data_is_refused() {
    let writer = hooking::HookWriter::from_static();
    let function = NonNull::new(target::function as *mut c_void).unwrap();
    let data = unsafe { writer.write_hook_table(function, function) }.unwrap();
    let mut too_long = data.original_bytes().to_vec();
    too_long.push(0x90);
    let patch = data.patch_bytes().to_vec();
    let data = data.with_patch(patch, too_long);
    let patcher = hooking::patch::ProtectPatcher::new();
    assert!(matches!(
        hooking::Hook::try_new(data, &patcher),
        Err(hooking::error::HookingError::PatchLengthMismatch {
            patch_len,
            original_len,
        }) if original_len == patch_len + 1
    ));
}

/// `hooking::detour_raw` and `hooking::detour_raw_by_name`: a raw detour of the
/// target's signature, applied before returning, with its original set first.
mod detour_raw {
    use hooking::Original;
    use std::ffi::c_void;
    use std::ptr::NonNull;

    use super::common::{BinaryFn, call};

    crate::hookable_functions!(target = 3, calls_original = 4);

    static ORIGINAL: Original<BinaryFn> = Original::new();
    static NEVER_SET: Original<BinaryFn> = Original::new();

    #[inline(never)]
    extern "C" fn add_one_to_original(a: u64, b: u64) -> u64 {
        (unsafe { ORIGINAL.get() })(a, b) + 1
    }

    #[inline(never)]
    extern "C" fn sum_instead(a: u64, b: u64) -> u64 {
        std::hint::black_box(a).wrapping_add(b)
    }

    #[test]
    fn detour_raw_returns_an_applied_hook() {
        let expected = call(target::function, 3, 10);
        assert_ne!(expected, 13, "the detour must change the result");

        let mut hook = unsafe {
            hooking::detour_raw(
                NonNull::new(target::function as *mut c_void).unwrap(),
                NonNull::new(sum_instead as *mut c_void).unwrap(),
                None,
            )
        }
        .unwrap();
        assert!(hook.is_applied());
        assert_eq!(call(target::function, 3, 10), 13);

        unsafe { hook.remove_hook().unwrap() };
        assert_eq!(call(target::function, 3, 10), expected);
    }

    #[test]
    fn detour_raw_sets_the_original_the_detour_calls() {
        let expected = call(calls_original::function, 3, 10);
        assert!(unsafe { ORIGINAL.try_get() }.is_none());

        let mut hook = unsafe {
            hooking::detour_raw(
                NonNull::new(calls_original::function as *mut c_void).unwrap(),
                NonNull::new(add_one_to_original as *mut c_void).unwrap(),
                Some(&ORIGINAL),
            )
        }
        .unwrap();
        assert_eq!(ORIGINAL.address(), Some(hook.original_function()));
        assert_eq!(call(calls_original::function, 3, 10), expected + 1);
        // The original runs the unhooked code from outside the detour too.
        assert_eq!((unsafe { ORIGINAL.get() })(3, 10), expected);

        unsafe { hook.remove_hook().unwrap() };
        assert_eq!(call(calls_original::function, 3, 10), expected);
    }

    #[test]
    fn a_failed_detour_raw_sets_no_original() {
        let result = unsafe {
            hooking::detour_raw_by_name(
                None,
                c"hooking_no_such_symbol_91ab",
                NonNull::new(sum_instead as *mut c_void).unwrap(),
                Some(&NEVER_SET),
            )
        };
        assert!(result.is_err());
        assert!(
            unsafe { NEVER_SET.try_get() }.is_none(),
            "a failed hook sets no original"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn detour_raw_by_name_hooks_a_libc_symbol() {
        use std::ffi::c_long;

        // `long` is 32 bits on i686, 64 on x86_64.
        extern "C" fn fifty_five_for_minus_five(n: c_long) -> c_long {
            if n == -5 { 55 } else { n.abs() }
        }

        let labs = std::hint::black_box(libc::labs as unsafe extern "C" fn(c_long) -> c_long);
        let mut hook = unsafe {
            hooking::detour_raw_by_name(
                None,
                c"labs",
                NonNull::new(fifty_five_for_minus_five as *mut c_void).unwrap(),
                None,
            )
        }
        .unwrap();
        assert!(hook.is_applied());
        assert_eq!(unsafe { labs(-5) }, 55);
        assert_eq!(unsafe { labs(-6) }, 6);

        unsafe { hook.remove_hook().unwrap() };
        assert_eq!(unsafe { labs(-5) }, 5);
    }
}

mod stacked {
    use super::common::{call, hook};
    use hooking::error::HookingError;

    crate::hookable_functions!(target = 7);
    crate::hookable_functions!(second = 8);
    crate::hookable_functions!(made_early = 9);

    /// Two hooks made before either is applied were both made for the
    /// unhooked code: the second doesn't know of the first, and is refused.
    #[test]
    fn a_hook_made_before_another_was_applied_is_refused() {
        let writer = hooking::HookWriter::from_static();
        let unhooked = call(made_early::function, 3, 10);
        let mut first = hook(&writer, &made_early::HOOKABLE);
        let mut second = hook(&writer, &made_early::HOOKABLE);
        unsafe { first.apply_hook().unwrap() };

        let refused = unsafe { second.apply_hook() };
        assert!(
            matches!(refused, Err(HookingError::PatchChanged { address })
                if address == made_early::function as *const () as usize),
            "{refused:?}"
        );
        assert!(!second.is_applied());
        assert_eq!(call(made_early::function, 3, 10), unhooked + 1);

        // The first is still its own to remove, and then the second applies.
        unsafe { first.remove_hook().unwrap() };
        assert_eq!(call(made_early::function, 3, 10), unhooked);
        unsafe { second.apply_hook().unwrap() };
        unsafe { second.remove_hook().unwrap() };
        assert_eq!(call(made_early::function, 3, 10), unhooked);
    }

    /// A second hook applied over the first changes the bytes the first
    /// wrote. Removing the first then fails, and both hooks keep working.
    #[test]
    fn removing_a_hook_under_another_is_refused() {
        let writer = hooking::HookWriter::from_static();
        let unhooked = call(target::function, 3, 10);

        let mut first = hook(&writer, &target::HOOKABLE);
        unsafe { first.apply_hook().unwrap() };
        assert_eq!(call(target::function, 3, 10), unhooked + 1);

        // The second hook's detour calls the first's, through the first's patch.
        let over_first = super::common::Hookable {
            function: target::function,
            detour: second::HOOKABLE.detour,
            original: second::HOOKABLE.original,
        };
        let mut second = hook(&writer, &over_first);
        unsafe { second.apply_hook().unwrap() };
        assert_eq!(call(target::function, 3, 10), unhooked + 2);

        let refused = unsafe { first.remove_hook() };
        assert!(
            matches!(refused, Err(HookingError::PatchChanged { address })
                if address == target::function as *const () as usize),
            "{refused:?}"
        );
        assert!(first.is_applied() && second.is_applied());
        assert_eq!(call(target::function, 3, 10), unhooked + 2);

        unsafe { second.remove_hook().unwrap() };
        assert_eq!(call(target::function, 3, 10), unhooked + 1);
        unsafe { first.remove_hook().unwrap() };
        assert_eq!(call(target::function, 3, 10), unhooked);
    }
}
