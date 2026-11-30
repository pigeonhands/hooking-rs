//! `MiniHook` jumps straight to its destination, without relocating any of
//! the target's instructions.

use std::hint::black_box;

use hooking::MiniHook;
use hooking::arena::{CodeArena, SealedArena};

type ReturnsU32 = extern "C" fn() -> u32;

/// `mov eax, 42; ret`: only one byte longer than a rel32 jump.
const RETURN_42: &[u8] = &[0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3];

/// Counts to 10 in a loop that branches back into its first 5 bytes, which
/// a relocated copy of those bytes couldn't do:
///     xor eax, eax
/// 2:  inc eax
///     cmp eax, 10
///     jne 2b
///     ret
const COUNT_TO_10: &[u8] = &[
    0x31, 0xC0, // xor eax, eax
    0xFF, 0xC0, // inc eax
    0x83, 0xF8, 0x0A, // cmp eax, 10
    0x75, 0xF9, // jne -7
    0xC3, // ret
];

extern "C" fn returns_7() -> u32 {
    7
}

/// Place `code` in its own executable memory and return it as a function.
fn place(arena: &SealedArena, code: &[u8]) -> ReturnsU32 {
    let placed = arena.place(None, &mut |_| Ok(code.to_vec())).unwrap();
    unsafe { std::mem::transmute(placed.as_ptr()) }
}

fn bytes_of(function: ReturnsU32, len: usize) -> Vec<u8> {
    unsafe { std::slice::from_raw_parts(function as *const u8, len) }.to_vec()
}

/// Mini hook `function`, check calls reach `returns_7`, then check removing
/// it restores the original bytes and behaviour.
fn assert_replaces(function: ReturnsU32, len: usize, expected: u32) {
    let call = || black_box(function)();
    let original_bytes = bytes_of(function, len);
    assert_eq!(call(), expected);

    let mut hook = unsafe { MiniHook::create(function as *mut u8, returns_7 as *mut u8).unwrap() };
    assert_eq!(
        hook.data.original_instructions,
        original_bytes[..hook.data.patch_data.len()]
    );

    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(call(), 7);

    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(call(), expected);
    assert_eq!(bytes_of(function, len), original_bytes);
}

#[test]
fn replaces_a_tiny_function() {
    let arena = SealedArena::new();
    assert_replaces(place(&arena, RETURN_42), RETURN_42.len(), 42);
}

#[test]
fn replaces_a_function_that_branches_into_the_patch() {
    let arena = SealedArena::new();
    assert_replaces(place(&arena, COUNT_TO_10), COUNT_TO_10.len(), 10);
}

#[test]
fn jumps_straight_to_a_near_destination() {
    #[inline(never)]
    extern "C" fn near_target() -> u32 {
        black_box(42)
    }

    let hook = unsafe { MiniHook::create(near_target as *mut u8, returns_7 as *mut u8).unwrap() };
    assert!(hook.data.thunk_data.is_none(), "both are in this binary");
    // A rel32 jump, or a 2-byte rel8 jump when the two are very close.
    assert!(hook.data.patch_data.len() <= 5);
}

/// Code placed in fresh memory is usually more than 2GB from this binary on
/// x86_64, so reaching `returns_7` needs a thunk near the target.
#[test]
fn far_destinations_go_through_a_thunk() {
    let arena = SealedArena::new();
    let function = place(&arena, RETURN_42);
    let distance = (function as usize).abs_diff(returns_7 as *const () as usize);

    let hook = unsafe { MiniHook::create(function as *mut u8, returns_7 as *mut u8).unwrap() };
    if cfg!(target_pointer_width = "64") && distance >= 1 << 31 {
        assert!(hook.data.thunk_data.is_some());
    } else {
        assert!(hook.data.thunk_data.is_none());
    }
}

/// `#[mini_hook]` replaces libc's `getpid`, which `std::process::id` calls.
#[cfg(target_os = "linux")]
mod mini_hook_macro {
    use hooking::mini_hook;

    const FAKE_PID: u32 = 4242;

    #[mini_hook(method = "getpid")]
    extern "C" fn fake_getpid() -> std::ffi::c_int {
        FAKE_PID as std::ffi::c_int
    }

    #[test]
    fn replaces_getpid() {
        let real = std::process::id();
        assert_ne!(real, FAKE_PID);

        unsafe { fake_getpid::enable_hook().unwrap() };
        let hooked = std::process::id();
        unsafe { fake_getpid::disable_hook().unwrap() };

        assert_eq!(hooked, FAKE_PID);
        assert_eq!(std::process::id(), real);
    }
}
