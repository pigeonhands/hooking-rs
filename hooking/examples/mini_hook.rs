//! Replace a function outright with `MiniHook`.
//!
//! A `MiniHook` only writes a jump to the destination over the start of the
//! target. It has no trampoline and doesn't relocate the target's first
//! instructions, so the original can't be called while it is applied. Use
//! it when the hook never needs the original, or when the target's first
//! instructions can't be relocated (very short functions, or ones that
//! branch back into their first few bytes).

use std::hint::black_box;

use hooking::MiniHook;

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn roll_dice(seed: u32) -> u32 {
    println!("  rolling with seed {seed}");
    (seed.wrapping_mul(1_103_515_245).wrapping_add(12_345) >> 16) % 6 + 1
}

extern "C" fn always_six(seed: u32) -> u32 {
    println!("  always_six({seed})");
    6
}

fn main() {
    let mut hook =
        unsafe { MiniHook::create(roll_dice as *mut u8, always_six as *mut u8).unwrap() };
    println!(
        "patch is {} bytes, {}",
        hook.data.patch_data.len(),
        match hook.data.thunk_data {
            Some(_) => "jumping through a thunk",
            None => "jumping straight to always_six",
        }
    );

    println!("before hooking: {}", roll_dice(black_box(1)));

    unsafe { hook.apply_hook().unwrap() };
    println!("hooked: {}", roll_dice(black_box(1)));

    unsafe { hook.remove_hook().unwrap() };
    println!("unhooked: {}", roll_dice(black_box(1)));
}
