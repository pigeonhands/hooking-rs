//! Applying and removing several hooks as one step.
//!
//! - `hooking::apply_all` stops the process's other threads while it writes
//!   every hook, so no thread sees some applied and others not, and none
//!   resumes inside half-written code. If a thread is inside the bytes to
//!   overwrite, or can't be stopped, it fails and nothing is applied.
//! - `hooking::apply_batch` writes them together without stopping threads:
//!   for when that is enough, or as the fallback when `apply_all` refuses.
//! - Either rolls back on failure, and takes any mix of hook kinds.
//! - `remove_all` / `remove_batch` are the reverse.

use std::ffi::c_void;
use std::hint::black_box;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicUsize, Ordering};

use hooking::error::HookingError;
use hooking::{Hook, HookKind, MiniHook};

type PriceFn = extern "C" fn(u64) -> u64;

#[inline(never)]
extern "C" fn buy_price(item: u64) -> u64 {
    black_box(item) * 10
}

#[inline(never)]
extern "C" fn sell_price(item: u64) -> u64 {
    black_box(item) * 7
}

static ORIGINAL_BUY: AtomicUsize = AtomicUsize::new(0);
static ORIGINAL_SELL: AtomicUsize = AtomicUsize::new(0);

fn original(slot: &AtomicUsize) -> PriceFn {
    unsafe { std::mem::transmute(slot.load(Ordering::Acquire)) }
}

/// Everything costs a tenth to buy...
extern "C" fn cheap_to_buy(item: u64) -> u64 {
    original(&ORIGINAL_BUY)(item) / 10
}

/// ...and sells for double. Applied one without the other, the shop would
/// be briefly exploitable (or briefly a rip-off).
extern "C" fn sells_for_double(item: u64) -> u64 {
    original(&ORIGINAL_SELL)(item) * 2
}

fn prices() -> (u64, u64) {
    (
        black_box(buy_price as PriceFn)(3),
        black_box(sell_price as PriceFn)(3),
    )
}

fn address(function: PriceFn) -> NonNull<c_void> {
    NonNull::new(function as *mut c_void).unwrap()
}

fn main() {
    // Two kinds of hook, to show they batch together.
    let mut buy = unsafe { Hook::create(address(buy_price), address(cheap_to_buy)) }.unwrap();
    let mut sell =
        unsafe { MiniHook::create(address(sell_price), address(sells_for_double)) }.unwrap();
    ORIGINAL_BUY.store(buy.original_function().as_ptr() as usize, Ordering::Release);
    ORIGINAL_SELL.store(
        sell.original_function().as_ptr() as usize,
        Ordering::Release,
    );
    println!("before: (buy, sell) = {:?}", prices());

    let mut hooks: [&mut dyn HookKind; 2] = [&mut buy, &mut sell];
    match unsafe { hooking::apply_all(&mut hooks) } {
        Ok(()) => println!("applied together, with the other threads stopped"),
        // A thread was inside the code to patch or couldn't be stopped, and
        // nothing was applied. Settle for writing them back to back.
        Err(
            error @ (HookingError::ThreadsNotStopped { .. }
            | HookingError::ThreadInPatchedCode { .. }
            | HookingError::CallInPatchedCode { .. }),
        ) => {
            println!("apply_all refused ({error}); applying as a batch instead");
            unsafe { hooking::apply_batch(&mut hooks) }.unwrap();
        }
        Err(error) => panic!("{error}"),
    }
    println!("hooked: (buy, sell) = {:?}", prices());

    unsafe { hooking::remove_all(&mut hooks) }
        .or_else(|_| unsafe { hooking::remove_batch(&mut hooks) })
        .unwrap();
    println!("removed: (buy, sell) = {:?}", prices());
}
