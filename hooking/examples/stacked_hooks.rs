//! Several hooks on one function: each is made once the one before it is
//! applied, so its original is the function as that hook left it, and they
//! are removed in the reverse order.
//!
//! - The hook applied last runs first, and its original runs the one before.
//! - A hook made before another was applied doesn't know of it, and
//!   `apply_hook` refuses it with `HookingError::PatchChanged`.
//! - `remove_hook` refuses a hook that has another over it, with the same
//!   error, and leaves both working.
//! - A `SlotHook` changes no code, so it needs no place in that order.

use std::ffi::c_void;
use std::hint::black_box;
use std::ptr::NonNull;

use hooking::error::HookingError;
use hooking::{Hook, Original, SlotHook};

type PriceFn = extern "C" fn(u64) -> u64;

#[inline(never)]
extern "C" fn price(item: u64) -> u64 {
    black_box(item) * 10
}

static BEFORE_TAX: Original<PriceFn> = Original::new();
static BEFORE_DISCOUNT: Original<PriceFn> = Original::new();

/// Adds 5.
extern "C" fn taxed(item: u64) -> u64 {
    let price = unsafe { BEFORE_TAX.get() };
    price(item) + 5
}

/// Takes half off whatever the function under it asks.
extern "C" fn discounted(item: u64) -> u64 {
    let price = unsafe { BEFORE_DISCOUNT.get() };
    price(item) / 2
}

extern "C" fn free(_: u64) -> u64 {
    0
}

fn address(function: PriceFn) -> NonNull<c_void> {
    NonNull::new(function as *mut c_void).unwrap()
}

fn price_of(item: u64) -> u64 {
    black_box(price as PriceFn)(item)
}

fn main() -> hooking::Result<()> {
    println!("unhooked: {}", price_of(3));
    assert_eq!(price_of(3), 30);

    // Made now, for the function as it is with no hook on it.
    let mut made_early = unsafe { Hook::create(address(price), address(discounted))? };

    // `detour_raw` makes a hook and applies it, so one call after another
    // is already the right order.
    let mut tax =
        unsafe { hooking::detour_raw(address(price), address(taxed), Some(&BEFORE_TAX))? };
    println!("taxed: {}", price_of(3));
    assert_eq!(price_of(3), 35);

    // The target isn't the code `made_early` was made for.
    let refused = unsafe { made_early.apply_hook() };
    println!(
        "applying the hook made early: {}",
        refused.as_ref().unwrap_err()
    );
    assert!(matches!(refused, Err(HookingError::PatchChanged { .. })));
    assert_eq!(price_of(3), 35);

    // A new one is made over the tax hook: its original is the taxed price.
    let mut discount = unsafe {
        hooking::detour_raw(address(price), address(discounted), Some(&BEFORE_DISCOUNT))?
    };
    println!("taxed, then halved: {}", price_of(3));
    assert_eq!(price_of(3), 17);

    // The hook underneath can't be taken out from under the other.
    let refused = unsafe { tax.remove_hook() };
    println!("removing the lower hook: {}", refused.as_ref().unwrap_err());
    assert!(matches!(refused, Err(HookingError::PatchChanged { .. })));
    assert!(tax.is_applied());
    assert_eq!(price_of(3), 17);

    // A pointer to the function is hooked apart from the function itself.
    let mut quote: PriceFn = price;
    let slot = NonNull::from(&mut quote).cast::<*const c_void>();
    let mut giveaway = unsafe { SlotHook::create(slot, address(free))? };
    unsafe { giveaway.apply_hook()? };
    let quoted = |slot: NonNull<*const c_void>| {
        // SAFETY: the slot holds a `PriceFn`.
        let quote: PriceFn = unsafe { slot.cast().read_volatile() };
        quote(3)
    };
    println!(
        "through the slot: {}, directly: {}",
        quoted(slot),
        price_of(3)
    );
    assert_eq!((quoted(slot), price_of(3)), (0, 17));

    // The last applied is the first removed.
    unsafe { discount.remove_hook()? };
    assert_eq!(price_of(3), 35);
    unsafe { tax.remove_hook()? };
    assert_eq!(price_of(3), 30);
    unsafe { giveaway.remove_hook()? };
    assert_eq!(quoted(slot), 30);
    println!("all removed: {}", price_of(3));
    Ok(())
}
