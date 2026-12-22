//! `SlotHook`: hook by swapping a function pointer instead of patching code.
//!
//! - `SlotHook::vtable` swaps an entry of an object's virtual function
//!   table, which hooks that method for every object of the class.
//! - `SlotHook::create` swaps any function pointer you have the address of.
//! - `SlotHook::import` (shown on Linux) swaps a module's import of a
//!   function, so only that module's calls are redirected.
//!
//! The swap is one atomic store, so nothing ever runs a half-written
//! instruction, and the hooked function's own code is never touched.

use std::ffi::{CStr, c_char, c_void};
use std::hint::black_box;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicPtr, Ordering};

use hooking::SlotHook;

/// An object whose first field points at its class's table of methods, as
/// a C++ object's does.
#[repr(C)]
struct Enemy {
    vtable: &'static EnemyVTable,
    health: u32,
}

#[repr(C)]
struct EnemyVTable {
    name: extern "C" fn(&Enemy) -> *const c_char,
    damage: extern "C" fn(&Enemy, u32) -> u32,
}

extern "C" fn name(_: &Enemy) -> *const c_char {
    c"goblin".as_ptr()
}

/// The health left after `amount` of damage.
extern "C" fn damage(enemy: &Enemy, amount: u32) -> u32 {
    enemy.health.saturating_sub(amount)
}

/// Halves the damage, then lets the real method take it off.
extern "C" fn armoured_damage(enemy: &Enemy, amount: u32) -> u32 {
    let original: extern "C" fn(&Enemy, u32) -> u32 =
        unsafe { std::mem::transmute(ORIGINAL_DAMAGE.load(Ordering::Acquire)) };
    original(enemy, amount / 2)
}

static ORIGINAL_DAMAGE: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

static ENEMY_VTABLE: EnemyVTable = EnemyVTable { name, damage };

fn hit(enemy: &Enemy, amount: u32) -> u32 {
    (black_box(enemy).vtable.damage)(enemy, amount)
}

fn vtable_entry() {
    let goblin = Enemy {
        vtable: &ENEMY_VTABLE,
        health: 100,
    };
    let troll = Enemy {
        vtable: &ENEMY_VTABLE,
        health: 300,
    };
    println!(
        "a {} takes 40 damage: {} left",
        unsafe { CStr::from_ptr((goblin.vtable.name)(&goblin)) }.to_string_lossy(),
        hit(&goblin, 40)
    );

    // Entry 1 of the table `goblin` points at is `damage`.
    let mut hook = unsafe {
        SlotHook::vtable(
            NonNull::from(&goblin).cast(),
            1,
            NonNull::new(armoured_damage as *mut c_void).unwrap(),
        )
    }
    .unwrap();
    ORIGINAL_DAMAGE.store(hook.original_function().as_ptr(), Ordering::Release);

    unsafe { hook.apply_hook().unwrap() };
    println!("hooked: {} left", hit(&goblin, 40));
    // The table is shared, so every object of the class is hooked.
    println!("another enemy of the class: {} left", hit(&troll, 40));

    unsafe { hook.remove_hook().unwrap() };
    println!("unhooked: {} left", hit(&goblin, 40));
}

/// A callback some other code registered, kept in a slot it calls through.
static ON_TICK: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

extern "C" fn count_tick(tick: u32) -> u32 {
    tick + 1
}

extern "C" fn skip_ticks(tick: u32) -> u32 {
    tick + 10
}

fn run_tick(tick: u32) -> u32 {
    let callback: extern "C" fn(u32) -> u32 =
        unsafe { std::mem::transmute(ON_TICK.load(Ordering::Acquire)) };
    callback(tick)
}

fn any_slot() {
    ON_TICK.store(count_tick as *mut c_void, Ordering::Release);
    println!("the registered callback: tick 1 -> {}", run_tick(1));

    // The slot's address: a pointer to the function pointer.
    let slot = NonNull::new(ON_TICK.as_ptr().cast::<*const c_void>()).unwrap();
    let mut hook =
        unsafe { SlotHook::create(slot, NonNull::new(skip_ticks as *mut c_void).unwrap()) }
            .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    println!("hooked: tick 1 -> {}", run_tick(1));
    unsafe { hook.remove_hook().unwrap() };
    println!("unhooked: tick 1 -> {}", run_tick(1));
}

#[cfg(target_os = "linux")]
fn import() {
    extern "C" fn fake_getpid() -> i32 {
        4242
    }

    println!("this program's pid: {}", std::process::id());
    // The main program's own import of `getpid`, whichever library it
    // comes from. Other modules' calls to `getpid` are left alone.
    let mut hook = unsafe {
        SlotHook::import(
            None,
            None,
            c"getpid",
            NonNull::new(fake_getpid as *mut c_void).unwrap(),
        )
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    println!("hooked: {}", std::process::id());
    unsafe { hook.remove_hook().unwrap() };
    println!("unhooked: {}", std::process::id());
}

fn main() {
    println!("== a vtable entry ==");
    vtable_entry();
    println!("== any function pointer ==");
    any_slot();
    #[cfg(target_os = "linux")]
    {
        println!("== an import ==");
        import();
    }
}
