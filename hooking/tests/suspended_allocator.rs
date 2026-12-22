//! `apply_all` and `remove_all` stop the other threads, and one of them may
//! hold the memory allocator's lock: nothing may be allocated or freed until
//! they run again.
//!
//! The allocator here takes a lock of its own around every call, and a
//! worker thread spends nearly all its time holding that lock, as a thread
//! stopped in the middle of an allocation would. Anything allocated or freed
//! while the worker is stopped waits for that lock for good, which ends the
//! test.

#![cfg(all(target_os = "linux", any(target_arch = "x86", target_arch = "x86_64")))]

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::ffi::c_void;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::call;
use hooking::SlotHook;

hookable_functions!(first = 61, second = 62);

/// The lock every allocation takes.
static ALLOCATING: AtomicBool = AtomicBool::new(false);

/// How long an allocation may wait for the lock before the wait is taken
/// for a deadlock.
const DEADLOCK: Duration = Duration::from_secs(10);

fn lock_allocator() {
    let mut waited_since = None;
    let mut spins = 0_u32;
    while ALLOCATING.swap(true, Ordering::Acquire) {
        std::hint::spin_loop();
        spins = spins.wrapping_add(1);
        if spins.is_multiple_of(1 << 16) {
            let since = *waited_since.get_or_insert_with(Instant::now);
            if since.elapsed() > DEADLOCK {
                let message =
                    b"allocated or freed while the thread holding the allocator's lock was stopped\n";
                unsafe { libc::write(2, message.as_ptr().cast(), message.len()) };
                std::process::abort();
            }
        }
    }
}

fn unlock_allocator() {
    ALLOCATING.store(false, Ordering::Release);
}

struct LockedAllocator;

unsafe impl GlobalAlloc for LockedAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        lock_allocator();
        let memory = unsafe { System.alloc(layout) };
        unlock_allocator();
        memory
    }

    unsafe fn dealloc(&self, memory: *mut u8, layout: Layout) {
        lock_allocator();
        unsafe { System.dealloc(memory, layout) };
        unlock_allocator();
    }

    unsafe fn realloc(&self, memory: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        lock_allocator();
        let memory = unsafe { System.realloc(memory, layout, new_size) };
        unlock_allocator();
        memory
    }
}

#[global_allocator]
static ALLOCATOR: LockedAllocator = LockedAllocator;

/// How many times the worker has taken the allocator's lock.
static HELD: AtomicUsize = AtomicUsize::new(0);

/// Hold the allocator's lock nearly all the time until `stop` is set.
fn park_in_the_allocator(stop: &AtomicBool) {
    while !stop.load(Ordering::Relaxed) {
        lock_allocator();
        HELD.fetch_add(1, Ordering::Relaxed);
        for _ in 0..4_000 {
            std::hint::spin_loop();
        }
        unlock_allocator();
        for _ in 0..200 {
            std::hint::spin_loop();
        }
    }
}

extern "C" fn one() -> u32 {
    1
}

extern "C" fn two() -> u32 {
    2
}

#[test]
fn nothing_is_allocated_while_threads_are_stopped() {
    static STOP: AtomicBool = AtomicBool::new(false);
    let expected = (
        call(first::HOOKABLE.function, 3, 20),
        call(second::HOOKABLE.function, 3, 20),
    );
    let slot = NonNull::from(Box::leak(Box::new(one as *const c_void)));

    let worker = std::thread::spawn(|| park_in_the_allocator(&STOP));
    while HELD.load(Ordering::Relaxed) == 0 {
        std::hint::spin_loop();
    }

    // Every arena and patcher, as each writes the patches its own way. The
    // worker holds the lock nearly all the time, so nearly every one of
    // these stops it there.
    common::for_each_writer(|writer| {
        let mut hook = common::hook(writer, &first::HOOKABLE);
        let mut mini = common::mini_hook(writer, &second::HOOKABLE);
        let mut pointer =
            unsafe { SlotHook::create(slot, NonNull::new(two as *mut c_void).unwrap()) }.unwrap();
        for _ in 0..8 {
            unsafe { hooking::apply_all(&mut [&mut hook, &mut mini, &mut pointer]).unwrap() };
            assert_eq!(call(first::HOOKABLE.function, 3, 20), expected.0 + 1);
            assert_eq!(call(second::HOOKABLE.function, 3, 20), expected.1 + 1);
            assert_eq!(unsafe { slot.read() }, two as *const c_void);

            unsafe { hooking::remove_all(&mut [&mut hook, &mut mini, &mut pointer]).unwrap() };
            assert_eq!(call(first::HOOKABLE.function, 3, 20), expected.0);
            assert_eq!(call(second::HOOKABLE.function, 3, 20), expected.1);
            assert_eq!(unsafe { slot.read() }, one as *const c_void);
        }
    });

    STOP.store(true, Ordering::Relaxed);
    worker.join().unwrap();
}
