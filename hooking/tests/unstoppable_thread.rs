//! A thread that blocks the suspending signal can't be stopped, so
//! `apply_all` promises nothing about it and fails. In a test binary of its
//! own, as that thread fails every other transaction in the process.

#![cfg(target_os = "linux")]

mod common;

use std::sync::atomic::{AtomicBool, Ordering};

use common::call;
use hooking::{HookWriter, HookingError};

hookable_functions!(unstoppable = 37);

#[test]
fn a_thread_that_cannot_be_stopped_fails_the_transaction() {
    static BLOCKED: AtomicBool = AtomicBool::new(false);
    static DONE: AtomicBool = AtomicBool::new(false);
    let blocker = std::thread::spawn(|| {
        unsafe {
            let mut every: libc::sigset_t = std::mem::zeroed();
            libc::sigfillset(&mut every);
            libc::pthread_sigmask(libc::SIG_BLOCK, &every, std::ptr::null_mut());
        }
        BLOCKED.store(true, Ordering::Release);
        while !DONE.load(Ordering::Acquire) {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    });
    while !BLOCKED.load(Ordering::Acquire) {
        std::hint::spin_loop();
    }

    let expected = call(unstoppable::HOOKABLE.function, 4, 6);
    let writer = HookWriter::from_static();
    let mut hook = common::hook(&writer, &unstoppable::HOOKABLE);
    let error = unsafe { hooking::apply_all(&mut [&mut hook]) }.unwrap_err();
    assert!(
        matches!(error, HookingError::ThreadsNotStopped { count } if count >= 1),
        "{error}"
    );
    assert!(!hook.is_applied());
    assert_eq!(call(unstoppable::HOOKABLE.function, 4, 6), expected);

    unsafe { hooking::apply_batch(&mut [&mut hook]).unwrap() };
    assert_eq!(call(unstoppable::HOOKABLE.function, 4, 6), expected + 1);
    unsafe { hooking::remove_batch(&mut [&mut hook]).unwrap() };

    DONE.store(true, Ordering::Release);
    blocker.join().unwrap();
}
