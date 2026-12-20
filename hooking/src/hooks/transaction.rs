//! Applying or removing several hooks at once, with the other threads of the
//! process stopped: [`apply_all`] and [`remove_all`].

use std::ops::Range;
use std::time::Duration;

use stubbing::os::SuspendedThreads;

use super::HookKind;
use crate::error::{HookingError, Result};

/// How many times [`apply_all`] stops the threads looking for a moment when
/// none is inside a patched window.
const ATTEMPTS: u32 = 50;

/// How long the threads run between attempts.
const RETRY_DELAY: Duration = Duration::from_millis(1);

/// Apply every hook in `hooks` that isn't applied yet, as one step for the
/// rest of the process: the other threads are stopped while the patches are
/// written, so none sees some hooks applied and others not, or a patch half
/// written.
///
/// A thread stopped part-way into the bytes a hook overwrites would resume
/// mid-instruction, so when one is, the threads run on for a moment and are
/// stopped again; after 50 tries this fails with
/// [`HookingError::ThreadInPatchedCode`]. If a hook fails to apply, the hooks
/// this call already applied are removed again before the error is returned.
///
/// ```no_run
/// use hooking::{Hook, HookKind, MiniHook};
/// # let (a, b, hook_a, hook_b) = (std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut());
/// let mut first = unsafe { Hook::create(a, hook_a) }.unwrap();
/// let mut second = unsafe { MiniHook::create(b, hook_b) }.unwrap();
/// unsafe { hooking::apply_all(&mut [&mut first, &mut second]) }.unwrap();
/// // ...
/// unsafe { hooking::remove_all(&mut [&mut first, &mut second]) }.unwrap();
/// ```
///
/// # Safety
/// As for [`HookKind::apply_hook`], for every hook. While the threads are
/// stopped, a stopped thread may hold a lock the patcher needs (rarely one
/// in the memory allocator or the loader); see [`SuspendedThreads`].
pub unsafe fn apply_all(hooks: &mut [&mut dyn HookKind]) -> Result<()> {
    let pending: Vec<usize> = (0..hooks.len())
        .filter(|&index| !hooks[index].is_applied())
        .collect();
    if pending.is_empty() {
        return Ok(());
    }
    let windows: Vec<Range<usize>> = pending
        .iter()
        .map(|&index| {
            let start = hooks[index].target().as_ptr() as usize;
            start..start + hooks[index].patch_len()
        })
        .collect();

    for _ in 0..ATTEMPTS {
        let threads = SuspendedThreads::suspend_others()?;
        let inside_a_window = threads.instruction_pointers().into_iter().any(|ip| {
            windows
                .iter()
                .any(|window| window.start < ip && ip < window.end)
        });
        if inside_a_window {
            drop(threads);
            std::thread::sleep(RETRY_DELAY);
            continue;
        }

        for (done, &index) in pending.iter().enumerate() {
            if let Err(error) = unsafe { hooks[index].apply_hook() } {
                for &applied in &pending[..done] {
                    let _ = unsafe { hooks[applied].remove_hook() };
                }
                return Err(error);
            }
        }
        return Ok(());
    }
    Err(HookingError::ThreadInPatchedCode { attempts: ATTEMPTS })
}

/// Remove every applied hook in `hooks`, with the other threads stopped
/// while the original bytes are written back, so none sees some hooks
/// removed and others not. If a hook fails to be removed, the rest are
/// still removed and the first error is returned.
///
/// A thread can't be stopped inside an applied hook's patch (only at its
/// start), so unlike [`apply_all`] this never has to wait for one.
///
/// # Safety
/// As for [`HookKind::remove_hook`], for every hook, and as for the stopped
/// threads in [`apply_all`].
pub unsafe fn remove_all(hooks: &mut [&mut dyn HookKind]) -> Result<()> {
    if hooks.iter().all(|hook| !hook.is_applied()) {
        return Ok(());
    }
    let _threads = SuspendedThreads::suspend_others()?;
    let mut first_error = None;
    for hook in hooks.iter_mut().filter(|hook| hook.is_applied()) {
        if let Err(error) = unsafe { hook.remove_hook() } {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}
