//! The crate's top-level error type and result alias.
//!
//! Every fallible hooking operation returns [`Result`], with [`HookingError`]
//! as the error.
//!
//! ```no_run
//! use hooking::{Hook, error::HookingError};
//! # extern "C" fn target(a: u64) -> u64 { a }
//! # extern "C" fn detour(a: u64) -> u64 { a + 1 }
//! match unsafe { Hook::create(target as *mut u8, detour as *mut u8) } {
//!     Ok(_hook) => { /* apply it */ }
//!     Err(HookingError::InvalidTarget(_)) => eprintln!("target was null"),
//!     Err(e) => eprintln!("hook failed: {e}"),
//! }
//! ```

use std::ffi::c_void;

use thiserror::Error;

/// Result alias for the crate's fallible operations.
pub type Result<T> = std::result::Result<T, HookingError>;

/// Anything that can go wrong while building, applying, or removing a hook.
#[derive(Debug, Error)]
pub enum HookingError {
    /// A memory operation (allocation, protection, aliasing, or finding a
    /// module or symbol) failed.
    #[error(transparent)]
    MemoryError(#[from] crate::mem::MemoryError),

    /// The address to hook could not be used as a hook target.
    #[error("Provided target for hook {0:?} is invalid")]
    InvalidTarget(*const c_void),

    /// The destination address could not be used as a hook destination.
    #[error("Provided destination for hook {0:?} is invalid")]
    InvalidDestination(*const c_void),

    /// A byte pattern given to
    /// [`HookBuilder::pattern`](crate::HookBuilder::pattern) couldn't be
    /// parsed.
    #[error(transparent)]
    Pattern(#[from] stubbing::module::PatternError),

    /// A byte pattern matched nowhere in the module searched.
    #[error("pattern {pattern:?} not found in {module}")]
    PatternNotFound {
        /// The module searched.
        module: String,
        /// The pattern, as given.
        pattern: String,
    },

    /// An offset given to
    /// [`HookBuilder::at_offset`](crate::HookBuilder::at_offset) is past the
    /// end of its module.
    #[error("offset {offset:#x} is outside {module}")]
    OffsetOutsideModule {
        /// The module.
        module: String,
        /// The offset given.
        offset: usize,
    },

    /// [`apply_all`](crate::apply_all) found another thread stopped inside
    /// the bytes a hook overwrites every time it tried.
    #[error("a thread kept running the code a hook overwrites ({attempts} attempts)")]
    ThreadInPatchedCode {
        /// How many times the threads were stopped and checked.
        attempts: u32,
    },

    /// [`apply_all`](crate::apply_all) couldn't stop every other thread (on
    /// Linux, a thread that blocks the suspending signal keeps running), so
    /// one may be running the code a hook overwrites.
    #[error("{count} threads could not be stopped")]
    ThreadsNotStopped {
        /// How many threads kept running.
        count: usize,
    },

    /// [`apply_all`](crate::apply_all) was given a hook whose patch
    /// replaces a `call`: a thread inside the called function would return
    /// into the middle of the patch, and stopping the threads can't show
    /// that.
    #[error("the code a hook overwrites at {target:#x} has a call that returns into it")]
    CallInPatchedCode {
        /// The hooked function.
        target: usize,
    },

    /// The code a hook patches no longer holds what the hook expects
    /// (something else has written there), so it was left alone.
    #[error("the code at {address:#x} was changed by something else")]
    PatchChanged {
        /// The patched address.
        address: usize,
    },

    /// A [`SlotHook`](crate::SlotHook)'s slot no longer held the pointer it
    /// expected (something else wrote it), so it was left alone.
    #[error("slot {slot:#x} holds {found:#x}, not {expected:#x}")]
    SlotChanged {
        /// The slot's address.
        slot: usize,
        /// The pointer the hook expected.
        expected: usize,
        /// The pointer the slot held.
        found: usize,
    },

    /// An operation that needs an applied hook was run on one that isn't
    /// currently hooked.
    #[error("Tried to enable hook that is not hooked.")]
    NotHooked,

    /// A typed detour's signature passes an argument on the stack, where the
    /// detour can't read it.
    #[cfg(target_arch = "x86_64")]
    #[error("unsupported hook signature: {0}")]
    Signature(crate::hooks::ArgError),

    /// Assembling a trampoline, relocating the instructions a patch
    /// overwrites, or placing code with [`stubbing`] failed (a memory
    /// failure is a [`MemoryError`](Self::MemoryError) instead).
    #[error(transparent)]
    Stubbing(stubbing::Error),

    /// A native hook was asked for without the signature it is made from:
    /// use [`HookBuilder::native`](crate::HookBuilder::native).
    #[cfg(feature = "native")]
    #[cfg_attr(docsrs, doc(cfg(feature = "native")))]
    #[error("a native hook is made from a signature: use HookBuilder::native")]
    NeedsSignature,

    /// Building a native hook's callback or original from its signature
    /// failed.
    #[cfg(feature = "native")]
    #[cfg_attr(docsrs, doc(cfg(feature = "native")))]
    #[error(transparent)]
    Native(#[from] native::Error),
}

// SAFETY: the pointers in `InvalidTarget` and `InvalidDestination` are only
// addresses to report; they are never dereferenced.
unsafe impl Send for HookingError {}
unsafe impl Sync for HookingError {}

impl From<stubbing::Error> for HookingError {
    fn from(err: stubbing::Error) -> Self {
        match err {
            stubbing::Error::Memory(err) => Self::MemoryError(err),
            err => Self::Stubbing(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync + 'static>() {}

    #[test]
    fn errors_cross_threads() {
        assert_send_sync::<HookingError>();
        let error = std::thread::spawn(|| -> Result<()> {
            Err(HookingError::InvalidTarget(std::ptr::null()))
        })
        .join()
        .unwrap()
        .unwrap_err();
        let _: Box<dyn std::error::Error + Send + Sync> = Box::new(error);
    }

    #[test]
    fn stub_errors_show_their_cause() {
        let cause = stubbing::Error::UndefinedPart(3);
        let message = cause.to_string();
        let err = HookingError::from(cause);
        assert!(matches!(err, HookingError::Stubbing(_)));
        assert_eq!(err.to_string(), message);
    }
}
