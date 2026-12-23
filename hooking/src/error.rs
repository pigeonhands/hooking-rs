//! The crate's top-level error type and result alias.
//!
//! Every fallible hooking operation returns [`Result`], with [`HookingError`]
//! as the error.
//!
//! ```no_run
//! use std::ffi::c_void;
//! use std::ptr::NonNull;
//!
//! use hooking::{Hook, error::HookingError};
//! # extern "C" fn detour(a: i64) -> i64 { a + 1 }
//! let detour = NonNull::new(detour as *mut c_void).unwrap();
//! match unsafe { Hook::create_by_name(None, c"labs", detour) } {
//!     Ok(_hook) => { /* apply it */ }
//!     Err(HookingError::MemoryError(error)) => eprintln!("labs wasn't found: {error}"),
//!     Err(error) => eprintln!("hook failed: {error}"),
//! }
//! ```

use thiserror::Error;

/// Result alias for the crate's fallible operations.
pub type Result<T> = std::result::Result<T, HookingError>;

/// Anything that can go wrong while building, applying, or removing a hook.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum HookingError {
    /// A memory operation (allocation, protection, aliasing, or finding a
    /// module or symbol) failed.
    #[error(transparent)]
    MemoryError(crate::mem::MemoryError),

    /// The address to hook (given here) could not be used as a hook target.
    #[error("Provided target for hook {0:#x} is invalid")]
    InvalidTarget(usize),

    /// The destination address (given here) could not be used as a hook
    /// destination.
    #[error("Provided destination for hook {0:#x} is invalid")]
    InvalidDestination(usize),

    /// [`Hook::try_new`](crate::Hook::try_new) was given a patch and saved
    /// original bytes of different lengths: removing the hook must restore
    /// exactly the bytes applying it overwrote.
    #[error("a {patch_len}-byte patch can't replace {original_len} saved bytes")]
    PatchLengthMismatch {
        /// How long the patch is.
        patch_len: usize,
        /// How many original bytes were saved.
        original_len: usize,
    },

    /// A byte pattern given to
    /// [`HookTarget::pattern`](crate::HookTarget::pattern) couldn't be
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
    /// [`HookTarget::module_offset`](crate::HookTarget::module_offset) is
    /// past the end of its module.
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

    /// A signature of one calling convention was given to a save-registers
    /// hook that saves the registers of another.
    #[cfg(target_arch = "x86_64")]
    #[error("a {signature} signature doesn't fit a hook that saves {hook} registers")]
    ConventionMismatch {
        /// The convention the hook saves registers by.
        hook: crate::hooks::RegisterConvention,
        /// The convention of the signature given.
        signature: crate::hooks::RegisterConvention,
    },

    /// A native signature has an argument or a return value that a hook
    /// saving registers can't read or return.
    #[cfg(all(feature = "native", target_arch = "x86_64"))]
    #[cfg_attr(docsrs, doc(cfg(feature = "native")))]
    #[error("unsupported hook signature: {0}")]
    NotInRegisters(#[from] crate::hooks::NotInRegisters),

    /// Building a native hook's callback or original from its signature
    /// failed.
    #[cfg(feature = "native")]
    #[cfg_attr(docsrs, doc(cfg(feature = "native")))]
    #[error(transparent)]
    Native(#[from] native::Error),
}

impl From<crate::mem::MemoryError> for HookingError {
    fn from(err: crate::mem::MemoryError) -> Self {
        match err {
            crate::mem::MemoryError::PatchChanged { address } => Self::PatchChanged { address },
            err => Self::MemoryError(err),
        }
    }
}

impl From<stubbing::Error> for HookingError {
    fn from(err: stubbing::Error) -> Self {
        match err {
            stubbing::Error::Memory(err) => err.into(),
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
        let error = std::thread::spawn(|| -> Result<()> { Err(HookingError::InvalidTarget(0)) })
            .join()
            .unwrap()
            .unwrap_err();
        let _: Box<dyn std::error::Error + Send + Sync> = Box::new(error);
    }

    #[test]
    fn a_changed_patch_is_its_own_error() {
        let changed = crate::mem::MemoryError::PatchChanged { address: 0x1000 };
        assert!(matches!(
            HookingError::from(stubbing::Error::Memory(changed)),
            HookingError::PatchChanged { address: 0x1000 }
        ));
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
