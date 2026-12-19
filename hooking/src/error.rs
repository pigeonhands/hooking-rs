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
    /// A memory operation (allocation, protection, or aliasing) failed.
    #[error("Memory error")]
    MemoryError(#[from] crate::mem::MemoryError),

    /// Assembling a trampoline or relocating overwritten instructions failed.
    #[error("Assembly error")]
    AssemblyError(#[from] crate::asm::AssemblyError),

    /// The destination function given for the named hook was null.
    #[error("Provided destination for hook \"{0}\" was null")]
    NoDestination(String),

    /// The address to hook could not be used as a hook target.
    #[error("Provided target for hook {0:?} is invalid")]
    InvalidTarget(*const c_void),

    /// The destination address could not be used as a hook destination.
    #[error("Provided destination for hook {0:?} is invalid")]
    InvalidDestination(*const c_void),

    /// An operation that needs an applied hook was run on one that isn't
    /// currently hooked.
    #[error("Tried to enable hook that is not hooked.")]
    NotHooked,

    /// A typed detour's signature passes an argument on the stack, where the
    /// detour can't read it.
    #[cfg(target_arch = "x86_64")]
    #[error("unsupported hook signature: {0}")]
    Signature(crate::hooks::ArgError),

    /// Placing or assembling code with [`stubbing`] failed in a way that is
    /// neither a memory nor an assembly error.
    #[error(transparent)]
    Stub(stubbing::Error),
}

// SAFETY: the pointers in `InvalidTarget` and `InvalidDestination` are only
// addresses to report; they are never dereferenced.
unsafe impl Send for HookingError {}
unsafe impl Sync for HookingError {}

impl From<stubbing::Error> for HookingError {
    fn from(err: stubbing::Error) -> Self {
        match err {
            stubbing::Error::Memory(err) => Self::MemoryError(err),
            err @ (stubbing::Error::X86(_)
            | stubbing::Error::RelocateDecode
            | stubbing::Error::RelocateUnsupported { .. }
            | stubbing::Error::RegisterUnavailable { .. }
            | stubbing::Error::Unsupported { .. }) => Self::AssemblyError(err.into()),
            err => Self::Stub(err),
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
        assert!(matches!(err, HookingError::Stub(_)));
        assert_eq!(err.to_string(), message);
    }
}
