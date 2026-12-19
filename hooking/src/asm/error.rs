use thiserror::Error;

/// Result alias for assembly operations.
pub type Result<T> = std::result::Result<T, AssemblyError>;

/// Something went wrong assembling, disassembling, or relocating code.
#[derive(Debug, Error)]
pub enum AssemblyError {
    /// The underlying encoder or decoder failed.
    #[error("Error during assembly/dissasembly")]
    AssemblyError(#[from] stubbing::arch::x86::iced::IcedError),

    /// Fewer bytes than needed could be decoded into whole instructions while
    /// relocating the code a hook overwrites.
    #[error("Could not decode enough instructions while trying to relocate")]
    RelocationError,

    /// An instruction was hit that this crate doesn't know how to relocate to
    /// a new address.
    #[error("Relocating instruction {0:?} is not supported")]
    UnsupportedRelocation(stubbing::arch::x86::iced::Code),
}

impl From<stubbing::patch::x86::RelocateError> for AssemblyError {
    fn from(err: stubbing::patch::x86::RelocateError) -> Self {
        use stubbing::patch::x86::RelocateError;
        match err {
            RelocateError::Decode => Self::RelocationError,
            RelocateError::Unsupported(code) => Self::UnsupportedRelocation(code),
            RelocateError::Iced(err) => Self::AssemblyError(err),
        }
    }
}
