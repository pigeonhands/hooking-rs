use thiserror::Error;

/// Result alias for assembly operations.
pub type Result<T> = std::result::Result<T, AssemblyError>;

/// Something went wrong assembling, disassembling, or relocating code.
#[derive(Debug, Error)]
pub enum AssemblyError {
    /// The assembler failed: an operand or instruction it can't encode.
    #[error("error during assembly/disassembly")]
    AssemblyError(#[source] stubbing::Error),

    /// Fewer bytes than needed could be decoded into whole instructions while
    /// relocating the code a hook overwrites.
    #[error("could not decode enough instructions while trying to relocate")]
    RelocationError,

    /// An instruction was hit that can't be relocated to a new address,
    /// named as the disassembler names it.
    #[error("relocating instruction {0} is not supported")]
    UnsupportedRelocation(String),
}

impl From<stubbing::Error> for AssemblyError {
    fn from(err: stubbing::Error) -> Self {
        match err {
            stubbing::Error::RelocateDecode => Self::RelocationError,
            stubbing::Error::RelocateUnsupported { instruction } => {
                Self::UnsupportedRelocation(instruction)
            }
            err => Self::AssemblyError(err),
        }
    }
}
