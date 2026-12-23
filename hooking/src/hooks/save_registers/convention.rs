//! [`RegisterConvention`]: which calling convention a hooked function
//! follows, and so which registers hold its arguments.

use native::CallConv;
use native::abi::Flavor;

/// The calling convention of a function a save-registers hook is placed on:
/// which registers its trampoline saves, and how the original is called.
///
/// It is the hooked code's convention, which need not be the host's: Windows
/// code running on Linux under Wine follows [`Win64`](Self::Win64) there.
/// Hooks use [`host`](Self::host) unless
/// [`HookBuilder::register_convention`](crate::HookBuilder::register_convention)
/// or [`Signature::with_convention`](crate::Signature::with_convention) says
/// otherwise.
///
/// ```
/// use hooking::RegisterConvention;
///
/// assert_eq!(RegisterConvention::SysV64.int_arg_regs(), 6);
/// assert_eq!(RegisterConvention::Win64.sse_arg_regs(), 4);
/// # #[cfg(not(windows))]
/// assert_eq!(RegisterConvention::host(), RegisterConvention::SysV64);
/// ```
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RegisterConvention {
    /// The System V AMD64 convention, of Linux code: integer arguments in
    /// `rdi, rsi, rdx, rcx, r8, r9` and floats in `xmm0` to `xmm7`, each set
    /// numbered separately.
    SysV64,
    /// The Windows x64 convention: the first four arguments in
    /// `rcx, rdx, r8, r9`, or `xmm0` to `xmm3` for floats, argument N in
    /// slot N of either set, with 32 bytes of shadow space.
    Win64,
}

impl RegisterConvention {
    /// The convention of this process's own code.
    pub const fn host() -> Self {
        if cfg!(windows) {
            Self::Win64
        } else {
            Self::SysV64
        }
    }

    /// How many integer argument registers the convention has, and so how
    /// many a [`SavedRegs`](crate::SavedRegs) of it holds.
    pub const fn int_arg_regs(self) -> usize {
        match self {
            Self::SysV64 => 6,
            Self::Win64 => 4,
        }
    }

    /// How many SSE argument registers the convention has, and so how many
    /// a [`SavedRegs`](crate::SavedRegs) of it holds.
    pub const fn sse_arg_regs(self) -> usize {
        match self {
            Self::SysV64 => 8,
            Self::Win64 => 4,
        }
    }

    /// The convention `native` names `conv`, or `None` for those of 32-bit
    /// x86.
    #[cfg(feature = "native")]
    pub(in crate::hooks) const fn of(conv: CallConv) -> Option<Self> {
        match conv {
            CallConv::SysV64 => Some(Self::SysV64),
            CallConv::Win64 => Some(Self::Win64),
            CallConv::Cdecl | CallConv::Stdcall | CallConv::Fastcall | CallConv::Thiscall => None,
            // A convention added after this was written.
            _ => None,
        }
    }

    /// The convention as `native` names it, and the platform flavor whose
    /// rules it is planned by.
    pub(super) const fn native(self) -> (CallConv, Flavor) {
        match self {
            Self::SysV64 => (CallConv::SysV64, Flavor::Unix),
            Self::Win64 => (CallConv::Win64, Flavor::Windows),
        }
    }
}

impl Default for RegisterConvention {
    /// [`host`](Self::host).
    fn default() -> Self {
        Self::host()
    }
}

impl std::fmt::Display for RegisterConvention {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::SysV64 => "System V x86-64",
            Self::Win64 => "Windows x64",
        })
    }
}

/// The most integer argument registers any convention saves.
pub(super) const MAX_INT_ARG_REGS: usize = 6;
/// The most SSE argument registers any convention saves.
pub(super) const MAX_SSE_ARG_REGS: usize = 8;
