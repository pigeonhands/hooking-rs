//! Save-registers hooks (x86-64): hook a function *without knowing its
//! signature*. The trampoline saves the argument registers and calls a dispatch
//! that reads/writes them through [`SavedRegs`] and returns a [`DispatchResult`]
//! (pass through, override the return, or resume at another address). Each
//! hook carries its own dispatch.
//!
//! ```no_run
//! use std::ffi::c_void;
//! use std::ptr::NonNull;
//!
//! use hooking::{DispatchResult, Hook, SavedRegs};
//!
//! extern "C" fn dispatch(
//!     _original: NonNull<c_void>,
//!     int_regs: *mut u64,
//!     sse_regs: *mut [u8; 16],
//! ) -> DispatchResult {
//!     // The pointers are the ones this dispatch was called with.
//!     let regs = unsafe { SavedRegs::from_raw(int_regs, sse_regs) };
//!     DispatchResult::OverrideInt(regs.read_int(0) + 1) // return arg0 + 1
//! }
//!
//! # extern "C" fn target(_: u64) -> u64 { 0 }
//! let target = NonNull::new(target as *mut c_void).unwrap();
//! let mut hook = unsafe { Hook::create_save_registers(target, dispatch) }.unwrap();
//! unsafe { hook.apply_hook().unwrap() };
//! ```

use std::ffi::c_void;
use std::ptr::NonNull;

pub(in crate::hooks) mod call;
pub(in crate::hooks) mod convention;
mod hook;
#[cfg(feature = "native")]
mod native_types;
pub(in crate::hooks) mod signature;
mod sysv;
mod win64;

pub use self::convention::RegisterConvention;
pub(in crate::hooks) use self::hook::Detour;
#[cfg(feature = "native")]
pub(in crate::hooks) use self::hook::DetourInCell;
use self::hook::save_registers_dispatch_shim;
pub use self::hook::{Dispatch, SavedRegisterHook};
#[cfg(feature = "native")]
pub use self::native_types::NotInRegisters;

/// The function signature the naked trampoline calls. The consumer
/// provides this — hooking-rs only provides the trampoline that saves
/// registers and calls it.
///
/// - `original`: the hook's original function, which also tells hooks apart
/// - `int_regs`: pointer to [`INT_ARG_REGS`] saved integer argument
///   registers, readable and writable (see [`SavedRegs`] for the order)
/// - `sse_regs`: pointer to [`SSE_ARG_REGS`] saved SSE argument registers,
///   each 16 bytes, readable and writable
///
/// The function **returns** a [`DispatchResult`] telling the trampoline what to
/// do next (passthrough / override / resume at an address).
pub type SavedRegsDispatch = extern "C" fn(
    original: NonNull<c_void>,
    int_regs: *mut u64,
    sse_regs: *mut [u8; 16],
) -> DispatchResult;

/// How many integer argument registers a hook on this process's own code
/// saves: [`RegisterConvention::host`]'s
/// [`int_arg_regs`](RegisterConvention::int_arg_regs).
pub const INT_ARG_REGS: usize = RegisterConvention::host().int_arg_regs();
/// How many SSE argument registers a hook on this process's own code saves:
/// [`RegisterConvention::host`]'s
/// [`sse_arg_regs`](RegisterConvention::sse_arg_regs).
pub const SSE_ARG_REGS: usize = RegisterConvention::host().sse_arg_regs();

/// The code a hook on a function of `convention` sends its calls to: it
/// saves that convention's argument registers and calls the dispatch shim.
pub(in crate::hooks) fn save_registers_trampoline(
    convention: RegisterConvention,
) -> NonNull<c_void> {
    let trampoline = match convention {
        RegisterConvention::SysV64 => sysv::save_registers_trampoline as *mut c_void,
        RegisterConvention::Win64 => win64::save_registers_trampoline as *mut c_void,
    };
    NonNull::new(trampoline).expect("a function has an address")
}

/// Pointers to the integer and SSE argument registers saved on the
/// trampoline's stack. Valid only during a dispatch call.
///
/// The registers are stored in the argument order of the hooked function's
/// [`RegisterConvention`]:
///
/// | Convention | Integer registers | SSE registers |
/// | --- | --- | --- |
/// | [`SysV64`](RegisterConvention::SysV64) | `[rdi, rsi, rdx, rcx, r8, r9]` | `[xmm0, ..., xmm7]` |
/// | [`Win64`](RegisterConvention::Win64) | `[rcx, rdx, r8, r9]` | `[xmm0, ..., xmm3]` |
///
/// System V numbers integer and SSE arguments separately: in
/// `f(a: u64, b: f64, c: u64)`, `c` is integer register 1 and `b` is SSE
/// register 0. Windows gives the Nth argument slot N of whichever set
/// matches its type, so `c` is integer register 2 and `b` is SSE register 1.
/// Arguments passed on the stack aren't saved.
///
/// ```
/// use hooking::hooks::{INT_ARG_REGS, SSE_ARG_REGS, SavedRegs};
///
/// let mut ints = [0u64; INT_ARG_REGS];
/// let mut sses = [[0u8; 16]; SSE_ARG_REGS];
/// // Both arrays are as long as the accessors may index, and outlive `regs`.
/// let regs = unsafe { SavedRegs::from_raw(ints.as_mut_ptr(), sses.as_mut_ptr()) };
/// // Write an integer argument, and read it back:
/// regs.write_int(0, 42);
/// assert_eq!(regs.read_int(0), 42);
/// // Read a float from xmm0:
/// assert_eq!(regs.read_f64(0), 0.0);
/// ```
#[derive(Debug)]
pub struct SavedRegs {
    convention: RegisterConvention,
    int_regs: *mut u64,
    sse_regs: *mut [u8; 16],
}

impl SavedRegs {
    /// The saved registers at `int_regs` and `sse_regs`, as a
    /// [`SavedRegsDispatch`] of a hook on this process's own code is given
    /// them: registers of [`RegisterConvention::host`].
    ///
    /// # Safety
    /// `int_regs` must point to [`INT_ARG_REGS`] `u64`s and `sse_regs` to
    /// [`SSE_ARG_REGS`] 16-byte slots, both valid for reads and writes for
    /// as long as the returned value is used, and not read or written
    /// through anything else meanwhile.
    pub unsafe fn from_raw(int_regs: *mut u64, sse_regs: *mut [u8; 16]) -> Self {
        unsafe { Self::from_raw_with_convention(RegisterConvention::host(), int_regs, sse_regs) }
    }

    /// The saved registers of a hook on a function of `convention`, as its
    /// [`SavedRegsDispatch`] is given them.
    ///
    /// # Safety
    /// As for [`from_raw`](Self::from_raw), with `convention`'s
    /// [`int_arg_regs`](RegisterConvention::int_arg_regs) and
    /// [`sse_arg_regs`](RegisterConvention::sse_arg_regs) as the lengths.
    pub unsafe fn from_raw_with_convention(
        convention: RegisterConvention,
        int_regs: *mut u64,
        sse_regs: *mut [u8; 16],
    ) -> Self {
        Self {
            convention,
            int_regs,
            sse_regs,
        }
    }

    /// The convention the registers were saved by, which gives how many
    /// there are of each and their order.
    pub fn convention(&self) -> RegisterConvention {
        self.convention
    }

    /// The saved integer argument registers, in the order listed on
    /// [`SavedRegs`].
    pub fn int_regs(&self) -> *mut u64 {
        self.int_regs
    }

    /// The saved SSE argument registers, 16 bytes each.
    pub fn sse_regs(&self) -> *mut [u8; 16] {
        self.sse_regs
    }

    /// The hooked function's stack pointer as it was entered. It points at
    /// the caller's return address; the arguments passed on the stack follow
    /// it, past the 32 bytes of shadow space for
    /// [`Win64`](RegisterConvention::Win64). They are the caller's own slots,
    /// which the original reads when the call is passed through or resumed.
    ///
    /// ```no_run
    /// use hooking::{Dispatch, DispatchResult, HookBuilder};
    /// # let target = std::ptr::NonNull::dangling();
    /// // f(a, b, c, d, e, f, g) in System V: `g` is the first stack argument.
    /// let seventh = |dispatch: Dispatch| {
    ///     // The registers are the ones this dispatch was given.
    ///     let stack = unsafe { dispatch.regs.entry_stack_pointer() };
    ///     let g = unsafe { stack.add(1).read() };
    ///     DispatchResult::OverrideInt(g as u64)
    /// };
    /// let hook = unsafe { HookBuilder::at(target).detour_save_registers_fn(seventh) };
    /// ```
    ///
    /// # Safety
    /// The registers must be the ones a hook's trampoline saved, for a
    /// dispatch that is still running: the address is worked out from where
    /// the trampoline keeps them.
    pub unsafe fn entry_stack_pointer(&self) -> *mut usize {
        let past_int_regs = match self.convention {
            RegisterConvention::SysV64 => sysv::ENTRY_STACK_PAST_INT_REGS,
            RegisterConvention::Win64 => win64::ENTRY_STACK_PAST_INT_REGS,
        };
        // SAFETY: the trampoline's frame holds the registers and, that far
        // past them, the return address it was entered with.
        unsafe { self.int_regs.byte_add(past_int_regs).cast() }
    }

    /// Read integer argument register `index`, in the order listed on
    /// [`SavedRegs`].
    pub fn read_int(&self, index: u8) -> u64 {
        assert!(
            (index as usize) < self.convention.int_arg_regs(),
            "integer register index out of range"
        );
        unsafe { *self.int_regs.add(index as usize) }
    }

    /// Write integer register at `index`.
    pub fn write_int(&self, index: u8, val: u64) {
        assert!(
            (index as usize) < self.convention.int_arg_regs(),
            "integer register index out of range"
        );
        unsafe { *self.int_regs.add(index as usize) = val }
    }

    /// Read a 32-bit float from SSE argument register `index` (`xmm<index>`).
    pub fn read_f32(&self, index: u8) -> f32 {
        assert!(
            (index as usize) < self.convention.sse_arg_regs(),
            "SSE register index out of range"
        );
        let bytes = unsafe { &*self.sse_regs.add(index as usize) };
        f32::from_le_bytes(bytes[..4].try_into().unwrap())
    }

    /// Read a 64-bit float from SSE register at `index`.
    pub fn read_f64(&self, index: u8) -> f64 {
        assert!(
            (index as usize) < self.convention.sse_arg_regs(),
            "SSE register index out of range"
        );
        let bytes = unsafe { &*self.sse_regs.add(index as usize) };
        f64::from_le_bytes(bytes[..8].try_into().unwrap())
    }

    /// Write a 32-bit float to SSE register at `index`.
    pub fn write_f32(&self, index: u8, val: f32) {
        assert!(
            (index as usize) < self.convention.sse_arg_regs(),
            "SSE register index out of range"
        );
        let bytes = unsafe { &mut *self.sse_regs.add(index as usize) };
        bytes[..4].copy_from_slice(&val.to_le_bytes());
    }

    /// Write a 64-bit float to SSE register at `index`.
    pub fn write_f64(&self, index: u8, val: f64) {
        assert!(
            (index as usize) < self.convention.sse_arg_regs(),
            "SSE register index out of range"
        );
        let bytes = unsafe { &mut *self.sse_regs.add(index as usize) };
        bytes[..8].copy_from_slice(&val.to_le_bytes());
    }
}

/// What the dispatch function tells the trampoline to do after it returns.
///
/// Returned **by value** from a [`SavedRegsDispatch`]. The layout is fixed
/// (`#[repr(C, u64)]`): a `u64` discriminant (0 = passthrough, 1 = override int,
/// 2 = override float, 3 = resume at an address) followed by the payload, so
/// the trampoline reads the discriminant from `rax` and the payload from
/// `rdx`.
///
/// # Which outcomes leave no frame
///
/// [`Passthrough`](Self::Passthrough) and [`ResumeAt`](Self::ResumeAt) end
/// the hook before the next code runs: the trampoline restores the argument
/// registers (as the dispatch left them) and the stack pointer, and jumps.
/// The code jumped to sees the caller's return address and stack arguments
/// exactly as the hooked function would have, and returns to the caller
/// itself, so its return value needs no handling, whatever its type. Nothing
/// of the hook is on the stack while it runs, which matters when it may
/// throw or unwind: an unwinder, or a managed runtime's exception handling,
/// walks from that code straight to the real caller.
///
/// A dispatch that calls the original itself
/// ([`call_with_saved_regs`]) does have its frames under the original, and
/// an exception the original throws can't cross them.
///
/// Under the `reflect` feature it derives `facet::Facet` so a consumer (e.g. a
/// scripting runtime) can register it as a native enum and return it directly.
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
#[repr(C, u64)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DispatchResult {
    /// Restore all saved registers and tail-call the original function.
    Passthrough,
    /// Return immediately with this value in `rax`.
    OverrideInt(u64),
    /// Return immediately with this value in `xmm0`.
    OverrideFloat(f64),
    /// Restore all saved registers, as a passthrough does, and jump to this
    /// address instead of the original function.
    ///
    /// The code there is entered as the hooked function was: the argument
    /// registers as the dispatch left them, the caller's stack pointer,
    /// return address and stack arguments, and the callee-saved registers.
    /// It is also entered as a raw detour of this hook would be, with the
    /// hook's original function (what the dispatch got as `original`) in
    /// `r10` and its checksum in `r11`: a function there reads it with
    /// [`original_function_ptr`](crate::original_function_ptr), so one
    /// function can serve every hook, call the original, and read the
    /// hook's [context word](crate::hook_context) from it. `rax` is the
    /// caller's for a System V function (a variadic callee reads `al`), and
    /// not kept for a [`Win64`](RegisterConvention::Win64) one.
    ///
    /// The address must be code that takes the hooked function's arguments
    /// in its convention, and returns as it would.
    ///
    /// ```
    /// use std::ffi::c_void;
    /// use std::ptr::NonNull;
    ///
    /// use hooking::{Dispatch, DispatchResult, HookBuilder};
    ///
    /// #[inline(never)]
    /// extern "C" fn area(width: u64, height: u64) -> u64 {
    ///     std::hint::black_box(width) * height
    /// }
    /// #[inline(never)]
    /// extern "C" fn perimeter(width: u64, height: u64) -> u64 {
    ///     2 * (std::hint::black_box(width) + height)
    /// }
    /// let call = std::hint::black_box(area as extern "C" fn(u64, u64) -> u64);
    ///
    /// let target = NonNull::new(area as *mut c_void).unwrap();
    /// let mut hook = unsafe {
    ///     HookBuilder::at(target).detour_save_registers_fn(|dispatch: Dispatch| {
    ///         if dispatch.regs.read_int(0) == 0 {
    ///             return DispatchResult::Passthrough;
    ///         }
    ///         // `perimeter` runs in place of `area`, with the same arguments,
    ///         // and returns to `area`'s caller.
    ///         DispatchResult::ResumeAt(perimeter as usize)
    ///     })
    /// }
    /// .unwrap();
    /// unsafe { hook.apply_hook().unwrap() };
    /// assert_eq!(call(3, 4), 14);
    /// unsafe { hook.remove_hook().unwrap() };
    /// assert_eq!(call(3, 4), 12);
    /// ```
    ResumeAt(usize),
}

impl DispatchResult {
    /// Restore registers and call the original.
    pub const fn passthrough() -> Self {
        Self::Passthrough
    }

    /// Return immediately with `val` in `rax`.
    pub const fn override_int(val: u64) -> Self {
        Self::OverrideInt(val)
    }

    /// Return immediately with `val` in `xmm0`.
    pub const fn override_float(val: f64) -> Self {
        Self::OverrideFloat(val)
    }

    /// Restore registers and jump to `address` instead of the original:
    /// [`ResumeAt`](Self::ResumeAt).
    pub fn resume_at(address: NonNull<c_void>) -> Self {
        Self::ResumeAt(address.as_ptr() as usize)
    }
}

/// The return value of [`call_with_saved_regs`]: both possible return
/// slots so the caller can pick the right one based on the method's
/// return type.
///
/// Reflected with facet under the `reflect` feature (like [`DispatchResult`]),
/// so a scripting consumer can read it as a native struct after calling the
/// original from a hook.
#[cfg_attr(feature = "reflect", derive(facet::Facet))]
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CallResult {
    /// The integer return value, from `rax`.
    pub int_val: u64,
    /// The floating-point return value, from `xmm0`.
    pub float_val: f64,
}

/// Calls `original`, a function of this process's own convention, with the
/// integer and SSE registers from the saved-register arrays, as if the
/// original function had been called directly. Returns both `rax` and
/// `xmm0` so the caller can pick the right one based on the return type.
///
/// # Safety
///
/// `original` must be a hook's original function. `int_regs` must point to
/// at least [`INT_ARG_REGS`] `u64`s and `sse_regs` to at least
/// [`SSE_ARG_REGS`] 16-byte slots, as the [`SavedRegsDispatch`] callback
/// receives them. Arguments the original takes on the stack aren't passed.
pub unsafe fn call_with_saved_regs(
    original: NonNull<c_void>,
    int_regs: *const u64,
    sse_regs: *const [u8; 16],
) -> CallResult {
    unsafe { call_with_saved_regs_as(RegisterConvention::host(), original, int_regs, sse_regs) }
}

/// As [`call_with_saved_regs`], for an `original` that follows `convention`:
/// its registers are loaded from the arrays, and it is called as that
/// convention requires (with shadow space, for
/// [`Win64`](RegisterConvention::Win64)).
///
/// # Safety
/// As for [`call_with_saved_regs`], with `convention`'s
/// [`int_arg_regs`](RegisterConvention::int_arg_regs) and
/// [`sse_arg_regs`](RegisterConvention::sse_arg_regs) as the lengths, and
/// `original` a function of that convention.
pub unsafe fn call_with_saved_regs_as(
    convention: RegisterConvention,
    original: NonNull<c_void>,
    int_regs: *const u64,
    sse_regs: *const [u8; 16],
) -> CallResult {
    let mut result = CallResult {
        int_val: 0,
        float_val: 0.0,
    };
    let call = match convention {
        RegisterConvention::SysV64 => sysv::call_original_trampoline,
        RegisterConvention::Win64 => win64::call_original_trampoline,
    };
    unsafe {
        call(
            original.as_ptr() as usize,
            int_regs,
            sse_regs,
            &raw mut result,
        )
    };
    result
}
