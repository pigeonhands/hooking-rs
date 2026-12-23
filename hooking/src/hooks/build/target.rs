//! [`HookTarget`]: the address to hook, and the ways of finding one.
//!
//! ```no_run
//! use std::ffi::c_void;
//! use std::ptr::NonNull;
//!
//! use hooking::HookTarget;
//! # extern "C" fn detour(a: i64) -> i64 { a + 1 }
//! let detour = NonNull::new(detour as *mut c_void).unwrap();
//! let labs = HookTarget::symbol(None, c"labs")?;
//! println!("labs is at {labs}");
//! let hook = unsafe { hooking::detour_raw(labs, detour, None)? };
//! # Ok::<(), hooking::HookingError>(())
//! ```

use std::ffi::{CStr, c_void};
use std::ptr::NonNull;

use stubbing::module::{Module, ModuleInfo, Pattern};

use crate::error::{HookingError, Result};
use crate::hooks::module_name;

/// The address to hook.
///
/// Everything that makes a hook takes one: [`HookBuilder::at`],
/// [`Hook::create`], [`detour_raw`] and the rest. An address
/// (`NonNull<c_void>`) converts into one, so those take an address too.
///
/// The constructors look for the function as they are called, so its module
/// must be loaded by then: an exported [`symbol`](Self::symbol), the first
/// match of a byte [`pattern`](Self::pattern), or a
/// [`module_offset`](Self::module_offset). What was found isn't always the
/// function's start: [`offset`](Self::offset) moves it, and
/// [`follow_call`](Self::follow_call) goes from a call site to the function
/// called.
///
/// It is only the address, with nothing that keeps the module loaded or
/// says that a function is there: that is up to the caller of whatever
/// makes the hook. A target that is null is an error there
/// ([`HookingError::InvalidTarget`]).
///
/// ```
/// # #[cfg(target_arch = "x86_64")] {
/// use std::hint::black_box;
///
/// use hooking::HookTarget;
/// use hooking::module::ModuleInfo;
///
/// #[inline(never)]
/// extern "C" fn score(kills: u64) -> u64 {
///     black_box(kills) * 100
/// }
///
/// // An offset as read off a disassembler, which is worked out here.
/// let offset = score as *const () as usize - ModuleInfo::main_program().unwrap().base;
/// let target = HookTarget::module_offset(None, offset)?;
/// assert_eq!(target.address(), score as *const () as usize);
///
/// let mut hook = unsafe { hooking::detour_typed(target, |kills: u64| Some(kills + 1))? };
/// assert_eq!(black_box(score as extern "C" fn(u64) -> u64)(3), 4);
/// unsafe { hook.remove_hook()? };
/// # }
/// # Ok::<(), hooking::HookingError>(())
/// ```
///
/// [`HookBuilder::at`]: crate::HookBuilder::at
/// [`Hook::create`]: crate::Hook::create
/// [`detour_raw`]: crate::detour_raw
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct HookTarget {
    address: usize,
}

impl HookTarget {
    /// The exported function `symbol` of `module`, or of any loaded module
    /// for `None`.
    ///
    /// ```
    /// use hooking::HookTarget;
    ///
    /// assert!(HookTarget::symbol(None, c"strlen").is_ok());
    /// assert!(HookTarget::symbol(None, c"no_such_function").is_err());
    /// ```
    pub fn symbol(module: Option<&CStr>, symbol: &CStr) -> Result<Self> {
        let module = module.map(module_name).transpose()?;
        Ok(Module::find_symbol(module, symbol)?.into())
    }

    /// The first match of a byte `pattern` in the code of the loaded
    /// `module`, or of the main program for `None`: hex bytes separated by
    /// spaces, with `??` for any byte (`"48 8B ?? ?? E8"`). Fails with
    /// [`HookingError::PatternNotFound`] if it matches nowhere in the
    /// module's executable pages.
    ///
    /// A pattern that matches inside a function, or at a call to it, reaches
    /// the function's start with [`offset`](Self::offset) or
    /// [`follow_call`](Self::follow_call).
    ///
    /// ```no_run
    /// use hooking::HookTarget;
    ///
    /// let pattern = "40 53 48 83 EC 20 8B D9 E8 ?? ?? ?? ??";
    /// let add_score = HookTarget::pattern(Some(c"game.dll"), pattern)?;
    /// # Ok::<(), hooking::HookingError>(())
    /// ```
    pub fn pattern(module: Option<&CStr>, pattern: &str) -> Result<Self> {
        let parsed: Pattern = pattern.parse()?;
        let (name, info) = module_info(module)?;
        match info.find_code_pattern(&parsed)? {
            Some(address) => Ok(Self { address }),
            None => Err(HookingError::PatternNotFound {
                module: name,
                pattern: pattern.into(),
            }),
        }
    }

    /// `offset` bytes from the base address of the loaded `module`, or of
    /// the main program for `None`: for a function found once in a
    /// disassembler. Fails with [`HookingError::OffsetOutsideModule`] if the
    /// module isn't that long.
    ///
    /// ```no_run
    /// use hooking::HookTarget;
    ///
    /// let add_score = HookTarget::module_offset(Some(c"game.dll"), 0x1a2b0)?;
    /// # Ok::<(), hooking::HookingError>(())
    /// ```
    pub fn module_offset(module: Option<&CStr>, offset: usize) -> Result<Self> {
        let (name, info) = module_info(module)?;
        if offset >= info.size {
            return Err(HookingError::OffsetOutsideModule {
                module: name,
                offset,
            });
        }
        Ok(Self {
            address: info.base + offset,
        })
    }

    /// This target moved by `bytes`: back to the start of a function a
    /// pattern matched inside, or on to an operand to
    /// [follow](Self::follow_rel32).
    ///
    /// ```
    /// use std::ffi::c_void;
    /// use std::ptr::NonNull;
    ///
    /// use hooking::HookTarget;
    ///
    /// let target = HookTarget::from(NonNull::new(0x5000 as *mut c_void).unwrap());
    /// assert_eq!(target.offset(-0x10).address(), 0x4ff0);
    /// ```
    pub fn offset(self, bytes: isize) -> Self {
        Self {
            address: self.address.wrapping_add_signed(bytes),
        }
    }

    /// Where the 32-bit relative displacement at this target leads: the
    /// address after its four bytes, plus the displacement. That is where an
    /// instruction goes whose operand it is, when the operand is the
    /// instruction's last four bytes.
    ///
    /// For an instruction with an opcode of more than one byte (a `jz`, a
    /// `lea` of a function's address), [`offset`](Self::offset) skips to the
    /// operand; for a `call` or `jmp`, [`follow_call`](Self::follow_call)
    /// does both.
    ///
    /// ```
    /// use std::ptr::NonNull;
    ///
    /// use hooking::HookTarget;
    ///
    /// // lea rax, [rip + 0x20]
    /// let code = [0x48u8, 0x8D, 0x05, 0x20, 0, 0, 0];
    /// let lea = HookTarget::from(NonNull::from(&code).cast());
    /// // SAFETY: the operand is the last four bytes of `code`.
    /// let function = unsafe { lea.offset(3).follow_rel32() };
    /// assert_eq!(function.address(), lea.address() + 7 + 0x20);
    /// ```
    ///
    /// # Safety
    /// Four bytes at the target must be readable, and not written meanwhile.
    pub unsafe fn follow_rel32(self) -> Self {
        // SAFETY: the caller's contract; the read may be unaligned.
        let displacement = unsafe { (self.address as *const i32).read_unaligned() };
        let after = self.address.wrapping_add(size_of::<i32>());
        Self {
            address: after.wrapping_add_signed(displacement as isize),
        }
    }

    /// Where the `call` or `jmp` at this target goes: one with a 32-bit
    /// relative operand after a one-byte opcode (`E8` or `E9`), as compilers
    /// call a function of the same module. So a pattern that matches a call
    /// site finds the function called.
    ///
    /// ```no_run
    /// use std::ffi::c_void;
    /// use std::ptr::NonNull;
    ///
    /// use hooking::{HookBuilder, HookTarget};
    /// # extern "C" fn detour() {}
    /// let detour = NonNull::new(detour as *mut c_void).unwrap();
    /// // The pattern ends in the `call`, nine bytes in.
    /// let site = HookTarget::pattern(None, "48 89 5C 24 08 8B D9 33 C9 E8 ?? ?? ?? ??")?;
    /// // SAFETY: the pattern matched the whole instruction.
    /// let called = unsafe { site.offset(9).follow_call() };
    /// let hook = unsafe { HookBuilder::at(called).detour_raw(detour)? };
    /// # Ok::<(), hooking::HookingError>(())
    /// ```
    ///
    /// The opcode isn't looked at: of any other instruction, the address
    /// that comes out means nothing.
    ///
    /// # Safety
    /// The five bytes at the target must be readable, and not written
    /// meanwhile.
    pub unsafe fn follow_call(self) -> Self {
        // SAFETY: the caller's contract, past the opcode.
        unsafe { self.offset(1).follow_rel32() }
    }

    /// The address, which is 0 for a target [moved](Self::offset) there.
    pub fn address(self) -> usize {
        self.address
    }

    /// The address as a pointer to hook, or
    /// [`HookingError::InvalidTarget`] for a null one.
    pub(in crate::hooks) fn pointer(self) -> Result<NonNull<c_void>> {
        NonNull::new(self.address as *mut c_void).ok_or(HookingError::InvalidTarget(self.address))
    }
}

impl From<NonNull<c_void>> for HookTarget {
    fn from(address: NonNull<c_void>) -> Self {
        Self {
            address: address.as_ptr() as usize,
        }
    }
}

/// The address, in hex.
impl std::fmt::Display for HookTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#x}", self.address)
    }
}

impl std::fmt::Debug for HookTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HookTarget({:#x})", self.address)
    }
}

/// The loaded module `module` names, or the main program, with a name to
/// report it by.
fn module_info(module: Option<&CStr>) -> Result<(String, ModuleInfo)> {
    match module {
        Some(module) => {
            let name = module_name(module)?;
            Ok((name.to_owned(), Module::find(name)?.info()?))
        }
        None => {
            let info = ModuleInfo::main_program()?;
            Ok((info.path.display().to_string(), info))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(address: usize) -> HookTarget {
        HookTarget { address }
    }

    #[test]
    fn a_displacement_is_followed_both_ways() {
        // A byte first, so the displacement is read unaligned.
        let mut code = [0u8; 9];
        let start = code.as_ptr() as usize;
        for displacement in [0, 5, -5, i32::MAX, i32::MIN] {
            code[1..5].copy_from_slice(&i32::to_le_bytes(displacement));
            let after = start.wrapping_add(5);
            let expected = after.wrapping_add_signed(displacement as isize);
            // SAFETY: the four bytes are in `code`.
            assert_eq!(unsafe { at(start).offset(1).follow_rel32() }, at(expected));
            // SAFETY: the five bytes are in `code`.
            assert_eq!(unsafe { at(start).follow_call() }, at(expected));
        }
    }

    #[test]
    fn a_null_target_is_no_pointer() {
        let target = at(0x10).offset(-0x10);
        assert_eq!(target.address(), 0);
        assert!(matches!(
            target.pointer(),
            Err(HookingError::InvalidTarget(0))
        ));
    }

    #[test]
    fn a_target_shows_its_address() {
        assert_eq!(at(0x7f00).to_string(), "0x7f00");
        assert_eq!(format!("{:?}", at(0x7f00)), "HookTarget(0x7f00)");
    }
}
