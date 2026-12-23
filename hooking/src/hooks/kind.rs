//! The traits over every kind of hook: [`HookKind`] for what a hook does,
//! [`CreateHook`] for the kinds made from a target and a destination.

use std::borrow::Cow;
use std::ffi::{CStr, c_void};
use std::ptr::NonNull;

use super::{BatchChange, Hook, MiniHook, SlotHook};
use crate::error::Result;

/// Operations shared by every kind of hook, so code can work with any of
/// them.
///
/// Implemented by [`Hook`], [`MiniHook`], [`SlotHook`],
/// [`SavedRegisterHook`](super::SavedRegisterHook) and, with the `native`
/// feature, `NativeHook`. It is dyn-compatible, so hooks of different kinds
/// can be kept together:
///
/// ```no_run
/// # use std::ptr::NonNull;
/// # use hooking::{Hook, HookKind, MiniHook};
/// # let (a, b, hook_a, hook_b) = (NonNull::dangling(), NonNull::dangling(), NonNull::dangling(), NonNull::dangling());
/// let mut hooks: Vec<Box<dyn HookKind>> = vec![
///     Box::new(unsafe { Hook::create(a, hook_a) }.unwrap()),
///     Box::new(unsafe { MiniHook::create(b, hook_b) }.unwrap()),
/// ];
/// for hook in &mut hooks {
///     unsafe { hook.apply_hook() }.unwrap();
/// }
/// ```
pub trait HookKind {
    /// What the hook changes: the hooked function, or for a
    /// [`SlotHook`] the pointer slot.
    fn target(&self) -> NonNull<c_void>;

    /// The hooked function's original code, which can still be called while
    /// the hook is applied.
    fn original_function(&self) -> NonNull<c_void>;

    /// How many bytes of code at [`target`](Self::target) applying the hook
    /// overwrites: 0 for a hook that patches no code.
    fn patch_len(&self) -> usize;

    /// What applying the hook writes at [`target`](Self::target): a jump
    /// over the start of the function, or for a [`SlotHook`] the pointer it
    /// puts in the slot, in memory order. Empty for a kind that doesn't say.
    fn patch_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Borrowed(&[])
    }

    /// What removing the hook writes back at [`target`](Self::target), as
    /// long as [`patch_bytes`](Self::patch_bytes): the function's own bytes,
    /// or for a [`SlotHook`] the pointer the slot held. Empty for a kind
    /// that doesn't say.
    fn original_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Borrowed(&[])
    }

    /// The code the hook placed between the target and the detour: a
    /// [`Hook`]'s [`trampoline`](Hook::trampoline), or a [`MiniHook`]'s
    /// [`thunk`](MiniHook::thunk). `None` when the target reaches the detour
    /// with nothing in between, and for a kind that doesn't say.
    fn trampoline(&self) -> Option<NonNull<c_void>> {
        None
    }

    /// Whether the original can run with nothing of the hook on the stack,
    /// so that an exception it throws unwinds straight to the caller.
    ///
    /// It is about the hook's own code. A [`Hook`], a [`MiniHook`] and a
    /// [`SlotHook`] only jump to their detour, and a
    /// [`SavedRegisterHook`](super::SavedRegisterHook) jumps to the original
    /// of a call its detour passes through, so they are frameless. A native
    /// hook is one only where it can
    /// [resume calls](crate::HookBuilder#method.detour_native_resumable):
    /// its other detours return to the hook, which returns to the caller. A
    /// detour that calls the original itself is on the stack under any kind.
    ///
    /// `false` for a kind that doesn't say.
    fn is_frameless(&self) -> bool {
        false
    }

    /// Whether the hook is currently applied.
    fn is_applied(&self) -> bool;

    /// Patch the target so calls to it run the hook. Does nothing if the
    /// hook is already applied.
    ///
    /// The hooks of this crate fail, writing nothing, if the target doesn't
    /// hold what the hook was made for: with
    /// [`HookingError::PatchChanged`](crate::error::HookingError::PatchChanged),
    /// or for a [`SlotHook`] with
    /// [`HookingError::SlotChanged`](crate::error::HookingError::SlotChanged).
    ///
    /// # Safety
    /// The target must still be the function the hook was created for, and
    /// nothing else may patch the same bytes while this hook is applied, but
    /// for a hook applied over this one and removed before it (see
    /// [several hooks on one function](crate#several-hooks-on-one-function)).
    unsafe fn apply_hook(&mut self) -> Result<()>;

    /// Restore the target's original instructions. Does nothing if the hook
    /// isn't applied.
    ///
    /// The hooks of this crate fail with the same errors, and stay applied,
    /// if the target doesn't hold what the hook wrote: another hook was
    /// applied over this one, say.
    ///
    /// # Safety
    /// The target's patched bytes must not have been changed by anything
    /// else since the hook was applied.
    unsafe fn remove_hook(&mut self) -> Result<()>;

    /// What applying or removing the hook changes, for
    /// [`apply_all`](crate::apply_all) and the other batches to write
    /// together with the other hooks' changes. A hook that doesn't say is
    /// applied and removed on its own.
    fn batch_change(&mut self) -> BatchChange<'_> {
        BatchChange::separate()
    }

    /// The original as a function pointer of type `F`, such as
    /// `extern "C" fn(i32) -> i32`.
    ///
    /// # Safety
    /// `F` must be a function pointer with the hooked function's signature
    /// and calling convention.
    unsafe fn original_as<F: Copy>(&self) -> F
    where
        Self: Sized,
    {
        unsafe { super::original::function_pointer(self.original_function()) }
    }
}

/// The hook kinds that are made from just a target and a destination, with
/// the default arena and patcher: [`Hook`], [`MiniHook`], [`SlotHook`] and
/// [`SavedRegisterHook`](super::SavedRegisterHook). Code generic over them
/// (such as the `#[hook]` macros) creates whichever it is given:
///
/// ```no_run
/// use std::ffi::c_void;
/// use std::ptr::NonNull;
///
/// use hooking::{CreateHook, Hook, MiniHook, Result};
///
/// unsafe fn hook_labs<H: CreateHook>(destination: NonNull<c_void>) -> Result<H> {
///     let mut hook = unsafe { H::create_by_name(None, c"labs", destination)? };
///     unsafe { hook.apply_hook()? };
///     Ok(hook)
/// }
/// # extern "C" fn detour(n: i64) -> i64 { n }
/// # let detour = NonNull::new(detour as *mut c_void).unwrap();
/// let with_trampoline: Hook = unsafe { hook_labs(detour) }.unwrap();
/// # let mut with_trampoline = with_trampoline;
/// # unsafe { with_trampoline.remove_hook().unwrap() };
/// let without: MiniHook = unsafe { hook_labs(detour) }.unwrap();
/// ```
pub trait CreateHook: HookKind + Sized {
    /// Create a hook on `target` that runs `destination`.
    ///
    /// # Safety
    /// As for the kind's own `create`.
    unsafe fn create(target: NonNull<c_void>, destination: NonNull<c_void>) -> Result<Self>;

    /// Create a hook on `symbol` in `module`, or in any loaded module when
    /// `module` is `None`.
    ///
    /// # Safety
    /// As for the kind's own `create_by_name`.
    unsafe fn create_by_name(
        module: Option<&CStr>,
        symbol: &CStr,
        destination: NonNull<c_void>,
    ) -> Result<Self>;
}

/// Implement [`HookKind`] for a hook type by its inherent methods, or by
/// those of the hook it wraps in `field`.
macro_rules! hook_kind_by_inherent_methods {
    ($(#[$attribute:meta])* $hook:ty $(, field $field:ident)?) => {
        $(#[$attribute])*
        impl $crate::hooks::HookKind for $hook {
            fn target(&self) -> ::core::ptr::NonNull<::core::ffi::c_void> {
                self$(.$field)?.target()
            }

            fn original_function(&self) -> ::core::ptr::NonNull<::core::ffi::c_void> {
                self$(.$field)?.original_function()
            }

            fn patch_len(&self) -> usize {
                self$(.$field)?.patch_len()
            }

            fn patch_bytes(&self) -> ::std::borrow::Cow<'_, [u8]> {
                self$(.$field)?.patch_bytes().into()
            }

            fn original_bytes(&self) -> ::std::borrow::Cow<'_, [u8]> {
                self$(.$field)?.original_bytes().into()
            }

            fn trampoline(&self) -> ::core::option::Option<::core::ptr::NonNull<::core::ffi::c_void>> {
                self$(.$field)?.placed_before_detour()
            }

            fn is_frameless(&self) -> bool {
                self$(.$field)?.adds_no_frame()
            }

            fn is_applied(&self) -> bool {
                self$(.$field)?.is_applied()
            }

            unsafe fn apply_hook(&mut self) -> $crate::error::Result<()> {
                unsafe { self$(.$field)?.apply_hook() }
            }

            unsafe fn remove_hook(&mut self) -> $crate::error::Result<()> {
                unsafe { self$(.$field)?.remove_hook() }
            }

            fn batch_change(&mut self) -> $crate::hooks::BatchChange<'_> {
                self$(.$field)?.batch_change()
            }
        }
    };
}
#[cfg(any(target_arch = "x86_64", feature = "native"))]
pub(in crate::hooks) use hook_kind_by_inherent_methods;

hook_kind_by_inherent_methods!(Hook<'_>);
hook_kind_by_inherent_methods!(MiniHook<'_>);

/// A pointer-slot hook's [`target`](HookKind::target) is the slot. It
/// overwrites no code, so its [`patch_len`](HookKind::patch_len) is 0, but its
/// [`patch_bytes`](HookKind::patch_bytes) are the pointer it writes to the
/// slot.
impl HookKind for SlotHook {
    fn target(&self) -> NonNull<c_void> {
        self.target()
    }

    fn original_function(&self) -> NonNull<c_void> {
        self.original_function()
    }

    fn patch_len(&self) -> usize {
        self.patch_len()
    }

    fn patch_bytes(&self) -> Cow<'_, [u8]> {
        pointer_bytes(self.destination())
    }

    fn original_bytes(&self) -> Cow<'_, [u8]> {
        pointer_bytes(self.original_function())
    }

    fn trampoline(&self) -> Option<NonNull<c_void>> {
        None
    }

    fn is_frameless(&self) -> bool {
        true
    }

    fn is_applied(&self) -> bool {
        self.is_applied()
    }

    unsafe fn apply_hook(&mut self) -> Result<()> {
        // SAFETY: the caller's contract is this method's.
        unsafe { self.apply_hook() }
    }

    unsafe fn remove_hook(&mut self) -> Result<()> {
        // SAFETY: the caller's contract is this method's.
        unsafe { self.remove_hook() }
    }

    fn batch_change(&mut self) -> BatchChange<'_> {
        self.batch_change()
    }
}

/// `pointer` as the bytes a slot holding it has.
fn pointer_bytes(pointer: NonNull<c_void>) -> Cow<'static, [u8]> {
    Cow::Owned((pointer.as_ptr() as usize).to_ne_bytes().to_vec())
}

// The default arena and patcher are static, so the hooks they create can be
// returned as hooks of any lifetime.
impl CreateHook for Hook<'_> {
    unsafe fn create(target: NonNull<c_void>, destination: NonNull<c_void>) -> Result<Self> {
        unsafe { Hook::create(target, destination) }
    }

    unsafe fn create_by_name(
        module: Option<&CStr>,
        symbol: &CStr,
        destination: NonNull<c_void>,
    ) -> Result<Self> {
        unsafe { Hook::create_by_name(module, symbol, destination) }
    }
}

impl CreateHook for MiniHook<'_> {
    unsafe fn create(target: NonNull<c_void>, destination: NonNull<c_void>) -> Result<Self> {
        unsafe { MiniHook::create(target, destination) }
    }

    unsafe fn create_by_name(
        module: Option<&CStr>,
        symbol: &CStr,
        destination: NonNull<c_void>,
    ) -> Result<Self> {
        unsafe { MiniHook::create_by_name(module, symbol, destination) }
    }
}

/// A save-registers hook made from a destination: the destination is a
/// [`SavedRegsDispatch`](super::SavedRegsDispatch).
#[cfg(target_arch = "x86_64")]
impl CreateHook for super::SavedRegisterHook<'_> {
    /// # Safety
    /// As for [`Hook::create_save_registers`], with `destination` a
    /// [`SavedRegsDispatch`](super::SavedRegsDispatch).
    unsafe fn create(target: NonNull<c_void>, destination: NonNull<c_void>) -> Result<Self> {
        let dispatch = unsafe { dispatch_at(destination) };
        unsafe { Hook::create_save_registers(target, dispatch) }
    }

    /// # Safety
    /// As for [`Hook::create_save_registers_by_name`], with `destination` a
    /// [`SavedRegsDispatch`](super::SavedRegsDispatch).
    unsafe fn create_by_name(
        module: Option<&CStr>,
        symbol: &CStr,
        destination: NonNull<c_void>,
    ) -> Result<Self> {
        let dispatch = unsafe { dispatch_at(destination) };
        unsafe { Hook::create_save_registers_by_name(module, symbol, dispatch) }
    }
}

/// `destination` as a dispatch function.
///
/// # Safety
/// `destination` must be a `SavedRegsDispatch`.
#[cfg(target_arch = "x86_64")]
unsafe fn dispatch_at(destination: NonNull<c_void>) -> super::SavedRegsDispatch {
    unsafe { std::mem::transmute::<*mut c_void, super::SavedRegsDispatch>(destination.as_ptr()) }
}

/// A pointer-slot hook made from a target and a destination: `create`'s
/// `target` is the slot's address, and `create_by_name` hooks the main
/// program's import of `symbol` from `module`.
impl CreateHook for SlotHook {
    /// # Safety
    /// As for [`SlotHook::create`], with `target` the slot's address.
    unsafe fn create(target: NonNull<c_void>, destination: NonNull<c_void>) -> Result<Self> {
        unsafe { SlotHook::create(target.cast(), destination) }
    }

    /// # Safety
    /// As for [`SlotHook::import`] into the main program.
    unsafe fn create_by_name(
        module: Option<&CStr>,
        symbol: &CStr,
        destination: NonNull<c_void>,
    ) -> Result<Self> {
        unsafe { SlotHook::import(None, module, symbol, destination) }
    }
}
