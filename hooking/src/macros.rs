use crate::error::{HookingError, Result};
use crate::{Hook, MiniHook};
use std::ffi::{CStr, c_void};
use std::ops::{Deref, DerefMut};
use std::ptr::NonNull;
use std::sync::{Mutex, MutexGuard, OnceLock};

/// A kind of hook the hook macros can create: [`Hook`] for `#[hook]` and
/// [`MiniHook`] for `#[mini_hook]`.
pub trait MacroHookKind: Sized {
    /// # Safety
    /// As for [`Hook::by_name`] or [`MiniHook::by_name`].
    unsafe fn by_name(module: Option<&CStr>, symbol: &CStr, destination: *mut u8) -> Result<Self>;

    /// The original function, if this kind of hook can call it.
    fn original_function(&self) -> Option<NonNull<c_void>>;

    /// # Safety
    /// As for [`Hook::apply_hook`].
    unsafe fn apply_hook(&mut self) -> Result<()>;

    /// # Safety
    /// As for [`Hook::remove_hook`].
    unsafe fn remove_hook(&mut self) -> Result<()>;
}

impl MacroHookKind for Hook<'static> {
    unsafe fn by_name(module: Option<&CStr>, symbol: &CStr, destination: *mut u8) -> Result<Self> {
        unsafe { Hook::by_name(module, symbol, destination) }
    }

    fn original_function(&self) -> Option<NonNull<c_void>> {
        Some(Hook::original_function(self))
    }

    unsafe fn apply_hook(&mut self) -> Result<()> {
        unsafe { Hook::apply_hook(self) }
    }

    unsafe fn remove_hook(&mut self) -> Result<()> {
        unsafe { Hook::remove_hook(self) }
    }
}

impl MacroHookKind for MiniHook<'static> {
    unsafe fn by_name(module: Option<&CStr>, symbol: &CStr, destination: *mut u8) -> Result<Self> {
        unsafe { MiniHook::by_name(module, symbol, destination) }
    }

    fn original_function(&self) -> Option<NonNull<c_void>> {
        None
    }

    unsafe fn apply_hook(&mut self) -> Result<()> {
        unsafe { MiniHook::apply_hook(self) }
    }

    unsafe fn remove_hook(&mut self) -> Result<()> {
        unsafe { MiniHook::remove_hook(self) }
    }
}

#[derive(Debug)]
#[repr(transparent)]
pub struct MacroHook<H = Hook<'static>>(H);

unsafe impl<H> Send for MacroHook<H> {}
unsafe impl<H> Sync for MacroHook<H> {}
impl<H> DerefMut for MacroHook<H> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<H> Deref for MacroHook<H> {
    type Target = H;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// The hook created by a `#[hook]` or `#[mini_hook]`, set once when the
/// program starts.
pub struct StaticHook<H = Hook<'static>>(OnceLock<Initialized<H>>);

struct Initialized<H> {
    hook: Mutex<MacroHook<H>>,
    /// Kept outside the mutex so hooks can read it without locking.
    original_function: Option<NonNull<c_void>>,
}

// The original function is only ever called, never written through.
unsafe impl<H> Send for Initialized<H> {}
unsafe impl<H> Sync for Initialized<H> {}

impl<H> StaticHook<H> {
    pub const fn new() -> Self {
        Self(OnceLock::new())
    }

    fn hook(&'static self) -> Result<StaticHookGuard<H>> {
        let initialized = self.0.get().ok_or(HookingError::NotHooked)?;
        Ok(initialized.hook.lock().unwrap())
    }
}

impl<H> Default for StaticHook<H> {
    fn default() -> Self {
        Self::new()
    }
}

pub type StaticHookGuard<H = Hook<'static>> = MutexGuard<'static, MacroHook<H>>;

/// Called by `#[hook]` and `#[mini_hook]` when the program starts.
///
/// # Safety
/// As for [`MacroHookKind::by_name`].
pub unsafe fn init_hook<H: MacroHookKind>(
    static_hook: &StaticHook<H>,
    module: Option<&CStr>,
    symbol: &CStr,
    destination: *mut u8,
) {
    let hook = unsafe { H::by_name(module, symbol, destination).unwrap() };
    let initialized = Initialized {
        original_function: hook.original_function(),
        hook: Mutex::new(MacroHook(hook)),
    };

    if static_hook.0.set(initialized).is_err() {
        panic!("hook {symbol:?} was initialized twice");
    }
}

pub fn original_function<H>(static_hook: &StaticHook<H>) -> Option<NonNull<c_void>> {
    static_hook.0.get()?.original_function
}

/// # Safety
/// As for [`Hook::apply_hook`].
pub unsafe fn enable_hook<H: MacroHookKind>(static_hook: &'static StaticHook<H>) -> Result<()> {
    unsafe { static_hook.hook()?.apply_hook() }
}

/// # Safety
/// As for [`Hook::remove_hook`].
pub unsafe fn disable_hook<H: MacroHookKind>(static_hook: &'static StaticHook<H>) -> Result<()> {
    unsafe { static_hook.hook()?.remove_hook() }
}

/// # Safety
/// The returned hook must not be applied or removed in ways that break the
/// requirements of [`Hook::apply_hook`] and [`Hook::remove_hook`].
pub unsafe fn get_hook<H>(static_hook: &'static StaticHook<H>) -> Result<StaticHookGuard<H>> {
    static_hook.hook()
}
