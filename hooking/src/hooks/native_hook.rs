//! Native-backed detours: the detour is a [`native::Callback`] for the hooked
//! function's [`native::Signature`], and the original is called through a
//! [`native::Function`]. So a detour can hook anything native can describe:
//! arguments on the stack, structs by value (and returned through a hidden
//! pointer), exact integer widths, and every calling convention native
//! supports, on x86 as well as x86-64.
//!
//! ```no_run
//! use hooking::{HookBuilder, NativeCall};
//! use native::{Signature, Type, Value};
//!
//! # #[inline(never)] extern "C" fn clamp(value: i32, low: i32, high: i32) -> i32 { value.clamp(low, high) }
//! let signature = Signature::builder()
//!     .args([Type::I32, Type::I32, Type::I32])
//!     .ret(Type::I32)
//!     .build()?;
//! let mut hook = unsafe {
//!     HookBuilder::at(clamp as *mut u8).native(signature, |call: &NativeCall| {
//!         if call.args().get::<i32>(0) < 0 {
//!             return Value::I32(0); // don't run the original
//!         }
//!         call.call_original() // run it with the arguments as they are
//!     })
//! }?;
//! unsafe { hook.apply_hook()? };
//! # Ok::<(), hooking::HookingError>(())
//! ```
//!
//! Enabled by the `native` feature.

use std::ffi::{CStr, c_void};
use std::mem::ManuallyDrop;
use std::ops::{Deref, DerefMut};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use native::{
    Callback, CallbackArgs, DataModel, Function, NativeArgs, NativeType, Signature, Type,
    TypedFunction, Value,
};

use crate::error::{HookingError, Result};
use crate::hooks::build::builder::HookBuilder;
use crate::hooks::hook::Hook;
use crate::hooks::kind::HookKind;

/// One call of a function hooked by a native detour: its arguments, and the
/// original to call.
pub struct NativeCall<'a> {
    args: &'a CallbackArgs<'a>,
    original: &'a Function,
}

impl<'a> NativeCall<'a> {
    /// The arguments the function was called with: read each as a Rust type
    /// with [`get`](CallbackArgs::get), or as a [`Value`] with
    /// [`value`](CallbackArgs::value).
    pub fn args(&self) -> &'a CallbackArgs<'a> {
        self.args
    }

    /// The hooked function's original code, with the hook's signature.
    pub fn original(&self) -> &'a Function {
        self.original
    }

    /// Run the original with the arguments this call was made with, and
    /// return its result. It runs each time this is called.
    pub fn call_original(&self) -> Value {
        let ty = self.original.signature().ret();
        let mut storage = return_storage(ty);
        let ret = storage.as_mut_ptr().cast::<c_void>();
        // The storage is as large as the return type, and aligned for any
        // native scalar.
        unsafe { self.call_original_into(ret) };
        unsafe { Value::read(ty, ret) }
    }

    /// Run the original with `args` in place of this call's arguments, and
    /// return its result. The arguments are checked against the signature.
    pub fn call_original_with(&self, args: &[Value]) -> Result<Value> {
        // The original has the hook's signature, which `args` was checked
        // against.
        Ok(unsafe { self.original.call_values(args) }?)
    }

    /// Run the original with the arguments this call was made with, writing
    /// its result to `ret`: what a [`native_raw`](HookBuilder::native_raw)
    /// detour does to pass a call through.
    ///
    /// # Safety
    /// `ret` must be valid for a write of the signature's return type.
    pub unsafe fn call_original_into(&self, ret: *mut c_void) {
        // The arguments are this call's own, so they fit the signature.
        unsafe { self.original.call_raw(self.args.ptrs(), ret) }
            .expect("the hooked call's own arguments fit its signature");
    }
}

/// Storage for a value of `ty`, aligned for any native scalar.
fn return_storage(ty: &Type) -> Vec<u64> {
    vec![0u64; ty.layout(DataModel::host()).size.div_ceil(8).max(1)]
}

/// What a native hook's callback shares with the hook.
struct Shared<O> {
    /// The original, set once the hook is made and before it can be applied.
    original: OnceLock<O>,
    /// Set when the hook is dropped: later calls go straight to the original.
    detached: AtomicBool,
}

/// What a native detour calls the original through.
trait OriginalFunction: Send + Sync + 'static {
    fn function(&self) -> &Function;
}

impl OriginalFunction for Function {
    fn function(&self) -> &Function {
        self
    }
}

impl<Args, R> OriginalFunction for TypedFunction<Args, R>
where
    Args: NativeArgs + 'static,
    R: NativeType + 'static,
{
    fn function(&self) -> &Function {
        TypedFunction::function(self)
    }
}

/// A hook whose detour is a [`native::Callback`]. Made with
/// [`HookBuilder::native`], [`native_raw`](HookBuilder::native_raw) or
/// [`native_typed`](HookBuilder::native_typed), or [`native_detour`].
///
/// It derefs to its [`Hook`] for `apply_hook`, `remove_hook` and the rest.
/// Dropping it doesn't remove the hook (as with a [`Hook`]): calls then pass
/// straight through to the original, and the detour is leaked, as a call
/// may still be running it. To free it, use
/// [`free_detour_quiescent`](Self::free_detour_quiescent); to keep the detour
/// installed for good, [`into_hook`](Self::into_hook).
pub struct NativeHook<'a> {
    hook: Hook<'a>,
    callback: ManuallyDrop<Callback>,
    detached: Arc<dyn Detach>,
}

/// Detaches a hook's detour, whatever its original's type.
trait Detach: Send + Sync {
    fn detach(&self);
}

impl<O: Send + Sync> Detach for Shared<O> {
    fn detach(&self) {
        self.detached.store(true, Ordering::Release);
    }
}

impl<'a> NativeHook<'a> {
    /// Place a hook on `builder`'s target whose detour is `handler`, called
    /// with each call's arguments, the original (made from the hook's
    /// original code by `make_original`) and the return value's storage.
    unsafe fn install<O, H>(
        builder: HookBuilder<'_, 'a>,
        signature: Signature,
        make_original: impl FnOnce(Function) -> native::Result<O>,
        handler: H,
    ) -> Result<Self>
    where
        O: OriginalFunction,
        H: Fn(&CallbackArgs<'_>, &O, *mut c_void) + Send + Sync + 'static,
    {
        let shared = Arc::new(Shared::<O> {
            original: OnceLock::new(),
            detached: AtomicBool::new(false),
        });
        let in_callback = Arc::clone(&shared);
        let dispatch = move |args: &CallbackArgs<'_>, ret: *mut c_void| {
            let original = in_callback
                .original
                .get()
                .expect("a native hook's original is set before it is applied");
            let pass_through = || {
                let call = NativeCall {
                    args,
                    original: original.function(),
                };
                // `ret` is the callback's return storage.
                unsafe { call.call_original_into(ret) };
            };
            if in_callback.detached.load(Ordering::Acquire) {
                return pass_through();
            }
            // A panic can't unwind into the caller: pass the call through
            // instead.
            if catch_unwind(AssertUnwindSafe(|| handler(args, original, ret))).is_err() {
                pass_through();
            }
        };
        // `dispatch` writes the return type to `ret`: the handler's contract,
        // or the original's result.
        let callback = unsafe {
            Callback::builder()
                .signature(signature.clone())
                .build_raw(dispatch)?
        };
        let hook = unsafe { builder.detour_raw(callback.as_ptr().cast_mut().cast()) }?;
        let original = unsafe { Function::builder_at(hook.original_function().as_ptr()) }
            .signature(signature)
            .build()?;
        let _ = shared.original.set(make_original(original)?);
        Ok(Self {
            hook,
            callback: ManuallyDrop::new(callback),
            detached: shared,
        })
    }

    /// The hook's detour, as native code calls it.
    pub fn callback(&self) -> &Callback {
        &self.callback
    }

    /// The hook as a plain [`Hook`] whose detour stays installed for good:
    /// dropping the `Hook` leaves calls running the detour, which is leaked.
    pub fn into_hook(self) -> Hook<'a> {
        let this = ManuallyDrop::new(self);
        // SAFETY: `this` is never used or dropped again, so each field is
        // moved out once; the callback stays leaked, and the shared state's
        // count is dropped without detaching.
        unsafe {
            drop(std::ptr::read(&this.detached));
            std::ptr::read(&this.hook)
        }
    }

    /// Remove the hook if it is applied, then free its detour. If removing
    /// it fails, the detour is leaked instead, as calls still reach it.
    ///
    /// # Safety
    /// No call to the hooked function may be running the detour, nor start
    /// one while this runs: every call that entered the hook must have
    /// returned.
    pub unsafe fn free_detour_quiescent(mut self) {
        if self.hook.is_applied() && unsafe { self.hook.remove_hook() }.is_err() {
            return; // Dropping `self` detaches and leaks the detour.
        }
        self.detached.detach();
        let mut this = ManuallyDrop::new(self);
        // SAFETY: the hook is removed and no call is running the detour;
        // `this` is never dropped, so each field is dropped once here.
        unsafe {
            ManuallyDrop::drop(&mut this.callback);
            std::ptr::drop_in_place(&mut this.hook);
            std::ptr::drop_in_place(&mut this.detached);
        }
    }
}

impl<'a> Deref for NativeHook<'a> {
    type Target = Hook<'a>;
    fn deref(&self) -> &Hook<'a> {
        &self.hook
    }
}

impl<'a> DerefMut for NativeHook<'a> {
    fn deref_mut(&mut self) -> &mut Hook<'a> {
        &mut self.hook
    }
}

impl Drop for NativeHook<'_> {
    fn drop(&mut self) {
        // The callback stays leaked (it is `ManuallyDrop`): a call may still
        // be running it, and while the hook is applied calls still reach it.
        self.detached.detach();
    }
}

impl std::fmt::Debug for NativeHook<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeHook")
            .field("hook", &self.hook)
            .field("callback", &*self.callback)
            .finish_non_exhaustive()
    }
}

/// A native hook as a [`HookKind`], for [`Guard`](crate::Guard) and
/// [`apply_all`](crate::apply_all). A native hook is made from a signature,
/// so [`create`](HookKind::create) and [`by_name`](HookKind::by_name), which
/// have only a destination, fail: make it with [`HookBuilder::native`].
impl HookKind for NativeHook<'_> {
    /// Fails: a native hook needs a signature.
    unsafe fn create(_target: *mut u8, _destination: *mut u8) -> Result<Self> {
        Err(needs_signature())
    }

    /// Fails: a native hook needs a signature.
    unsafe fn by_name(
        _module: Option<&CStr>,
        _symbol: &CStr,
        _destination: *mut u8,
    ) -> Result<Self> {
        Err(needs_signature())
    }

    fn target(&self) -> NonNull<c_void> {
        self.hook.data.symbol_address
    }

    fn original_function(&self) -> NonNull<c_void> {
        self.hook.original_function()
    }

    fn patch_len(&self) -> usize {
        self.hook.data.patch_data.len()
    }

    fn is_applied(&self) -> bool {
        self.hook.is_applied()
    }

    unsafe fn apply_hook(&mut self) -> Result<()> {
        unsafe { self.hook.apply_hook() }
    }

    unsafe fn remove_hook(&mut self) -> Result<()> {
        unsafe { self.hook.remove_hook() }
    }
}

fn needs_signature() -> HookingError {
    HookingError::Native(native::Error::InvalidSignature(
        "a native hook is made from a signature: use HookBuilder::native".into(),
    ))
}

impl<'w> HookBuilder<'_, 'w> {
    /// Install a hook whose detour gets each call as a [`NativeCall`] read
    /// through `signature`, and returns the call's result as a [`Value`] of
    /// the signature's return type ([`Value::Void`] for none):
    /// [`call_original`](NativeCall::call_original) for the original's.
    ///
    /// A detour that panics, or returns a value of another type, passes the
    /// call through to the original.
    ///
    /// # Safety
    /// The target must be a function at least as long as the patch, and
    /// `signature` (convention included) must describe it.
    pub unsafe fn native<F>(self, signature: Signature, detour: F) -> Result<NativeHook<'w>>
    where
        F: Fn(&NativeCall<'_>) -> Value + Send + Sync + 'static,
    {
        let detour = move |call: &NativeCall<'_>, ret: *mut c_void| {
            let value = detour(call);
            let returns = call.original().signature().ret();
            assert!(
                value.ty() == *returns,
                "a native detour returned {}, but the function returns {returns}",
                value.ty()
            );
            // `ret` holds the return type, which the value has.
            unsafe { value.write_to(ret) };
        };
        unsafe { self.native_raw(signature, detour) }
    }

    /// Install a hook whose detour gets each call as a [`NativeCall`] and
    /// writes the result to the return storage it is given itself, with no
    /// [`Value`] conversion: [`call_original_into`](NativeCall::call_original_into)
    /// passes the call through.
    ///
    /// A detour that panics passes the call through to the original.
    ///
    /// # Safety
    /// As for [`native`](Self::native); and each call of `detour` must write
    /// a value of the return type to the storage it is given (nothing for
    /// `void`).
    pub unsafe fn native_raw<F>(self, signature: Signature, detour: F) -> Result<NativeHook<'w>>
    where
        F: Fn(&NativeCall<'_>, *mut c_void) + Send + Sync + 'static,
    {
        unsafe {
            NativeHook::install(self, signature, Ok, move |args, original, ret| {
                detour(&NativeCall { args, original }, ret)
            })
        }
    }

    /// Install a hook whose detour is a closure taking the original as a
    /// [`TypedFunction`] and the arguments as Rust types: the closure's types
    /// are the signature, in the host's C convention.
    ///
    /// ```no_run
    /// use hooking::HookBuilder;
    /// use native::TypedFunction;
    /// # #[inline(never)] extern "C" fn add(a: i32, b: i32) -> i32 { a + b }
    /// let double = |original: &TypedFunction<(i32, i32), i32>, a: i32, b: i32| -> i32 {
    ///     let sum = unsafe { original.call((a, b)) };
    ///     sum * 2
    /// };
    /// let mut hook = unsafe { HookBuilder::at(add as *mut u8).native_typed(double) }?;
    /// unsafe { hook.apply_hook()? };
    /// # Ok::<(), hooking::HookingError>(())
    /// ```
    ///
    /// # Safety
    /// As for [`native`](Self::native), with the closure's types the
    /// target's signature.
    pub unsafe fn native_typed<Args, R, D>(self, detour: D) -> Result<NativeHook<'w>>
    where
        Args: NativeArgs + 'static,
        R: NativeType + 'static,
        D: NativeDetour<Args, R>,
    {
        let signature = Signature::builder()
            .args(Args::types())
            .ret(R::native_type())
            .build()?;
        unsafe {
            NativeHook::install(
                self,
                signature,
                |function| function.typed::<Args, R>(),
                move |args, original, ret| detour.invoke(original, args, ret),
            )
        }
    }
}

/// A closure that is a typed native detour: `|original: &TypedFunction<(A1,
/// …), R>, a1: A1, …| -> R`, with up to 8 [`NativeType`] arguments. Made a
/// hook with [`HookBuilder::native_typed`] or [`native_detour`].
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a typed native detour",
    note = "a typed native detour is a closure \
            `|original: &TypedFunction<(A, ...), R>, a: A, ...| -> R` whose argument and \
            return types implement `native::NativeType`; annotate every parameter's type"
)]
pub trait NativeDetour<Args, R>: Send + Sync + 'static {
    /// Run the detour on one call, writing its result to `ret`.
    #[doc(hidden)]
    fn invoke(&self, original: &TypedFunction<Args, R>, args: &CallbackArgs<'_>, ret: *mut c_void);
}

macro_rules! native_detours {
    ($(($($arg:ident $index:tt),*)),* $(,)?) => {$(
        impl<F, R, $($arg),*> NativeDetour<($($arg,)*), R> for F
        where
            F: Fn(&TypedFunction<($($arg,)*), R>, $($arg),*) -> R + Send + Sync + 'static,
            R: NativeType,
            $($arg: NativeType,)*
        {
            #[allow(unused_variables)]
            fn invoke(
                &self,
                original: &TypedFunction<($($arg,)*), R>,
                args: &CallbackArgs<'_>,
                ret: *mut c_void,
            ) {
                // The signature was built from these types, so each argument
                // pointer holds a value of its type.
                let returned = self(
                    original,
                    $(unsafe { args.ptr($index).cast::<$arg>().read_unaligned() }),*
                );
                if size_of::<R>() != 0 {
                    // `ret` is the callback's storage for an `R`.
                    unsafe { ret.cast::<R>().write_unaligned(returned) };
                }
            }
        }
    )*};
}

native_detours! {
    (),
    (A 0),
    (A 0, B 1),
    (A 0, B 1, C 2),
    (A 0, B 1, C 2, D 3),
    (A 0, B 1, C 2, D 3, E 4),
    (A 0, B 1, C 2, D 3, E 4, G 5),
    (A 0, B 1, C 2, D 3, E 4, G 5, H 6),
    (A 0, B 1, C 2, D 3, E 4, G 5, H 6, I 7),
}

/// Hooks the function at `target` with a typed native detour and applies the
/// hook: [`HookBuilder::native_typed`] followed by
/// [`apply_hook`](Hook::apply_hook).
///
/// ```no_run
/// use native::TypedFunction;
/// # #[inline(never)] extern "C" fn add(a: i32, b: i32) -> i32 { a + b }
/// let add_one = |original: &TypedFunction<(i32, i32), i32>, a: i32, b: i32| -> i32 {
///     let sum = unsafe { original.call((a, b)) };
///     sum + 1
/// };
/// let hook = unsafe { hooking::native_detour(add as *mut u8, add_one) }?;
/// # Ok::<(), hooking::HookingError>(())
/// ```
///
/// # Safety
/// As for [`HookBuilder::native_typed`], and as for applying the hook.
pub unsafe fn native_detour<Args, R, D>(target: *mut u8, detour: D) -> Result<NativeHook<'static>>
where
    Args: NativeArgs + 'static,
    R: NativeType + 'static,
    D: NativeDetour<Args, R>,
{
    let mut hook = unsafe { HookBuilder::at(target).native_typed(detour)? };
    unsafe { hook.apply_hook()? };
    Ok(hook)
}

/// As [`native_detour`], on the exported function `symbol` in `module`, or
/// in any loaded module for `None`.
///
/// # Safety
/// As for [`native_detour`].
pub unsafe fn native_detour_by_name<Args, R, D>(
    module: Option<&CStr>,
    symbol: &CStr,
    detour: D,
) -> Result<NativeHook<'static>>
where
    Args: NativeArgs + 'static,
    R: NativeType + 'static,
    D: NativeDetour<Args, R>,
{
    let mut hook = unsafe { HookBuilder::symbol(module, symbol).native_typed(detour)? };
    unsafe { hook.apply_hook()? };
    Ok(hook)
}
