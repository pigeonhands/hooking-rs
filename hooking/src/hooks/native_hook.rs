//! Native-backed detours: the detour is a [`native::Callback`] for the hooked
//! function's [`native::Signature`], and the original is called through a
//! [`native::Function`]. So a detour can hook anything native can describe:
//! arguments on the stack, structs by value (and returned through a hidden
//! pointer), exact integer widths, and every calling convention native
//! supports, on x86 as well as x86-64.
//!
//! ```no_run
//! use std::ffi::c_void;
//! use std::ptr::NonNull;
//!
//! use hooking::{HookBuilder, NativeCall};
//! use native::{Signature, Type, Value};
//!
//! # #[inline(never)] extern "C" fn clamp(value: i32, low: i32, high: i32) -> i32 { value.clamp(low, high) }
//! let clamp = NonNull::new(clamp as *mut c_void).unwrap();
//! let signature = Signature::builder()
//!     .args([Type::I32, Type::I32, Type::I32])
//!     .ret(Type::I32)
//!     .build()?;
//! let mut hook = unsafe {
//!     HookBuilder::at(clamp).detour_native(signature, |call: &NativeCall| {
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
//! # Letting the original run after the hook
//!
//! The detours above return the call's result, so one that wants the
//! original to run calls it itself, and the original runs with the hook's
//! frames (the callback, the detour) on the stack under it. Hook code has no
//! unwind information, and a managed runtime knows nothing of it: an
//! exception the original throws there can't reach the caller, and ends the
//! process.
//!
//! [`HookBuilder::detour_native_resumable`] takes a detour that returns a
//! [`NativeOutcome`] instead. Its [`Resume`](NativeOutcome::Resume) and
//! [`ResumeWith`](NativeOutcome::ResumeWith) let the original run *after*
//! the hook, with the caller's arguments or with others: the hook writes the
//! arguments where the caller put them (registers, stack slots, copies
//! passed by reference), restores the registers and the stack pointer it was
//! entered with, and jumps to the original. The original finds the caller's
//! return address on the stack and returns to the caller itself, whatever it
//! returns, and what it throws unwinds straight to the caller.
//!
//! Enabled by the `native` feature.

use std::ffi::{CStr, c_void};
use std::mem::ManuallyDrop;
use std::ops::{Deref, DerefMut};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::NonNull;
use std::sync::{Arc, OnceLock};

use native::{
    Callback, CallbackArgs, Function, NativeArgs, NativeType, Signature, TypedFunction, Value,
};

use crate::error::Result;
use crate::hooks::build::builder::HookBuilder;
use crate::hooks::build::target::HookTarget;
use crate::hooks::mini::MiniHook;
#[cfg(target_arch = "x86_64")]
use crate::hooks::native_resume::{Destination, ResumePlan, dispatcher, with_entered};
#[cfg(target_arch = "x86_64")]
use crate::hooks::save_registers::{Detour, DetourInCell};

/// One call of a function hooked by a native detour: its arguments, and the
/// original to call.
pub struct NativeCall<'a> {
    args: &'a CallbackArgs<'a>,
    original: &'a Function,
}

impl std::fmt::Debug for NativeCall<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeCall")
            .field("signature", self.original.signature())
            .finish_non_exhaustive()
    }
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
        // The arguments are this call's own, so they fit the signature.
        unsafe { self.original.call_raw_value(self.args.ptrs()) }
            .expect("the hooked call's own arguments fit its signature")
    }

    /// Run the original with `args` in place of this call's arguments, and
    /// return its result. The arguments are checked against the signature.
    pub fn call_original_with(&self, args: &[Value]) -> Result<Value> {
        // The original has the hook's signature, which `args` was checked
        // against.
        Ok(unsafe { self.original.call_values(args) }?)
    }

    /// Run the original with the arguments this call was made with, writing
    /// its result to `ret`: what a
    /// [`detour_native_raw`](HookBuilder::detour_native_raw)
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

/// What a detour made by [`HookBuilder::detour_native_resumable`] decides.
///
/// The resuming outcomes let the original (or, for
/// [`ResumeAt`](Self::ResumeAt), code of the detour's choosing) run once
/// the hook is off the stack, where the hook
/// [can](NativeHook::is_frameless): that code returns to the hooked
/// function's caller itself, so the detour doesn't see what it returns. A
/// detour that needs the result either calls the original
/// ([`NativeCall::call_original`]) and returns a value, with the hook's
/// frames under the original, or resumes at a function that calls it.
#[derive(Debug, Clone, PartialEq)]
pub enum NativeOutcome {
    /// Let the original run with the arguments the call was made with.
    Resume,
    /// Let the original run with these arguments instead: one value per
    /// argument, each of that argument's type. They are written where the
    /// caller passed the arguments: in the argument registers, in the
    /// caller's stack slots, and for a struct the convention passes by
    /// reference, in the copy the caller made for the call.
    ResumeWith(Vec<Value>),
    /// Return this value, of the signature's return type ([`Value::Void`]
    /// for none), without running the original.
    Return(Value),
    /// Let the code at this address run in place of the original, with the
    /// arguments the call was made with: for a detour that needs the
    /// original's result but mustn't call it from inside the hook. The code
    /// must take the hooked function's arguments in its convention and
    /// return as it would.
    ///
    /// Where the hook [is frameless](NativeHook::is_frameless) the code is
    /// entered as the hooked function was, and as a raw detour is: with
    /// the hook's original in r10 and its checksum in r11, so a function
    /// there starts with
    /// [`original_function_ptr`](crate::original_function_ptr), calls the
    /// original, and returns what it makes of the result
    /// ([`DispatchResult::ResumeAt`](crate::DispatchResult::ResumeAt)).
    /// Elsewhere it is called from inside the hook as a function of the
    /// hook's signature, with no original handed to it.
    ResumeAt(usize),
    /// As [`ResumeAt`](Self::ResumeAt), with these arguments, written where
    /// the caller passed its own as for [`ResumeWith`](Self::ResumeWith).
    ResumeAtWith(usize, Vec<Value>),
}

/// What a resumable detour's outcome comes to, once checked against the
/// signature.
enum Settled {
    /// The return value was written to the callback's return storage.
    Returned,
    /// The original, or the code at `address`, is to run: with
    /// `arguments`, which fit the signature, or with the caller's.
    Resume {
        address: Option<usize>,
        arguments: Option<Vec<Value>>,
    },
}

impl NativeOutcome {
    /// Check the outcome of `call` against the signature, writing a return
    /// value to `ret`. One that doesn't fit lets the original run with the
    /// caller's arguments.
    ///
    /// # Safety
    /// `ret` must be valid for a write of the signature's return type.
    unsafe fn settle(self, call: &NativeCall<'_>, ret: *mut c_void) -> Settled {
        let signature = call.original.signature();
        // The values, if there is one of each argument's type.
        let fits = |values: Vec<Value>| {
            let fit = values.len() == signature.args().len()
                && values
                    .iter()
                    .zip(signature.args())
                    .all(|(value, ty)| value.ty() == *ty);
            fit.then_some(values)
        };
        match self {
            NativeOutcome::Return(value) if value.ty() == *signature.ret() => {
                // SAFETY: `ret` holds the return type, which the value has.
                unsafe { value.write_to(ret) };
                Settled::Returned
            }
            NativeOutcome::Resume | NativeOutcome::Return(_) => Settled::Resume {
                address: None,
                arguments: None,
            },
            NativeOutcome::ResumeAt(address) => Settled::Resume {
                address: Some(address),
                arguments: None,
            },
            NativeOutcome::ResumeWith(values) => Settled::Resume {
                address: None,
                arguments: fits(values),
            },
            NativeOutcome::ResumeAtWith(address, values) => match fits(values) {
                arguments @ Some(_) => Settled::Resume {
                    address: Some(address),
                    arguments,
                },
                // The code there would get arguments the detour didn't
                // mean it to: the original runs instead.
                None => Settled::Resume {
                    address: None,
                    arguments: None,
                },
            },
        }
    }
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
/// [`HookBuilder::detour_native`],
/// [`detour_native_resumable`](HookBuilder::detour_native_resumable),
/// [`detour_native_raw`](HookBuilder::detour_native_raw) or
/// [`detour_native_typed`](HookBuilder::detour_native_typed), or
/// [`detour_native_typed`].
///
/// The hook is a [`MiniHook`]: the target jumps straight to the detour, with
/// no trampoline between. It derefs to it for `apply_hook`, `remove_hook`
/// and the rest. One that resumes calls with no frame
/// ([`is_frameless`](Self::is_frameless)) reaches its detour through the
/// trampoline of the save-registers hooks instead, which keeps the caller's
/// state for the original to be resumed with.
/// Dropping it changes nothing, as for every hook (see
/// [`Hook`](crate::Hook#dropping)): an applied hook keeps running its detour.
/// [`release_quiescent`](Self::release_quiescent) removes the hook and frees
/// the detour.
#[must_use = "a dropped hook stays as it is, applied or not, and can no longer be removed; keep it, or call `leak`"]
pub struct NativeHook<'a> {
    hook: MiniHook<'a>,
    /// Freed only by `release_quiescent`: a call may be running it.
    callback: ManuallyDrop<Callback>,
    /// The detour the hook's code runs when it resumes calls with no frame,
    /// which calls the callback. Freed only by `release_quiescent`.
    #[cfg(target_arch = "x86_64")]
    frameless: Option<DetourInCell>,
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
        // Set once the hook is made, before it can be applied.
        let shared = Arc::new(OnceLock::<O>::new());
        let in_callback = Arc::clone(&shared);
        let dispatch = move |args: &CallbackArgs<'_>, ret: *mut c_void| {
            let original = in_callback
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
        // SAFETY: the callback has the target's signature.
        let hook = unsafe { Self::straight_to(builder, &callback) }?;
        let original = unsafe { Function::builder_at(hook.original_function().as_ptr()) }
            .signature(signature)
            .build()?;
        let _ = shared.set(make_original(original)?);
        Ok(Self {
            hook,
            callback: ManuallyDrop::new(callback),
            #[cfg(target_arch = "x86_64")]
            frameless: None,
        })
    }

    /// Place a hook on `builder`'s target whose detour decides, per call,
    /// whether the original runs after the hook.
    unsafe fn install_resumable<F>(
        builder: HookBuilder<'_, 'a>,
        signature: Signature,
        detour: F,
    ) -> Result<Self>
    where
        F: Fn(&NativeCall<'_>) -> NativeOutcome + Send + Sync + 'static,
    {
        #[cfg(target_arch = "x86_64")]
        let plan = ResumePlan::new(&signature, native::abi::Flavor::host()).map(Arc::new);
        #[cfg(target_arch = "x86_64")]
        let callback_plan = plan.clone();

        // Set once the hook is made, before it can be applied.
        let shared = Arc::new(OnceLock::<Function>::new());
        let in_callback = Arc::clone(&shared);
        let handler = move |args: &CallbackArgs<'_>, ret: *mut c_void| {
            let original = in_callback
                .get()
                .expect("a native hook's original is set before it is applied");
            let call = NativeCall { args, original };
            // A panic can't unwind into the caller: the original runs with
            // the caller's arguments instead.
            let settle = || {
                let outcome = catch_unwind(AssertUnwindSafe(|| detour(&call)))
                    .unwrap_or(NativeOutcome::Resume);
                // SAFETY: `ret` is the callback's return storage.
                unsafe { outcome.settle(&call, ret) }
            };
            #[cfg(target_arch = "x86_64")]
            let settled = match &callback_plan {
                Some(plan) => with_entered(plan, |entered| {
                    let settled = settle();
                    let Some(entered) = entered else {
                        return Some(settled);
                    };
                    let Settled::Resume { address, arguments } = settled else {
                        return None;
                    };
                    let destination = address.map_or(Destination::Original, Destination::Address);
                    match arguments {
                        None => entered.resume(destination),
                        // SAFETY: the values were checked against the
                        // signature the plan was made for.
                        Some(values) => unsafe { entered.resume_with(&values, destination) },
                    }
                    None
                }),
                None => Some(settle()),
            };
            #[cfg(not(target_arch = "x86_64"))]
            let settled = Some(settle());

            // Not entered from a call that can be resumed: the original, or
            // the code named, runs here, and its result is the callback's.
            let Some(Settled::Resume { address, arguments }) = settled else {
                return;
            };
            let elsewhere = address.and_then(|address| {
                // SAFETY: the detour's word that the code there takes the
                // hooked function's arguments, as its outcome requires.
                unsafe { Function::builder_at(address as *const c_void) }
                    .signature(original.signature().clone())
                    .build()
                    .ok()
            });
            let resumed = elsewhere.as_ref().unwrap_or(original);
            let own: Vec<*const c_void>;
            let pointers = match &arguments {
                Some(values) => {
                    own = values.iter().map(Value::as_ptr).collect();
                    &own[..]
                }
                None => args.ptrs(),
            };
            // SAFETY: the pointers are to this call's arguments, or to
            // values that fit the signature, which is the function's, and
            // `ret` holds its return type.
            unsafe { resumed.call_raw(pointers, ret) }.expect("there is one pointer per argument");
        };
        // SAFETY: `handler` writes the return type to `ret` whenever the
        // callback's return value is used: when it settles on a value, and
        // when it runs the original itself.
        let callback = unsafe {
            Callback::builder()
                .signature(signature.clone())
                .build_raw(handler)?
        };

        #[cfg(target_arch = "x86_64")]
        let (hook, frameless) = match plan {
            Some(plan) => {
                // The callback as the dispatcher calls it.
                // SAFETY: the callback is a function of the hook's
                // signature, alive for as long as the hook's code is.
                let through_callback = unsafe { Function::builder_at(callback.as_ptr()) }
                    .signature(signature.clone())
                    .build()?;
                let convention = plan.convention();
                let frameless = DetourInCell::new(
                    convention,
                    Detour::closure(dispatcher(plan, through_callback)),
                );
                // SAFETY: the caller's contract: the signature, and so the
                // convention, is the target's.
                let placed =
                    unsafe { builder.detour_mini_save_registers(convention, frameless.word()) };
                match placed {
                    Ok(hook) => (hook, Some(frameless)),
                    Err(error) => {
                        // SAFETY: no code was placed, so nothing reaches it.
                        unsafe { frameless.free() };
                        return Err(error);
                    }
                }
            }
            // SAFETY: the callback has the target's signature.
            None => (unsafe { Self::straight_to(builder, &callback) }?, None),
        };
        // SAFETY: the callback has the target's signature.
        #[cfg(not(target_arch = "x86_64"))]
        let hook = unsafe { Self::straight_to(builder, &callback) }?;

        // SAFETY: the hook's original is the target's code, of `signature`.
        let original = unsafe { Function::builder_at(hook.original_function().as_ptr()) }
            .signature(signature)
            .build()?;
        let _ = shared.set(original);
        Ok(Self {
            hook,
            callback: ManuallyDrop::new(callback),
            #[cfg(target_arch = "x86_64")]
            frameless,
        })
    }

    /// A mini hook on `builder`'s target that jumps straight to `callback`.
    ///
    /// # Safety
    /// As for [`HookBuilder::detour_mini`], with `callback` the destination.
    unsafe fn straight_to(
        builder: HookBuilder<'_, 'a>,
        callback: &Callback,
    ) -> Result<MiniHook<'a>> {
        let destination = NonNull::new(callback.as_ptr().cast_mut().cast::<c_void>())
            .expect("a callback has an address");
        // SAFETY: the caller's contract.
        unsafe { builder.detour_mini(destination) }
    }

    /// Whether a hook made by
    /// [`detour_native_resumable`](HookBuilder::detour_native_resumable) for
    /// `signature` resumes calls with nothing of the hook on the stack: its
    /// [`Resume`](NativeOutcome::Resume) and
    /// [`ResumeWith`](NativeOutcome::ResumeWith) then jump to the original
    /// with the caller's state restored. Where it is `false` those outcomes
    /// still work, by calling the original from inside the hook and
    /// returning its result, which an exception thrown by the original
    /// doesn't survive.
    ///
    /// It is `true` on x86-64, on either host, for a signature that
    ///
    /// - is of the System V or the Windows x64 convention, and
    /// - isn't variadic (which no native hook can be).
    ///
    /// That covers every argument and return type `native` has in those
    /// conventions: integers, pointers and floats in registers or on the
    /// stack; structs passed in registers, on the stack, or by reference to
    /// a copy; structs returned in registers or through a hidden pointer.
    ///
    /// It is `false` for x86's cdecl, stdcall, fastcall and thiscall, and so
    /// for every signature on a 32-bit host.
    ///
    /// ```
    /// use hooking::NativeHook;
    /// use native::{CallConv, Signature, Struct, Type};
    ///
    /// let vector = Struct::builder().fields(vec![Type::F32; 3]).build();
    /// let teleport = |conv| {
    ///     Signature::builder()
    ///         .conv(conv)
    ///         .args([Type::Pointer, vector.clone().into(), Type::F32])
    ///         .ret(vector.clone())
    ///         .build()
    /// };
    /// let frameless = cfg!(target_arch = "x86_64");
    /// assert_eq!(NativeHook::is_frameless_for(&teleport(CallConv::SysV64)?), frameless);
    /// assert_eq!(NativeHook::is_frameless_for(&teleport(CallConv::Win64)?), frameless);
    /// assert!(!NativeHook::is_frameless_for(&teleport(CallConv::Stdcall)?));
    /// # Ok::<(), hooking::HookingError>(())
    /// ```
    pub fn is_frameless_for(signature: &Signature) -> bool {
        #[cfg(target_arch = "x86_64")]
        let frameless = ResumePlan::new(signature, native::abi::Flavor::host()).is_some();
        #[cfg(not(target_arch = "x86_64"))]
        let frameless = {
            let _ = signature;
            false
        };
        frameless
    }

    /// Whether this hook resumes calls with nothing of the hook on the
    /// stack: it was made by
    /// [`detour_native_resumable`](HookBuilder::detour_native_resumable) for
    /// a signature [`is_frameless_for`](Self::is_frameless_for) accepts.
    /// The other native detours call the original themselves, so their
    /// hooks never are.
    pub fn is_frameless(&self) -> bool {
        #[cfg(target_arch = "x86_64")]
        let frameless = self.frameless.is_some();
        #[cfg(not(target_arch = "x86_64"))]
        let frameless = false;
        frameless
    }

    /// The hook's detour, as native code calls it.
    pub fn callback(&self) -> &Callback {
        &self.callback
    }

    /// The hook as a plain [`MiniHook`] running the same detour, which stays
    /// allocated (with the rest of what the hook's code reaches), also after
    /// the `MiniHook`'s own `release_quiescent`.
    pub fn into_hook(self) -> MiniHook<'a> {
        self.hook
    }

    /// Give the hook up for good, as dropping it does: if it is applied,
    /// calls keep running the detour for the rest of the process, and its
    /// code and detour stay allocated. Says so at the call site, where a
    /// bare drop or `mem::forget` doesn't.
    pub fn leak(self) {}

    /// Remove the hook if it is applied, then free its detour and give its
    /// code back to the arena.
    ///
    /// If removing it fails, nothing is freed and the hook stays applied, as
    /// if it had been [leaked](Self::leak).
    ///
    /// # Safety
    /// As for [`MiniHook::release_quiescent`]: no call to the hooked function
    /// may be inside the hook (its detour, or the original the detour
    /// called), nor enter it while this runs.
    pub unsafe fn release_quiescent(mut self) -> Result<()> {
        unsafe { self.hook.remove_hook()? };
        #[cfg(target_arch = "x86_64")]
        if let Some(frameless) = self.frameless.take() {
            // SAFETY: nothing runs the hook's code, the cell's only reader.
            unsafe { frameless.free() };
        }
        // SAFETY: nothing runs the callback, and it is dropped once, here.
        unsafe { ManuallyDrop::drop(&mut self.callback) };
        unsafe { self.hook.release_quiescent() }
    }
}

impl<'a> Deref for NativeHook<'a> {
    type Target = MiniHook<'a>;
    fn deref(&self) -> &MiniHook<'a> {
        &self.hook
    }
}

impl<'a> DerefMut for NativeHook<'a> {
    fn deref_mut(&mut self) -> &mut MiniHook<'a> {
        &mut self.hook
    }
}

impl std::fmt::Debug for NativeHook<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeHook")
            .field("hook", &self.hook)
            .field("callback", &*self.callback)
            .field("frameless", &self.is_frameless())
            .finish_non_exhaustive()
    }
}

crate::hooks::kind::hook_kind_by_inherent_methods!(NativeHook<'_>, field hook);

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
    pub unsafe fn detour_native<F>(self, signature: Signature, detour: F) -> Result<NativeHook<'w>>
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
        unsafe { self.detour_native_raw(signature, detour) }
    }

    /// Install a hook whose detour gets each call as a [`NativeCall`] read
    /// through `signature`, and returns a [`NativeOutcome`]: let the
    /// original run with the call's arguments
    /// ([`Resume`](NativeOutcome::Resume)) or with others
    /// ([`ResumeWith`](NativeOutcome::ResumeWith)), return a value in its
    /// place ([`Return`](NativeOutcome::Return)), or let code of the
    /// detour's choosing run in its place
    /// ([`ResumeAt`](NativeOutcome::ResumeAt),
    /// [`ResumeAtWith`](NativeOutcome::ResumeAtWith)).
    ///
    /// Where [`NativeHook::is_frameless_for`] accepts the signature, the
    /// original that is let run runs *after* the hook: the hook restores
    /// the registers and the stack pointer it was entered with, the
    /// arguments rewritten where the caller put them, and jumps to the
    /// original. Nothing of the hook is on the stack by then, so the
    /// original returns to the caller itself (any return type, with no
    /// handling here) and an exception it throws unwinds to the caller.
    /// Elsewhere the original is called from inside the hook and its result
    /// returned, as [`NativeCall::call_original`] does.
    ///
    /// The detour can still call the original itself and return a value
    /// built from the result; that call has the hook's frames under it. To
    /// use the result with no such frames, resume at a function that calls
    /// the original ([`ResumeAt`](NativeOutcome::ResumeAt)).
    ///
    /// A detour that panics, returns a value of another type than the
    /// function's, or resumes with arguments that don't fit the signature,
    /// lets the original run with the caller's arguments.
    ///
    /// Such a hook's code passes through a trampoline that uses r10 and
    /// r11, as a [`Hook`](crate::Hook)'s does: unlike the other native
    /// hooks, it doesn't suit a function that is passed a value in either.
    /// The caller's `rax` is kept (a variadic System V callee reads `al`).
    ///
    /// ```
    /// # #[cfg(target_arch = "x86_64")] {
    /// use std::ffi::c_void;
    /// use std::ptr::NonNull;
    ///
    /// use hooking::{HookBuilder, NativeCall, NativeHook, NativeOutcome};
    /// use native::{Signature, Type, Value};
    ///
    /// /// Eight arguments: the last two are passed on the stack.
    /// #[inline(never)]
    /// extern "C" fn last(_: i64, _: i64, _: i64, _: i64, _: i64, _: i64, _: i64, h: i64) -> i64 {
    ///     std::hint::black_box(h)
    /// }
    /// type Last = extern "C" fn(i64, i64, i64, i64, i64, i64, i64, i64) -> i64;
    /// let call = std::hint::black_box(last as Last);
    ///
    /// let signature = Signature::builder()
    ///     .args(vec![Type::I64; 8])
    ///     .ret(Type::I64)
    ///     .build()?;
    /// // Ask first: a signature that can't be resumed this way still works,
    /// // with the original called from inside the hook.
    /// assert!(NativeHook::is_frameless_for(&signature));
    ///
    /// let target = NonNull::new(last as *mut c_void).unwrap();
    /// let mut hook = unsafe {
    ///     HookBuilder::at(target).detour_native_resumable(signature, |call: &NativeCall| {
    ///         match call.args().get::<i64>(7) {
    ///             0 => NativeOutcome::Return(Value::I64(-1)), // the original doesn't run
    ///             h if h < 10 => NativeOutcome::Resume,       // it runs with the call as it is
    ///             h => {
    ///                 // It runs with a new last argument, in the caller's stack slot.
    ///                 let mut args: Vec<Value> = (0..8).map(|i| call.args().value(i)).collect();
    ///                 args[7] = Value::I64(h * 2);
    ///                 NativeOutcome::ResumeWith(args)
    ///             }
    ///         }
    ///     })
    /// }?;
    /// unsafe { hook.apply_hook()? };
    /// assert_eq!(call(1, 2, 3, 4, 5, 6, 7, 0), -1);
    /// assert_eq!(call(1, 2, 3, 4, 5, 6, 7, 8), 8);
    /// assert_eq!(call(1, 2, 3, 4, 5, 6, 7, 50), 100);
    /// unsafe { hook.remove_hook()? };
    /// # }
    /// # Ok::<(), hooking::HookingError>(())
    /// ```
    ///
    /// # Safety
    /// As for [`detour_native`](Self::detour_native).
    pub unsafe fn detour_native_resumable<F>(
        self,
        signature: Signature,
        detour: F,
    ) -> Result<NativeHook<'w>>
    where
        F: Fn(&NativeCall<'_>) -> NativeOutcome + Send + Sync + 'static,
    {
        // SAFETY: the caller's contract.
        unsafe { NativeHook::install_resumable(self, signature, detour) }
    }

    /// Install a hook whose detour gets each call as a [`NativeCall`] and
    /// writes the result to the return storage it is given itself, with no
    /// [`Value`] conversion: [`call_original_into`](NativeCall::call_original_into)
    /// passes the call through.
    ///
    /// A detour that panics passes the call through to the original.
    ///
    /// # Safety
    /// As for [`detour_native`](Self::detour_native); and each call of `detour` must write
    /// a value of the return type to the storage it is given (nothing for
    /// `void`).
    pub unsafe fn detour_native_raw<F>(
        self,
        signature: Signature,
        detour: F,
    ) -> Result<NativeHook<'w>>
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
    /// use std::ffi::c_void;
    /// use std::ptr::NonNull;
    ///
    /// use hooking::HookBuilder;
    /// use native::TypedFunction;
    /// # #[inline(never)] extern "C" fn add(a: i32, b: i32) -> i32 { a + b }
    /// let add = NonNull::new(add as *mut c_void).unwrap();
    /// let double = |original: &TypedFunction<(i32, i32), i32>, a: i32, b: i32| -> i32 {
    ///     let sum = unsafe { original.call((a, b)) };
    ///     sum * 2
    /// };
    /// let mut hook = unsafe { HookBuilder::at(add).detour_native_typed(double) }?;
    /// unsafe { hook.apply_hook()? };
    /// # Ok::<(), hooking::HookingError>(())
    /// ```
    ///
    /// # Safety
    /// As for [`detour_native`](Self::detour_native), with the closure's types the
    /// target's signature.
    pub unsafe fn detour_native_typed<Args, R, D>(self, detour: D) -> Result<NativeHook<'w>>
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
/// hook with [`HookBuilder::detour_native_typed`] or [`detour_native_typed`].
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
    ($(($($arg:ident),*)),* $(,)?) => {$(
        impl<F, R, $($arg),*> NativeDetour<($($arg,)*), R> for F
        where
            F: Fn(&TypedFunction<($($arg,)*), R>, $($arg),*) -> R + Send + Sync + 'static,
            R: NativeType,
            $($arg: NativeType,)*
        {
            #[allow(non_snake_case)]
            fn invoke(
                &self,
                original: &TypedFunction<($($arg,)*), R>,
                args: &CallbackArgs<'_>,
                ret: *mut c_void,
            ) {
                // The signature was built from these types, so each argument
                // pointer holds a value of its type.
                let ($($arg,)*) = unsafe { <($($arg,)*)>::read_from(args.ptrs()) };
                let returned = self(original, $($arg),*);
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
    (A),
    (A, B),
    (A, B, C),
    (A, B, C, D),
    (A, B, C, D, E),
    (A, B, C, D, E, G),
    (A, B, C, D, E, G, H),
    (A, B, C, D, E, G, H, I),
}

/// Hooks the function at `target` with a typed native detour and applies the
/// hook: [`HookBuilder::detour_native_typed`] followed by
/// [`apply_hook`](MiniHook::apply_hook).
///
/// ```no_run
/// use std::ffi::c_void;
/// use std::ptr::NonNull;
///
/// use native::TypedFunction;
/// # #[inline(never)] extern "C" fn add(a: i32, b: i32) -> i32 { a + b }
/// let add = NonNull::new(add as *mut c_void).unwrap();
/// let add_one = |original: &TypedFunction<(i32, i32), i32>, a: i32, b: i32| -> i32 {
///     let sum = unsafe { original.call((a, b)) };
///     sum + 1
/// };
/// let hook = unsafe { hooking::detour_native_typed(add, add_one) }?;
/// # Ok::<(), hooking::HookingError>(())
/// ```
///
/// # Safety
/// As for [`HookBuilder::detour_native_typed`], and as for applying the hook.
pub unsafe fn detour_native_typed<Args, R, D>(
    target: impl Into<HookTarget>,
    detour: D,
) -> Result<NativeHook<'static>>
where
    Args: NativeArgs + 'static,
    R: NativeType + 'static,
    D: NativeDetour<Args, R>,
{
    let mut hook = unsafe { HookBuilder::at(target).detour_native_typed(detour)? };
    unsafe { hook.apply_hook()? };
    Ok(hook)
}

/// As [`detour_native_typed`], on the exported function `symbol` in `module`, or
/// in any loaded module for `None`.
///
/// # Safety
/// As for [`detour_native_typed`].
pub unsafe fn detour_native_typed_by_name<Args, R, D>(
    module: Option<&CStr>,
    symbol: &CStr,
    detour: D,
) -> Result<NativeHook<'static>>
where
    Args: NativeArgs + 'static,
    R: NativeType + 'static,
    D: NativeDetour<Args, R>,
{
    // SAFETY: the caller's contract, for the function the symbol names.
    unsafe { detour_native_typed(HookTarget::symbol(module, symbol)?, detour) }
}
