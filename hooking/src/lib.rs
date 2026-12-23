#![cfg_attr(docsrs, feature(doc_cfg))]
// facet's derive brings in an identifier `ʄ`, which (on nightly) makes every
// variable named `f` a "confusable" warning.
#![cfg_attr(feature = "reflect", allow(confusable_idents))]
#![warn(missing_docs)]
//! Function hooking (detours) for Linux and Windows on x86-64 and x86.
//!
//! Patch the start of a function so calls run your code instead — the original
//! stays callable, because its overwritten instructions are relocated.
//!
//! # Ways to hook
//!
//! From the most convenient to the lowest level. Names follow one scheme: a
//! free function `detour_<kind>` (or `detour_<kind>_by_name` for an exported
//! symbol) makes a hook and applies it; a `create*` constructor on the hook
//! type, or the [`HookBuilder`] terminal `detour_<kind>`, makes the same hook
//! unapplied.
//!
//! - **Typed detours** (x86-64) — [`detour_typed`] / [`detour_typed_by_name`]
//!   (or [`Hook::create_typed`] / [`Hook::create_typed_by_name`]) take a
//!   closure whose parameter and return types are the hooked function's
//!   signature: `|a: u64, b: u64| Some(a + b)`. `Some` overrides the return,
//!   `None` lets the original run, and an optional leading `call: &`[`Call`]
//!   runs the original (with the caller's arguments or with new ones) or
//!   rewrites an argument. See [`TypedDetour`].
//! - **Attribute macros** (`macros` feature) — `#[hook]` / `#[mini_hook]`
//!   create a hook at startup and generate `enable_hook` / `disable_hook`.
//! - **Raw detours** — [`detour_raw`] (by address) / [`detour_raw_by_name`]
//!   (by symbol), or [`Hook::create`] / [`Hook::create_by_name`], redirect the
//!   target to a function whose signature matches it. The free functions set
//!   an [`Original`] the detour calls the original through before they apply
//!   the hook. [`detour_mini`] / [`detour_mini_by_name`] do the same with a
//!   [`MiniHook`], and [`Hook::original_as`] gives the original as a function
//!   pointer.
//! - **Scoped hooks** — [`Guard::guard`] applies any hook and returns a
//!   [`HookGuard`] that removes it when dropped.
//! - **Transactions** — [`apply_all`] / [`remove_all`] apply or remove
//!   several hooks with the process's other threads stopped, rolling back
//!   on failure; [`apply_batch`] / [`remove_batch`] do it without stopping
//!   them.
//! - **Pointer-slot hooks** — [`SlotHook`] swaps a function pointer (an
//!   import's GOT / IAT entry, a vtable entry, or any other slot) with one
//!   atomic store, instead of patching the function.
//! - **[`HookBuilder`]** — a fluent front-end: [`at`](HookBuilder::at) a
//!   target, optionally name an [`original`](HookBuilder::original) slot to
//!   fill and other options, then a detour.
//! - **[`HookTarget`]** — what all of these hook: an address, or one found by
//!   [`symbol`](HookTarget::symbol), by a byte
//!   [`pattern`](HookTarget::pattern) in a module, or as a
//!   [`module_offset`](HookTarget::module_offset).
//!   [`offset`](HookTarget::offset) and
//!   [`follow_call`](HookTarget::follow_call) go on from there, as from a
//!   call site to the function called.
//! - **A context word per hook** — [`HookBuilder::context`] stores a word in
//!   the hook, which a detour shared between hooks reads back with
//!   [`hook_context`] from the original function it was given. It takes the
//!   place of a table from function to state.
//! - **Signature-aware hooks** (x86-64) —
//!   [`HookBuilder::detour_save_registers_call`] takes a [`Signature`] (each
//!   argument's [`ArgClass`] and the [`ReturnClass`]), which places every
//!   argument in its register by the platform's calling convention. The
//!   detour gets a [`Call`] — typed arguments by position, and
//!   [`Call::call_original_forwarded_raw`], which runs the original at most
//!   once — and returns an [`Outcome`]. Typed detours are built on this; use
//!   it when the signature is only known at runtime. With the `native`
//!   feature, `Signature::from_native` makes one from a [`native::Signature`]
//!   whose arguments are all in registers, and `ArgValue` and `ReturnValue`
//!   convert to and from a [`native::Value`].
//! - **Native hooks** (`native` feature, x86 and x86-64) —
//!   `HookBuilder::detour_native` takes a [`native::Signature`] and a closure
//!   that gets each call as a `NativeCall` and returns a [`native::Value`];
//!   `HookBuilder::detour_native_typed` and the free `detour_native_typed`
//!   take a closure whose types are the signature, with the original as a
//!   typed function. The detour is a [`native`] callback, so anything native
//!   can describe can be hooked: arguments on the stack, structs by value or
//!   returned through a hidden pointer, and x86's cdecl, stdcall, fastcall
//!   and thiscall. `HookBuilder::detour_native_resumable` takes a detour that
//!   returns a `NativeOutcome`: on x86-64 its `Resume` and `ResumeWith` let
//!   the original run after the hook, with the arguments written back where
//!   the caller put them and nothing of the hook on the stack
//!   (`NativeHook::is_frameless_for` says for which signatures), and its
//!   `ResumeAt` does the same for a function that calls the original.
//! - **Save-registers hooks** (x86-64) — hook a function *without knowing its
//!   signature*: the trampoline saves the argument registers and calls a
//!   dispatch that returns a [`DispatchResult`] (pass through, override the
//!   return, or resume at another address). The detour can be a raw function
//!   ([`detour_save_registers`], [`HookBuilder::detour_save_registers`]) or a
//!   Rust closure ([`HookBuilder::detour_save_registers_fn`]). Each hook
//!   carries its own dispatch — no global state.
//! - **No frame left behind** (x86-64) — a call passed through
//!   ([`DispatchResult::Passthrough`]) or resumed at an address
//!   ([`DispatchResult::ResumeAt`]) runs with nothing of the hook on the
//!   stack, so an exception the original throws unwinds straight to its
//!   caller. See [`DispatchResult`] for which outcomes do. A native hook's
//!   `NativeOutcome::Resume` and `ResumeWith` are the same for signatures
//!   with stack arguments and structs.
//! - **Either calling convention** (x86-64) — the hooks that save registers
//!   save those of the hooked function's [`RegisterConvention`], the host's
//!   unless [`HookBuilder::register_convention`] names the other. Both are
//!   built on every host, so a Linux process can hook Windows x64 code
//!   loaded into it, and the reverse.
//! - **Arenas and patchers** — a [`HookWriter`] chooses where hook code
//!   lives and how targets are patched. [`HookWriter::in_place`] patches
//!   targets whose pages must stay the mapping they are, such as code a JIT
//!   runtime allocated.
//!
//! Every hook kind implements [`HookKind`] (apply, remove, the original
//! function, the bytes and code it writes); the kinds made from a target and
//! a destination also implement [`CreateHook`].
//!
//! # Several hooks on one function
//!
//! A hook is made for the code its target holds at that moment: its original
//! runs that code, and removing it puts that code back. So hooks on one
//! function are a stack.
//!
//! - **Make and apply one, then make and apply the next.** The free
//!   functions ([`detour_raw`], [`detour_typed`], ...) do both. The hook
//!   applied last runs first, and its original is the function with the
//!   earlier hooks on it.
//! - **Remove them in the reverse order**, or give all of them to one
//!   [`remove_all`] or [`remove_batch`], in any order.
//!
//! Out of order, nothing is written and the call fails with
//! [`HookingError::PatchChanged`]: `apply_hook` on a hook made before another
//! was applied (or made over one since removed), and `remove_hook` on a hook
//! with another over it. A refused hook to apply is of no use until the
//! target is as it was; make a new one. A refused removal succeeds once the
//! hook above is gone.
//!
//! ```
//! # #[cfg(target_arch = "x86_64")] {
//! use std::ffi::c_void;
//! use std::ptr::NonNull;
//!
//! use hooking::{Call, HookingError};
//!
//! #[inline(never)]
//! extern "C" fn price(item: u64) -> u64 {
//!     std::hint::black_box(item) * 10
//! }
//! let price_of = std::hint::black_box(price as extern "C" fn(u64) -> u64);
//! let target = NonNull::new(price as *mut c_void).unwrap();
//!
//! let taxed = |call: &Call, _item: u64| Some(call.call_original_forwarded::<u64>() + 5);
//! let mut tax = unsafe { hooking::detour_typed(target, taxed)? };
//! // Made with the tax hook applied: its original is the taxed price.
//! let halved = |call: &Call, _item: u64| Some(call.call_original_forwarded::<u64>() / 2);
//! let mut discount = unsafe { hooking::detour_typed(target, halved)? };
//! assert_eq!(price_of(3), 17); // (30 + 5) / 2
//!
//! // `discount` is over it.
//! let refused = unsafe { tax.remove_hook() };
//! assert!(matches!(refused, Err(HookingError::PatchChanged { .. })));
//!
//! unsafe { discount.remove_hook()? };
//! unsafe { tax.remove_hook()? };
//! assert_eq!(price_of(3), 30);
//! # }
//! # Ok::<(), hooking::HookingError>(())
//! ```
//!
//! Two more things to know:
//!
//! - [`apply_all`] and [`apply_batch`] take one hook per function. Two that
//!   change the same bytes were both made for the code without the other, so
//!   they are refused with [`HookingError::PatchChanged`] and nothing is
//!   written. [`remove_all`] and [`remove_batch`] take the hooks of a stack
//!   off from the top down, and refuse when a hook they weren't given is
//!   over one of them.
//! - Making a hook over another fails with
//!   [`HookingError::Stubbing`] (`RelocateFunctionTooShort`) when the new
//!   jump doesn't fit over the one there. A jump is 5 bytes, but 2 for a
//!   [`MiniHook`] whose destination is within about 127 bytes of the target,
//!   which no 5-byte jump fits over, and 14 on x86-64 where no memory near
//!   the target was free, which fits over no other jump.
//!
//! [`SlotHook`]s on one slot stack in the same way, with
//! [`HookingError::SlotChanged`]. A slot hook and a code hook on one function
//! change different memory, so they go on and off in any order.
//!
//! # Code hook or slot hook
//!
//! A code hook (every kind but [`SlotHook`]) changes the function, so it
//! catches every call, however the caller got the address. A [`SlotHook`]
//! changes one pointer to it, so it catches the calls made through that
//! pointer. Use a slot hook when:
//!
//! - **only some callers are to be hooked**: one module's calls of an import
//!   ([`SlotHook::import`]), or one class's method ([`SlotHook::vtable`]);
//! - **the function's code can't be patched**: it is shorter than the jump,
//!   its first instructions can't be relocated, something checks its bytes,
//!   or threads never leave its first instructions;
//! - **the function only exists as a pointer**, such as a registered
//!   callback ([`SlotHook::create`]).
//!
//! Use a code hook when every call matters. A slot hook misses direct calls
//! (from inside the function's own module, or a virtual call the compiler
//! resolved), calls through other slots (another module's import, a derived
//! class's own table), and calls through a copy of the pointer taken before
//! the hook was applied, as by `dlsym` or `GetProcAddress`. A copy taken
//! while it is applied keeps reaching the detour after it is removed.
//!
//! # Example — a typed detour
//!
//! ```
//! # #[cfg(target_arch = "x86_64")] {
//! use std::ffi::c_void;
//! use std::ptr::NonNull;
//!
//! use hooking::Call;
//!
//! #[inline(never)]
//! extern "C" fn add(a: u64, b: u64) -> u64 {
//!     std::hint::black_box(a) + b
//! }
//! let call = std::hint::black_box(add as extern "C" fn(u64, u64) -> u64);
//!
//! // Arguments only: Some(value) returns it, None lets the original run.
//! let target = NonNull::new(add as *mut c_void).unwrap();
//! let mut hook = unsafe { hooking::detour_typed(target, |a: u64, b: u64| Some(a * b)) }.unwrap();
//! assert_eq!(call(6, 7), 42);
//!
//! // With the call: run the original once, and keep or change its result.
//! unsafe {
//!     hook.set_typed_detour(|call: &Call, _a: u64, _b: u64| -> Option<u64> {
//!         let sum = call.call_original_forwarded::<u64>();
//!         if sum > 10 { Some(10) } else { None }
//!     })
//! }
//! .unwrap();
//! assert_eq!(call(6, 7), 10);
//! assert_eq!(call(2, 3), 5);
//!
//! // Run the original with arguments of your own, as many times as you like.
//! unsafe {
//!     hook.set_typed_detour(|call: &Call, a: u64, b: u64| -> Option<u64> {
//!         let doubled: u64 = call.call_original((a * 2, b * 2)).ok()?;
//!         Some(doubled + 1)
//!     })
//! }
//! .unwrap();
//! assert_eq!(call(2, 3), 11);
//! unsafe { hook.remove_hook().unwrap() };
//! # }
//! ```
//!
//! # Example — a detour with [`Hook`]
//!
//! [`detour_raw`] redirects a function to a same-signature detour and applies
//! the hook. The detour reaches the original through an [`Original`], which
//! `detour_raw` sets before the patch lands, so even a call racing the install
//! finds it. [`Hook::create`] builds the same hook unapplied.
//!
//! ```no_run
//! use std::ffi::c_void;
//! use std::ptr::NonNull;
//!
//! use hooking::{Hook, Original};
//! # extern "C" fn target(a: u64) -> u64 { a }
//! static TARGET: Original<extern "C" fn(u64) -> u64> = Original::new();
//!
//! extern "C" fn detour(a: u64) -> u64 {
//!     (unsafe { TARGET.get() })(a) + 1
//! }
//!
//! let target = NonNull::new(target as *mut c_void).unwrap();
//! let detour = NonNull::new(detour as *mut c_void).unwrap();
//! let mut hook = unsafe { hooking::detour_raw(target, detour, Some(&TARGET)) }.unwrap();
//! // calls to `target` now run `detour`
//! unsafe { hook.remove_hook().unwrap() };
//!
//! let mut hook = unsafe { Hook::create(target, detour) }.unwrap();
//! unsafe { hook.apply_hook().unwrap() };
//! unsafe { hook.remove_hook().unwrap() };
//! ```
//!
//! # Example — a closure detour, no signature needed
//!
//! [`HookBuilder`] is the fluent way to reach every hook kind; here a closure
//! detour that doesn't need the target's signature.
//!
//! ```no_run
//! # #[cfg(target_arch = "x86_64")] {
//! use std::ffi::c_void;
//! use std::ptr::NonNull;
//!
//! use hooking::{Dispatch, DispatchResult, HookBuilder};
//!
//! # extern "C" fn target(_: u64) -> u64 { 0 }
//! let target = NonNull::new(target as *mut c_void).unwrap();
//! let mut hook = unsafe {
//!     HookBuilder::at(target).detour_save_registers_fn(|d: Dispatch| {
//!         let first = d.regs.read_int(0); // read argument register 0
//!         DispatchResult::OverrideInt(first + 1) // return first + 1 instead
//!     })
//! }
//! .unwrap();
//! unsafe { hook.apply_hook().unwrap() };
//! # }
//! ```
//!
//! # Example — a detour through a signature
//!
//! The same kind of hook, but reading the call through a [`Signature`]:
//! arguments come typed and by position on either platform, and a float
//! return goes back in `xmm0`.
//!
//! ```
//! # #[cfg(target_arch = "x86_64")] {
//! use std::ffi::c_void;
//! use std::ptr::NonNull;
//!
//! use hooking::{ArgClass, ArgValue, HookBuilder, Outcome, ReturnClass, ReturnValue, Signature};
//!
//! #[inline(never)]
//! extern "C" fn scale(x: u64, factor: f64) -> f64 {
//!     std::hint::black_box(x) as f64 * factor
//! }
//!
//! let sig = Signature::new([ArgClass::Int, ArgClass::F64], ReturnClass::F64);
//! let target = NonNull::new(scale as *mut c_void).unwrap();
//! let mut hook = unsafe {
//!     HookBuilder::at(target).detour_save_registers_call(sig, |call| {
//!         call.set_arg(1, ArgValue::F64(10.0)).unwrap(); // rewrite `factor`
//!         match call.call_original_forwarded_raw() {
//!             ReturnValue::F64(r) => Outcome::Return(ReturnValue::F64(r + 0.5)),
//!             _ => Outcome::Passthrough,
//!         }
//!     })
//! }
//! .unwrap();
//! unsafe { hook.apply_hook().unwrap() };
//! let call = std::hint::black_box(scale as extern "C" fn(u64, f64) -> f64);
//! assert_eq!(call(3, 2.0), 30.5);
//! unsafe { hook.remove_hook().unwrap() };
//! # }
//! ```
//!
//! The `examples/` directory covers the rest: the attribute macros, calling the
//! original, argument rewriting, mini hooks, pointer-slot hooks, stacked
//! hooks, batches,
//! pattern and offset targets, and custom arenas.
//!
//! # What dropping a hook does
//!
//! Nothing: a dropped hook stays applied if it was, and its code and detours
//! stay allocated, as a call may be running them. Every hook type has the
//! same three ways to end:
//!
//! - `leak()` says at the call site that the hook is kept for the life of
//!   the process.
//! - [`Guard::guard`] gives a [`HookGuard`], which removes the hook when it
//!   is dropped.
//! - `release_quiescent()` (unsafe) removes the hook and frees its code and
//!   detours. Its caller promises that no call is inside the hook, which
//!   nothing here can check.
//!
//! # Threads
//!
//! - Applying or removing a hook is safe against threads *entering* the
//!   function: the patch is written so that a thread arriving at the first
//!   byte runs the old code or the new, never a mix. A thread already
//!   *inside* the bytes being replaced is not protected; [`apply_all`] and
//!   [`remove_all`] stop the other threads and refuse when one is there.
//! - Neither hook code nor the target is ever made non-executable.
//! - A removed hook's code stays valid until `release_quiescent`, so a call
//!   that entered the detour before the removal finishes in it.
//! - Swapping a [`SavedRegisterHook`]'s detour, and applying or removing a
//!   [`SlotHook`], is one atomic store. An [`Original`] is set before its
//!   hook is applied.
//! - Detours run on whichever threads call the function, possibly at once.
//!   Hook values are `Send` and `Sync`, and are changed through `&mut self`.
//!
//! # Features
//!
//! None is on by default.
//!
//! - `macros` — the `#[hook]` / `#[mini_hook]` attribute macros, re-exported
//!   from `hooking_macros`.
//! - `reflect` — derive `facet::Facet` on [`DispatchResult`] / [`CallResult`]
//!   and the signature-aware hook's [`ArgClass`] / [`ReturnClass`] /
//!   [`ArgValue`] / [`ReturnValue`] / [`Outcome`] / [`RegisterConvention`],
//!   so a reflection-based consumer (e.g. a scripting runtime) can register and
//!   return them; `reflect::roots()` lists them. Also enables `stubbing`'s
//!   `reflect` feature, for the types re-exported from it.
//! - `native` — native hooks (`NativeHook`, `HookBuilder::detour_native`,
//!   `detour_native_resumable`, `detour_native_typed`), and conversions
//!   between a save-registers hook's types and native's
//!   (`Signature::from_native`, `ArgClass::of`, `ArgValue::to_native`, ...),
//!   built on the [`native`] crate, which is re-exported as
//!   `hooking::native`.
//!
//! # Limitations
//!
//! Hooks are built on [`stubbing`] and share its limitations: on Linux, a
//! `fork`ed child shares hook code and swapped pages with its parent;
//! relocated jumps and calls through out-of-reach pointers aren't
//! compatible with hardware shadow stacks (CET); and hook code has no unwind
//! information, so exceptions and backtraces may not get through a hooked
//! function's trampoline. See stubbing's crate documentation.

#[cfg(not(all(
    any(target_os = "linux", target_os = "windows"),
    any(target_arch = "x86", target_arch = "x86_64")
)))]
compile_error!(
    "hooking supports Linux and Windows on x86 and x86_64; this target is neither (the live \
     patch writers it hooks with exist only there)"
);

/// The README's examples, compiled and run as documentation tests where
/// every one of them applies: x86-64 Linux with the `macros` and `native`
/// features.
#[cfg(all(
    doctest,
    target_os = "linux",
    target_arch = "x86_64",
    feature = "macros",
    feature = "native"
))]
#[doc = include_str!("../../README.md")]
pub struct ReadmeDoctests;

mod asm;
pub mod error;
pub mod hooks;
#[cfg(feature = "reflect")]
pub mod reflect;

/// Where hook code lives: the code arenas, from [`stubbing`].
pub use stubbing::arena;
/// Page protection, from [`stubbing`].
pub use stubbing::mem;
/// Finding loaded modules, their symbols and byte patterns in their code,
/// from [`stubbing`]: what [`HookTarget`] finds its addresses with.
pub use stubbing::module;
/// How hooked functions are patched: the patch writers and the arch-generic
/// jump, relocation and code-window helpers (with their x86 forms in
/// `patch::x86`), from [`stubbing`].
pub use stubbing::patch;

cfg_select! {
    feature = "macros" => {
        mod macros;

        #[cfg_attr(docsrs, doc(cfg(feature = "macros")))]
        pub use hooking_macros::{hook, mini_hook};
        /// Implementation details the `#[hook]` / `#[mini_hook]` macros expand
        /// to. Not a stable API — do not use directly.
        pub mod __macro_support {
            pub use super::macros::*;
            /// Re-exported so crates using the macros don't need `ctor` themselves.
            pub use ::ctor;
        }
    }
    _ => {}
}

pub use error::{HookingError, Result};
pub use hooks::{
    BatchChange, CreateHook, Guard, Hook, HookBuilder, HookData, HookGuard, HookKind, HookTarget,
    HookWriter, MiniHook, Original, OriginalSlot, SlotHook, apply_all, apply_batch, detour_mini,
    detour_mini_by_name, detour_raw, detour_raw_by_name, hook_context, remove_all, remove_batch,
};

#[cfg(target_arch = "x86_64")]
pub use hooks::{
    ArgClass, ArgError, ArgSlot, ArgValue, ArgsOnly, Call, CallResult, Dispatch, DispatchResult,
    HookArg, HookArgs, HookReturn, Outcome, RegisterConvention, ReturnClass, ReturnValue,
    SavedRegisterHook, SavedRegs, SavedRegsDispatch, Signature, TypedDetour, WithCall,
    call_with_saved_regs, call_with_saved_regs_as, detour_save_registers,
    detour_save_registers_by_name, detour_typed, detour_typed_by_name,
};

#[cfg(all(feature = "native", target_arch = "x86_64"))]
pub use hooks::NotInRegisters;
#[cfg(feature = "native")]
pub use hooks::{
    NativeCall, NativeDetour, NativeHook, NativeOutcome, detour_native_typed,
    detour_native_typed_by_name,
};
/// The `native` crate a [`NativeHook`]'s signatures and values come from, so
/// a native hook needs no separate dependency on it.
#[cfg(feature = "native")]
pub use native;

/// XORed with the original function's address, in the trampoline's second
/// scratch register, so [`original_function_ptr`] can tell the pair apart
/// from leftover register contents.
pub(crate) const ORIGINAL_FN_CHECKSUM_MAGIC: u64 = 0xDEADBEEFCAFEBABE;

/// The original function of the hook currently running, which its trampoline
/// passes in r10, with a checksum of it in r11. Returns `None` when not
/// called from a hook, or when either register has been overwritten since.
///
/// It must be the first thing the detour does, and even then the registers
/// only survive when the detour's own entry code leaves them alone. They are
/// scratch registers, so the compiler may use them before the body runs:
///
/// - a detour whose stack frame is a page or more gets a stack probe, which
///   uses r11 (and on Windows calls `__chkstk`, which uses r10 and r11);
/// - a detour reached through a lazily bound import stub runs the dynamic
///   linker's resolver first, which uses r11.
///
/// The checksum turns either into `None` instead of a wrong address, so
/// handle `None`, and keep such a detour a small function that reads the
/// original and calls on into the real work. Where the detour is only used
/// for one hook, an [`Original`] `static` has none of these limits; so do a
/// save-registers or typed detour, which are handed the original.
///
/// Only x86_64 has registers to spare for this; on any architecture,
/// [`Hook::original_function`] gives a hook's original function.
#[cfg(target_arch = "x86_64")]
pub fn original_function_ptr() -> Option<core::ptr::NonNull<core::ffi::c_void>> {
    let mut orig_addr: *mut core::ffi::c_void = core::ptr::null_mut();
    let mut checksum = 0usize;
    unsafe {
        core::arch::asm!(
        "nop",
        lateout("r10") orig_addr,
        lateout("r11") checksum,
        );

        ((orig_addr as usize ^ ORIGINAL_FN_CHECKSUM_MAGIC as usize) == checksum)
            .then(|| core::ptr::NonNull::new_unchecked(orig_addr))
    }
}

/// Inside a detour, gets a callable pointer to the original (unhooked) function,
/// transmuted to `$fn_type`.
///
/// Must be the very first thing the detour does: it reads
/// [`original_function_ptr`], and panics where that returns `None`: outside a
/// running hook, or in a detour whose entry code overwrote r10 or r11 (see
/// there for which do). An [`Original`] `static` has neither limit.
///
/// ```ignore
/// let original = original!(extern "C" fn(*const c_char) -> i32);
/// original(name)
/// ```
#[cfg(target_arch = "x86_64")]
#[macro_export]
macro_rules! original {
    ($fn_type:ty) => {{
        let original =
            $crate::original_function_ptr().expect("original! must be used inside a hook");
        unsafe { ::core::mem::transmute::<*mut ::core::ffi::c_void, $fn_type>(original.as_ptr()) }
    }};
}
