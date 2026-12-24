hooking-rs
======

[![github-badge]][github-link]
[![crates-hooking-badge]][crates-hooking]
[![docs-hooking-badge]][docs-hooking]
![License][license-badge]

[license-badge]:https://img.shields.io/crates/l/hooking.svg?style=for-the-badge
[github-badge]: https://img.shields.io/badge/github-pigeonhands/hooking--rs-8da0cb?style=for-the-badge&labelColor=555555&logo=github
[github-link]: https://github.com/pigeonhands/hooking-rs
[crates-hooking-badge]: https://img.shields.io/crates/v/hooking.svg?style=for-the-badge&color=fc8d62&logo=rust
[crates-hooking]: https://crates.io/crates/hooking
[docs-hooking-badge]: https://img.shields.io/badge/docs.rs-hooking-66c2a5?style=for-the-badge&labelColor=555555&logo=docs.rs
[docs-hooking]: https://docs.rs/hooking

Function hooking in rust
-----

A library for hooking (detouring) functions on Linux and Windows, on x86_64 and x86: patch the
start of a function so calls run your code instead, while the original stays callable.

```toml
[dependencies]
hooking = "0.10"
# hooking = { version = "0.10", features = ["macros", "native"] }
```

| Feature | Adds |
| ------| ------|
| `macros` | The `#[hook]` and `#[mini_hook]` attribute macros, which create their hook when the program starts |
| `native` | Native hooks (`NativeHook`, `HookBuilder::detour_native`, `detour_native_resumable`, `detour_native_typed`): a detour for any signature the [native](https://crates.io/crates/native) crate describes. Also conversions between its types and values and those of a save-registers hook (`Signature::from_native`, `ArgClass::of`, `ArgValue::to_native`, ...) |
| `reflect` | `facet::Facet` on the public value types (`DispatchResult`, `ArgValue`, `RegisterConvention`, ...), listed by `hooking::reflect::roots()` |

No feature is on by default.

## What it does

Names follow one scheme. A free function `hooking::detour_<kind>` (or `detour_<kind>_by_name`
for an exported symbol) makes a hook and applies it. A `create*` constructor on the hook type,
or the `HookBuilder` method `detour_<kind>`, makes the same hook without applying it.

- **Typed detours** (x86_64): `detour_typed(target, |a: u64, b: u64| Some(a + b))` hooks with a
  closure whose parameter and return types are the hooked function's signature. `Some(value)`
  overrides the return and `None` lets the original run. An optional leading `call: &Call`
  parameter runs the original or rewrites an argument.
- **Raw detours**: `detour_raw(target, destination, Some(&ORIGINAL))` redirects the target to a
  function with its signature, which calls the original through an `Original` static.
  `detour_mini` does the same with a `MiniHook`, which has no trampoline.
- **Attribute macros** (`macros` feature): `#[hook]` and `#[mini_hook]` turn a function into
  the detour of an exported function and generate `enable_hook` / `disable_hook`.
- **`HookBuilder`**: hook `at` a target, with options (`original`, `context`,
  `register_convention`, `with_writer`), and name the detour.
- **`HookTarget`**: what all of these hook. An address is one, or it is found by exported
  `symbol`, by the first match of a byte `pattern`, or as a `module_offset`, and moved on from
  there (`offset`, `follow_call`).
- **Signature-aware hooks** (x86_64): `HookBuilder::detour_save_registers_call` takes a
  `Signature` built at run time and gives the detour a `Call` with typed arguments by position.
  Typed detours are built on it.
- **Save-registers hooks** (x86_64): hook a function without knowing its signature. The
  trampoline saves the argument registers and calls a dispatch function or closure, which reads
  or rewrites them, then passes the call through, returns a value, or resumes at another
  address. A call passed through or resumed leaves nothing of the hook on the stack.
- **Either calling convention** (x86_64): a save-registers, signature-aware or typed hook takes
  the hooked function's `RegisterConvention`, so a Linux process can hook Windows x64 code (as
  under Wine) and the reverse.
- **Native hooks** (`native` feature, x86_64 and x86): arguments on the stack, structs by
  value, exact integer widths, and x86's cdecl, stdcall, fastcall and thiscall. On x86_64 a
  `detour_native_resumable` detour lets the original run after the hook, with rewritten
  arguments if it likes, and nothing of the hook on the stack.
- **Pointer-slot hooks**: `SlotHook` swaps a function pointer (a module's import, a vtable
  entry, or any slot) instead of patching code.
- **A context word per hook**: `HookBuilder::context(word)` stores a word in the hook that a
  detour shared between hooks reads back with `hook_context`, in place of a global table.
- **Several hooks on one function**: each is made over the one before and calls on to it. Applying or
  removing them out of order is refused, not written.
- **Scoped hooks**: `hook.guard()` applies any hook and returns a `HookGuard` that removes it
  when dropped.
- **Batches**: `apply_all` / `remove_all` apply or remove several hooks with the process's
  other threads stopped, rolling back on failure. `apply_batch` / `remove_batch` do it without
  stopping them.
- **Pluggable memory handling**: a `HookWriter` chooses where hook code lives and how targets
  are patched.

The snippets below hook functions of their own program, so they mark them `#[inline(never)]`
and call them through `std::hint::black_box`, which keeps the compiler from inlining or
precomputing the calls. Functions of other modules need neither.

## Quick start

```rust
use std::ffi::c_void;
use std::hint::black_box;
use std::ptr::NonNull;

use hooking::Call;

type AddFn = extern "C" fn(u64, u64) -> u64;

#[inline(never)]
extern "C" fn add(a: u64, b: u64) -> u64 {
    black_box(a) + b
}

fn main() -> hooking::Result<()> {
    let add_fn = black_box(add as AddFn);
    let target = NonNull::new(add as *mut c_void).unwrap();

    // Arguments only: Some(value) returns it, None lets the original run.
    let mut hook = unsafe { hooking::detour_typed(target, |a: u64, b: u64| Some(a * b))? };
    assert_eq!(add_fn(6, 7), 42);

    // With the call: run the original, then keep or change what it returned.
    unsafe {
        hook.set_typed_detour(|call: &Call, _a: u64, _b: u64| -> Option<u64> {
            let sum = call.call_original_forwarded::<u64>();
            // None returns `sum`; the original doesn't run again.
            if sum > 10 { Some(10) } else { None }
        })?
    };
    assert_eq!(add_fn(6, 7), 10);

    // Run the original with arguments of your own, as many times as you like.
    unsafe {
        hook.set_typed_detour(|call: &Call, a: u64, b: u64| -> Option<u64> {
            let doubled: u64 = call.call_original((a * 2, b * 2)).ok()?;
            Some(doubled + 1)
        })?
    };
    assert_eq!(add_fn(2, 3), 11);

    unsafe { hook.remove_hook()? };
    assert_eq!(add_fn(2, 3), 5);
    Ok(())
}
```

A typed detour's arguments can be any integer, `bool`, `usize`/`isize`, raw pointer, `f32`,
`f64` or `[u64; 2]` (a 16-byte value), and it returns `Option` of any of those or of `()` (for
a void function). The arguments must all be passed in registers (up to 6 integer and 8 float
arguments in the System V convention, 4 arguments in the Windows x64 one); a signature with
more is refused when the hook is created. A detour that panics passes the call through to the
original.

Hook an exported function by name, here only while a guard is alive:

```rust
use std::ffi::{c_char, c_int};
use std::hint::black_box;

use hooking::Guard;

unsafe extern "C" {
    fn atoi(text: *const c_char) -> c_int;
}

fn main() -> hooking::Result<()> {
    let atoi_fn = black_box(atoi as unsafe extern "C" fn(*const c_char) -> c_int);
    {
        // None searches every loaded module for the symbol.
        let _guard = unsafe {
            hooking::detour_typed_by_name(None, c"atoi", |_text: *const c_char| -> Option<c_int> {
                Some(42)
            })?
            .guard()?
        };
        assert_eq!(unsafe { atoi_fn(c"7".as_ptr()) }, 42);
    }
    // The hook was removed with the guard.
    assert_eq!(unsafe { atoi_fn(c"7".as_ptr()) }, 7);
    Ok(())
}
```

## Hooking with a function

### A raw detour and its original

`detour_raw` redirects the target to a function with the same signature. The detour calls the
original through an `Original` static, which `detour_raw` sets before it applies the hook, so a
call that arrives the moment the patch lands still finds it. Reading it is a single load. Pass
`None` when the detour never calls the original.

```rust
use std::ffi::c_void;
use std::hint::black_box;
use std::ptr::NonNull;

use hooking::Original;

type AddFn = extern "C" fn(u64, u64) -> u64;

static ADD: Original<AddFn> = Original::new();

#[inline(never)]
extern "C" fn add(a: u64, b: u64) -> u64 {
    black_box(a) + b
}

extern "C" fn add_twice(a: u64, b: u64) -> u64 {
    let add = unsafe { ADD.get() };
    add(a, b) * 2
}

fn main() -> hooking::Result<()> {
    let add_fn = black_box(add as AddFn);
    let target = NonNull::new(add as *mut c_void).unwrap();
    let destination = NonNull::new(add_twice as *mut c_void).unwrap();

    let mut hook = unsafe { hooking::detour_raw(target, destination, Some(&ADD))? };
    assert_eq!(add_fn(3, 4), 14);
    unsafe { hook.remove_hook()? };
    assert_eq!(add_fn(3, 4), 7);
    Ok(())
}
```

`Hook::create(target, destination)` makes the same hook unapplied; `hook.original_function()`
is the original's address and `hook.original_as::<AddFn>()` is it as a function pointer.

On x86_64, a `Hook`'s detour can also ask for the original with no stored state:
`hooking::original_function_ptr()` (or the `original!` macro) reads it from the two scratch
registers the trampoline passes it in. It must be the first thing the detour does, and it
returns `None` when the detour's own entry code has used those registers, which a detour with
a stack frame of a page or more always does. An `Original` has no such limit.

### Attribute macros (`macros` feature)

```rust
use std::ffi::{c_char, c_int};

use hooking::hook;

#[hook(method = "puts")]
unsafe extern "C" fn hooked_puts(_text: *const c_char) -> c_int {
    let puts = unsafe { hooked_puts::original_function() }.expect("the hook was created");
    unsafe { puts(c"Yes, I'm hooked!".as_ptr()) }
}

unsafe extern "C" {
    fn puts(text: *const c_char) -> c_int;
}

fn main() -> hooking::Result<()> {
    // Why the hook wasn't created, if it wasn't.
    assert!(hooked_puts::init_error().is_none());

    unsafe { hooked_puts::enable_hook()? };
    unsafe { puts(c"Am I hooked?".as_ptr()) }; // prints "Yes, I'm hooked!"
    unsafe { hooked_puts::disable_hook()? };
    Ok(())
}
```

`#[hook(lib = "user32.dll", method = "MessageBoxA")]` names the library that exports the
function. The annotated function is written in a module (not inside another function), with the
target's ABI. `#[mini_hook]` takes the same arguments and makes a `MiniHook`.

### Hooks without a trampoline

A `Hook`'s target jumps to a trampoline, which (on x86_64) loads the original function into r10
and a checksum into r11 for `original_function_ptr`, then jumps to the destination. A
`MiniHook`'s target jumps straight to the destination. Use one when:

- **The caller passes values in r10 or r11.** A `Hook`'s trampoline overwrites them, so the
  detour, and the original it calls, never see them. Some code does pass hidden values there,
  such as a static chain pointer for nested functions (r10) and hidden arguments to stubs in
  JIT runtimes.
- **You don't need `original_function_ptr`.** Each call makes one jump fewer.

```rust
use std::ffi::c_void;
use std::hint::black_box;
use std::ptr::NonNull;

use hooking::{MiniHook, Original};

type RollFn = extern "C" fn(u32) -> u32;

static ROLL: Original<RollFn> = Original::new();

#[inline(never)]
extern "C" fn roll_dice(seed: u32) -> u32 {
    black_box(seed) % 6 + 1
}

extern "C" fn loaded_dice(seed: u32) -> u32 {
    let roll = unsafe { ROLL.get() };
    roll(seed).max(4)
}

fn main() -> hooking::Result<()> {
    let target = NonNull::new(roll_dice as *mut c_void).unwrap();
    let destination = NonNull::new(loaded_dice as *mut c_void).unwrap();

    let mut hook = unsafe { hooking::detour_mini(target, destination, Some(&ROLL))? };
    assert_eq!(black_box(roll_dice as RollFn)(0), 4);
    unsafe { hook.remove_hook()? };

    // The same hook, made unapplied.
    let hook = unsafe { MiniHook::create(target, destination)? };
    assert!(!hook.is_applied());
    Ok(())
}
```

## `HookBuilder` and `HookTarget`: targets and options

```rust
use std::ffi::c_void;
use std::hint::black_box;
use std::ptr::NonNull;

use hooking::module::ModuleInfo;
use hooking::{HookBuilder, HookTarget, Original};

type ScoreFn = extern "C" fn(u64) -> u64;

static SCORE: Original<ScoreFn> = Original::new();

#[inline(never)]
extern "C" fn score(kills: u64) -> u64 {
    black_box(kills) * 100
}

extern "C" fn bonus_score(kills: u64) -> u64 {
    let score = unsafe { SCORE.get() };
    score(kills) + 1
}

fn main() -> hooking::Result<()> {
    let score_fn = black_box(score as ScoreFn);
    let destination = NonNull::new(bonus_score as *mut c_void).unwrap();

    // An offset from a module's base, as read off a disassembler. A module of
    // None is the main program; Some(c"game.dll") names another.
    let main_program = ModuleInfo::main_program().expect("the main program is loaded");
    let offset = score as *const () as usize - main_program.base;

    let target = HookTarget::module_offset(None, offset)?;

    let mut hook = unsafe {
        HookBuilder::at(target)
            .original(&SCORE) // set when the hook is made, before it can be applied
            .detour_mini(destination)?
    };
    unsafe { hook.apply_hook()? };
    assert_eq!(score_fn(3), 301);
    unsafe { hook.remove_hook()? };
    Ok(())
}
```

Everything that hooks an address (`HookBuilder::at`, `detour_typed`, `Hook::create`, ...) takes
either the address, as a `NonNull<c_void>`, or a `HookTarget`:

| Target | Is |
| ------| ------|
| `HookTarget::symbol(module, name)` | An exported symbol, of one module or (with `None`) of any loaded one |
| `HookTarget::pattern(module, "48 8B ?? ?? E8")` | The first match of a byte pattern in a module's code; `??` matches any byte |
| `HookTarget::module_offset(module, offset)` | An offset from a module's base |
| `target.offset(bytes)` | The target moved, as from inside a function back to its start |
| `target.follow_call()` | Where the `call` or `jmp` at the target goes (unsafe: it reads the instruction) |
| `target.follow_rel32()` | Where the 32-bit relative operand at the target leads (unsafe, too) |

The address is found when the target is made, so its module must be loaded by then, and a
target that isn't found is an error there. For `pattern` and `module_offset`, a module of `None`
is the main program. A pattern that matches a call site reaches the function called:

```rust,no_run
use std::ffi::c_int;

use hooking::HookTarget;

fn main() -> hooking::Result<()> {
    let call_site = HookTarget::pattern(Some(c"game.dll"), "E8 ?? ?? ?? ?? 48 8B D8")?;
    let add_score = unsafe { call_site.follow_call() };
    let hook = unsafe { hooking::detour_typed(add_score, |points: c_int| Some(points * 2))? };
    hook.leak();
    Ok(())
}
```

| Option | Sets |
| ------| ------|
| `.original(&ORIGINAL)` | An `Original` (or any `OriginalSlot`) to fill with the original function when the hook is made |
| `.context(word)` | The hook's context word |
| `.register_convention(convention)` | The hooked function's calling convention, for hooks that save registers (x86_64) |
| `.with_writer(writer)` | The arena and patcher, in place of the defaults |

| Detour | Makes | Destination |
| ------| ------| ------|
| `detour_raw(destination)` | `Hook` | A function with the target's signature |
| `detour_mini(destination)` | `MiniHook` | A function with the target's signature |
| `detour_typed(closure)` | `SavedRegisterHook` | A closure whose types are the signature (x86_64) |
| `detour_save_registers_call(signature, closure)` | `SavedRegisterHook` | A closure given a `Call` (x86_64) |
| `detour_save_registers_fn(closure)` | `SavedRegisterHook` | A closure given the saved registers (x86_64) |
| `detour_save_registers(dispatch)` | `SavedRegisterHook` | A function given the saved registers (x86_64) |
| `detour_native(signature, closure)` | `NativeHook` | A closure given a `NativeCall` (`native` feature) |
| `detour_native_resumable(signature, closure)` | `NativeHook` | A closure given a `NativeCall` that returns a `NativeOutcome`: resume the original, with the call's arguments or others, or return a value (`native` feature) |
| `detour_native_typed(closure)` | `NativeHook` | A closure whose types are the signature (`native` feature) |

### One detour for many hooks: the context word

Every hook carries a word of the caller's, stored beside its original function. A detour that
serves several hooks reads it back from the original it was given, so it needs no table from
function to state, and no lock to read one.

```rust
use std::ffi::c_void;
use std::hint::black_box;
use std::ptr::NonNull;

use hooking::{Call, HookBuilder, hook_context};

type PriceFn = extern "C" fn(u64) -> u64;

#[inline(never)]
extern "C" fn buy_price(item: u64) -> u64 {
    black_box(item) * 10
}

#[inline(never)]
extern "C" fn sell_price(item: u64) -> u64 {
    black_box(item) * 7
}

/// What each hook's context word points at.
struct Discount {
    percent: u64,
}

static HALF: Discount = Discount { percent: 50 };
static TENTH: Discount = Discount { percent: 10 };

fn discounted(call: &Call, _item: u64) -> Option<u64> {
    // The hook this call came through, by its context.
    let discount = unsafe { &*(hook_context(call.original()) as *const Discount) };
    let price: u64 = call.call_original_forwarded();
    Some(price * (100 - discount.percent) / 100)
}

fn main() -> hooking::Result<()> {
    let mut hooks = Vec::new();
    for (function, discount) in [(buy_price as PriceFn, &HALF), (sell_price, &TENTH)] {
        let mut hook = unsafe {
            HookBuilder::at(NonNull::new(function as *mut c_void).unwrap())
                .context(discount as *const Discount as usize)
                .detour_typed(discounted)?
        };
        unsafe { hook.apply_hook()? };
        hooks.push(hook);
    }
    assert_eq!(black_box(buy_price as PriceFn)(10), 50);
    assert_eq!(black_box(sell_price as PriceFn)(10), 63);

    for hook in &mut hooks {
        unsafe { hook.remove_hook()? };
    }
    Ok(())
}
```

`hook_context` takes the hook's original function, which every kind of detour can reach:
`call.original()` in a typed or signature-aware detour, `dispatch.original` in a save-registers
closure, the `original` argument of a dispatch function, `call.original().as_ptr()` in a
native detour, and `original_function_ptr()` or an `Original` in a raw one.

## Hooks that save the argument registers (x86_64)

### Through a signature

A `Signature` says what the saved registers hold, so arguments are read by position and typed.
`call_original_forwarded_raw` runs the original with the caller's arguments at most once:
passing through after it returns that result instead of running it again.
`call_original_raw(&[..])` runs it with arguments of your own, every time it's called, and
leaves the caller's arguments as they were.

```rust
use std::ffi::c_void;
use std::hint::black_box;
use std::ptr::NonNull;

use hooking::{ArgClass, ArgValue, HookBuilder, Outcome, ReturnClass, ReturnValue, Signature};

#[inline(never)]
extern "C" fn scale(x: u64, factor: f64) -> f64 {
    black_box(x) as f64 * factor
}

fn main() -> hooking::Result<()> {
    // scale(u64 x, double factor) -> double
    let signature = Signature::new([ArgClass::Int, ArgClass::F64], ReturnClass::F64);
    let target = NonNull::new(scale as *mut c_void).unwrap();
    let mut hook = unsafe {
        HookBuilder::at(target).detour_save_registers_call(signature, |call| match call.arg(0) {
            // Return a value of our own, without running the original.
            Some(ArgValue::Int(0)) => Outcome::Return(ReturnValue::F64(-1.0)),
            // Rewrite an argument, then let the original run.
            Some(ArgValue::Int(13)) => {
                call.set_arg(0, ArgValue::Int(12)).unwrap();
                Outcome::Passthrough
            }
            // Run the original and change what it returned.
            _ => match call.call_original_forwarded_raw() {
                ReturnValue::F64(returned) => Outcome::Return(ReturnValue::F64(returned + 0.5)),
                _ => Outcome::Passthrough,
            },
        })?
    };
    unsafe { hook.apply_hook()? };

    let scale_fn = black_box(scale as extern "C" fn(u64, f64) -> f64);
    assert_eq!(scale_fn(0, 2.0), -1.0);
    assert_eq!(scale_fn(13, 2.0), 24.0);
    assert_eq!(scale_fn(3, 2.0), 6.5);
    unsafe { hook.remove_hook()? };
    Ok(())
}
```

`ArgClass` is `Int`, `Ptr`, `F32`, `F64` or `IntPair` (a 16-byte value: two registers in the
System V convention, a pointer to a copy in the Windows x64 one); `ReturnClass` is `Void`,
`Int`, `Ptr`, `F32` or `F64`. A signature whose arguments don't all fit in registers is refused
(`ArgError::OnStack`), as the detour has only the saved registers; a native hook has no such
limit.

With the `native` feature, `Signature::from_native` makes one from a `native::Signature`, or says
which argument isn't in registers (`NotInRegisters`), and values convert both ways. An integer is
read at its type's width:

```rust
use hooking::native::{self, Type, Value};
use hooking::{ArgValue, ReturnValue, Signature};

fn main() -> hooking::Result<()> {
    let native = native::Signature::builder()
        .args([Type::Pointer, Type::I16])
        .ret(Type::F32)
        .build()?;
    let signature = Signature::from_native(&native)?;
    assert_eq!(signature.args().len(), 2);

    // What `call.arg(1)` gives, as the argument it is.
    let register = ArgValue::Int(0x1234_fffe);
    assert_eq!(register.to_native(&Type::I16), Some(Value::I16(-2)));
    // What to return through `Outcome::Return`.
    assert_eq!(ReturnValue::from_native(&Value::F32(0.5)), Some(ReturnValue::F32(0.5)));
    Ok(())
}
```

### Without a signature

The dispatch gets the registers as the caller left them, in the convention's argument order:
`[rdi, rsi, rdx, rcx, r8, r9]` and `xmm0-7` for System V, `[rcx, rdx, r8, r9]` and `xmm0-3` for
Windows x64, where the Nth argument uses slot N of whichever set matches its type.

```rust
use std::ffi::c_void;
use std::hint::black_box;
use std::ptr::NonNull;

use hooking::{Dispatch, DispatchResult, HookBuilder, SavedRegs, call_with_saved_regs};

#[inline(never)]
extern "C" fn scale(x: u64, factor: f64) -> f64 {
    black_box(x) as f64 * factor
}

/// A dispatch function: no allocation, no closure.
extern "C" fn dispatch(
    original: NonNull<c_void>,
    int_regs: *mut u64,
    sse_regs: *mut [u8; 16],
) -> DispatchResult {
    let regs = unsafe { SavedRegs::from_raw(int_regs, sse_regs) };
    match regs.read_int(0) {
        // Return a value of our own, without calling the original.
        0 => DispatchResult::OverrideFloat(-1.0),
        // Rewrite the first argument, then let the original run.
        13 => {
            regs.write_int(0, 12);
            DispatchResult::Passthrough
        }
        // Call the original ourselves and change its result.
        _ => {
            let returned = unsafe { call_with_saved_regs(original, int_regs, sse_regs) };
            DispatchResult::OverrideFloat(returned.float_val + 0.5)
        }
    }
}

fn main() -> hooking::Result<()> {
    let scale_fn = black_box(scale as extern "C" fn(u64, f64) -> f64);
    let target = NonNull::new(scale as *mut c_void).unwrap();

    let mut hook = unsafe { hooking::detour_save_registers(target, dispatch)? };
    assert_eq!(scale_fn(0, 2.0), -1.0);
    assert_eq!(scale_fn(13, 2.0), 24.0);
    assert_eq!(scale_fn(3, 2.0), 6.5);

    // Swap in a closure while the hook stays applied.
    let calls = std::sync::atomic::AtomicU64::new(0);
    let calls: &'static _ = Box::leak(Box::new(calls));
    unsafe {
        hook.set_detour(move |dispatch: Dispatch| {
            calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let factor = dispatch.regs.read_f64(0);
            dispatch.regs.write_f64(0, factor * 10.0);
            DispatchResult::Passthrough
        })
    };
    assert_eq!(scale_fn(3, 2.0), 60.0);
    assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 1);

    unsafe { hook.remove_hook()? };
    Ok(())
}
```

A `SavedRegisterHook`'s detour can be swapped with `set_detour`, `set_dispatch`,
`set_call_detour` or `set_typed_detour` while the function is being called on other threads.
The hook keeps a replaced closure, as a call that read it may still be running it. A panic in
a closure detour passes the call through to the original.

### Leaving no frame: `Passthrough` and `ResumeAt`

What a dispatch returns decides what is on the stack while the original runs:

| Outcome | The original runs | On the stack under it |
| ------| ------| ------|
| `DispatchResult::Passthrough` | after the hook, by a jump | the caller only |
| `DispatchResult::ResumeAt(address)` | if the code at `address` calls it | the caller, then that code |
| `call_with_saved_regs` in the dispatch, then an override | inside the hook | the caller, the hook's trampoline, the dispatch |

For the first two the trampoline restores the argument registers (as the dispatch left them),
the callee-saved registers and the stack pointer, and jumps: the code it jumps to finds the
caller's return address and stack arguments where the hooked function would, and returns to
the caller itself, whatever it returns. That matters when the original can throw. An unwinder,
or a managed runtime walking its own frames for an exception, can't cross the hook's
trampoline, so an exception thrown by an original the dispatch called ends the process; one
thrown after a passthrough or a resume reaches the caller.

`ResumeAt` is for the detour that needs the original's result. The code at the address is
entered as a raw detour of the hook would be, with the original in r10 and its checksum in
r11, so a function there reads it with `original_function_ptr()`, calls it, and changes what
it returns. `SavedRegs::entry_stack_pointer` gives the dispatch the stack pointer the function
was entered with, for reading or rewriting an argument passed on the stack.

```rust
use std::ffi::c_void;
use std::hint::black_box;
use std::panic::catch_unwind;
use std::ptr::NonNull;

use hooking::{Dispatch, DispatchResult, HookBuilder};

type Divide = extern "C-unwind" fn(u64, u64) -> u64;

#[inline(never)]
extern "C-unwind" fn divide(a: u64, b: u64) -> u64 {
    if black_box(b) == 0 {
        panic!("{a} / 0");
    }
    a / b
}

/// Resumed at in place of `divide`: runs the original and rounds its result up.
extern "C-unwind" fn divide_rounding_up(a: u64, b: u64) -> u64 {
    let original = hooking::original_function_ptr().expect("entered from the hook");
    let original: Divide = unsafe { std::mem::transmute(original.as_ptr()) };
    original(a, b) + u64::from(!a.is_multiple_of(b))
}

fn main() -> hooking::Result<()> {
    let call = black_box(divide as Divide);
    let target = NonNull::new(divide as *mut c_void).unwrap();
    let mut hook = unsafe {
        HookBuilder::at(target).detour_save_registers_fn(|dispatch: Dispatch| {
            if dispatch.regs.read_int(0) < 10 {
                return DispatchResult::Passthrough;
            }
            DispatchResult::ResumeAt(divide_rounding_up as *const () as usize)
        })?
    };
    unsafe { hook.apply_hook()? };

    assert_eq!(call(7, 2), 3);
    assert_eq!(call(17, 2), 9);
    // The original's panic passes no frame of the hook's on its way here.
    assert!(catch_unwind(|| call(17, 0)).is_err());

    unsafe { hook.remove_hook()? };
    Ok(())
}
```

An `Outcome::ResumeAt(address)` does the same from a `Call` detour, with the arguments
`set_arg` left.

### A function of the other calling convention

These hooks save the registers of the hooked function's convention, which is the host's unless
the builder is told otherwise. Both conventions are built on every x86_64 host, so a Linux
process can hook Windows x64 code loaded into it, and a Windows process System V code.

```rust
use std::ffi::c_void;
use std::hint::black_box;
use std::ptr::NonNull;

use hooking::{HookBuilder, RegisterConvention};

#[inline(never)]
extern "win64" fn windows_add(a: u64, b: u64) -> u64 {
    black_box(a) + b
}

#[inline(never)]
extern "sysv64" fn unix_add(a: u64, b: u64) -> u64 {
    black_box(a) + b
}

fn main() -> hooking::Result<()> {
    let mut windows_hook = unsafe {
        HookBuilder::at(NonNull::new(windows_add as *mut c_void).unwrap())
            .register_convention(RegisterConvention::Win64)
            .detour_typed(|a: u64, b: u64| Some(a * b))?
    };
    let mut unix_hook = unsafe {
        HookBuilder::at(NonNull::new(unix_add as *mut c_void).unwrap())
            .register_convention(RegisterConvention::SysV64)
            .detour_typed(|a: u64, b: u64| Some(a * b))?
    };
    unsafe { hooking::apply_batch(&mut [&mut windows_hook, &mut unix_hook])? };

    assert_eq!(black_box(windows_add as extern "win64" fn(u64, u64) -> u64)(6, 7), 42);
    assert_eq!(black_box(unix_add as extern "sysv64" fn(u64, u64) -> u64)(6, 7), 42);

    unsafe { hooking::remove_batch(&mut [&mut windows_hook, &mut unix_hook])? };
    Ok(())
}
```

`Signature::with_convention` builds a signature for a named convention,
`SavedRegs::from_raw_with_convention` reads registers saved by one, and
`call_with_saved_regs_as` calls an original by it. A `Signature` of one convention is refused
by a hook that saves another's registers (`HookingError::ConventionMismatch`).

## Hook any native signature (`native` feature)

The detour is a callback from the [native](https://crates.io/crates/native) crate for a
`native::Signature`, and the original is called through a `native::Function`. That covers what
the save-registers hooks can't: arguments on the stack, structs by value (or returned through a
hidden pointer), exact integer widths, and x86's cdecl, stdcall, fastcall and thiscall.
`hooking::native` re-exports the crate.

```rust
use std::ffi::c_void;
use std::hint::black_box;
use std::ptr::NonNull;

use hooking::native::{Signature, Struct, Type, TypedFunction, Value};
use hooking::{HookBuilder, NativeCall};

#[repr(C)]
#[derive(Clone, Copy)]
struct Vector3 {
    x: f32,
    y: f32,
    z: f32,
}

#[inline(never)]
extern "C" fn height_after(position: Vector3, fall: f32) -> f32 {
    black_box(position.y) - fall
}

#[inline(never)]
extern "C" fn add(a: i32, b: i32) -> i32 {
    black_box(a) + b
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // float height_after(Vector3 position, float fall)
    let vector3 = Struct::builder().fields([Type::F32, Type::F32, Type::F32]).build();
    let signature = Signature::builder()
        .args([vector3.into(), Type::F32])
        .ret(Type::F32)
        .build()?;
    let target = NonNull::new(height_after as *mut c_void).unwrap();
    let mut hook = unsafe {
        HookBuilder::at(target).detour_native(signature, |call: &NativeCall| {
            // call.args() reads the arguments; call_original_with(&[..]) runs
            // the original with new ones.
            match call.call_original() {
                Value::F32(height) => Value::F32(height.max(0.0)),
                other => other,
            }
        })?
    };
    unsafe { hook.apply_hook()? };
    let position = Vector3 { x: 0.0, y: 2.0, z: 0.0 };
    let height_after_fn = black_box(height_after as extern "C" fn(Vector3, f32) -> f32);
    assert_eq!(height_after_fn(position, 5.0), 0.0);
    unsafe { hook.remove_hook()? };

    // Or let the closure's types be the signature, with the original typed too.
    let add_one = |original: &TypedFunction<(i32, i32), i32>, a: i32, b: i32| -> i32 {
        let sum = unsafe { original.call((a, b)) };
        sum + 1
    };
    let target = NonNull::new(add as *mut c_void).unwrap();
    let mut hook = unsafe { hooking::detour_native_typed(target, add_one)? };
    assert_eq!(black_box(add as extern "C" fn(i32, i32) -> i32)(2, 3), 6);
    unsafe { hook.remove_hook()? };
    Ok(())
}
```

A detour that panics, or returns a value of the wrong type, passes the call through. A
`NativeHook` derefs to the `MiniHook` it is applied with.

### Letting the original run after the hook

The detours above return the call's result, so one that wants the original to run calls it
(`call_original`, `call_original_with`) and the original runs inside the hook, with the
hook's frames on the stack under it. That is the shape to use when the detour needs the
result. It is the wrong one when the original may throw: nothing unwinds through hook code,
and a managed runtime walking the stack for an exception stops at it, so the process ends.

`detour_native_resumable` takes a detour that returns a `NativeOutcome`:

| Outcome | Does |
| ------| ------|
| `Resume` | The original runs with the arguments the call was made with |
| `ResumeWith(values)` | The original runs with these arguments, one `Value` per argument |
| `Return(value)` | The call returns this value, and the original doesn't run |
| `ResumeAt(address)` | The code at the address runs in place of the original, with the call's arguments |
| `ResumeAtWith(address, values)` | The code at the address runs with these arguments |

For the resuming outcomes the hook leaves before the original (or the code named) starts. It writes the
arguments back where the caller passed them (the argument registers, the caller's stack slots,
and for a struct passed by reference the copy the caller made), restores every register and
the stack pointer to what they were on entry, and jumps to the original. The original finds
the caller's return address on the stack and returns to the caller itself, so its return value
is never handled, whatever its type, and an exception it throws unwinds straight to the
caller.

```rust
use std::ffi::c_void;
use std::hint::black_box;
use std::panic::catch_unwind;
use std::ptr::NonNull;

use hooking::native::{Signature, Type, Value};
use hooking::{HookBuilder, NativeCall, NativeHook, NativeOutcome};

type Average = extern "C-unwind" fn(i64, i64, i64, i64, i64, i64, i64) -> i64;

/// The seventh argument is passed on the stack.
#[inline(never)]
extern "C-unwind" fn average(a: i64, b: i64, c: i64, d: i64, e: i64, f: i64, unit: i64) -> i64 {
    if black_box(unit) == 0 {
        panic!("no unit");
    }
    (a + b + c + d + e + f) / 6 / unit
}

fn main() -> hooking::Result<()> {
    let call = black_box(average as Average);
    let signature = Signature::builder().args(vec![Type::I64; 7]).ret(Type::I64).build()?;
    // Ask before hooking: where this is false the outcomes still work, but
    // the original is called from inside the hook.
    assert!(NativeHook::is_frameless_for(&signature));

    let target = NonNull::new(average as *mut c_void).unwrap();
    let mut hook = unsafe {
        HookBuilder::at(target).detour_native_resumable(signature, |call: &NativeCall| {
            let unit: i64 = call.args().get(6);
            match unit {
                -1 => NativeOutcome::Return(Value::I64(0)),
                0 | 1 => NativeOutcome::Resume,
                _ => {
                    // Halve the unit, in the caller's stack slot.
                    let mut arguments: Vec<Value> = (0..7).map(|i| call.args().value(i)).collect();
                    arguments[6] = Value::I64(unit / 2);
                    NativeOutcome::ResumeWith(arguments)
                }
            }
        })?
    };
    unsafe { hook.apply_hook()? };

    assert_eq!(call(60, 60, 60, 60, 60, 60, -1), 0);
    assert_eq!(call(60, 60, 60, 60, 60, 60, 1), 60);
    assert_eq!(call(60, 60, 60, 60, 60, 60, 10), 12);
    // The original panics with only its caller under it, which catches it.
    assert!(catch_unwind(|| call(60, 60, 60, 60, 60, 60, 0)).is_err());

    unsafe { hook.remove_hook()? };
    Ok(())
}
```

`NativeHook::is_frameless_for(&signature)` says whether a signature is resumed this way, and
`hook.is_frameless()` whether a hook is. It is on x86_64, on either host, for every
non-variadic signature of the System V or Windows x64 convention: scalars in registers or on
the stack, structs passed in registers, on the stack or by reference, and structs returned in
registers or through a hidden pointer. It isn't for x86's conventions; there `Resume` and
`ResumeWith` call the original from inside the hook and return its result.

`ResumeAt` is for a detour that needs the original's result where the original may throw.
The code at the address is entered exactly as the hooked function was, and as a raw detour
is: with the hook's original in r10, which `original_function_ptr()` reads. A function there
that takes the hooked function's arguments calls the original, and returns what it makes of
the result, with only itself between the original and the caller:

```rust
use std::ffi::c_void;
use std::hint::black_box;
use std::ptr::NonNull;

use hooking::native::{Signature, Type};
use hooking::{HookBuilder, NativeCall, NativeOutcome};

type Last = extern "C-unwind" fn(i64, i64, i64, i64, i64, i64, i64) -> i64;

#[inline(never)]
extern "C-unwind" fn last(_: i64, _: i64, _: i64, _: i64, _: i64, _: i64, on_stack: i64) -> i64 {
    black_box(on_stack)
}

/// Resumed at in place of `last`: calls the original, and doubles its result.
extern "C-unwind" fn last_doubled(a: i64, b: i64, c: i64, d: i64, e: i64, f: i64, on_stack: i64) -> i64 {
    let original = hooking::original_function_ptr().expect("entered from a hook");
    let original: Last = unsafe { std::mem::transmute(original.as_ptr()) };
    original(a, b, c, d, e, f, on_stack) * 2
}

fn main() -> hooking::Result<()> {
    let call = black_box(last as Last);
    let signature = Signature::builder().args(vec![Type::I64; 7]).ret(Type::I64).build()?;
    let target = NonNull::new(last as *mut c_void).unwrap();
    let mut hook = unsafe {
        HookBuilder::at(target).detour_native_resumable(signature, |_: &NativeCall| {
            NativeOutcome::ResumeAt(last_doubled as Last as usize)
        })?
    };
    unsafe { hook.apply_hook()? };
    assert_eq!(call(1, 2, 3, 4, 5, 6, 7), 14);
    unsafe { hook.remove_hook()? };
    Ok(())
}
```

Where a hook isn't frameless, the code at the address is called from inside the hook as a
function of the hook's signature, and isn't handed the original.

Such a hook reaches its detour through the trampoline of the save-registers hooks, which uses
r10 and r11 as a `Hook`'s does. A detour that panics, or whose outcome doesn't fit the
signature, resumes the call as it was made.

## Pointer-slot hooks

A `SlotHook` swaps a function pointer instead of patching code: a module's import
(`SlotHook::import`, its GOT or IAT entry), a vtable entry (`SlotHook::vtable`), or any slot
(`SlotHook::create`). The swap is one atomic store, and applying or removing it refuses to overwrite
a slot something else has changed since (`HookingError::SlotChanged`). `hook.slot()` is the slot, and
`hook.original_function()` and `hook.destination()` are the two pointers it is swapped between.

```rust
use std::ffi::c_void;
use std::hint::black_box;
use std::ptr::NonNull;

use hooking::SlotHook;

#[repr(C)]
struct Shape {
    vtable: &'static ShapeVTable,
    side: u64,
}

#[repr(C)]
struct ShapeVTable {
    sides: extern "C" fn(&Shape) -> u64,
    area: extern "C" fn(&Shape) -> u64,
}

extern "C" fn sides(_: &Shape) -> u64 {
    4
}

extern "C" fn area(shape: &Shape) -> u64 {
    shape.side * shape.side
}

extern "C" fn doubled_area(shape: &Shape) -> u64 {
    area(shape) * 2
}

static VTABLE: ShapeVTable = ShapeVTable { sides, area };

fn main() -> hooking::Result<()> {
    let square = Shape { vtable: &VTABLE, side: 3 };
    let area_of = |shape: &Shape| (black_box(shape).vtable.area)(shape);

    // Entry 1 of the table `square` points at.
    let object = NonNull::from(&square).cast::<c_void>();
    let detour = NonNull::new(doubled_area as *mut c_void).unwrap();
    let mut hook = unsafe { SlotHook::vtable(object, 1, detour)? };
    assert!(std::ptr::eq(hook.original_function().as_ptr().cast(), area as *const ()));

    unsafe { hook.apply_hook()? };
    assert_eq!(area_of(&square), 18);
    unsafe { hook.remove_hook()? };
    assert_eq!(area_of(&square), 9);
    Ok(())
}
```

### When to use one

A code hook (every kind but `SlotHook`) changes the function; a `SlotHook` changes one pointer to it.

| | Code hook | `SlotHook` |
| ------| ------| ------|
| Catches | Every call of the function | Calls made through that slot |
| Misses | Calls the compiler inlined | Direct calls, calls through other slots, and calls through a copy of the pointer taken before the hook was applied (as by `dlsym` or `GetProcAddress`) |
| Needs | A function at least as long as the jump, whose first instructions can be relocated | A slot that callers read each time they call |
| Threads running the function | One inside the overwritten bytes is a danger (see [Thread safety](#thread-safety)) | No danger: no code changes |
| The original | A relocated copy of the function's start, then the rest of it | The function itself |

So use a `SlotHook` to hook one module's calls of an import and leave everybody else's alone, to
hook a method of one class, to hook a callback that some code keeps in a variable, or where the
function's code can't be patched. Use a code hook when every call matters.

- A vtable is shared by all the objects of its class. A derived class has a table of its own, and a
  virtual call the compiler resolved doesn't read one.
- An import can be hooked before its first call. On Linux, a module loaded with lazy binding has the
  dynamic linker's stub in the slot until then. `SlotHook::import` puts the function's address there
  first, so the original is the function itself, or fails if nothing loaded has the function.
  `SlotHook::create` takes the slot as it is: on such a slot, the first call of the original would
  write the function's address over the hook.
- A copy of the pointer that is taken while the hook is applied keeps reaching the detour after the
  hook is removed.

## Any kind of hook

Every hook implements `HookKind`: `apply_hook`, `remove_hook`, `is_applied`, `target`,
`original_function` and `original_as`, and what the hook writes: `patch_bytes` and
`original_bytes` (for a `SlotHook`, the two pointers), `patch_len`, `trampoline` (the code placed
between the target and the detour, if any) and `is_frameless` (whether the original can run with
nothing of the hook on the stack). It is dyn-compatible, so mixed hooks can be
kept as `Box<dyn HookKind>` or passed as `&mut dyn HookKind`, and `Guard::guard` works on all
of them. The kinds made from just a target and a destination also implement `CreateHook`
(`create`, `create_by_name`), for code generic over which it creates.

| Hook | `HookKind` | `CreateHook` | Destination for `CreateHook` |
| ------| ------| ------| ------|
| `Hook` | yes | yes | A function with the target's signature |
| `MiniHook` | yes | yes | A function with the target's signature |
| `SlotHook` | yes | yes | A function with the signature of the slot's; the target is the slot |
| `SavedRegisterHook` (x86_64) | yes | yes | A `SavedRegsDispatch` |
| `NativeHook` (`native` feature) | yes | no | Made by `detour_native*`, from a signature and a closure |

```rust
use std::ffi::c_void;
use std::hint::black_box;
use std::ptr::NonNull;

use hooking::{CreateHook, Hook, HookKind, MiniHook};

type GreetFn = extern "C" fn() -> u32;

#[inline(never)]
extern "C" fn hello() -> u32 {
    black_box(1)
}

#[inline(never)]
extern "C" fn goodbye() -> u32 {
    black_box(2)
}

extern "C" fn loud() -> u32 {
    100
}

fn create<H: CreateHook>(target: GreetFn, destination: GreetFn) -> hooking::Result<H> {
    let target = NonNull::new(target as *mut c_void).unwrap();
    let destination = NonNull::new(destination as *mut c_void).unwrap();
    unsafe { H::create(target, destination) }
}

fn main() -> hooking::Result<()> {
    let mut hello_hook: Hook = create(hello, loud)?;
    let mut goodbye_hook: MiniHook = create(goodbye, loud)?;

    // Applied as one step, with the other threads stopped while the
    // patches are written. If one fails, the rest are removed again.
    let mut hooks: [&mut dyn HookKind; 2] = [&mut hello_hook, &mut goodbye_hook];
    unsafe { hooking::apply_all(&mut hooks)? };
    assert_eq!(black_box(hello as GreetFn)() + black_box(goodbye as GreetFn)(), 200);

    unsafe { hooking::remove_all(&mut hooks)? };
    assert_eq!(black_box(hello as GreetFn)() + black_box(goodbye as GreetFn)(), 3);
    Ok(())
}
```

`apply_all` makes every write ready before it stops the threads, so nothing allocates or locks
while they are stopped. It refuses, and applies nothing, when a thread can't be stopped
(`ThreadsNotStopped`), stays inside the bytes to overwrite (`ThreadInPatchedCode`), or could
return into them (`CallInPatchedCode`). `apply_batch` writes the same hooks without stopping
threads, which is the fallback for those cases. Give either one hook per function: two that change
the same bytes are refused (`PatchChanged`), as the next section explains.

## Several hooks on one function

A hook is made for the code its target holds at that moment: its original runs that code, and
removing the hook puts that code back. So the hooks on one function are a stack:

1. Make and apply the first hook, and only then make and apply the second. The free functions
   (`detour_raw`, `detour_typed`, ...) do both at once.
2. The hook applied last runs first. Its original is the function with the earlier hooks on it.
3. Remove them in the reverse of the order they were applied, or give all of them to one
   `remove_all` or `remove_batch`, in any order: it takes them off from the top down.

```rust
use std::ffi::c_void;
use std::hint::black_box;
use std::ptr::NonNull;

use hooking::{Hook, HookingError, Original};

type PriceFn = extern "C" fn(u64) -> u64;

static BEFORE_TAX: Original<PriceFn> = Original::new();
static BEFORE_DISCOUNT: Original<PriceFn> = Original::new();

#[inline(never)]
extern "C" fn price(item: u64) -> u64 {
    black_box(item) * 10
}

extern "C" fn taxed(item: u64) -> u64 {
    let price = unsafe { BEFORE_TAX.get() };
    price(item) + 5
}

extern "C" fn halved(item: u64) -> u64 {
    let price = unsafe { BEFORE_DISCOUNT.get() };
    price(item) / 2
}

fn main() -> hooking::Result<()> {
    let price_of = black_box(price as PriceFn);
    let target = NonNull::new(price as *mut c_void).unwrap();
    let taxed = NonNull::new(taxed as *mut c_void).unwrap();
    let halved = NonNull::new(halved as *mut c_void).unwrap();

    let mut made_early = unsafe { Hook::create(target, halved)? };
    let mut tax = unsafe { hooking::detour_raw(target, taxed, Some(&BEFORE_TAX))? };
    assert_eq!(price_of(3), 35);

    // `made_early` was made for the function without the tax hook.
    let refused = unsafe { made_early.apply_hook() };
    assert!(matches!(refused, Err(HookingError::PatchChanged { .. })));

    // Made now, its original is the taxed price.
    let mut discount = unsafe { hooking::detour_raw(target, halved, Some(&BEFORE_DISCOUNT))? };
    assert_eq!(price_of(3), 17);

    // `discount` is over it.
    let refused = unsafe { tax.remove_hook() };
    assert!(matches!(refused, Err(HookingError::PatchChanged { .. })));
    assert_eq!(price_of(3), 17);

    unsafe { discount.remove_hook()? };
    unsafe { tax.remove_hook()? };
    assert_eq!(price_of(3), 30);
    Ok(())
}
```

| Out of order | What happens | What to do |
| ------| ------| ------|
| `apply_hook` on a hook made before another was applied | `PatchChanged`; nothing is written | Make a new hook, over the other |
| `apply_hook` on a removed hook that was made over another, with that one removed too | `PatchChanged`; nothing is written | Apply the other again first, or make a new hook |
| `remove_hook` on a hook with another over it | `PatchChanged`; both stay applied and working | Remove the one above first |
| Dropping a `HookGuard` whose hook has another over it | The error is lost and the hook stays applied | Drop guards in reverse, or call `HookGuard::remove`, which gives the hook back with the error |
| Two hooks on one function in one `apply_all` or `apply_batch` | `PatchChanged`; nothing is written | Make and apply them one after the other |
| `remove_all` or `remove_batch` on part of a stack, with a hook left out over one of them | `PatchChanged`; every hook stays applied | Give it that hook too, or remove that one first |

Making a hook over another fails with `HookingError::Stubbing`, of a `RelocateFunctionTooShort`, when
its jump doesn't fit over the one there. A jump is nearly always 5 bytes, and those fit over each
other. A `MiniHook` whose destination is within about 127 bytes of the target has a jump of 2 bytes,
which a longer one doesn't fit over. On x86_64, a hook whose code found no free memory within 2GB
of the target has a jump of 14 bytes, which fits over no other hook.

`SlotHook`s on one slot stack the same way, with `HookingError::SlotChanged` as the error. A `SlotHook`
and a code hook on one function change different memory, so they are applied and removed in any
order; the call goes through the slot hook first.

## What dropping a hook does

Dropping a hook changes nothing: the hook stays applied if it was, and its code and detours
stay allocated, as a call may be running them. All hook types are `#[must_use]`.

| To | Use |
| ------| ------|
| Keep a hook for the life of the process | `hook.leak()`, or just drop it |
| Remove a hook when a scope ends | `hook.guard()`, which gives a `HookGuard` |
| Remove a hook | `hook.remove_hook()`, which leaves it ready to apply again |
| Free a hook's code and detours | `unsafe { hook.release_quiescent() }`, once the hook is removed and no call is inside it |

`release_quiescent` removes the hook if it is still applied, then gives its arena code back
for other hooks to use and frees its closures. Nothing can tell it whether a thread is still
inside the hook's code, so that is its caller's promise.

`apply_hook` and `remove_hook` refuse (`HookingError::PatchChanged`) when the target's bytes aren't
the ones the hook was made for, or the ones it wrote: see
[Several hooks on one function](#several-hooks-on-one-function).

## Thread safety

What holds while other threads run, and what doesn't:

- **Creating a hook** changes nothing in the target.
- **Applying or removing a hook** is safe against threads *entering* the function: the patch
  is written so that a thread arriving at the function's first byte runs either the old code or
  the new, never a mix. A thread already *inside* the bytes being replaced (the first 5, or on
  x86_64 up to 14) is not protected: it can resume in the middle of the new jump. `apply_all`
  and `remove_all` close that gap by stopping the other threads and refusing when one is
  inside. Without them, the caller knows no thread is there (the function isn't being called
  yet, or the process is at start-up).
- **Hook code is never made non-executable**, and neither is the target: the default patcher on
  Linux writes through a second mapping of the target's pages, and on Windows the pages are
  read/write/execute for the moment of the write.
- **A removed hook's code stays valid.** A call that entered the detour before the hook was
  removed finishes in it, and the relocated original stays callable, until
  `release_quiescent`.
- **Swapping a save-registers hook's detour** is one atomic store, and a call uses either the
  old detour or the new. So is a `SlotHook`'s apply and remove.
- **An `Original`** is set before the hook is applied, and reading it is one atomic load.
- **Detours run on whichever threads call the function**, possibly at once and possibly
  re-entered. Closure detours are `Fn + Send + Sync` for that reason.
- **Hook values** are `Send` and `Sync`. Applying and removing take `&mut self`, so one hook is
  never changed from two threads at once. Two *different* hooks on one function are the caller's to
  order: out of order, one is refused.

## How it works

Applying a hook writes a jump over the start of the target: a 5 byte `jmp rel32` (2 bytes for a
`MiniHook` whose destination is within about 127 bytes), or a 14 byte `jmp [rip+0]` on x86_64 when the hook's code couldn't be placed within 2GB of the target.
The instructions it overwrites are relocated into the hook's code, so the original still runs
from there. A `Hook` places this in an arena, in this order:

| Section | Description |
| ------| ------|
| Trampoline | Where the jump lands. Jumps to the destination; on x86_64 it first passes the original function in r10, with a checksum in r11, for `original_function_ptr` |
| Detour cell word | For a `SavedRegisterHook`, the address of the cell holding its current detour, which `set_detour` swaps atomically. Zero for other hooks |
| Context word | The word given to `HookBuilder::context`, which `hook_context` reads. Zero if none was given |
| Original function | The instructions the jump overwrote, relocated to run here, then a jump back to the rest of the target |
| Original function address | Where the relocated original is, read by the trampoline on x86_64 |

A `MiniHook` has no trampoline: the target jumps straight to the destination, through a small
thunk in the arena only when the destination is more than 2GB away. Its arena code is that
thunk, the two words, and the relocated original.

A `NativeHook` is a `MiniHook` whose destination is a callback of the `native` crate. One
that resumes calls with no frame has a `Hook`'s layout instead, and the save-registers
trampoline as its destination: the detour run there hands the saved arguments to the
callback, then has the trampoline resume the original or return the callback's value.

A `SavedRegisterHook`'s destination is one of two trampolines built into the library, one per
calling convention. It saves the convention's argument registers, calls the hook's current
detour with pointers to them, and then either returns the detour's value to the caller or
restores the registers and the stack pointer and jumps: to the original, or to the address
the detour named.

## Arenas and patchers

Where the generated hook code lives is chosen by a `CodeArena`:

| Arena | Description |
| ------| ------|
| `DualMappedArena` (default) | Maps memory twice, writable and executable. Hooks are written through the writable view, so executable memory never changes protection and hooks share pages. |
| `SealedArena` | Each hook gets fresh memory that is made executable once and never written again. Uses at least a page per hook. |

How the jump is written into the hooked function is chosen by a `PatchWriter`:

| Patcher | Description |
| ------| ------|
| `AliasPatcher` (default on Linux) | Swaps the target's pages for an identical memfd-backed copy with a writable alias, then patches through the alias. Protection never changes. |
| `ProtectPatcher` (default on Windows) | Makes the target's pages read/write/execute while patching, then restores their original protection. |

A `HookWriter` pairs one of each, and `HookBuilder::with_writer` hooks with it.
`HookWriter::from_static()` is the default pair. `HookWriter::in_place()` is the default arena
with a `ProtectPatcher`: use it for targets whose pages must stay the mapping they are, such as
code a JIT runtime allocated and tracks, or pages another mapping of the same memory writes
through.

```rust
use std::ffi::c_void;
use std::hint::black_box;
use std::ptr::NonNull;

use hooking::arena::SealedArena;
use hooking::patch::ProtectPatcher;
use hooking::{HookBuilder, HookWriter};

static ARENA: SealedArena = SealedArena::new();
static PATCHER: ProtectPatcher = ProtectPatcher::new();

#[inline(never)]
extern "C" fn answer() -> u32 {
    black_box(41)
}

extern "C" fn right_answer() -> u32 {
    42
}

fn main() -> hooking::Result<()> {
    let target = NonNull::new(answer as *mut c_void).unwrap();
    let destination = NonNull::new(right_answer as *mut c_void).unwrap();

    // An arena and a patcher of your own choosing...
    let writer = HookWriter::new(&ARENA).with_patcher(&PATCHER);
    let mut hook = unsafe { writer.create(target, destination)? };
    unsafe { hook.apply_hook()? };
    assert_eq!(black_box(answer as extern "C" fn() -> u32)(), 42);
    unsafe { hook.remove_hook()? };

    // ...or the in-place writer, through the builder.
    let mut hook = unsafe {
        HookBuilder::at(target)
            .with_writer(HookWriter::in_place())
            .detour_mini(destination)?
    };
    unsafe { hook.apply_hook()? };
    assert_eq!(black_box(answer as extern "C" fn() -> u32)(), 42);
    unsafe { hook.remove_hook()? };
    Ok(())
}
```

## Limitations

- Linux and Windows on x86_64 and x86 only. Typed, signature-aware and save-registers hooks
  are x86_64 only; on x86, use raw, mini, slot and native hooks.
- The target must be at least as long as the jump written over it (5 bytes, or 14). A function that
  ends sooner, with something other than padding after it, is refused when the hook is made
  (`HookingError::Stubbing`, of a `RelocateFunctionTooShort`). A `SlotHook` on a pointer to such a
  function patches no code.
- `pattern` hooks the first match only.
- Hook code has no unwind information, so exceptions and backtraces don't pass through a
  hook's frames. A save-registers hook has none on the stack once it has passed a call through
  or resumed it at an address, nor has a native hook that resumed one (x86_64); a detour that
  calls the original itself does.
- On Linux, a `fork`ed child shares hook code and swapped pages with its parent.
- Relocated jumps and calls through out-of-reach pointers aren't compatible with hardware
  shadow stacks (CET).

## More examples

The [examples](https://github.com/pigeonhands/hooking-rs/tree/master/hooking/examples) directory
has runnable examples (`cargo run -p hooking --example <name>`, with `--features macros` or
`--features native` where the table says so):

| Example | Platforms | Shows |
| ------| ------| ------|
| `typed_detour` | x86_64 | `detour_typed` / `detour_typed_by_name`: closures whose types are the signature, `&Call` to run the original once, a guarded float hook, swapping with `set_typed_detour` |
| `original_static` | all | `detour_raw` with a raw detour that calls the original through an `Original` static |
| `original_function_ptr` | x86_64 | `Hook::create` on a local function, reaching the original with no stored state |
| `hook_puts` | linux | `Hook::create_by_name` on libc's `puts`, keeping the original in a `OnceLock` |
| `hook_msgboxa` | windows | Hooking `MessageBoxA` in user32.dll, keeping the original in a `OnceLock` |
| `guard` | all | `Guard::guard`: a hook removed when its `HookGuard` is dropped, and `unguard` to keep it applied |
| `builder` | x86_64 | `HookBuilder` targets and detours, and an `original` slot |
| `pattern_target` | all | `HookTarget::pattern` and `module_offset`, wildcards, and `offset` / `follow_call` from a call site to the function called |
| `stacked_hooks` | all | Two hooks on one function: the order to apply and remove them in, the `PatchChanged` errors out of order, and a `SlotHook` beside them |
| `batch` | all | `apply_all` / `remove_all` on mixed hook kinds, with `apply_batch` as the fallback |
| `slot_hook` | all | `SlotHook` on a vtable entry, on any function pointer, and (linux) on an import |
| `mini_hook` | all | `MiniHook::create`, calling the original through `original_function()` |
| `hook_kind` | all | Creating a `Hook` and a `MiniHook` generically, and managing them together as `Box<dyn HookKind>` |
| `save_registers_call` | x86_64 | `detour_save_registers_call`: typed arguments by position, `call_original_forwarded_raw` run once, float and pointer returns |
| `save_registers_closure` | x86_64 | `detour_save_registers_fn` with a closure detour, swapped live with `set_detour` / `set_dispatch` |
| `save_registers` | x86_64 | `create_save_registers`: rewriting arguments, overriding the return value, and `call_with_saved_regs` |
| `resume_at` | x86_64 | `DispatchResult::ResumeAt`: running the original from a function resumed at, so its panic unwinds to the caller |
| `native_detour` | all (`native` feature) | `HookBuilder::detour_native` with a struct passed by value, and `detour_native_typed` with a typed original |
| `native_resume` | all (`native` feature) | `HookBuilder::detour_native_resumable`: the original run after the hook with a rewritten stack argument, and its panic caught by the caller |
| `macros` | linux (`macros` feature) | `#[hook]`, with the macro's `original_function()` and `enable_hook`/`disable_hook` |
| `mini_hook_macro` | linux (`macros` feature) | `#[mini_hook]` on libc's `getpid`, calling the original |
| `macro_original_function_ptr` | linux x86_64 (`macros` feature) | `#[hook]` reaching the original with `original_function_ptr` instead |
| `skip_original` | linux (`macros` feature) | A hook on `getenv` that answers some calls itself instead of calling the original |
| `custom_arena` | all | `HookWriter` with `SealedArena` and `ProtectPatcher` |
| `write_hook_table` | all | Writing a hook's code without applying it, and calling its trampoline directly |

## Testing the Windows build on linux

The Windows build can be tested on linux with [mingw-w64](https://www.mingw-w64.org/) and
[Wine](https://www.winehq.org/). Install mingw-w64's gcc (`mingw-w64-gcc` on Arch,
`gcc-mingw-w64-x86-64` on Debian/Ubuntu) and Wine, then add the target:

```sh
rustup target add x86_64-pc-windows-gnu
```

Run the tests or an example through Wine with cargo's runner setting:

```sh
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUNNER=wine
cargo test --target x86_64-pc-windows-gnu
cargo run --target x86_64-pc-windows-gnu --example save_registers
```

`WINEDEBUG=-all` hides Wine's own logging. Wine isn't Windows, so check anything that depends on
the details of memory protection or loaded modules on real Windows too.
