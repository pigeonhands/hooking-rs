hooking-rs
======

[![github-badge]][github-link]
[![crates-hooking-badge]][crates-hooking]
[![docs-hooking-badge]][docs-hooking]
![License][license-badge]

[license-badge]:https://img.shields.io/crates/l/hooking.svg?style=for-the-badge
[github-badge]: https://img.shields.io/badge/github-pigeonhands/hooking--rs-8da0cb?style=for-the-badge&labelColor=555555&logo=github
[github-link]: https://github.com/pigeonhands/hooking-rs
[actions-badge]: https://img.shields.io/github/actions/workflow/status/pigeonhands/hooking-rs/ci.yml?branch=master&style=for-the-badge
[actions-url]: https://github.com/pigeonhands/hooking-rs/actions
[crates-hooking-badge]: https://img.shields.io/crates/v/hooking.svg?style=for-the-badge&color=fc8d62&logo=rust
[crates-hooking]: https://crates.io/crates/hooking
[docs-hooking-badge]: https://img.shields.io/badge/docs.rs-hooking-66c2a5?style=for-the-badge&labelColor=555555&logo=docs.rs
[docs-hooking]: https://docs.rs/hooking

Function hooking in rust
-----

A library for hooking and intercepting functions in rust for windows and linux, on x86_64 and x86.

The APIs below go from the most convenient to the lowest level. Each free function (`hooking::detour*`, `detour_mini*`, `save_registers*`) is a `Hook` / `MiniHook` constructor followed by `apply_hook`, and each constructor is a `HookBuilder` with the default arena and patcher:

- **Typed detours** (x86_64): `hooking::detour_typed(target, |a: u64, b: u64| Some(a + b))` and `hooking::detour_typed_by_name(None, c"strlen", ...)` hook with a closure whose parameter and return types *are* the hooked function's signature, and return the hook already applied. Arguments arrive as Rust values; return `Some(value)` to override the return or `None` to let the original run. An optional leading `call: &Call` parameter runs the original, with the caller's arguments (`call_original_forwarded`, at most once) or new ones (`call_original((a, b))`), or rewrites an argument. `Hook::create_typed` and `Hook::by_name_typed` return the same hook unapplied.
- **Attribute macros**: `#[hook]` and `#[mini_hook]` create the hook when the program starts and generate `enable_hook`/`disable_hook`.
- **Scoped hooks**: `hook.guard()` (the `Guard` trait, for every kind of hook) applies a hook and returns a `HookGuard` that removes it when dropped; `unguard()` keeps it applied.
- **Raw detours by name or address**: `hooking::detour_raw(NonNull::new(add as *mut c_void).unwrap(), NonNull::new(double_add as *mut c_void).unwrap(), Some(&ADD))` and `hooking::detour_raw_by_name(None, c"labs", NonNull::new(my_labs as *mut c_void).unwrap(), None)` redirect the target to a function with its signature and return the hook already applied. The detour calls the original through `ADD`, a `static ADD: Original<AddFn>`, which is set before the patch lands so a call racing the install still finds it; reading it is a single load. Pass `None` when the detour never calls the original. `Hook::create` and `Hook::by_name` return the same hook unapplied; `hooking::detour_mini` and `detour_mini_by_name` do the same with a mini hook.
- **Call the original**: the overwritten instructions are relocated, so the original function still works while hooked. `hook.original_as::<AddFn>()` gives it as a function pointer. On x86_64, `original_function_ptr` gets it from registers, with no global state.
- **`HookBuilder`**: a fluent front-end: pick a target (`at`, `by_name`, `in_module`, `symbol`, `pattern(c"game.dll", "48 8B ?? ?? E8")` for the first match of a byte pattern, or `at_offset(c"game.dll", 0x1234)`), optionally an `original(&ORIGINAL)` slot filled before the hook can be applied, then a detour (`typed_detour`, `detour_raw`, `mini`, `save_registers_call`, `save_registers_fn` or `save_registers`).
- **Signature-aware hooks** (x86_64): give a hook a `Signature` built at runtime (each argument's class and the return class) with `HookBuilder::save_registers_call`. The detour gets a `Call` (arguments by position, typed, in the right register for the platform, the original run at most once) and returns an `Outcome`. This is what typed detours are built on; use it when the signature is only known at runtime.
- **Save-registers hooks** (x86_64): hook a function *without knowing its signature*: the trampoline saves the argument registers and calls your dispatch, which reads/rewrites them and returns a `DispatchResult`. The detour is a raw function (`hooking::save_registers`, `save_registers_by_name`, `Hook::create_save_registers`) or a Rust closure (`HookBuilder::save_registers_fn`), and each hook carries its own dispatch (no global state).
- **Mini hooks**: hooks without a trampoline, which jump straight to the destination and leave r10/r11 untouched.
- **`HookKind` trait**: create and manage any kind of hook generically, or keep mixed hooks as `Box<dyn HookKind>`.
- **Transactions**: `hooking::apply_all` / `remove_all` apply or remove several hooks with the other threads stopped, rolling back on failure.
- **Pointer-slot hooks**: `SlotHook` swaps a function pointer instead of patching code: a module's import (`SlotHook::import(None, Some(c"libc"), c"getpid", NonNull::new(fake as *mut c_void).unwrap())`, its GOT or IAT entry), a vtable entry (`SlotHook::vtable(object, index, detour)`), or any slot (`SlotHook::create`). The swap is one atomic store, and it refuses to overwrite a slot something else changed.
- **Pluggable memory handling**: choose where hook code lives and how targets are patched.

## Quick start

```rust
use hooking::Call;

extern "C" fn add(a: u64, b: u64) -> u64 { a + b }

// Arguments only: Some(value) returns it, None lets the original run.
let mut hook = unsafe { hooking::detour_typed(NonNull::new(add as *mut c_void).unwrap(), |a: u64, b: u64| Some(a * b))? };
assert_eq!(add(6, 7), 42);

// With the call: run the original, then keep or change what it returned.
unsafe {
    hook.set_typed_detour(|call: &Call, _a: u64, _b: u64| -> Option<u64> {
        let sum = call.call_original_forwarded::<u64>();
        if sum > 10 { Some(10) } else { None } // None returns `sum`; the original doesn't run again
    })?
};
assert_eq!(add(6, 7), 10);

// Run the original with arguments of your own, as many times as you like.
unsafe {
    hook.set_typed_detour(|call: &Call, a: u64, b: u64| -> Option<u64> {
        let doubled: u64 = call.call_original((a * 2, b * 2)).ok()?;
        Some(doubled + 1)
    })?
};
assert_eq!(add(2, 3), 11);
unsafe { hook.remove_hook()? };
```

Hook an exported function by name, here only while a guard is alive:

```rust
use std::ffi::c_char;
use hooking::Guard;

let _guard = unsafe {
    hooking::detour_typed_by_name(None, c"strlen", |s: *const c_char| -> Option<usize> {
        if s.is_null() { Some(0) } else { None }
    })?
    .guard()?
};
// strlen(NULL) now returns 0; the hook is removed when `_guard` is dropped.
```

A typed detour's arguments can be any integer, `bool`, `usize`/`isize`, raw pointer, `f32`,
`f64` or `[u64; 2]` (a 16-byte value), and it returns `Option` of any of those or of `()` (for a void
function). The arguments must all be passed in registers (up to 6 integer and 8 float arguments
on linux, 4 arguments on windows); a signature with more is refused when the hook is created.

## Examples

### Attribute macros

```rust
use hooking::hook;

#[hook(method = "puts")]
unsafe extern "C" fn hooked_puts(s: *const i8) -> std::ffi::c_int {
    let original_puts = unsafe { hooked_puts::original_function().expect("the hook was created") };
    original_puts(c"Yes, im hooked!".as_ptr())
}

fn main() {
    unsafe { hooked_puts::enable_hook().unwrap() };
    unsafe { libc::puts(c"Am i hooked?".as_ptr()) }; // prints "Yes, im hooked!"
    unsafe { hooked_puts::disable_hook().unwrap() };
}
```

Types in a hooked function's signature are copied into a generated module, so write them as
full paths (`std::ffi::c_int`, not `c_int`).

### Scoped hooks

`guard()` applies any hook and returns a `HookGuard`, which derefs to the hook and removes it when
dropped. `remove()` removes it now and reports an error; `unguard()` gives the hook back still
applied.

```rust
use hooking::Guard;

{
    let _guard = unsafe { Hook::create(NonNull::new(add as *mut c_void).unwrap(), NonNull::new(double_add as *mut c_void).unwrap())?.guard()? };
    assert_eq!(add(3, 4), 14);
}
assert_eq!(add(3, 4), 7); // removed with the guard
```

### Hook a function by address, and call the original

On x86_64, `hooking::original_function_ptr()` returns the original function from inside the
hook. Call it first, before anything else in the hook can overwrite the registers it reads.
On x86, store `hook.original_function()` somewhere the hook can read it, such as a `OnceLock`.

```rust
extern "C" fn hooked_multiply(a: u64, b: u64) -> u64 {
    let original = hooking::original_function_ptr().expect("called from the hook");
    let original: extern "C" fn(u64, u64) -> u64 = unsafe { std::mem::transmute(original.as_ptr()) };
    original(a, b) + 1
}

let mut hook = unsafe { Hook::create(NonNull::new(multiply as *mut c_void).unwrap(), NonNull::new(hooked_multiply as *mut c_void).unwrap())? };
unsafe { hook.apply_hook()? };
assert_eq!(multiply(6, 7), 43);
unsafe { hook.remove_hook()? };
```

### Hook through a signature (x86_64)

A `Signature` says what the saved registers hold, so arguments are read by position and typed,
on either platform. `call_original_forwarded_raw` runs the original with the caller's arguments at
most once: passing through after it returns that result rather than running it again.
`call_original_raw(&[ArgValue::Int(4), x])` runs it with arguments of your own, every time it's
called, and leaves the caller's arguments as they were.

```rust
use hooking::{ArgClass, ArgValue, HookBuilder, Outcome, ReturnClass, ReturnValue, Signature};

// scale(u64 x, double factor) -> double
let sig = Signature::new([ArgClass::Int, ArgClass::F64], ReturnClass::F64);
let mut hook = unsafe {
    HookBuilder::at(NonNull::new(scale as *mut c_void).unwrap()).detour_save_registers_call(sig, |call| match call.arg(0) {
        // Return a value of our own, without running the original.
        Some(ArgValue::Int(0)) => Outcome::Return(ReturnValue::F64(-1.0)),
        // Rewrite an argument, then let the original run.
        Some(ArgValue::Int(13)) => {
            call.set_arg(0, ArgValue::Int(12)).unwrap();
            Outcome::Passthrough
        }
        // Run the original and change what it returned.
        _ => match call.call_original_forwarded_raw() {
            ReturnValue::F64(r) => Outcome::Return(ReturnValue::F64(r + 0.5)),
            _ => Outcome::Passthrough,
        },
    })?
};
unsafe { hook.apply_hook()? };
```

`ArgClass` is `Int`, `Ptr`, `F32`, `F64` or `IntPair` (a 16-byte value such as .NET's `Decimal`:
two registers on linux, a pointer to a copy on windows); `ReturnClass` is `Void`, `Int`, `Ptr`,
`F32` or `F64`. A consumer that runs its own dispatch can build a `Call` with
`Call::from_saved_regs`.

### Hook any native signature (`native` feature)

With the `native` feature, the detour is a callback from the
[native](https://crates.io/crates/native) crate for a `native::Signature`, and the original is
called through a `native::Function`. That covers what the save-registers hooks can't: arguments
on the stack, structs by value (or returned through a hidden pointer), exact integer widths, and
x86's cdecl, stdcall, fastcall and thiscall. `hooking::native` re-exports the crate.

```rust
use hooking::native::{Signature, Struct, Type, TypedFunction, Value};
use hooking::{HookBuilder, NativeCall};

// void teleport(Player* this, Vector3 position, float yaw)
let vector3 = Struct::builder().field(Type::F32).field(Type::F32).field(Type::F32).build();
let sig = Signature::builder()
    .args([Type::Pointer, vector3.into(), Type::F32])
    .ret(Type::Void)
    .build()?;
let mut hook = unsafe {
    HookBuilder::at(NonNull::new(teleport as *mut c_void).unwrap()).detour_native(sig, |call: &NativeCall| {
        println!("teleport to {:?}", call.args().value(1));
        call.call_original() // or call_original_with(&[..]) with new arguments
    })?
};
unsafe { hook.apply_hook()? };

// Or let the closure's types be the signature, with the original typed too:
let add_one = |original: &TypedFunction<(i32, i32), i32>, a: i32, b: i32| -> i32 {
    let sum = unsafe { original.call((a, b)) };
    sum + 1
};
let hook = unsafe { hooking::detour_native_typed(NonNull::new(add as *mut c_void).unwrap(), add_one)? };
```

A detour that panics, or returns a value of the wrong type, passes the call through. Dropping
an applied `NativeHook` makes later calls pass through and leaks the detour (a call may be
running it); `free_detour_quiescent` frees it, and `into_hook` keeps it installed for good.

### Inspect and rewrite arguments without knowing the signature (x86_64)

Arguments are saved in the platform's argument order: `[rdi, rsi, rdx, rcx, r8, r9]` and
`xmm0-7` on linux, `[rcx, rdx, r8, r9]` and `xmm0-3` on windows, where the Nth argument uses
slot N of whichever set matches its type.

```rust
extern "C" fn dispatch(original: usize, int_regs: *mut u64, sse_regs: *mut [u8; 16]) -> DispatchResult {
    let regs = unsafe { SavedRegs::from_raw(int_regs, sse_regs) };
    match regs.read_int(0) {
        // Return a value of our own, without calling the original.
        0 => DispatchResult::override_float(-1.0),
        // Rewrite the first argument, then let the original run.
        13 => {
            regs.write_int(0, 12);
            DispatchResult::passthrough()
        }
        // Call the original ourselves and change its result.
        _ => {
            let returned = unsafe { call_with_saved_regs(original, int_regs, sse_regs) };
            DispatchResult::override_float(returned.float_val + 0.5)
        }
    }
}

let mut hook = unsafe { Hook::create_save_registers(NonNull::new(scale as *mut c_void).unwrap(), dispatch)? };
```

Or with a closure: `HookBuilder::at(NonNull::new(scale as *mut c_void).unwrap()).detour_save_registers_fn(|d: Dispatch| ...)`.

A `SavedRegisterHook`'s detour can be swapped with `set_detour` / `set_dispatch` while the
function is being called on other threads. A replaced closure isn't freed, as a call that read it
may still be running it: the hook keeps it, and leaks it when dropped. Once nothing can be
inside the hook (it is removed and every call that entered it has returned),
`free_detour_quiescent` frees them. A panic in a closure detour passes the call through to
the original.

A `Signature` or typed detour whose arguments don't all fit in registers is refused
(`ArgError::OnStack`), as a detour has only the saved registers.

### Hook without a trampoline

A `MiniHook` is a `Hook` without the trampoline: the target jumps straight to the
destination, and r10/r11 are left untouched. `original_function_ptr` isn't available in the
destination, but `original_function()` still calls the original.

Use a `MiniHook` over a `Hook` when:

- **The caller passes values in r10 or r11.** A `Hook`'s trampoline overwrites them (on x86_64)
  to pass the original function along, so the hook, and the original it calls, never see
  them. Some code does pass hidden values there, such as GCC's static chain pointer for nested
  functions (r10) and hidden arguments to stubs in JIT runtimes like .NET's CoreCLR.
- **You don't need `original_function_ptr`.** Without the trampoline each call makes one jump
  fewer, and the hook takes up less memory.

```rust
#[mini_hook(method = "getpid")]
extern "C" fn offset_getpid() -> std::ffi::c_int {
    let original = unsafe { offset_getpid::original_function().expect("the hook was created") };
    original() + 1_000_000
}

unsafe { offset_getpid::enable_hook()? };
// std::process::id() now reports the real pid plus a million.
```

Or without the macro:

```rust
let mut hook = unsafe { MiniHook::create(NonNull::new(roll_dice as *mut c_void).unwrap(), NonNull::new(loaded_dice as *mut c_void).unwrap())? };
let original = hook.original_function(); // store it where loaded_dice can read it
unsafe { hook.apply_hook()? };
```

### Work with any kind of hook

`Hook`, `MiniHook` and (on x86_64) `SavedRegisterHook` implement `HookKind`, which has their
constructors and their operations (`apply_hook`, `remove_hook`, `original_function`,
`is_applied`, `target`, `patch_len`).

```rust
fn create<H: HookKind>(target: GreetFn, detour: GreetFn) -> H {
    unsafe { H::create(NonNull::new(target as *mut c_void).unwrap(), NonNull::new(detour as *mut c_void).unwrap()).unwrap() }
}

let mut hooks: Vec<Box<dyn HookKind>> = vec![
    Box::new(create::<Hook>(hello, loud_hello)),
    Box::new(create::<MiniHook>(goodbye, loud_goodbye)),
];
for hook in &mut hooks {
    unsafe { hook.apply_hook()? };
}
```

`hooking::apply_all` applies several hooks as one step: the process's other threads are stopped
while the patches are written, so none sees some hooks applied and others not, and if one
fails the rest are removed again. `remove_all` removes them the same way.

```rust
unsafe { hooking::apply_all(&mut [&mut first, &mut second])? };
// ...
unsafe { hooking::remove_all(&mut [&mut first, &mut second])? };
```

## How it works

Applying a hook writes a jump over the start of the target: a 5 byte `jmp rel32`, or a 14
byte `jmp [rip+0]` on x86_64 when the hook's code couldn't be placed within 2GB of the target.
A `Hook` places this in an arena, in this order:

| Section | Description |
| ------| ------|
| Trampoline | Where the jump lands. Jumps to the hook; on x86_64 it first passes the original function in r10, with a checksum in r11, for `original_function_ptr` |
| Context (save-registers hooks only) | The entry the register-saving dispatch calls and its data: for a `SavedRegisterHook`, a pointer to the cell holding its current detour, which `set_detour` swaps atomically |
| Original function | The instructions the jump overwrote, relocated to run here, then a jump back to the rest of the target |
| Original function address | Where the relocated original is, read by the trampoline on x86_64 |

A `MiniHook` has no trampoline: the target jumps straight to the destination, through a small
thunk in the arena only when the destination is more than 2GB away. Its arena code is just
that thunk and the relocated original.

## Arenas and patchers

Creating or applying a hook never makes code that may be running non-executable, so hooks
can be added and removed while hooked functions are being called on other threads.

Where the generated hook code lives is chosen by a `CodeArena`:

| Arena | Description |
| ------| ------|
| `DualMappedArena` (default) | Maps memory twice, writable and executable. Hooks are written through the writable view, so executable memory never changes protection and hooks share pages. |
| `SealedArena` | Each hook gets fresh memory that is made executable once and never written again. Uses at least a page per hook. |

How the jump is written into the hooked function is chosen by a `PatchWriter`:

| Patcher | Description |
| ------| ------|
| `AliasPatcher` (default on linux) | Swaps the target's pages for an identical memfd-backed copy with a writable alias, then patches through the alias. Protection never changes. |
| `ProtectPatcher` (default on windows) | Makes the target's pages read/write/execute while patching, then restores their original protection. |

```rust
use hooking::{HookWriter, arena::SealedArena, patch::ProtectPatcher};

static ARENA: SealedArena = SealedArena::new();
static PATCHER: ProtectPatcher = ProtectPatcher::new();

let writer = HookWriter::new(&ARENA).with_patcher(&PATCHER);
let mut hook = unsafe { writer.create(target, destination)? };
unsafe { hook.apply_hook()? };
```

## More examples

The [examples](https://github.com/pigeonhands/hooking-rs/tree/master/hooking/examples) directory
has runnable examples (`cargo run -p hooking --example <name>`):

| Example | Platforms | Shows |
| ------| ------| ------|
| `typed_detour` | x86_64 | `hooking::detour` / `detour_by_name`: closures whose types are the signature, `&Call` to run the original once, a guarded float hook, swapping with `set_typed_detour` |
| `macros` | linux | `#[hook]`, with the macro's `original_function()` and `enable_hook`/`disable_hook` |
| `guard` | all | `Guard::guard`: a hook removed when its `HookGuard` is dropped, and `unguard` to keep it applied |
| `hook_puts` | linux | `Hook::by_name` on libc's `puts`, keeping the original in a `OnceLock` |
| `hook_msgboxa` | windows | Hooking `MessageBoxA` in user32.dll, keeping the original in a `OnceLock` |
| `original_function_ptr` | x86_64 | `Hook::create` on a local function, reaching the original with no stored state |
| `macro_original_function_ptr` | linux x86_64 | `#[hook]` reaching the original with `original_function_ptr` instead |
| `skip_original` | linux | A hook on `getenv` that answers some calls itself instead of calling the original |
| `native_detour` | all (`native` feature) | `HookBuilder::native` with a struct passed by value, and `native_detour` with a typed original |
| `save_registers_call` | x86_64 | `save_registers_call`: typed arguments by position, `call_original_forwarded_raw` run once, float and pointer returns |
| `save_registers_closure` | x86_64 | `save_registers_fn` with a closure detour, swapped live with `set_detour` / `set_dispatch` |
| `save_registers` | x86_64 | `create_save_registers`: rewriting arguments, overriding the return value, and `call_with_saved_regs` |
| `mini_hook` | all | `MiniHook::create`, calling the original through `original_function()` |
| `mini_hook_macro` | linux | `#[mini_hook]` on libc's `getpid`, calling the original |
| `hook_kind` | all | Creating a `Hook` and a `MiniHook` generically, and managing them together as `Box<dyn HookKind>` |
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
