//! `HookBuilder` targets found at run time: a byte pattern, an offset into
//! a module, and steps from a call site to the function it calls.
//!
//! - `HookBuilder::pattern(module, "48 8B ?? ?? E8")` hooks the first match
//!   of a byte pattern in a module's code; `??` matches any byte.
//! - `HookBuilder::at_offset(module, offset)` hooks an address found once
//!   in a disassembler, relative to the module's base.
//! - `.offset(bytes)` and `.follow_rel32()` move on from what was found:
//!   from a `call` instruction to the function it calls, here.
//! - For both, a module of `None` is the main program.
//!
//! A real pattern comes from a disassembler. This example has no binary to
//! disassemble but itself, so it writes patterns from its own code.

use std::ffi::c_void;
use std::hint::black_box;
use std::ptr::NonNull;

use hooking::arena::{CodeArena, DefaultArena};
use hooking::module::ModuleInfo;
use hooking::{HookBuilder, MiniHook, Original};

type ScoreFn = extern "C" fn(u64) -> u64;

#[inline(never)]
extern "C" fn score(kills: u64) -> u64 {
    // Enough distinctive code for a short pattern to match only here.
    let mut total = black_box(kills).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    total ^= total >> 29;
    total.wrapping_mul(0xBF58_476D_1CE4_E5B9) % 1000
}

static SCORE: Original<ScoreFn> = Original::new();

extern "C" fn bonus_score(kills: u64) -> u64 {
    let score = unsafe { SCORE.get() };
    score(kills) + 1_000_000
}

fn detour() -> NonNull<c_void> {
    NonNull::new(bonus_score as *mut c_void).unwrap()
}

fn call_score() -> u64 {
    black_box(score as ScoreFn)(3)
}

/// The first `len` bytes of `score`, as a pattern.
fn leading_bytes(len: usize) -> String {
    let code = unsafe { std::slice::from_raw_parts(score as *const u8, len) };
    let bytes: Vec<String> = code.iter().map(|byte| format!("{byte:02X}")).collect();
    bytes.join(" ")
}

/// Hook `score` through `hook`, show that it took, and remove it.
fn show(how: &str, mut hook: MiniHook<'static>) {
    assert!(std::ptr::eq(
        hook.target().as_ptr().cast(),
        score as *const ()
    ));
    unsafe { hook.apply_hook().unwrap() };
    println!("{how}: score = {}", call_score());
    unsafe { hook.remove_hook().unwrap() };
}

fn main() {
    println!("unhooked: score = {}", call_score());

    // The shortest run of leading bytes that matches `score` before
    // anything else in the program.
    let (pattern, hook) = (8..=64)
        .find_map(|len| {
            let pattern = leading_bytes(len);
            let hook = unsafe {
                HookBuilder::pattern(None, &pattern)
                    .original(&SCORE)
                    .detour_mini(detour())
            }
            .ok()?;
            std::ptr::eq(hook.target().as_ptr().cast(), score as *const ())
                .then_some((pattern, hook))
        })
        .expect("64 bytes of a function match it first");
    println!("pattern: {pattern}");
    show("by pattern", hook);

    // A wildcard for a byte that changes between builds.
    let mut wildcarded: Vec<&str> = pattern.split(' ').collect();
    let last = wildcarded.len() - 1;
    wildcarded[last] = "??";
    let wildcarded = wildcarded.join(" ");
    let hook = unsafe {
        HookBuilder::pattern(None, &wildcarded)
            .original(&SCORE)
            .detour_mini(detour())
    }
    .unwrap();
    show("by a pattern with a wildcard", hook);

    // A pattern that matches a few bytes into the function, stepped back
    // to its start.
    let inside = leading_bytes(pattern.split(' ').count() + 4);
    let inside = inside.split_at(3 * 4).1; // drop the first four bytes
    let hook = unsafe {
        HookBuilder::pattern(None, inside)
            .offset(-4)
            .original(&SCORE)
            .detour_mini(detour())
    }
    .unwrap();
    show("by a pattern inside the function, stepped back", hook);

    // An offset from the module's base. A real one is read off a
    // disassembler; this one is worked out from where the program is loaded.
    let main_program = ModuleInfo::main_program().unwrap();
    let offset = score as *const () as usize - main_program.base;
    let hook = unsafe {
        HookBuilder::at_offset(None, offset)
            .original(&SCORE)
            .detour_mini(detour())
    }
    .unwrap();
    show(&format!("at offset {offset:#x} of the main program"), hook);

    // A call site: `call score`, as it would appear inside another
    // function. The pattern finds the instruction; skipping its opcode and
    // following its operand reaches the function called.
    static ARENA: DefaultArena = DefaultArena::new();
    let callee = score as *const () as usize;
    let call_site = ARENA
        .place(Some(callee), &mut |at| {
            let displacement = (callee as i64 - (at as i64 + 5)) as i32;
            let mut code = vec![0xE8]; // call rel32
            code.extend(displacement.to_le_bytes());
            Ok(code)
        })
        .unwrap();
    let hook = unsafe {
        HookBuilder::at(call_site.cast())
            .offset(1)
            .follow_rel32()
            .original(&SCORE)
            .detour_mini(detour())
    }
    .unwrap();
    show("from a call site", hook);
}
