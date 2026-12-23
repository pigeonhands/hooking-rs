//! `HookBuilder`'s targets (by byte pattern, by module offset) and its
//! `original` slot, the free `detour_mini` / `save_registers`, and
//! `original_as`.

use std::ptr::NonNull;

use std::ffi::{CString, c_void};
use std::hint::black_box;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use hooking::{HookBuilder, HookingError, Original};
use stubbing::module::{Module, ModuleInfo, Pattern};

type BinaryFn = extern "C" fn(u64, u64) -> u64;

/// Defines a function long enough to hook, each with its own salt so the
/// optimizer can't merge them.
macro_rules! salted {
    ($($name:ident = $salt:literal),* $(,)?) => {
        $(
            #[inline(never)]
            extern "C" fn $name(a: u64, b: u64) -> u64 {
                static SALT: u64 = $salt;
                let salt = *black_box(&SALT);
                let mut total = black_box(a);
                for i in 0..black_box(b) {
                    total = total.wrapping_mul(31).wrapping_add(i ^ salt);
                }
                total
            }
        )*
    };
}

salted!(
    by_offset = 12,
    with_slot = 13,
    mini_free = 14,
    typed_original = 15
);

/// Unlike the salted functions, whose leading bytes match each other's
/// (so a pattern unique while one of them is hooked may not be once it is
/// removed), this one's code is its own.
#[inline(never)]
extern "C" fn by_pattern(a: u64, b: u64) -> u64 {
    let mixed = black_box(a).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ black_box(b).rotate_left(17);
    mixed.wrapping_add(0x0123_4567_89AB_CDEF) % 0xFFFF_FFFB
}

/// Held by each test that reads `by_pattern`'s bytes: one that hooks it
/// changes them, so a pattern another test read while the hook was being
/// applied or removed would match nothing by the time it is searched for.
static BY_PATTERN: Mutex<()> = Mutex::new(());

fn lock_by_pattern() -> MutexGuard<'static, ()> {
    BY_PATTERN.lock().unwrap_or_else(PoisonError::into_inner)
}

fn call(function: BinaryFn, a: u64, b: u64) -> u64 {
    black_box(function)(a, b)
}

/// The test program's own module, as `HookBuilder` takes a module name.
fn this_program() -> (CString, ModuleInfo) {
    let exe = std::env::current_exe().unwrap();
    let name = exe.file_name().unwrap().to_str().unwrap().to_owned();
    let info = Module::find(&name).unwrap().info().unwrap();
    (CString::new(name).unwrap(), info)
}

/// The shortest run of `function`'s leading bytes, written as a pattern,
/// that first matches at `function` in `module`.
fn unique_pattern(module: &ModuleInfo, function: BinaryFn) -> String {
    let start = function as usize;
    for len in 16..64 {
        let bytes = unsafe { std::slice::from_raw_parts(start as *const u8, len) };
        let text: Vec<String> = bytes.iter().map(|byte| format!("{byte:02X}")).collect();
        let text = text.join(" ");
        let pattern: Pattern = text.parse().unwrap();
        if module.find_code_pattern(&pattern).unwrap() == Some(start) {
            return text;
        }
    }
    panic!("no pattern of up to 64 bytes finds the function first");
}

static PATTERN_ORIGINAL: Original<BinaryFn> = Original::new();

extern "C" fn pattern_detour(a: u64, b: u64) -> u64 {
    let original = unsafe { PATTERN_ORIGINAL.get() };
    original(a, b) + 1
}

#[test]
fn a_pattern_finds_the_function_to_hook() {
    let _unhooked = lock_by_pattern();
    let (module, info) = this_program();
    let pattern = unique_pattern(&info, by_pattern);
    let expected = call(by_pattern, 3, 5);

    let mut hook = unsafe {
        HookBuilder::pattern(Some(&module), &pattern)
            .original(&PATTERN_ORIGINAL)
            .detour_raw(NonNull::new(pattern_detour as *mut c_void).unwrap())
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(call(by_pattern, 3, 5), expected + 1);
    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(call(by_pattern, 3, 5), expected);
}

#[test]
fn a_missing_pattern_is_an_error() {
    let (module, _) = this_program();
    // Bytes worked out here, so that no code (and no constant) holds them.
    let mut state = std::hint::black_box(0x2545_F491_4F6C_DD1D_u64);
    let bytes: Vec<String> = (0..32)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            format!("{:02X}", (state >> 56) as u8)
        })
        .collect();
    let pattern = bytes.join(" ");
    let error = unsafe {
        HookBuilder::pattern(Some(&module), &pattern)
            .detour_raw(NonNull::new(pattern_detour as *mut c_void).unwrap())
    }
    .unwrap_err();
    assert!(
        matches!(error, HookingError::PatternNotFound { .. }),
        "{error}"
    );

    let error = unsafe {
        HookBuilder::pattern(Some(&module), "48 8B ZZ")
            .detour_raw(NonNull::new(pattern_detour as *mut c_void).unwrap())
    }
    .unwrap_err();
    assert!(matches!(error, HookingError::Pattern(_)), "{error}");
}

static OFFSET_ORIGINAL: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

extern "C" fn offset_detour(a: u64, b: u64) -> u64 {
    let original: BinaryFn =
        unsafe { std::mem::transmute(OFFSET_ORIGINAL.load(Ordering::Acquire)) };
    original(a, b) * 2
}

#[test]
fn an_offset_finds_the_function_to_hook() {
    let (module, info) = this_program();
    let offset = by_offset as *const () as usize - info.base;
    let expected = call(by_offset, 4, 6);

    let mut hook = unsafe {
        HookBuilder::at_offset(Some(&module), offset)
            .original(&OFFSET_ORIGINAL)
            .detour_mini(NonNull::new(offset_detour as *mut c_void).unwrap())
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(call(by_offset, 4, 6), expected.wrapping_mul(2));
    unsafe { hook.remove_hook().unwrap() };

    let error = unsafe {
        HookBuilder::at_offset(Some(&module), info.size)
            .detour_mini(NonNull::new(offset_detour as *mut c_void).unwrap())
    }
    .unwrap_err();
    assert!(
        matches!(error, HookingError::OffsetOutsideModule { .. }),
        "{error}"
    );
}

static SLOT_ORIGINAL: Original<BinaryFn> = Original::new();

extern "C" fn slot_detour(a: u64, b: u64) -> u64 {
    let original = unsafe { SLOT_ORIGINAL.get() };
    original(a, b) + 3
}

#[test]
fn the_original_slot_is_filled_before_the_hook_is_applied() {
    let hook = unsafe {
        HookBuilder::at(NonNull::new(with_slot as *mut c_void).unwrap())
            .original(&SLOT_ORIGINAL)
            .detour_mini(NonNull::new(slot_detour as *mut c_void).unwrap())
    }
    .unwrap();
    assert!(!hook.is_applied());
    assert_eq!(SLOT_ORIGINAL.address(), Some(hook.original_function()));
}

static MINI_ORIGINAL: Original<BinaryFn> = Original::new();

extern "C" fn mini_detour_fn(a: u64, b: u64) -> u64 {
    let original = unsafe { MINI_ORIGINAL.get() };
    original(a, b) ^ 1
}

#[test]
fn mini_detour_applies_the_hook() {
    let expected = call(mini_free, 2, 9);
    let mut hook = unsafe {
        hooking::detour_mini(
            NonNull::new(mini_free as *mut c_void).unwrap(),
            NonNull::new(mini_detour_fn as *mut c_void).unwrap(),
            Some(&MINI_ORIGINAL),
        )
    }
    .unwrap();
    assert!(hook.is_applied());
    assert_eq!(call(mini_free, 2, 9), expected ^ 1);
    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(call(mini_free, 2, 9), expected);
}

extern "C" fn returns_zero(_: u64, _: u64) -> u64 {
    0
}

#[test]
fn original_as_calls_the_original() {
    let expected = call(typed_original, 7, 3);
    let mut hook = unsafe {
        HookBuilder::at(NonNull::new(typed_original as *mut c_void).unwrap())
            .detour_raw(NonNull::new(returns_zero as *mut c_void).unwrap())
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(call(typed_original, 7, 3), 0);
    let original: BinaryFn = unsafe { hook.original_as() };
    assert_eq!(original(7, 3), expected);
    unsafe { hook.remove_hook().unwrap() };
}

#[cfg(target_arch = "x86_64")]
mod save_registers {
    use super::*;
    use hooking::{DispatchResult, HookKind, SavedRegisterHook, SavedRegs};

    salted!(free_fn = 21, as_hook_kind = 22);

    extern "C" fn add_ten_to_first(
        _original: NonNull<c_void>,
        int_regs: *mut u64,
        sse_regs: *mut [u8; 16],
    ) -> DispatchResult {
        let regs = unsafe { SavedRegs::from_raw(int_regs, sse_regs) };
        regs.write_int(0, regs.read_int(0) + 10);
        DispatchResult::passthrough()
    }

    #[test]
    fn save_registers_applies_the_hook() {
        let expected = call(free_fn, 11, 4);
        let mut hook = unsafe {
            hooking::detour_save_registers(
                NonNull::new(free_fn as *mut c_void).unwrap(),
                add_ten_to_first,
            )
        }
        .unwrap();
        assert!(hook.is_applied());
        assert_eq!(call(free_fn, 1, 4), expected);
        unsafe { hook.remove_hook().unwrap() };
    }

    #[test]
    fn a_saved_register_hook_is_a_hook_kind() {
        let expected = call(as_hook_kind, 12, 2);
        let mut hooks: Vec<Box<dyn HookKind>> = vec![Box::new(
            unsafe {
                <SavedRegisterHook as hooking::CreateHook>::create(
                    NonNull::new(as_hook_kind as *mut c_void).unwrap(),
                    NonNull::new(add_ten_to_first as *mut c_void).unwrap(),
                )
            }
            .unwrap(),
        )];
        for hook in &mut hooks {
            unsafe { hook.apply_hook().unwrap() };
        }
        assert_eq!(call(as_hook_kind, 2, 2), expected);
        for hook in &mut hooks {
            unsafe { hook.remove_hook().unwrap() };
        }
    }
}

salted!(in_main_program = 16, called = 17);

/// `None` for the module is the main program, which is this test binary.
#[test]
fn no_module_is_the_main_program() {
    let main = ModuleInfo::main_program().unwrap();
    let offset = in_main_program as *const () as usize - main.base;
    let hook = unsafe {
        HookBuilder::at_offset(None, offset)
            .detour_mini(NonNull::new(offset_detour as *mut c_void).unwrap())
    }
    .unwrap();
    assert_eq!(
        hook.target().as_ptr() as usize,
        in_main_program as *const () as usize
    );

    let _unhooked = lock_by_pattern();
    let pattern = unique_pattern(&main, by_pattern);
    let hook = unsafe {
        HookBuilder::pattern(None, &pattern)
            .detour_mini(NonNull::new(offset_detour as *mut c_void).unwrap())
    }
    .unwrap();
    assert_eq!(
        hook.target().as_ptr() as usize,
        by_pattern as *const () as usize
    );
}

static STEP_ORIGINAL: Original<BinaryFn> = Original::new();

extern "C" fn step_detour(a: u64, b: u64) -> u64 {
    let original = unsafe { STEP_ORIGINAL.get() };
    original(a, b).wrapping_add(3)
}

/// A call site, as a pattern would find it: `call rel32` to `called`, with a
/// byte before it. `offset` skips to the operand and `follow_rel32` goes to
/// the function called.
#[test]
fn steps_lead_from_a_call_site_to_the_function_called() {
    use hooking::arena::CodeArena;

    static ARENA: hooking::arena::DefaultArena = hooking::arena::DefaultArena::new();
    let callee = called as *const () as usize;
    let site = ARENA
        .place(Some(callee), &mut |at| {
            // nop; call rel32
            let after_call = at as i64 + 6;
            let displacement = i32::try_from(callee as i64 - after_call)
                .map_err(|_| stubbing::mem::MemoryError::BadAddress(at))?;
            let mut code = vec![0x90, 0xE8];
            code.extend(displacement.to_le_bytes());
            Ok(code)
        })
        .unwrap();

    let expected = call(called, 2, 9);
    let mut hook = unsafe {
        HookBuilder::at(site.cast())
            .offset(2)
            .follow_rel32()
            .original(&STEP_ORIGINAL)
            .detour_mini(NonNull::new(step_detour as *mut c_void).unwrap())
    }
    .unwrap();
    assert_eq!(hook.target().as_ptr() as usize, callee);
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(call(called, 2, 9), expected.wrapping_add(3));
    unsafe { hook.remove_hook().unwrap() };

    // Steps apply in order: back two bytes from the operand is the site.
    let hook = unsafe {
        HookBuilder::at(site.cast())
            .offset(2)
            .offset(-2)
            .offset(2)
            .follow_rel32()
            .detour_mini(NonNull::new(offset_detour as *mut c_void).unwrap())
    }
    .unwrap();
    assert_eq!(hook.target().as_ptr() as usize, callee);
}
