//! `HookKind` works the same for every kind of hook, through generics and
//! trait objects.

use std::ffi::c_void;
use std::ptr::NonNull;

use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};

use hooking::{Hook, HookKind, MiniHook, SlotHook};

type BinaryFn = extern "C" fn(u64, u64) -> u64;

/// Defines a function long enough to hook, and a detour that calls the
/// original through `ORIGINAL` and adds 1. Each gets its own salt so the
/// optimizer can't merge them.
macro_rules! hookable {
    ($name:ident, $salt:literal) => {
        // Not every test uses the detour.
        #[allow(dead_code)]
        mod $name {
            use super::*;

            pub static ORIGINAL: AtomicUsize = AtomicUsize::new(0);
            static SALT: u64 = $salt;

            #[inline(never)]
            pub extern "C" fn function(a: u64, b: u64) -> u64 {
                let salt = *black_box(&SALT);
                let mut total = black_box(a);
                for i in 0..black_box(b) {
                    total = total.wrapping_mul(31).wrapping_add(i ^ salt);
                }
                total
            }

            pub extern "C" fn detour(a: u64, b: u64) -> u64 {
                let original: BinaryFn =
                    unsafe { std::mem::transmute(ORIGINAL.load(Ordering::Acquire)) };
                original(a, b) + 1
            }
        }
    };
}

hookable!(full, 1);
hookable!(mini, 2);
hookable!(described, 3);
hookable!(described_mini, 4);

fn call(f: BinaryFn) -> u64 {
    black_box(f)(3, 10)
}

/// Create any kind of hook through the trait, and store its original
/// function where `detour` reads it.
fn create<H: hooking::CreateHook>(
    function: BinaryFn,
    detour: BinaryFn,
    original: &AtomicUsize,
) -> H {
    let hook = unsafe {
        H::create(
            NonNull::new(function as *mut c_void).unwrap(),
            NonNull::new(detour as *mut c_void).unwrap(),
        )
        .unwrap()
    };
    original.store(
        hook.original_function().as_ptr() as usize,
        Ordering::Release,
    );
    hook
}

/// Apply then remove any kind of hook, checking `is_applied` along the way.
fn toggle(hook: &mut impl HookKind, function: BinaryFn, unhooked: u64) {
    unsafe { hook.apply_hook().unwrap() };
    assert!(hook.is_applied());
    assert_eq!(call(function), unhooked + 1);

    unsafe { hook.remove_hook().unwrap() };
    assert!(!hook.is_applied());
    assert_eq!(call(function), unhooked);
}

// One test, as both hook kinds patch the same functions.
#[test]
fn every_kind_of_hook_works_through_the_trait() {
    let unhooked = [call(full::function), call(mini::function)];

    let mut full_hook: Hook = create(full::function, full::detour, &full::ORIGINAL);
    let mut mini_hook: MiniHook = create(mini::function, mini::detour, &mini::ORIGINAL);

    // Static dispatch.
    toggle(&mut full_hook, full::function, unhooked[0]);
    toggle(&mut mini_hook, mini::function, unhooked[1]);

    // Dynamic dispatch, with both kinds in one collection.
    let functions: [BinaryFn; 2] = [full::function, mini::function];
    let mut hooks: Vec<Box<dyn HookKind>> = vec![Box::new(full_hook), Box::new(mini_hook)];
    for (hook, function) in hooks.iter().zip(functions) {
        assert_eq!(
            hook.target().as_ptr() as usize,
            function as *const () as usize
        );
        assert!(!hook.is_applied());
    }

    for hook in &mut hooks {
        unsafe { hook.apply_hook().unwrap() };
    }
    for (function, unhooked) in functions.iter().zip(unhooked) {
        assert_eq!(call(*function), unhooked + 1);
    }

    for hook in &mut hooks {
        unsafe { hook.remove_hook().unwrap() };
        assert!(!hook.is_applied());
    }
    for (function, unhooked) in functions.iter().zip(unhooked) {
        assert_eq!(call(*function), unhooked);
    }
}

/// `len` bytes at a hook's target.
fn bytes_at(target: NonNull<c_void>, len: usize) -> Vec<u8> {
    // SAFETY: the target is a function longer than its patch, or a slot of
    // a pointer.
    unsafe { std::slice::from_raw_parts(target.as_ptr().cast(), len) }.to_vec()
}

/// Whatever the kind, the bytes at the target are the hook's patch while it
/// is applied, and its original bytes before and after.
fn check_bytes(hook: &mut dyn HookKind) {
    let patch = hook.patch_bytes().into_owned();
    let original = hook.original_bytes().into_owned();
    assert_eq!(patch.len(), original.len());
    assert_ne!(patch, original);
    assert_eq!(bytes_at(hook.target(), patch.len()), original);
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(bytes_at(hook.target(), patch.len()), patch);
    assert_eq!(*hook.patch_bytes(), patch);
    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(bytes_at(hook.target(), patch.len()), original);
}

#[test]
fn every_kind_of_hook_describes_what_it_writes() {
    let mut hook: Hook = create(described::function, described::detour, &described::ORIGINAL);
    check_bytes(&mut hook);
    let kind: &dyn HookKind = &hook;
    assert_eq!(kind.patch_bytes().len(), kind.patch_len());
    assert_eq!(kind.trampoline(), Some(Hook::trampoline(&hook)));
    assert!(kind.is_frameless());

    let mut hook: MiniHook = create(
        described_mini::function,
        described_mini::detour,
        &described_mini::ORIGINAL,
    );
    check_bytes(&mut hook);
    let kind: &dyn HookKind = &hook;
    assert_eq!(kind.patch_bytes().len(), kind.patch_len());
    assert_eq!(kind.trampoline(), hook.thunk());
    assert!(kind.is_frameless());

    let slot = NonNull::from(Box::leak(Box::new(full::function as *const c_void)));
    let destination = NonNull::new(full::detour as *mut c_void).unwrap();
    let mut hook = unsafe { SlotHook::create(slot, destination) }.unwrap();
    check_bytes(&mut hook);
    assert_eq!(hook.destination(), destination);
    let kind: &dyn HookKind = &hook;
    // The slot is data, so no code is overwritten.
    assert_eq!(kind.patch_len(), 0);
    assert_eq!(kind.patch_bytes().len(), size_of::<usize>());
    assert_eq!(kind.trampoline(), None);
    assert!(kind.is_frameless());
}

#[cfg(target_arch = "x86_64")]
#[test]
fn a_saved_register_hook_describes_what_it_writes() {
    hookable!(saved, 5);
    let target = NonNull::new(saved::function as *mut c_void).unwrap();
    let mut hook = unsafe { Hook::create_typed(target, |a: u64, _: u64| Some(a)) }.unwrap();
    check_bytes(&mut hook);
    let kind: &dyn HookKind = &hook;
    assert_eq!(kind.trampoline(), Some(Hook::trampoline(&hook)));
    assert!(kind.is_frameless());
}

/// A native hook is frameless only where it resumes calls, also as the
/// plain hook it turns into.
#[cfg(feature = "native")]
#[test]
fn a_native_hook_says_whether_it_stays_on_the_stack() {
    use hooking::native::{Signature, Type, Value};
    use hooking::{HookBuilder, NativeCall, NativeOutcome};

    hookable!(native, 6);
    let target = NonNull::new(native::function as *mut c_void).unwrap();
    let signature = Signature::builder()
        .args([Type::U64, Type::U64])
        .ret(Type::U64)
        .build()
        .unwrap();
    let calls_inside = |_: &NativeCall| Value::U64(0);
    let mut hook =
        unsafe { HookBuilder::at(target).detour_native(signature.clone(), calls_inside) }.unwrap();
    check_bytes(&mut hook);
    let kind: &dyn HookKind = &hook;
    assert_eq!(kind.trampoline(), hook.thunk());
    assert!(!kind.is_frameless() && !hook.is_frameless());
    assert!(!HookKind::is_frameless(&hook.into_hook()));

    let resumes = |_: &NativeCall| NativeOutcome::Resume;
    let hook =
        unsafe { HookBuilder::at(target).detour_native_resumable(signature, resumes) }.unwrap();
    let frameless = cfg!(target_arch = "x86_64");
    assert_eq!(hook.is_frameless(), frameless);
    assert_eq!(HookKind::is_frameless(&hook), frameless);
    assert_eq!(HookKind::is_frameless(&hook.into_hook()), frameless);
}
