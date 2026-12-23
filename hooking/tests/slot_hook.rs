//! `SlotHook` swaps function pointers: a vtable entry in read-only memory, a
//! slot written by someone else, and (on Linux) the main program's import
//! of `getpid`.

use std::ffi::c_void;
use std::hint::black_box;
use std::ptr::NonNull;

use hooking::{HookingError, SlotHook};

/// An object whose first field points at its class's table of methods, as
/// C++ objects do.
#[repr(C)]
struct Object {
    vtable: &'static VTable,
    value: u64,
}

#[repr(C)]
struct VTable {
    get: extern "C" fn(&Object) -> u64,
    doubled: extern "C" fn(&Object) -> u64,
}

extern "C" fn get(object: &Object) -> u64 {
    object.value
}

extern "C" fn doubled(object: &Object) -> u64 {
    object.value * 2
}

extern "C" fn tripled(object: &Object) -> u64 {
    object.value * 3
}

/// In read-only memory, as a compiler places vtables.
static VTABLE: VTable = VTable { get, doubled };

fn call_doubled(object: &Object) -> u64 {
    (black_box(object).vtable.doubled)(object)
}

#[test]
fn a_vtable_entry_in_read_only_memory_is_swapped() {
    let object = Object {
        vtable: &VTABLE,
        value: 7,
    };
    let mut hook = unsafe {
        SlotHook::vtable(
            NonNull::from(&object).cast::<c_void>(),
            1,
            NonNull::new(tripled as *mut c_void).unwrap(),
        )
    }
    .unwrap();
    assert_eq!(
        hook.original_function().as_ptr() as usize,
        doubled as *const () as usize
    );

    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(call_doubled(&object), 21);
    assert_eq!((black_box(&object).vtable.get)(&object), 7);
    let original: extern "C" fn(&Object) -> u64 = unsafe { hook.original_as() };
    assert_eq!(original(&object), 14);

    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(call_doubled(&object), 14);
}

/// An object a packed struct holds, or a program places by hand, need not
/// be at an aligned address.
#[test]
fn an_unaligned_objects_vtable_is_read() {
    let mut storage = [0u64; 3];
    // SAFETY: the object is 16 bytes, from one byte into 24.
    let object = unsafe { storage.as_mut_ptr().byte_add(1).cast::<Object>() };
    // SAFETY: as above.
    unsafe {
        object.write_unaligned(Object {
            vtable: &VTABLE,
            value: 7,
        })
    };
    // SAFETY: the object starts with its table, of two functions.
    let hook = unsafe {
        SlotHook::vtable(
            NonNull::new(object).unwrap().cast::<c_void>(),
            1,
            NonNull::new(tripled as *mut c_void).unwrap(),
        )
    }
    .unwrap();
    assert_eq!(
        hook.original_function().as_ptr() as usize,
        doubled as *const () as usize
    );
}

#[test]
fn an_object_with_no_vtable_is_refused() {
    let object = [std::ptr::null::<c_void>(); 2];
    for index in [0, 1] {
        // SAFETY: the object starts with a null pointer, which is refused
        // before anything is read through it.
        let error = unsafe {
            SlotHook::vtable(
                NonNull::from(&object).cast::<c_void>(),
                index,
                NonNull::new(tripled as *mut c_void).unwrap(),
            )
        }
        .unwrap_err();
        assert!(matches!(error, HookingError::InvalidTarget(0)), "{error}");
    }
}

extern "C" fn one() -> u32 {
    1
}

extern "C" fn two() -> u32 {
    2
}

extern "C" fn three() -> u32 {
    3
}

/// A function pointer of its own, holding `function`.
fn new_slot(function: extern "C" fn() -> u32) -> NonNull<*const c_void> {
    NonNull::from(Box::leak(Box::new(function as *const c_void)))
}

#[test]
fn a_slot_written_by_someone_else_is_left_alone() {
    let slot_ptr = new_slot(one);
    let mut hook =
        unsafe { SlotHook::create(slot_ptr, NonNull::new(two as *mut c_void).unwrap()) }.unwrap();
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(unsafe { slot_ptr.read() }, two as *const c_void);

    // Someone else hooks the same slot over ours.
    unsafe { slot_ptr.write(three as *const c_void) };
    let error = unsafe { hook.remove_hook() }.unwrap_err();
    assert!(matches!(error, HookingError::SlotChanged { .. }), "{error}");
    assert!(hook.is_applied());
    assert_eq!(unsafe { slot_ptr.read() }, three as *const c_void);
}

#[test]
fn slot_hooks_apply_together() {
    let (first, second) = (new_slot(one), new_slot(one));
    let mut hook_first =
        unsafe { SlotHook::create(first, NonNull::new(two as *mut c_void).unwrap()) }.unwrap();
    let mut hook_second =
        unsafe { SlotHook::create(second, NonNull::new(three as *mut c_void).unwrap()) }.unwrap();
    unsafe { hooking::apply_all(&mut [&mut hook_first, &mut hook_second]).unwrap() };
    assert_eq!(unsafe { first.read() }, two as *const c_void);
    assert_eq!(unsafe { second.read() }, three as *const c_void);
    unsafe { hooking::remove_all(&mut [&mut hook_first, &mut hook_second]).unwrap() };
    assert_eq!(unsafe { first.read() }, one as *const c_void);
}

#[cfg(target_os = "linux")]
#[test]
fn the_main_programs_import_is_swapped() {
    extern "C" fn fake_getpid() -> i32 {
        4242
    }
    let real = std::process::id();
    let mut hook = unsafe {
        SlotHook::import(
            None,
            Some(c"libc"),
            c"getpid",
            NonNull::new(fake_getpid as *mut c_void).unwrap(),
        )
    }
    .unwrap();
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(std::process::id(), 4242);
    let original: extern "C" fn() -> i32 = unsafe { hook.original_as() };
    assert_eq!(original() as u32, real);
    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(std::process::id(), real);
}
