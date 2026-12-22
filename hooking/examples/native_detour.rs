//! Native hooks: a detour for a signature with a struct passed by value, and
//! a typed detour whose original is a typed function.
//!
//! `cargo run -p hooking --features native --example native_detour`

use std::ffi::c_void;
use std::ptr::NonNull;

use std::hint::black_box;

use hooking::native::{NativeType, Signature, Struct, Type, TypedFunction, Value};
use hooking::{HookBuilder, NativeCall};

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct Vector3 {
    x: f32,
    y: f32,
    z: f32,
}

// SAFETY: Vector3 is repr(C) with exactly these fields.
unsafe impl NativeType for Vector3 {
    fn native_type() -> Type {
        Struct::builder()
            .field(Type::F32)
            .field(Type::F32)
            .field(Type::F32)
            .build()
            .into()
    }
}

#[inline(never)]
extern "C" fn distance_from_origin(position: Vector3, scale: f32) -> f32 {
    let Vector3 { x, y, z } = black_box(position);
    (x * x + y * y + z * z).sqrt() * black_box(scale)
}

#[inline(never)]
extern "C" fn add(a: i32, b: i32) -> i32 {
    black_box(a) + black_box(b)
}

fn main() -> hooking::Result<()> {
    let distance = black_box(distance_from_origin as extern "C" fn(Vector3, f32) -> f32);
    let add = black_box(add as extern "C" fn(i32, i32) -> i32);
    let position = Vector3 {
        x: 3.0,
        y: 4.0,
        z: 0.0,
    };

    // float distance_from_origin(Vector3 position, float scale)
    let signature = Signature::builder()
        .args([Vector3::native_type(), Type::F32])
        .ret(Type::F32)
        .build()?;
    let mut hook =
        unsafe {
            HookBuilder::at(NonNull::new(distance_from_origin as *mut c_void).unwrap())
                .detour_native(signature, |call: &NativeCall| {
                    let position: Vector3 = call.args().get(0);
                    let scale: f32 = call.args().get(1);
                    println!("  detour sees {position:?}, scale {scale}");
                    // Run the original with scale 10 instead.
                    let arguments = [call.args().value(0), Value::F32(10.0)];
                    call.call_original_with(&arguments).unwrap()
                })?
        };
    println!("before: {}", distance(position, 1.0));
    unsafe { hook.apply_hook()? };
    println!("hooked: {}", distance(position, 1.0));
    unsafe { hook.remove_hook()? };
    println!("removed: {}", distance(position, 1.0));

    // The closure's types are the signature; `original` calls the original.
    let doubled = |original: &TypedFunction<(i32, i32), i32>, a: i32, b: i32| -> i32 {
        let sum = unsafe { original.call((a, b)) };
        sum * 2
    };
    let hook = unsafe {
        hooking::detour_native_typed(NonNull::new(add as *mut c_void).unwrap(), doubled)?
    };
    println!("add(2, 3) hooked: {}", add(2, 3));
    unsafe { hook.release_quiescent().unwrap() };
    println!("add(2, 3) after freeing: {}", add(2, 3));
    Ok(())
}
