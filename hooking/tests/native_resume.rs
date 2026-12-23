//! `HookBuilder::detour_native_resumable`: a native detour that lets the
//! original run, with the caller's arguments or rewritten ones, after the
//! hook has left the stack. The functions are of both x86-64 conventions,
//! whichever the host's is.
#![cfg(all(feature = "native", target_arch = "x86_64"))]
#![allow(clippy::too_many_arguments)]

mod common;

use std::ffi::c_void;
use std::hint::black_box;
use std::panic::catch_unwind;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use hooking::native::{CallConv, NativeType, Signature, Struct, StructValue, Type, Value};
use hooking::{HookBuilder, NativeCall, NativeHook, NativeOutcome};

/// The tests patch code pages, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn pointer<F: Copy>(function: F) -> NonNull<c_void> {
    assert_eq!(size_of::<F>(), size_of::<usize>());
    // A function pointer, as every caller passes.
    NonNull::new(unsafe { std::mem::transmute_copy::<F, *mut c_void>(&function) }).unwrap()
}

fn signature(
    conv: CallConv,
    args: impl IntoIterator<Item = Type>,
    ret: impl Into<Type>,
) -> Signature {
    Signature::builder()
        .conv(conv)
        .args(args)
        .ret(ret)
        .build()
        .unwrap()
}

/// A resumable hook on `target`, applied, which must be one that leaves no
/// frame.
fn hooked(
    target: NonNull<c_void>,
    signature: Signature,
    detour: impl Fn(&NativeCall) -> NativeOutcome + Send + Sync + 'static,
) -> NativeHook<'static> {
    assert!(NativeHook::is_frameless_for(&signature));
    let mut hook =
        unsafe { HookBuilder::at(target).detour_native_resumable(signature, detour) }.unwrap();
    assert!(hook.is_frameless());
    unsafe { hook.apply_hook().unwrap() };
    hook
}

/// The call's arguments as values, to change some and resume with.
fn arguments(call: &NativeCall) -> Vec<Value> {
    (0..call.args().len())
        .map(|i| call.args().value(i))
        .collect()
}

/// What the detour of a test does with the next call.
#[derive(Clone, Default)]
struct Mode(Arc<AtomicU64>);

impl Mode {
    fn set(&self, mode: u64) {
        self.0.store(mode, Ordering::SeqCst);
    }

    fn get(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

const RESUME: u64 = 0;
const REWRITE: u64 = 1;
const RETURN: u64 = 2;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
struct Pair {
    count: i64,
    weight: f64,
}

fn pair() -> Struct {
    Struct::builder().fields([Type::I64, Type::F64]).build()
}

// SAFETY: Pair is repr(C) with exactly these fields.
unsafe impl NativeType for Pair {
    fn native_type() -> Type {
        pair().into()
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
struct Triple {
    a: i64,
    b: i64,
    c: i64,
}

fn triple() -> Struct {
    Struct::builder().fields(vec![Type::I64; 3]).build()
}

// SAFETY: Triple is repr(C) with exactly these fields.
unsafe impl NativeType for Triple {
    fn native_type() -> Type {
        triple().into()
    }
}

fn value_of<T: NativeType>(value: T) -> Value {
    StructValue::from_native(value).unwrap().into()
}

mod sysv {
    use super::*;

    const CONV: CallConv = CallConv::SysV64;

    #[inline(never)]
    extern "sysv64" fn widths(a: i64, b: i32, c: u8) -> i64 {
        black_box(a) * 10_000 + i64::from(black_box(b)) * 100 + i64::from(c)
    }

    /// Integers of several widths, all in registers: passed through, and
    /// rewritten (a negative one, which is sign-extended in its register).
    #[test]
    fn integer_register_arguments() {
        let _serial = serial();
        let call = |a, b, c| black_box(widths as extern "sysv64" fn(i64, i32, u8) -> i64)(a, b, c);
        let mode = Mode::default();
        let in_detour = mode.clone();
        let mut hook = hooked(
            pointer(widths as extern "sysv64" fn(i64, i32, u8) -> i64),
            signature(CONV, [Type::I64, Type::I32, Type::U8], Type::I64),
            move |call| match in_detour.get() {
                RESUME => NativeOutcome::Resume,
                REWRITE => {
                    let mut args = arguments(call);
                    args[1] = Value::I32(-call.args().get::<i32>(1));
                    args[2] = Value::U8(200);
                    NativeOutcome::ResumeWith(args)
                }
                _ => NativeOutcome::Return(Value::I64(-1)),
            },
        );
        assert_eq!(call(3, 7, 9), 30_709);
        mode.set(REWRITE);
        assert_eq!(call(3, 7, 9), 30_000 - 700 + 200);
        mode.set(RETURN);
        assert_eq!(call(3, 7, 9), -1);
        unsafe { hook.remove_hook().unwrap() };
        assert_eq!(call(3, 7, 9), 30_709);
    }

    #[inline(never)]
    extern "sysv64" fn blend(x: f64, y: f32, z: f64) -> f64 {
        black_box(x) * 100.0 + f64::from(black_box(y)) * 10.0 + z
    }

    /// Floats in SSE registers, of both widths, and a float returned.
    #[test]
    fn float_register_arguments() {
        let _serial = serial();
        type Blend = extern "sysv64" fn(f64, f32, f64) -> f64;
        let call = |x, y, z| black_box(blend as Blend)(x, y, z);
        let mode = Mode::default();
        let in_detour = mode.clone();
        let mut hook = hooked(
            pointer(blend as Blend),
            signature(CONV, [Type::F64, Type::F32, Type::F64], Type::F64),
            move |call| match in_detour.get() {
                RESUME => NativeOutcome::Resume,
                REWRITE => {
                    let mut args = arguments(call);
                    args[0] = Value::F64(call.args().get::<f64>(0) + 1.0);
                    args[1] = Value::F32(0.5);
                    NativeOutcome::ResumeWith(args)
                }
                _ => NativeOutcome::Return(Value::F64(-0.25)),
            },
        );
        assert_eq!(call(1.0, 2.0, 3.0), 123.0);
        mode.set(REWRITE);
        assert_eq!(call(1.0, 2.0, 3.0), 208.0);
        mode.set(RETURN);
        assert_eq!(call(1.0, 2.0, 3.0), -0.25);
        unsafe { hook.remove_hook().unwrap() };
    }

    type Sum8 = extern "sysv64" fn(i64, i64, i64, i64, i64, i64, i64, i64) -> i64;

    #[inline(never)]
    extern "sysv64" fn sum8(a: i64, b: i64, c: i64, d: i64, e: i64, f: i64, g: i64, h: i64) -> i64 {
        black_box(a) + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + 8 * black_box(h)
    }

    /// Eight integers: the last two are in the caller's stack slots, where
    /// the original reads them, also after one was rewritten there.
    #[test]
    fn integer_arguments_past_the_registers() {
        let _serial = serial();
        let call = || black_box(sum8 as Sum8)(1, 2, 3, 4, 5, 6, 7, 8);
        // Worked out before the function is hooked.
        let (as_called, rewritten) = (call(), sum8(100, 2, 3, 4, 5, 6, 7, -8));
        let mode = Mode::default();
        let in_detour = mode.clone();
        let seen = Arc::new(Mutex::new(String::new()));
        let record = Arc::clone(&seen);
        let mut hook = hooked(
            pointer(sum8 as Sum8),
            signature(CONV, vec![Type::I64; 8], Type::I64),
            move |call| {
                *record.lock().unwrap() = format!("{:?}", arguments(call));
                match in_detour.get() {
                    RESUME => NativeOutcome::Resume,
                    REWRITE => {
                        // A register argument and a stack argument.
                        let mut args = arguments(call);
                        args[0] = Value::I64(100);
                        args[7] = Value::I64(-8);
                        NativeOutcome::ResumeWith(args)
                    }
                    _ => NativeOutcome::Return(Value::I64(0)),
                }
            },
        );
        assert_eq!(call(), as_called);
        let expected: Vec<Value> = (1..=8).map(Value::I64).collect();
        assert_eq!(*seen.lock().unwrap(), format!("{expected:?}"));
        mode.set(REWRITE);
        assert_eq!(call(), rewritten);
        mode.set(RETURN);
        assert_eq!(call(), 0);
        unsafe { hook.remove_hook().unwrap() };
        assert_eq!(call(), as_called);
    }

    type Mixed = extern "sysv64" fn(
        i64,
        f64,
        i64,
        f64,
        i64,
        f64,
        i64,
        f64,
        i64,
        f64,
        i64,
        f64,
        i64,
        f64,
        f64,
        f64,
        f64,
    ) -> f64;

    /// Seven integers and ten floats, interleaved: the seventh integer and
    /// the ninth and tenth floats are on the stack.
    #[inline(never)]
    extern "sysv64" fn mixed(
        i1: i64,
        f1: f64,
        i2: i64,
        f2: f64,
        i3: i64,
        f3: f64,
        i4: i64,
        f4: f64,
        i5: i64,
        f5: f64,
        i6: i64,
        f6: f64,
        i7: i64,
        f7: f64,
        f8: f64,
        f9: f64,
        f10: f64,
    ) -> f64 {
        let integers = black_box(i1) + 2 * i2 + 3 * i3 + 4 * i4 + 5 * i5 + 6 * i6 + 7 * i7;
        let floats = f1 + 2.0 * f2 + 3.0 * f3 + 4.0 * f4 + 5.0 * f5 + 6.0 * f6 + 7.0 * f7;
        integers as f64 * 1000.0 + floats + 8.0 * f8 + 9.0 * f9 + 10.0 * black_box(f10)
    }

    fn call_mixed(i7: i64, f10: f64) -> f64 {
        black_box(mixed as Mixed)(
            1, 0.5, 2, 1.5, 3, 2.5, 4, 3.5, 5, 4.5, 6, 5.5, i7, 6.5, 7.5, 8.5, f10,
        )
    }

    /// Integers and floats mixed, more of each than there are registers.
    #[test]
    fn mixed_arguments_past_the_registers() {
        let _serial = serial();
        let mut types = Vec::new();
        for _ in 0..7 {
            types.extend([Type::I64, Type::F64]);
        }
        types.extend(vec![Type::F64; 3]);
        // Worked out before the function is hooked.
        let plain = |i1, f1, i7, f10| {
            mixed(
                i1, f1, 2, 1.5, 3, 2.5, 4, 3.5, 5, 4.5, 6, 5.5, i7, 6.5, 7.5, 8.5, f10,
            )
        };
        let (as_called, rewritten) = (plain(1, 0.5, 7, 9.5), plain(11, 0.75, 14, -9.5));
        let mode = Mode::default();
        let in_detour = mode.clone();
        let mut hook = hooked(
            pointer(mixed as Mixed),
            signature(CONV, types, Type::F64),
            move |call| match in_detour.get() {
                RESUME => NativeOutcome::Resume,
                _ => {
                    // The integer and the last float that are on the stack,
                    // and one of each that is in a register.
                    let mut args = arguments(call);
                    args[0] = Value::I64(call.args().get::<i64>(0) + 10);
                    args[1] = Value::F64(call.args().get::<f64>(1) + 0.25);
                    args[12] = Value::I64(call.args().get::<i64>(12) * 2);
                    args[16] = Value::F64(-call.args().get::<f64>(16));
                    NativeOutcome::ResumeWith(args)
                }
            },
        );
        assert_eq!(call_mixed(7, 9.5), as_called);
        mode.set(REWRITE);
        assert_eq!(call_mixed(7, 9.5), rewritten);
        unsafe { hook.remove_hook().unwrap() };
        assert_eq!(call_mixed(7, 9.5), as_called);
    }

    #[inline(never)]
    extern "sysv64" fn weigh(pair: Pair, factor: i64) -> f64 {
        black_box(pair.count) as f64 * pair.weight * black_box(factor) as f64
    }

    /// A 16-byte struct split between an integer and an SSE register.
    #[test]
    fn a_struct_passed_in_registers() {
        let _serial = serial();
        type Weigh = extern "sysv64" fn(Pair, i64) -> f64;
        let call = |pair, factor| black_box(weigh as Weigh)(pair, factor);
        let mode = Mode::default();
        let in_detour = mode.clone();
        let mut hook = hooked(
            pointer(weigh as Weigh),
            signature(CONV, [pair().into(), Type::I64], Type::F64),
            move |call| match in_detour.get() {
                RESUME => NativeOutcome::Resume,
                _ => {
                    let seen: Pair = call.args().get(0);
                    let rewritten = Pair {
                        count: seen.count + 1,
                        weight: seen.weight * 2.0,
                    };
                    NativeOutcome::ResumeWith(vec![value_of(rewritten), call.args().value(1)])
                }
            },
        );
        let given = Pair {
            count: 3,
            weight: 1.5,
        };
        assert_eq!(call(given, 2), 9.0);
        mode.set(REWRITE);
        assert_eq!(call(given, 2), 4.0 * 3.0 * 2.0);
        unsafe { hook.remove_hook().unwrap() };
    }

    #[inline(never)]
    extern "sysv64" fn fold(triple: Triple, factor: i64) -> i64 {
        (black_box(triple.a) + 10 * triple.b + 100 * triple.c) * black_box(factor)
    }

    /// A 24-byte struct, passed in the caller's stack slots: the original
    /// reads the rewritten bytes there.
    #[test]
    fn a_struct_passed_in_memory() {
        let _serial = serial();
        type Fold = extern "sysv64" fn(Triple, i64) -> i64;
        let call = |triple, factor| black_box(fold as Fold)(triple, factor);
        let mode = Mode::default();
        let in_detour = mode.clone();
        let mut hook = hooked(
            pointer(fold as Fold),
            signature(CONV, [triple().into(), Type::I64], Type::I64),
            move |call| match in_detour.get() {
                RESUME => NativeOutcome::Resume,
                _ => {
                    let seen: Triple = call.args().get(0);
                    let rewritten = Triple {
                        a: seen.c,
                        b: seen.b,
                        c: seen.a,
                    };
                    NativeOutcome::ResumeWith(vec![value_of(rewritten), Value::I64(-1)])
                }
            },
        );
        let given = Triple { a: 1, b: 2, c: 3 };
        assert_eq!(call(given, 2), 642);
        mode.set(REWRITE);
        assert_eq!(call(given, 2), -123);
        assert_eq!(given, Triple { a: 1, b: 2, c: 3 });
        unsafe { hook.remove_hook().unwrap() };
    }

    #[inline(never)]
    extern "sysv64" fn make_pair(seed: i64) -> Pair {
        Pair {
            count: black_box(seed) * 2,
            weight: seed as f64 / 2.0,
        }
    }

    #[inline(never)]
    extern "sysv64" fn make_triple(seed: i64) -> Triple {
        let seed = black_box(seed);
        Triple {
            a: seed,
            b: seed * 2,
            c: seed * 3,
        }
    }

    /// Structs returned by value, in two registers and through a hidden
    /// pointer: the resumed original returns them to the caller itself, and
    /// the detour's own value reaches the caller the same way.
    #[test]
    fn structs_returned_by_value() {
        let _serial = serial();
        let call_pair = |seed| black_box(make_pair as extern "sysv64" fn(i64) -> Pair)(seed);
        let call_triple = |seed| black_box(make_triple as extern "sysv64" fn(i64) -> Triple)(seed);
        let mode = Mode::default();
        let (for_pair, for_triple) = (mode.clone(), mode.clone());
        let mut pair_hook = hooked(
            pointer(make_pair as extern "sysv64" fn(i64) -> Pair),
            signature(CONV, [Type::I64], pair()),
            move |call| match for_pair.get() {
                RESUME => NativeOutcome::Resume,
                REWRITE => {
                    NativeOutcome::ResumeWith(vec![Value::I64(call.args().get::<i64>(0) + 1)])
                }
                _ => NativeOutcome::Return(value_of(Pair {
                    count: -7,
                    weight: 0.125,
                })),
            },
        );
        let mut triple_hook = hooked(
            pointer(make_triple as extern "sysv64" fn(i64) -> Triple),
            signature(CONV, [Type::I64], triple()),
            move |call| match for_triple.get() {
                RESUME => NativeOutcome::Resume,
                REWRITE => {
                    NativeOutcome::ResumeWith(vec![Value::I64(call.args().get::<i64>(0) + 1)])
                }
                _ => NativeOutcome::Return(value_of(Triple { a: 9, b: 8, c: 7 })),
            },
        );
        let pair_of = |seed: i64| Pair {
            count: seed * 2,
            weight: seed as f64 / 2.0,
        };
        let triple_of = |seed: i64| Triple {
            a: seed,
            b: seed * 2,
            c: seed * 3,
        };
        assert_eq!((call_pair(5), call_triple(5)), (pair_of(5), triple_of(5)));
        mode.set(REWRITE);
        assert_eq!((call_pair(5), call_triple(5)), (pair_of(6), triple_of(6)));
        mode.set(RETURN);
        assert_eq!(
            call_pair(5),
            Pair {
                count: -7,
                weight: 0.125
            }
        );
        assert_eq!(call_triple(5), Triple { a: 9, b: 8, c: 7 });
        unsafe { hooking::remove_all(&mut [&mut pair_hook, &mut triple_hook]).unwrap() };
        assert_eq!((call_pair(5), call_triple(5)), (pair_of(5), triple_of(5)));
    }

    #[inline(never)]
    extern "sysv64" fn store(out: *mut i64, value: i64) {
        unsafe { out.write(black_box(value) * 3) };
    }

    /// A function that returns nothing.
    #[test]
    fn a_void_function() {
        let _serial = serial();
        let call = |value| {
            let mut out = 0;
            black_box(store as extern "sysv64" fn(*mut i64, i64))(&mut out, value);
            out
        };
        let mode = Mode::default();
        let in_detour = mode.clone();
        let mut hook = hooked(
            pointer(store as extern "sysv64" fn(*mut i64, i64)),
            signature(CONV, [Type::Pointer, Type::I64], Type::Void),
            move |call| match in_detour.get() {
                RESUME => NativeOutcome::Resume,
                REWRITE => NativeOutcome::ResumeWith(vec![call.args().value(0), Value::I64(100)]),
                _ => NativeOutcome::Return(Value::Void),
            },
        );
        assert_eq!(call(5), 15);
        mode.set(REWRITE);
        assert_eq!(call(5), 300);
        mode.set(RETURN);
        assert_eq!(call(5), 0, "the original didn't run");
        unsafe { hook.remove_hook().unwrap() };
    }

    /// What [`probe`] saw when it was entered.
    #[repr(C)]
    #[derive(Debug, Default, Clone, Copy, PartialEq)]
    struct Entry {
        return_address: usize,
        stack_pointer: usize,
        integer: u64,
        float: f64,
        on_stack: u64,
    }

    type Probe = extern "sysv64" fn(*mut Entry, u64, f64, u64, u64, u64, u64, u64) -> u64;

    /// Records how it was entered and returns `integer + on_stack`, the
    /// eighth argument, which is the first on the stack.
    #[unsafe(naked)]
    extern "sysv64" fn probe(
        entry: *mut Entry,
        integer: u64,
        float: f64,
        c: u64,
        d: u64,
        e: u64,
        f: u64,
        on_stack: u64,
    ) -> u64 {
        core::arch::naked_asm!(
            "mov rax, [rsp]",
            "mov [rdi], rax",
            "mov [rdi + 8], rsp",
            "mov [rdi + 16], rsi",
            "movsd [rdi + 24], xmm0",
            "mov rax, [rsp + 8]",
            "mov [rdi + 32], rax",
            "add rax, rsi",
            "ret",
        );
    }

    #[inline(never)]
    fn call_probe(integer: u64, float: f64, on_stack: u64) -> (Entry, u64) {
        let mut entry = Entry::default();
        let returned = black_box(probe as Probe)(&mut entry, integer, float, 0, 0, 0, 0, on_stack);
        (entry, returned)
    }

    /// The property itself: the original, resumed with the caller's
    /// arguments or with rewritten ones, is entered with the caller's return
    /// address at the stack pointer an unhooked call has. Nothing of the
    /// hook is on the stack.
    #[test]
    fn the_original_is_entered_as_an_unhooked_call_enters_it() {
        let _serial = serial();
        let (unhooked, returned) = call_probe(5, 1.5, 70);
        assert_eq!(returned, 75);
        assert_eq!(
            (unhooked.integer, unhooked.float, unhooked.on_stack),
            (5, 1.5, 70)
        );

        let mut types = vec![Type::Pointer, Type::U64, Type::F64];
        types.extend(vec![Type::U64; 5]);
        let mode = Mode::default();
        let in_detour = mode.clone();
        let mut hook = hooked(
            pointer(probe as Probe),
            signature(CONV, types, Type::U64),
            move |call| match in_detour.get() {
                RESUME => NativeOutcome::Resume,
                _ => {
                    let mut args = arguments(call);
                    args[1] = Value::U64(6);
                    args[2] = Value::F64(-2.5);
                    args[7] = Value::U64(900);
                    NativeOutcome::ResumeWith(args)
                }
            },
        );
        let (resumed, returned) = call_probe(5, 1.5, 70);
        assert_eq!(returned, 75);
        assert_eq!(resumed, unhooked);

        mode.set(REWRITE);
        let (rewritten, returned) = call_probe(5, 1.5, 70);
        assert_eq!(returned, 906);
        assert_eq!(rewritten.return_address, unhooked.return_address);
        assert_eq!(rewritten.stack_pointer, unhooked.stack_pointer);
        assert_eq!(
            (rewritten.integer, rewritten.float, rewritten.on_stack),
            (6, -2.5, 900)
        );

        unsafe { hook.remove_hook().unwrap() };
        assert_eq!(call_probe(5, 1.5, 70), (unhooked, 75));
    }

    /// Several threads call a hooked function at once, each with its own
    /// arguments: every call is resumed, rewritten or answered by its own.
    #[test]
    fn threads_resume_at_once() {
        #[inline(never)]
        extern "sysv64" fn shared(
            a: i64,
            b: i64,
            c: i64,
            d: i64,
            e: i64,
            f: i64,
            g: i64,
            h: i64,
        ) -> i64 {
            black_box(a) + 2 * b + 3 * c + 4 * d + 5 * e + 6 * f + 7 * g + 8 * black_box(h)
        }

        let _serial = serial();
        let mut hook = hooked(
            pointer(shared as Sum8),
            signature(CONV, vec![Type::I64; 8], Type::I64),
            |call| {
                let a: i64 = call.args().get(0);
                match a % 3 {
                    0 => NativeOutcome::Resume,
                    1 => {
                        let mut args = arguments(call);
                        args[1] = Value::I64(call.args().get::<i64>(1) * 2);
                        args[7] = Value::I64(call.args().get::<i64>(7) + 1);
                        NativeOutcome::ResumeWith(args)
                    }
                    _ => NativeOutcome::Return(Value::I64(-a)),
                }
            },
        );
        let plain =
            |a: i64, b: i64, h: i64| a + 2 * b + 3 * 3 + 4 * 4 + 5 * 5 + 6 * 6 + 7 * 7 + 8 * h;
        std::thread::scope(|scope| {
            for thread in 0..8i64 {
                scope.spawn(move || {
                    let shared = black_box(shared as Sum8);
                    for call in 0..1500i64 {
                        let (a, b, h) = (call, thread * 10_000 + call, thread + 8);
                        let expected = match a % 3 {
                            0 => plain(a, b, h),
                            1 => plain(a, b * 2, h + 1),
                            _ => -a,
                        };
                        assert_eq!(shared(a, b, 3, 4, 5, 6, 7, h), expected);
                    }
                });
            }
        });
        unsafe { hook.remove_hook().unwrap() };
    }
}

mod win64 {
    use super::*;

    const CONV: CallConv = CallConv::Win64;

    type Sum6 = extern "win64" fn(i64, f64, i64, f32, i64, f64) -> f64;

    /// Six arguments: the fifth and sixth are on the stack, past the shadow
    /// space, and each of the first four takes the register of its position.
    #[inline(never)]
    extern "win64" fn sum6(a: i64, b: f64, c: i64, d: f32, e: i64, f: f64) -> f64 {
        black_box(a) as f64
            + 2.0 * b
            + 3.0 * c as f64
            + 4.0 * f64::from(d)
            + 5.0 * e as f64
            + 6.0 * black_box(f)
    }

    #[test]
    fn register_and_stack_arguments() {
        let _serial = serial();
        let call = || black_box(sum6 as Sum6)(1, 2.0, 3, 4.0, 5, 6.0);
        // Worked out before the function is hooked.
        let (as_called, rewritten) = (call(), sum6(10, 2.0, 3, -4.0, 50, 0.5));
        let mode = Mode::default();
        let in_detour = mode.clone();
        let seen = Arc::new(Mutex::new(String::new()));
        let record = Arc::clone(&seen);
        let types = [
            Type::I64,
            Type::F64,
            Type::I64,
            Type::F32,
            Type::I64,
            Type::F64,
        ];
        let mut hook = hooked(
            pointer(sum6 as Sum6),
            signature(CONV, types, Type::F64),
            move |call| {
                *record.lock().unwrap() = format!("{:?}", arguments(call));
                match in_detour.get() {
                    RESUME => NativeOutcome::Resume,
                    REWRITE => {
                        // An integer and a float in registers, and one of
                        // each on the stack.
                        let mut args = arguments(call);
                        args[0] = Value::I64(10);
                        args[3] = Value::F32(-4.0);
                        args[4] = Value::I64(50);
                        args[5] = Value::F64(0.5);
                        NativeOutcome::ResumeWith(args)
                    }
                    _ => NativeOutcome::Return(Value::F64(-1.5)),
                }
            },
        );
        assert_eq!(call(), as_called);
        let expected = [
            Value::I64(1),
            Value::F64(2.0),
            Value::I64(3),
            Value::F32(4.0),
            Value::I64(5),
            Value::F64(6.0),
        ];
        assert_eq!(*seen.lock().unwrap(), format!("{expected:?}"));
        mode.set(REWRITE);
        assert_eq!(call(), rewritten);
        mode.set(RETURN);
        assert_eq!(call(), -1.5);
        unsafe { hook.remove_hook().unwrap() };
        assert_eq!(call(), as_called);
    }

    type Fold = extern "win64" fn(i64, Triple, i64, i64, Pair) -> i64;

    /// Two structs passed as pointers to copies the caller owns: one
    /// pointer in a register, the other on the stack.
    #[inline(never)]
    extern "win64" fn fold(scale: i64, triple: Triple, a: i64, b: i64, pair: Pair) -> i64 {
        (black_box(triple.a) + 10 * triple.b + 100 * triple.c) * black_box(scale)
            + a
            + b
            + pair.count * pair.weight as i64
    }

    /// A struct the convention passes by reference is rewritten in the
    /// caller's copy, which the original then reads.
    #[test]
    fn structs_passed_by_reference() {
        let _serial = serial();
        let given = Triple { a: 1, b: 2, c: 3 };
        let pair = Pair {
            count: 4,
            weight: 2.0,
        };
        let call = || black_box(fold as Fold)(2, given, 5, 6, pair);
        let mode = Mode::default();
        let in_detour = mode.clone();
        let types = [
            Type::I64,
            triple().into(),
            Type::I64,
            Type::I64,
            super::pair().into(),
        ];
        let mut hook = hooked(
            pointer(fold as Fold),
            signature(CONV, types, Type::I64),
            move |call| match in_detour.get() {
                RESUME => NativeOutcome::Resume,
                _ => {
                    let triple: Triple = call.args().get(1);
                    let pair: Pair = call.args().get(4);
                    let mut args = arguments(call);
                    args[1] = value_of(Triple {
                        a: triple.c,
                        b: triple.b,
                        c: triple.a,
                    });
                    args[4] = value_of(Pair {
                        count: pair.count * 10,
                        weight: pair.weight,
                    });
                    NativeOutcome::ResumeWith(args)
                }
            },
        );
        assert_eq!(call(), 321 * 2 + 11 + 8);
        mode.set(REWRITE);
        assert_eq!(call(), 123 * 2 + 11 + 80);
        // The caller's own values are untouched: it passed copies.
        assert_eq!(given, Triple { a: 1, b: 2, c: 3 });
        unsafe { hook.remove_hook().unwrap() };
    }

    #[inline(never)]
    extern "win64" fn make_triple(seed: i64) -> Triple {
        let seed = black_box(seed);
        Triple {
            a: seed,
            b: seed * 2,
            c: seed * 3,
        }
    }

    #[inline(never)]
    extern "win64" fn store(out: *mut i64, value: i64) {
        unsafe { out.write(black_box(value) * 3) };
    }

    /// A struct returned through a hidden pointer, and no return value.
    #[test]
    fn a_struct_return_and_a_void_function() {
        let _serial = serial();
        let call_triple = |seed| black_box(make_triple as extern "win64" fn(i64) -> Triple)(seed);
        let call_store = |value| {
            let mut out = 0;
            black_box(store as extern "win64" fn(*mut i64, i64))(&mut out, value);
            out
        };
        let mode = Mode::default();
        let (for_triple, for_store) = (mode.clone(), mode.clone());
        let mut triple_hook = hooked(
            pointer(make_triple as extern "win64" fn(i64) -> Triple),
            signature(CONV, [Type::I64], triple()),
            move |call| match for_triple.get() {
                RESUME => NativeOutcome::Resume,
                REWRITE => {
                    NativeOutcome::ResumeWith(vec![Value::I64(call.args().get::<i64>(0) + 1)])
                }
                _ => NativeOutcome::Return(value_of(Triple { a: 9, b: 8, c: 7 })),
            },
        );
        let mut store_hook = hooked(
            pointer(store as extern "win64" fn(*mut i64, i64)),
            signature(CONV, [Type::Pointer, Type::I64], Type::Void),
            move |call| match for_store.get() {
                RESUME => NativeOutcome::Resume,
                REWRITE => NativeOutcome::ResumeWith(vec![call.args().value(0), Value::I64(100)]),
                _ => NativeOutcome::Return(Value::Void),
            },
        );
        assert_eq!(call_triple(5), Triple { a: 5, b: 10, c: 15 });
        assert_eq!(call_store(5), 15);
        mode.set(REWRITE);
        assert_eq!(call_triple(5), Triple { a: 6, b: 12, c: 18 });
        assert_eq!(call_store(5), 300);
        mode.set(RETURN);
        assert_eq!(call_triple(5), Triple { a: 9, b: 8, c: 7 });
        assert_eq!(call_store(5), 0);
        unsafe { hooking::remove_all(&mut [&mut triple_hook, &mut store_hook]).unwrap() };
    }

    /// What [`probe`] saw when it was entered.
    #[repr(C)]
    #[derive(Debug, Default, Clone, Copy, PartialEq)]
    struct Entry {
        return_address: usize,
        stack_pointer: usize,
        integer: u64,
        float: f64,
        on_stack: u64,
    }

    type Probe = extern "win64" fn(*mut Entry, u64, f64, u64, u64) -> u64;

    /// Records how it was entered and returns `integer + on_stack`, the
    /// fifth argument, which is the first on the stack.
    #[unsafe(naked)]
    extern "win64" fn probe(
        entry: *mut Entry,
        integer: u64,
        float: f64,
        d: u64,
        on_stack: u64,
    ) -> u64 {
        core::arch::naked_asm!(
            "mov rax, [rsp]",
            "mov [rcx], rax",
            "mov [rcx + 8], rsp",
            "mov [rcx + 16], rdx",
            "movsd [rcx + 24], xmm2",
            "mov rax, [rsp + 40]",
            "mov [rcx + 32], rax",
            "add rax, rdx",
            "ret",
        );
    }

    #[inline(never)]
    fn call_probe(integer: u64, float: f64, on_stack: u64) -> (Entry, u64) {
        let mut entry = Entry::default();
        let returned = black_box(probe as Probe)(&mut entry, integer, float, 0, on_stack);
        (entry, returned)
    }

    #[test]
    fn the_original_is_entered_as_an_unhooked_call_enters_it() {
        let _serial = serial();
        let (unhooked, returned) = call_probe(5, 1.5, 70);
        assert_eq!(returned, 75);

        let types = [Type::Pointer, Type::U64, Type::F64, Type::U64, Type::U64];
        let mode = Mode::default();
        let in_detour = mode.clone();
        let mut hook = hooked(
            pointer(probe as Probe),
            signature(CONV, types, Type::U64),
            move |call| match in_detour.get() {
                RESUME => NativeOutcome::Resume,
                REWRITE => {
                    let mut args = arguments(call);
                    args[1] = Value::U64(6);
                    args[2] = Value::F64(-2.5);
                    args[4] = Value::U64(900);
                    NativeOutcome::ResumeWith(args)
                }
                _ => NativeOutcome::Return(Value::U64(4242)),
            },
        );
        let (resumed, returned) = call_probe(5, 1.5, 70);
        assert_eq!(returned, 75);
        assert_eq!(resumed, unhooked);

        mode.set(REWRITE);
        let (rewritten, returned) = call_probe(5, 1.5, 70);
        assert_eq!(returned, 906);
        assert_eq!(rewritten.return_address, unhooked.return_address);
        assert_eq!(rewritten.stack_pointer, unhooked.stack_pointer);
        assert_eq!(
            (rewritten.integer, rewritten.float, rewritten.on_stack),
            (6, -2.5, 900)
        );

        // An integer of the detour's own comes back in rax.
        mode.set(RETURN);
        assert_eq!(call_probe(5, 1.5, 70).1, 4242);
        unsafe { hook.remove_hook().unwrap() };
    }
}

#[inline(never)]
extern "C-unwind" fn fallible(a: i64, b: i64, c: i64, d: i64, e: i64, f: i64, g: i64) -> i64 {
    if black_box(g) == 13 {
        panic!("thrown by the original");
    }
    black_box(a) + b + c + d + e + f + g
}

type Fallible = extern "C-unwind" fn(i64, i64, i64, i64, i64, i64, i64) -> i64;

fn fallible_signature() -> Signature {
    signature(CallConv::default(), vec![Type::I64; 7], Type::I64)
}

fn panic_message(caught: Box<dyn std::any::Any + Send>) -> String {
    match caught.downcast::<String>() {
        Ok(message) => *message,
        Err(caught) => caught
            .downcast::<&str>()
            .map(|message| message.to_string())
            .unwrap_or_default(),
    }
}

/// A panic thrown by the resumed original unwinds to the hooked function's
/// caller: the unwinder meets no frame of the hook's on the way. The
/// function has an argument on the stack, which the detour rewrites to the
/// value the original panics on.
#[test]
fn a_panic_in_the_resumed_original_unwinds_to_the_caller() {
    let _serial = serial();
    let call = |g| black_box(fallible as Fallible)(1, 2, 3, 4, 5, 6, g);
    let mode = Mode::default();
    let in_detour = mode.clone();
    let mut hook = hooked(
        pointer(fallible as Fallible),
        fallible_signature(),
        move |call| match in_detour.get() {
            RESUME => NativeOutcome::Resume,
            _ => {
                let mut args = arguments(call);
                args[6] = Value::I64(13);
                NativeOutcome::ResumeWith(args)
            }
        },
    );
    assert_eq!(call(7), 28);
    let caught = catch_unwind(|| call(13)).unwrap_err();
    assert_eq!(panic_message(caught), "thrown by the original");

    mode.set(REWRITE);
    let caught = catch_unwind(|| call(7)).unwrap_err();
    assert_eq!(panic_message(caught), "thrown by the original");

    mode.set(RESUME);
    assert_eq!(call(7), 28);
    unsafe { hook.remove_hook().unwrap() };
}

#[inline(never)]
extern "C-unwind" fn fallible_called_inside(a: i64) -> i64 {
    if black_box(a) == 13 {
        panic!("thrown by an original the detour called");
    }
    black_box(a) * 5
}

/// The other shape, for contrast: a detour that calls the original itself
/// has the hook's frames under it, which the unwinder can't cross, so a
/// panic in the original ends the process. Run in a child process.
#[test]
fn a_panic_in_an_original_called_inside_the_detour_aborts() {
    const NAME: &str = "a_panic_in_an_original_called_inside_the_detour_aborts";
    if !common::in_child() {
        common::assert_child_aborts(NAME, "thrown by an original the detour called");
        return;
    }
    let function = fallible_called_inside as extern "C-unwind" fn(i64) -> i64;
    let mut hook = unsafe {
        HookBuilder::at(pointer(function)).detour_native(
            signature(CallConv::default(), [Type::I64], Type::I64),
            |call: &NativeCall| call.call_original(),
        )
    }
    .unwrap();
    assert!(!hook.is_frameless());
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(black_box(function)(2), 10);
    let _ = catch_unwind(|| black_box(function)(13));
    common::child_survived();
}

#[inline(never)]
extern "C" fn countdown(n: i64, total: i64) -> i64 {
    if black_box(n) == 0 {
        return total;
    }
    black_box(countdown as extern "C" fn(i64, i64) -> i64)(n - 1, total + n)
}

/// A hooked function that calls itself: each call is dispatched and resumed
/// on its own, inside the one before.
#[test]
fn a_recursive_function_is_resumed_at_every_depth() {
    let _serial = serial();
    let call = |n| black_box(countdown as extern "C" fn(i64, i64) -> i64)(n, 0);
    let calls = Arc::new(AtomicU64::new(0));
    let counted = Arc::clone(&calls);
    let mut hook = hooked(
        pointer(countdown as extern "C" fn(i64, i64) -> i64),
        signature(CallConv::default(), [Type::I64, Type::I64], Type::I64),
        move |call| {
            counted.fetch_add(1, Ordering::SeqCst);
            // Each level adds one more to the total.
            let total: i64 = call.args().get(1);
            NativeOutcome::ResumeWith(vec![call.args().value(0), Value::I64(total + 1)])
        },
    );
    assert_eq!(call(10), 55 + 11);
    assert_eq!(calls.load(Ordering::SeqCst), 11);
    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(call(10), 55);
}

#[inline(never)]
extern "C" fn negate(a: i32) -> i32 {
    -black_box(a) ^ black_box(0x1234)
}

fn call_negate(a: i32) -> i32 {
    black_box(negate as extern "C" fn(i32) -> i32)(a)
}

fn negate_signature() -> Signature {
    signature(CallConv::default(), [Type::I32], Type::I32)
}

/// A detour that panics, or whose outcome doesn't fit the signature, lets
/// the original run with the caller's arguments.
#[test]
fn an_outcome_that_does_not_fit_resumes_the_call_as_it_was() {
    let _serial = serial();
    let expected = call_negate(9);
    let mode = Mode::default();
    let in_detour = mode.clone();
    let mut hook = hooked(
        pointer(negate as extern "C" fn(i32) -> i32),
        negate_signature(),
        move |_| match in_detour.get() {
            0 => panic!("the detour failed"),
            1 => NativeOutcome::Return(Value::F64(1.0)),
            2 => NativeOutcome::ResumeWith(vec![Value::I64(1)]),
            _ => NativeOutcome::ResumeWith(vec![Value::I32(1), Value::I32(2)]),
        },
    );
    for mode_number in 0..4 {
        mode.set(mode_number);
        assert_eq!(call_negate(9), expected, "mode {mode_number}");
    }
    unsafe { hook.remove_hook().unwrap() };
}

/// The hook's callback, called as a function and not through the hook, has
/// no caller state to resume into: it runs the original itself and returns
/// its result. The hook's context word is found from its original.
#[test]
fn the_callback_called_directly_runs_the_original_itself() {
    let _serial = serial();
    let mut hook = unsafe {
        HookBuilder::at(pointer(negate as extern "C" fn(i32) -> i32))
            .context(0x5150)
            .detour_native_resumable(negate_signature(), |call| match call.args().get::<i32>(0) {
                0 => NativeOutcome::Resume,
                a => NativeOutcome::ResumeWith(vec![Value::I32(a + 1)]),
            })
    }
    .unwrap();
    assert_eq!(
        unsafe { hooking::hook_context(hook.original_function()) },
        0x5150
    );
    let callback: extern "C" fn(i32) -> i32 =
        unsafe { std::mem::transmute(hook.callback().as_ptr()) };
    let (expected, of_zero) = (call_negate(10), call_negate(0));
    assert_eq!(callback(9), expected);
    assert_eq!(callback(0), of_zero);
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(call_negate(9), expected);
    assert_eq!(callback(9), expected);
    // No call is inside the hook.
    unsafe { hook.release_quiescent().unwrap() };
    assert_eq!(call_negate(10), expected);
}

type Total = extern "C-unwind" fn(i64, i64, i64, i64, i64, i64, i64, i64) -> i64;

/// Eight integers, so the last two are on the stack under either
/// convention. Panics when the last is 13.
#[inline(never)]
extern "C-unwind" fn total(a: i64, b: i64, c: i64, d: i64, e: i64, f: i64, g: i64, h: i64) -> i64 {
    if black_box(h) == 13 {
        panic!("thrown by the original");
    }
    black_box(a) + b * 2 + c * 3 + d * 4 + e * 5 + f * 6 + g * 7 + h * 8
}

/// What a detour resumes `total` at: it calls the original it is handed,
/// with the arguments it was entered with, and returns the result negated.
extern "C-unwind" fn total_negated(
    a: i64,
    b: i64,
    c: i64,
    d: i64,
    e: i64,
    f: i64,
    g: i64,
    h: i64,
) -> i64 {
    let original = hooking::original_function_ptr().expect("entered from a hook");
    // SAFETY: the hook is on `total`, whose original this is.
    let original: Total = unsafe { std::mem::transmute(original.as_ptr()) };
    -original(a, b, c, d, e, f, g, h)
}

fn total_signature() -> Signature {
    signature(CallConv::default(), vec![Type::I64; 8], Type::I64)
}

const RESUME_AT: u64 = 3;
const REWRITE_AT: u64 = 4;
const MISFIT_AT: u64 = 5;

/// A resumable hook on `total` whose detour does what `mode` says.
fn total_hooked(mode: &Mode) -> NativeHook<'static> {
    let in_detour = mode.clone();
    let elsewhere = total_negated as Total as usize;
    hooked(
        pointer(total as Total),
        total_signature(),
        move |call| match in_detour.get() {
            RESUME_AT => NativeOutcome::ResumeAt(elsewhere),
            REWRITE_AT => {
                let mut args = arguments(call);
                args[0] = Value::I64(call.args().get::<i64>(0) + 100);
                args[7] = Value::I64(call.args().get::<i64>(7) + 5);
                NativeOutcome::ResumeAtWith(elsewhere, args)
            }
            MISFIT_AT => NativeOutcome::ResumeAtWith(elsewhere, vec![Value::I64(1)]),
            _ => NativeOutcome::Resume,
        },
    )
}

/// A detour that needs the original's result resumes the call at a function
/// that calls the original: the function gets the arguments, rewritten or
/// not, where the caller passed them, the stack ones included, and the
/// hook's original as a raw detour gets it.
#[test]
fn a_detour_resumes_at_a_function_that_calls_the_original() {
    let _serial = serial();
    let call = |a, h| black_box(total as Total)(a, 2, 3, 4, 5, 6, 7, h);
    let (as_called, rewritten) = (call(1, 1), call(101, 6));
    let mode = Mode::default();
    let mut hook = total_hooked(&mode);
    assert_eq!(call(1, 1), as_called);

    mode.set(RESUME_AT);
    assert_eq!(call(1, 1), -as_called);
    mode.set(REWRITE_AT);
    assert_eq!(call(1, 1), -rewritten);
    // Arguments that don't fit are given to nobody: the original runs.
    mode.set(MISFIT_AT);
    assert_eq!(call(1, 1), as_called);

    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(call(1, 1), as_called);
}

/// A panic in an original called by the function a detour resumed at
/// unwinds through that function to the hooked function's caller: nothing
/// of the hook's is on the stack between them.
#[test]
fn a_panic_in_an_original_called_where_the_detour_resumed_unwinds() {
    let _serial = serial();
    let call = |h| black_box(total as Total)(1, 2, 3, 4, 5, 6, 7, h);
    let as_called = call(8);
    let mode = Mode::default();
    let mut hook = total_hooked(&mode);

    mode.set(RESUME_AT);
    let caught = catch_unwind(|| call(13)).unwrap_err();
    assert_eq!(panic_message(caught), "thrown by the original");
    // The stack argument is rewritten to the one the original panics on.
    mode.set(REWRITE_AT);
    let caught = catch_unwind(|| call(8)).unwrap_err();
    assert_eq!(panic_message(caught), "thrown by the original");

    mode.set(RESUME_AT);
    assert_eq!(call(8), -as_called);
    unsafe { hook.remove_hook().unwrap() };
}

type Stretch = extern "win64" fn(Triple, i64, i64, i64, f64) -> Triple;

/// A struct passed by reference and one returned through a hidden pointer,
/// with an argument on the stack, in the Windows convention.
#[inline(never)]
extern "win64" fn stretch(triple: Triple, a: i64, b: i64, c: i64, by: f64) -> Triple {
    Triple {
        a: black_box(triple.a) * a,
        b: triple.b * b,
        c: triple.c * c + by as i64,
    }
}

extern "win64" fn stretch_and_swap(triple: Triple, a: i64, b: i64, c: i64, by: f64) -> Triple {
    let original = hooking::original_function_ptr().expect("entered from a hook");
    // SAFETY: the hook is on `stretch`, whose original this is.
    let original: Stretch = unsafe { std::mem::transmute(original.as_ptr()) };
    let stretched = original(triple, a, b, c, by);
    Triple {
        a: stretched.c,
        b: stretched.b,
        c: stretched.a,
    }
}

/// The function resumed at is handed structs as the hooked function is:
/// the caller's copy of one passed by reference, rewritten in place, and
/// the caller's storage for the one it returns.
#[test]
fn a_function_resumed_at_takes_and_returns_structs() {
    let _serial = serial();
    let triple = Triple { a: 2, b: 3, c: 4 };
    let call = |triple, by| black_box(stretch as Stretch)(triple, 5, 6, 7, by);
    let as_called = call(triple, 9.0);
    let rewritten = call(Triple { a: 20, b: 3, c: 4 }, -1.0);
    let mode = Mode::default();
    let in_detour = mode.clone();
    let elsewhere = stretch_and_swap as Stretch as usize;
    let mut hook = hooked(
        pointer(stretch as Stretch),
        signature(
            CallConv::Win64,
            [
                Triple::native_type(),
                Type::I64,
                Type::I64,
                Type::I64,
                Type::F64,
            ],
            Triple::native_type(),
        ),
        move |call| match in_detour.get() {
            RESUME_AT => NativeOutcome::ResumeAt(elsewhere),
            _ => {
                let mut args = arguments(call);
                args[0] = value_of(Triple { a: 20, b: 3, c: 4 });
                args[4] = Value::F64(-1.0);
                NativeOutcome::ResumeAtWith(elsewhere, args)
            }
        },
    );
    let swapped = |triple: Triple| Triple {
        a: triple.c,
        b: triple.b,
        c: triple.a,
    };
    mode.set(RESUME_AT);
    assert_eq!(call(triple, 9.0), swapped(as_called));
    mode.set(REWRITE_AT);
    assert_eq!(call(triple, 9.0), swapped(rewritten));
    // The caller's own struct is untouched: its copy was rewritten.
    assert_eq!(triple, Triple { a: 2, b: 3, c: 4 });
    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(call(triple, 9.0), as_called);
}

/// Threads resume at a function that calls the original at once.
#[test]
fn threads_resume_at_a_function_at_once() {
    let _serial = serial();
    let call = |a, h| black_box(total as Total)(a, 2, 3, 4, 5, 6, 7, h);
    let expected: Vec<i64> = (0..8)
        .map(|thread| -call(thread + 100, thread + 20 + 5))
        .collect();
    let mode = Mode::default();
    let mut hook = total_hooked(&mode);
    mode.set(REWRITE_AT);
    std::thread::scope(|scope| {
        for (thread, expected) in expected.iter().enumerate() {
            scope.spawn(move || {
                for _ in 0..2000 {
                    assert_eq!(call(thread as i64, thread as i64 + 20), *expected);
                }
            });
        }
    });
    unsafe { hook.remove_hook().unwrap() };
}

/// Which signatures a hook resumes with no frame: those of the two x86-64
/// conventions, on either host.
#[test]
fn which_signatures_leave_no_frame() {
    for conv in [CallConv::SysV64, CallConv::Win64] {
        let scalars = signature(conv, [Type::I32, Type::F64, Type::Pointer], Type::F32);
        assert!(NativeHook::is_frameless_for(&scalars), "{conv:?}");
        let structs = signature(conv, [triple().into(), pair().into()], triple());
        assert!(NativeHook::is_frameless_for(&structs), "{conv:?}");
        let many = signature(conv, vec![Type::I64; 12], Type::Void);
        assert!(NativeHook::is_frameless_for(&many), "{conv:?}");
    }
    for conv in [
        CallConv::Cdecl,
        CallConv::Stdcall,
        CallConv::Fastcall,
        CallConv::Thiscall,
    ] {
        let x86 = signature(conv, [Type::I32], Type::I32);
        assert!(!NativeHook::is_frameless_for(&x86), "{conv:?}");
    }
    let variadic = Signature::builder()
        .arg(Type::Pointer)
        .variadic()
        .ret(Type::I32)
        .build()
        .unwrap();
    assert!(!NativeHook::is_frameless_for(&variadic));
}
