//! Resuming a native hook's call with nothing of the hook on the stack.
//!
//! A native hook that only ever calls the original from its detour needs no
//! more than a callback to jump to. One that lets the original run *after*
//! the hook (a [`NativeOutcome::Resume`](super::NativeOutcome)) is built on
//! the trampoline of the save-registers hooks instead, which keeps the
//! caller's state and can jump to the original with all of it back in place:
//!
//! ```text
//! caller -> hooked function -> trampoline (saves the argument registers)
//!     -> dispatcher: points at each argument where the caller put it
//!         -> the hook's callback -> the detour
//!     <- resumed: the arguments are written back where the caller put them
//!        (registers, stack slots, by-reference copies)
//!     trampoline: restores registers and stack pointer, jumps to the original
//! original -> returns to the caller
//! ```
//!
//! A [`ResumePlan`] says where the convention puts each argument of one
//! signature, in terms of what the trampoline saved: the argument registers
//! and the caller's stack. The [`dispatcher`] is the hook's save-registers
//! detour. It gathers the arguments, calls the hook's callback with them as
//! any caller of that function would, and tells the callback through
//! [`with_entered`] which call it is serving; the callback answers by
//! [resuming](EnteredCall::resume) it, at the original or at another
//! address, or by writing a return value, which the dispatcher then hands
//! back in the convention's return registers.

use std::cell::Cell;
use std::ffi::c_void;
use std::sync::Arc;

use native::abi::{ArgPlan, CallPlan, Ext, Flavor, Loc, Piece, RetPlan};
use native::{CallConv, Function, Signature, Value};

use super::save_registers::{Dispatch, DispatchResult, RegisterConvention, SavedRegs};

/// One of the places the trampoline keeps a call's arguments in, each
/// 8 bytes: a saved register, or a slot of the caller's stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// Integer argument register `n` of the convention.
    Integer(u8),
    /// The low half of SSE argument register `n`.
    Sse(u8),
    /// This many bytes past the first stack argument.
    Stack(u32),
}

/// Part of a value: `size` bytes at `offset` in it, widened to fill a place.
#[derive(Debug, Clone, Copy)]
struct Part {
    offset: usize,
    size: usize,
    sign_extended: bool,
    place: Place,
}

/// Where one argument is.
#[derive(Debug)]
enum Argument {
    /// Whole in the caller's stack slots, this many bytes past the first:
    /// read where it lies.
    OnStack { offset: u32, size: usize },
    /// In parts, of which at least one is in a register: read from a copy
    /// that gathers them, starting at word `copy` of the dispatcher's
    /// buffer.
    InParts { copy: usize, parts: Vec<Part> },
    /// In a copy the caller made, whose address is at `pointer`.
    ByReference { pointer: Place, size: usize },
}

/// A register a value comes back in, as the convention's return registers
/// are numbered: `rax` and `rdx`, `xmm0` and `xmm1`.
#[derive(Debug, Clone, Copy)]
enum ReturnRegister {
    Integer(u8),
    Sse(u8),
}

/// How the return value reaches the caller.
#[derive(Debug)]
enum Returned {
    Nothing,
    /// In registers: each takes the 8 bytes at an offset in the value.
    InRegisters(Vec<(usize, ReturnRegister)>),
    /// Written through the pointer the caller passed at this place, which
    /// is also returned.
    ThroughPointer(Place),
}

/// Bytes of a value returned in registers: two of them.
const RETURN_BUFFER_WORDS: usize = 2;

/// Where the calls of one signature keep their arguments and return value,
/// for a hook that resumes them with no frame of its own.
#[derive(Debug)]
pub(in crate::hooks) struct ResumePlan {
    convention: RegisterConvention,
    /// How far past the stack pointer at entry the first stack argument is:
    /// the return address, then any shadow space.
    stack_arguments: usize,
    arguments: Vec<Argument>,
    /// Words the gathered copies of every [`Argument::InParts`] take.
    copy_words: usize,
    returned: Returned,
}

impl ResumePlan {
    /// The plan for `signature` as `flavor` lays it out, or `None` when a
    /// hook of that signature can't resume a call with no frame: see
    /// [`NativeHook::is_frameless_for`](super::NativeHook::is_frameless_for).
    pub(in crate::hooks) fn new(signature: &Signature, flavor: Flavor) -> Option<Self> {
        let convention = match signature.conv() {
            CallConv::SysV64 => RegisterConvention::SysV64,
            CallConv::Win64 => RegisterConvention::Win64,
            // The 32-bit conventions, which this process's code doesn't
            // follow: their hooks call the original from the detour.
            CallConv::Cdecl | CallConv::Stdcall | CallConv::Fastcall | CallConv::Thiscall => {
                return None;
            }
            // A convention added after this was written.
            _ => return None,
        };
        // A callback can't be variadic either: the hook isn't made at all.
        if signature.is_variadic() {
            return None;
        }
        let call = CallPlan::new(signature, flavor);

        let place = |loc: Loc| match loc {
            Loc::Gpr(n) if usize::from(n) < convention.int_arg_regs() => Some(Place::Integer(n)),
            Loc::Sse(n) if usize::from(n) < convention.sse_arg_regs() => Some(Place::Sse(n)),
            Loc::Stack(offset) => Some(Place::Stack(offset)),
            // A register the trampoline doesn't save, or a kind of place
            // added after this was written.
            _ => None,
        };
        let pointer_place = |loc: Loc| match place(loc)? {
            Place::Sse(_) => None,
            pointer @ (Place::Integer(_) | Place::Stack(_)) => Some(pointer),
        };

        let mut arguments = Vec::with_capacity(call.args.len());
        let mut copy_words = 0;
        for (plan, ty) in call.args.iter().zip(signature.args()) {
            let argument = match plan {
                ArgPlan::Value(pieces) => match whole_on_stack(pieces) {
                    Some(offset) => Argument::OnStack {
                        offset,
                        size: ty.size(),
                    },
                    None => {
                        let parts = pieces
                            .iter()
                            .map(|piece| {
                                Some(Part {
                                    offset: piece.offset as usize,
                                    size: usize::from(piece.size).min(size_of::<u64>()),
                                    sign_extended: match piece.ext {
                                        Ext::Sign => true,
                                        Ext::Zero => false,
                                    },
                                    place: place(piece.loc)?,
                                })
                            })
                            .collect::<Option<Vec<Part>>>()?;
                        let bytes = parts
                            .iter()
                            .map(|part| part.offset + size_of::<u64>())
                            .max()
                            .unwrap_or(0);
                        let copy = copy_words;
                        copy_words += bytes.div_ceil(size_of::<u64>());
                        Argument::InParts { copy, parts }
                    }
                },
                ArgPlan::ByRef { size, loc, .. } => Argument::ByReference {
                    pointer: pointer_place(*loc)?,
                    size: *size as usize,
                },
                // A way of passing an argument added after this was written.
                _ => return None,
            };
            arguments.push(argument);
        }

        let (integer_returns, sse_returns) = match convention {
            RegisterConvention::SysV64 => (2, 2),
            RegisterConvention::Win64 => (1, 1),
        };
        let returned = match &call.ret {
            RetPlan::Void => Returned::Nothing,
            RetPlan::Regs(pieces) => Returned::InRegisters(
                pieces
                    .iter()
                    .map(|piece| {
                        let register = match piece.loc {
                            Loc::Gpr(n) if n < integer_returns => ReturnRegister::Integer(n),
                            Loc::Sse(n) if n < sse_returns => ReturnRegister::Sse(n),
                            // A register the dispatcher has no way to load.
                            _ => return None,
                        };
                        let offset = piece.offset as usize;
                        let fits =
                            offset + size_of::<u64>() <= RETURN_BUFFER_WORDS * size_of::<u64>();
                        fits.then_some((offset, register))
                    })
                    .collect::<Option<Vec<_>>>()?,
            ),
            RetPlan::Indirect { loc } => Returned::ThroughPointer(pointer_place(*loc)?),
            // The x87 stack, which only the 32-bit conventions return in.
            RetPlan::X87 { .. } => return None,
            // A way of returning added after this was written.
            _ => return None,
        };

        Some(Self {
            convention,
            stack_arguments: size_of::<usize>() + call.shadow_space as usize,
            arguments,
            copy_words,
            returned,
        })
    }

    /// The convention whose registers the hook's trampoline saves.
    pub(in crate::hooks) fn convention(&self) -> RegisterConvention {
        self.convention
    }
}

/// Where a value starts among the stack arguments, if all of it is there,
/// in order: it can then be read, and written, where it lies.
fn whole_on_stack(pieces: &[Piece]) -> Option<u32> {
    let mut start = None;
    for piece in pieces {
        let Loc::Stack(offset) = piece.loc else {
            return None;
        };
        let piece_start = offset.checked_sub(piece.offset)?;
        if *start.get_or_insert(piece_start) != piece_start {
            return None;
        }
    }
    start
}

/// The code a resumed call goes on to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::hooks) enum Destination {
    /// The hooked function's original code.
    Original,
    /// The code at this address, which is handed the original.
    Address(usize),
}

/// One call a [`dispatcher`] is handing to its hook's callback: where the
/// trampoline keeps the caller's state, and what the callback decided.
pub(in crate::hooks) struct EnteredCall {
    plan: *const ResumePlan,
    int_regs: *mut u64,
    sse_regs: *mut [u8; 16],
    /// The first stack argument, in the caller's frame.
    stack_arguments: *mut u8,
    /// Where the callback resumed the call, if it did.
    resumed: Cell<Option<Destination>>,
}

thread_local! {
    /// The call a dispatcher on this thread is about to hand its callback,
    /// from just before it calls the callback until the callback takes it.
    static ENTERED: Cell<*const EnteredCall> = const { Cell::new(std::ptr::null()) };
}

/// Run `run` with the call a dispatcher of `plan` entered the running
/// callback for, or with `None` when the callback was called some other way
/// (as a plain function, which has no caller state to resume into).
pub(in crate::hooks) fn with_entered<R>(
    plan: &ResumePlan,
    run: impl FnOnce(Option<&EnteredCall>) -> R,
) -> R {
    let entered = ENTERED.with(|entered| {
        // SAFETY: a dispatcher sets the pointer to a call in its own frame
        // and takes it back before it returns, so a call found here is
        // live, and its dispatcher is waiting for this callback.
        let call = unsafe { entered.get().as_ref() }?;
        if !std::ptr::eq(call.plan, plan) {
            return None;
        }
        // Taken: a callback run from inside the detour isn't this call's.
        entered.set(std::ptr::null());
        Some(call)
    });
    run(entered)
}

impl EnteredCall {
    fn plan(&self) -> &ResumePlan {
        // SAFETY: the dispatcher that made this call holds its plan.
        unsafe { &*self.plan }
    }

    /// The 8 bytes at `place`.
    fn slot(&self, place: Place) -> *mut u64 {
        // SAFETY: the plan only names registers the trampoline saved, and
        // stack slots the caller passed arguments in.
        unsafe {
            match place {
                Place::Integer(n) => self.int_regs.add(usize::from(n)),
                Place::Sse(n) => self.sse_regs.add(usize::from(n)).cast(),
                Place::Stack(offset) => self.stack_arguments.add(offset as usize).cast(),
            }
        }
    }

    /// A pointer to `argument`'s value, gathering it into `copies` if it
    /// isn't in one piece.
    fn pointer_to(&self, argument: &Argument, copies: &mut [u64]) -> *const c_void {
        match argument {
            &Argument::OnStack { offset, .. } => self.slot(Place::Stack(offset)).cast(),
            Argument::InParts { copy, parts } => {
                let gathered = copies[*copy..].as_mut_ptr().cast::<u8>();
                for part in parts {
                    // SAFETY: the plan reserved the copy through the last
                    // part's 8 bytes, and each slot holds 8.
                    unsafe {
                        let word = self.slot(part.place).read_unaligned();
                        gathered
                            .add(part.offset)
                            .cast::<u64>()
                            .write_unaligned(word);
                    }
                }
                gathered.cast()
            }
            &Argument::ByReference { pointer, .. } => {
                // SAFETY: the caller passed the address of its copy there.
                unsafe { self.slot(pointer).read_unaligned() as *const c_void }
            }
        }
    }

    /// Let `destination` run with the arguments as the caller passed them.
    pub(in crate::hooks) fn resume(&self, destination: Destination) {
        self.resumed.set(Some(destination));
    }

    /// Let `destination` run with `values` as its arguments: each is
    /// written where the caller put that argument, for the code resumed to
    /// find.
    ///
    /// # Safety
    /// `values` must be one value per argument of the hook's signature, of
    /// that argument's type.
    pub(in crate::hooks) unsafe fn resume_with(&self, values: &[Value], destination: Destination) {
        for (argument, value) in self.plan().arguments.iter().zip(values) {
            let bytes = value.as_ptr().cast::<u8>();
            // SAFETY: the value has its argument's type, so it holds every
            // byte the plan reads; the places are the caller's own.
            unsafe {
                match argument {
                    &Argument::OnStack { offset, size } => {
                        let slots = self.slot(Place::Stack(offset)).cast::<u8>();
                        bytes.copy_to_nonoverlapping(slots, size);
                    }
                    Argument::InParts { parts, .. } => {
                        for part in parts {
                            let mut word = 0u64;
                            bytes
                                .add(part.offset)
                                .copy_to_nonoverlapping((&raw mut word).cast(), part.size);
                            if part.sign_extended {
                                let unused = (size_of::<u64>() - part.size) * 8;
                                word = ((word << unused) as i64 >> unused) as u64;
                            }
                            self.slot(part.place).write_unaligned(word);
                        }
                    }
                    &Argument::ByReference { pointer, size } => {
                        let copy = self.slot(pointer).read_unaligned() as *mut u8;
                        bytes.copy_to_nonoverlapping(copy, size);
                    }
                }
            }
        }
        self.resumed.set(Some(destination));
    }
}

/// The save-registers detour of a hook whose calls `plan` describes: hands
/// each call to `callback`, the hook's callback as a function, and resumes
/// it or returns the callback's value as the callback says.
pub(in crate::hooks) fn dispatcher(
    plan: Arc<ResumePlan>,
    callback: Function,
) -> impl Fn(Dispatch) -> DispatchResult + Send + Sync + 'static {
    move |dispatch: Dispatch| {
        let regs = dispatch.regs;
        // SAFETY: the registers are this dispatch's, and the caller's stack
        // arguments follow its return address (and shadow space).
        let stack_arguments = unsafe {
            regs.entry_stack_pointer()
                .cast::<u8>()
                .add(plan.stack_arguments)
        };
        let entered = EnteredCall {
            plan: &raw const *plan,
            int_regs: regs.int_regs(),
            sse_regs: regs.sse_regs(),
            stack_arguments,
            resumed: Cell::new(None),
        };

        let mut copies = vec![0u64; plan.copy_words];
        let pointers: Vec<*const c_void> = plan
            .arguments
            .iter()
            .map(|argument| entered.pointer_to(argument, &mut copies))
            .collect();
        let mut in_registers = [0u64; RETURN_BUFFER_WORDS];
        let return_storage: *mut c_void = match plan.returned {
            // SAFETY: the caller passed the address of its storage there.
            Returned::ThroughPointer(pointer) => unsafe {
                entered.slot(pointer).read_unaligned() as *mut c_void
            },
            Returned::Nothing | Returned::InRegisters(_) => in_registers.as_mut_ptr().cast(),
        };

        let outer = ENTERED.replace(&raw const entered);
        // SAFETY: the callback has the hook's signature, each pointer is to
        // that argument of this call, and the storage holds its return type.
        let called = unsafe { callback.call_raw(&pointers, return_storage) };
        ENTERED.set(outer);

        match entered.resumed.get() {
            Some(Destination::Original) => return DispatchResult::Passthrough,
            Some(Destination::Address(address)) => return DispatchResult::ResumeAt(address),
            // The callback wasn't called, for all that it has one pointer
            // per argument: the call goes on as it was made.
            None if called.is_err() => return DispatchResult::Passthrough,
            // The callback wrote a return value.
            None => {}
        }
        match &plan.returned {
            Returned::Nothing => DispatchResult::OverrideInt(0),
            Returned::ThroughPointer(_) => DispatchResult::OverrideInt(return_storage as u64),
            Returned::InRegisters(registers) => return_in_registers(regs, registers, &in_registers),
        }
    }
}

/// Have the trampoline return `value` in `registers`. It can load one
/// return register itself; for any set of them it resumes at code that
/// moves the value over from the argument registers, which it does load.
fn return_in_registers(
    regs: &SavedRegs,
    registers: &[(usize, ReturnRegister)],
    value: &[u64; RETURN_BUFFER_WORDS],
) -> DispatchResult {
    for &(offset, register) in registers {
        // SAFETY: the plan keeps every offset 8 bytes inside the value.
        let word = unsafe {
            value
                .as_ptr()
                .cast::<u8>()
                .add(offset)
                .cast::<u64>()
                .read_unaligned()
        };
        match register {
            ReturnRegister::Integer(n) => regs.write_int(n, word),
            ReturnRegister::Sse(n) => regs.write_f64(n, f64::from_bits(word)),
        }
    }
    let return_arguments = match regs.convention() {
        RegisterConvention::SysV64 => return_arguments_sysv as *const () as usize,
        RegisterConvention::Win64 => return_arguments_win64 as *const () as usize,
    };
    DispatchResult::ResumeAt(return_arguments)
}

/// Returns to the caller with the first two System V integer argument
/// registers as `rax` and `rdx`. The first two SSE argument registers are
/// the SSE return registers already.
#[unsafe(naked)]
extern "sysv64" fn return_arguments_sysv() {
    core::arch::naked_asm!("mov rax, rdi", "mov rdx, rsi", "ret");
}

/// Returns to the caller with the first Windows x64 integer argument
/// register as `rax`. The first SSE argument register is the SSE return
/// register already.
#[unsafe(naked)]
extern "win64" fn return_arguments_win64() {
    core::arch::naked_asm!("mov rax, rcx", "ret");
}

#[cfg(test)]
mod tests {
    use native::{Struct, Type};

    use super::*;

    fn plan(conv: CallConv, args: Vec<Type>, ret: Type) -> Option<ResumePlan> {
        let signature = Signature::builder()
            .conv(conv)
            .args(args)
            .ret(ret)
            .build()
            .unwrap();
        ResumePlan::new(&signature, Flavor::host())
    }

    fn structure(fields: Vec<Type>) -> Type {
        Struct::builder().fields(fields).build().into()
    }

    #[test]
    fn stack_arguments_start_past_the_return_address_and_shadow_space() {
        let sysv = plan(CallConv::SysV64, vec![Type::I64; 7], Type::Void).unwrap();
        assert_eq!(sysv.stack_arguments, 8);
        assert!(matches!(
            sysv.arguments[6],
            Argument::OnStack { offset: 0, size: 8 }
        ));
        let win64 = plan(CallConv::Win64, vec![Type::I64; 6], Type::Void).unwrap();
        assert_eq!(win64.stack_arguments, 8 + 32);
        assert!(matches!(
            win64.arguments[5],
            Argument::OnStack { offset: 8, size: 8 }
        ));
    }

    #[test]
    fn a_struct_is_gathered_from_its_registers_or_read_where_it_lies() {
        let mixed = structure(vec![Type::I64, Type::F64]);
        let large = structure(vec![Type::I64; 3]);
        let sysv = plan(
            CallConv::SysV64,
            vec![Type::I32, mixed.clone(), large.clone()],
            Type::Void,
        )
        .unwrap();
        // The scalar takes one word of copy, the mixed struct the next two.
        let Argument::InParts { copy: 1, parts } = &sysv.arguments[1] else {
            panic!("{:?}", sysv.arguments[1]);
        };
        assert_eq!(
            [parts[0].place, parts[1].place],
            [Place::Integer(1), Place::Sse(0)]
        );
        assert_eq!(sysv.copy_words, 3);
        assert!(matches!(
            sysv.arguments[2],
            Argument::OnStack {
                offset: 0,
                size: 24
            }
        ));

        let win64 = plan(CallConv::Win64, vec![Type::I32, large], Type::Void).unwrap();
        assert!(matches!(
            win64.arguments[1],
            Argument::ByReference {
                pointer: Place::Integer(1),
                size: 24
            }
        ));
    }

    #[test]
    fn narrow_signed_integers_are_sign_extended() {
        let plan = plan(CallConv::SysV64, vec![Type::I16, Type::U16], Type::Void).unwrap();
        let extended = |argument: &Argument| match argument {
            Argument::InParts { parts, .. } => (parts[0].size, parts[0].sign_extended),
            other => panic!("{other:?}"),
        };
        assert_eq!(extended(&plan.arguments[0]), (2, true));
        assert_eq!(extended(&plan.arguments[1]), (2, false));
    }

    #[test]
    fn return_values_come_back_in_registers_or_through_a_pointer() {
        let mixed = structure(vec![Type::I64, Type::F64]);
        let large = structure(vec![Type::I64; 3]);
        let sysv = plan(CallConv::SysV64, vec![], mixed).unwrap();
        assert!(matches!(
            &sysv.returned,
            Returned::InRegisters(registers) if matches!(
                registers[..],
                [(0, ReturnRegister::Integer(0)), (8, ReturnRegister::Sse(0))]
            )
        ));
        let through = plan(CallConv::SysV64, vec![], large.clone()).unwrap();
        assert!(matches!(
            through.returned,
            Returned::ThroughPointer(Place::Integer(0))
        ));
        let win64 = plan(CallConv::Win64, vec![Type::I64], large).unwrap();
        assert!(matches!(
            win64.returned,
            Returned::ThroughPointer(Place::Integer(0))
        ));
        assert!(matches!(
            plan(CallConv::Win64, vec![], Type::Void).unwrap().returned,
            Returned::Nothing
        ));
    }

    #[test]
    fn the_32_bit_conventions_have_no_plan() {
        for conv in [
            CallConv::Cdecl,
            CallConv::Stdcall,
            CallConv::Fastcall,
            CallConv::Thiscall,
        ] {
            assert!(plan(conv, vec![Type::I32], Type::I32).is_none(), "{conv:?}");
        }
    }
}
