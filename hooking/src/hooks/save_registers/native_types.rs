//! `native`'s types and values as the argument and return registers of a
//! save-registers hook: which class a type has, and what a register of that
//! class holds as a value of the type.

use native::{Struct, StructValue, Type, Value};

use super::call::{ArgValue, ReturnValue};
use super::convention::RegisterConvention;
use super::signature::{ArgClass, ArgSlot, ReturnClass, Signature};

/// The one struct an [`ArgClass::IntPair`] holds.
fn integer_pair() -> Struct {
    Struct::builder().fields([Type::U64, Type::U64]).build()
}

impl ArgClass {
    /// The class of an argument of the native type `ty`: `None` for
    /// [`Type::Void`], and for every struct but one of two `uint64_t`s
    /// ([`IntPair`](Self::IntPair)). Other structs may be split between
    /// registers of both sets, share one, or go on the stack, which no class
    /// describes.
    ///
    /// ```
    /// use hooking::ArgClass;
    /// use hooking::native::{Struct, Type};
    ///
    /// assert_eq!(ArgClass::of(&Type::I8), Some(ArgClass::Int));
    /// assert_eq!(ArgClass::of(&Type::Pointer), Some(ArgClass::Ptr));
    /// assert_eq!(ArgClass::of(&Type::F32), Some(ArgClass::F32));
    ///
    /// let decimal = Struct::builder().fields([Type::U64, Type::U64]).build();
    /// assert_eq!(ArgClass::of(&decimal.into()), Some(ArgClass::IntPair));
    /// let vector = Struct::builder().fields([Type::F32, Type::F32, Type::F32]).build();
    /// assert_eq!(ArgClass::of(&vector.into()), None);
    /// ```
    #[cfg_attr(docsrs, doc(cfg(feature = "native")))]
    pub fn of(ty: &Type) -> Option<Self> {
        match ty {
            Type::I8
            | Type::U8
            | Type::I16
            | Type::U16
            | Type::I32
            | Type::U32
            | Type::I64
            | Type::U64 => Some(Self::Int),
            Type::Pointer => Some(Self::Ptr),
            Type::F32 => Some(Self::F32),
            Type::F64 => Some(Self::F64),
            Type::Struct(ty) if *ty == integer_pair() => Some(Self::IntPair),
            Type::Void | Type::Struct(_) => None,
            // A kind of type `native` adds later.
            _ => None,
        }
    }
}

impl ReturnClass {
    /// The class of a function returning the native type `ty`: `None` for a
    /// struct, which is returned in up to two registers or through a hidden
    /// pointer.
    ///
    /// ```
    /// use hooking::ReturnClass;
    /// use hooking::native::Type;
    ///
    /// assert_eq!(ReturnClass::of(&Type::Void), Some(ReturnClass::Void));
    /// assert_eq!(ReturnClass::of(&Type::U16), Some(ReturnClass::Int));
    /// assert_eq!(ReturnClass::of(&Type::F64), Some(ReturnClass::F64));
    /// ```
    #[cfg_attr(docsrs, doc(cfg(feature = "native")))]
    pub fn of(ty: &Type) -> Option<Self> {
        match ty {
            Type::Void => Some(Self::Void),
            Type::I8
            | Type::U8
            | Type::I16
            | Type::U16
            | Type::I32
            | Type::U32
            | Type::I64
            | Type::U64 => Some(Self::Int),
            Type::Pointer => Some(Self::Ptr),
            Type::F32 => Some(Self::F32),
            Type::F64 => Some(Self::F64),
            Type::Struct(_) => None,
            // A kind of type `native` adds later.
            _ => None,
        }
    }
}

impl ArgValue {
    /// What this register holds as an argument of the native type `ty`: an
    /// integer narrower than the register is its low bits, as the rest of
    /// the register is anything the caller left there. `None` if an argument
    /// of that type isn't in a register of this kind, a `float` in a
    /// [`F64`](Self::F64) included, as the two are different bits.
    ///
    /// ```
    /// use hooking::ArgValue;
    /// use hooking::native::{Type, Value};
    ///
    /// let register = ArgValue::Int(0xdead_beef_0000_00ff);
    /// assert_eq!(register.to_native(&Type::I8), Some(Value::I8(-1)));
    /// assert_eq!(register.to_native(&Type::U32), Some(Value::U32(255)));
    /// assert_eq!(register.to_native(&Type::F64), None);
    /// ```
    #[cfg_attr(docsrs, doc(cfg(feature = "native")))]
    pub fn to_native(self, ty: &Type) -> Option<Value> {
        match self {
            Self::Int(bits) => integer(bits, ty),
            Self::Ptr(address) => integer(address as u64, ty),
            Self::F32(value) => (*ty == Type::F32).then_some(Value::F32(value)),
            Self::F64(value) => (*ty == Type::F64).then_some(Value::F64(value)),
            Self::IntPair(halves) => match ty {
                Type::Struct(ty) if *ty == integer_pair() => {
                    let bytes = halves.map(u64::to_ne_bytes).concat();
                    StructValue::new(ty.clone(), bytes).ok().map(Value::Struct)
                }
                // A struct of another shape isn't what the halves are.
                _ => None,
            },
        }
    }

    /// `value` as the register of its argument holds it, in the variant of
    /// its type's class ([`ArgClass::of`]): an integer is extended to the
    /// whole register by its sign. `None` for a value whose type has none.
    ///
    /// ```
    /// use hooking::ArgValue;
    /// use hooking::native::Value;
    ///
    /// assert_eq!(ArgValue::from_native(&Value::I32(-1)), Some(ArgValue::Int(u64::MAX)));
    /// assert_eq!(ArgValue::from_native(&Value::F32(1.5)), Some(ArgValue::F32(1.5)));
    /// assert_eq!(ArgValue::from_native(&Value::Void), None);
    /// ```
    #[cfg_attr(docsrs, doc(cfg(feature = "native")))]
    pub fn from_native(value: &Value) -> Option<Self> {
        match value {
            Value::F32(value) => Some(Self::F32(*value)),
            Value::F64(value) => Some(Self::F64(*value)),
            Value::Ptr(address) => Some(Self::Ptr(*address as usize)),
            Value::Struct(value) if *value.ty() == integer_pair() => {
                let (halves, _) = value.bytes().as_chunks::<8>();
                let &[low, high] = halves else { return None };
                Some(Self::IntPair([low, high].map(u64::from_ne_bytes)))
            }
            Value::Void | Value::Struct(_) => None,
            // `None` too for a kind of value `native` adds later.
            integer => integer.as_i64().map(|bits| Self::Int(bits as u64)),
        }
    }
}

impl ReturnValue {
    /// What a function returning the native type `ty` returned in this
    /// register: an integer narrower than the register is its low bits.
    /// `None` if a value of that type isn't returned in a register of this
    /// kind.
    ///
    /// ```
    /// use hooking::ReturnValue;
    /// use hooking::native::{Type, Value};
    ///
    /// // `al` holds the bool; the rest of `rax` is left over.
    /// let register = ReturnValue::Int(0x7fff_1234_5601);
    /// assert_eq!(register.to_native(&Type::U8), Some(Value::U8(1)));
    /// assert_eq!(ReturnValue::Void.to_native(&Type::Void), Some(Value::Void));
    /// assert_eq!(ReturnValue::Void.to_native(&Type::U8), None);
    /// ```
    #[cfg_attr(docsrs, doc(cfg(feature = "native")))]
    pub fn to_native(self, ty: &Type) -> Option<Value> {
        match self {
            Self::Void => (*ty == Type::Void).then_some(Value::Void),
            Self::Int(bits) => integer(bits, ty),
            Self::Ptr(address) => integer(address as u64, ty),
            Self::F32(value) => (*ty == Type::F32).then_some(Value::F32(value)),
            Self::F64(value) => (*ty == Type::F64).then_some(Value::F64(value)),
        }
    }

    /// `value` as a function returns it, in the variant of its type's class
    /// ([`ReturnClass::of`]): an integer is extended to the whole register
    /// by its sign. `None` for a struct, which no single register returns.
    ///
    /// ```
    /// use hooking::ReturnValue;
    /// use hooking::native::Value;
    ///
    /// assert_eq!(ReturnValue::from_native(&Value::U8(7)), Some(ReturnValue::Int(7)));
    /// assert_eq!(ReturnValue::from_native(&Value::Void), Some(ReturnValue::Void));
    /// ```
    #[cfg_attr(docsrs, doc(cfg(feature = "native")))]
    pub fn from_native(value: &Value) -> Option<Self> {
        match value {
            Value::Void => Some(Self::Void),
            Value::F32(value) => Some(Self::F32(*value)),
            Value::F64(value) => Some(Self::F64(*value)),
            Value::Ptr(address) => Some(Self::Ptr(*address as usize)),
            Value::Struct(_) => None,
            // `None` too for a kind of value `native` adds later.
            integer => integer.as_i64().map(|bits| Self::Int(bits as u64)),
        }
    }
}

/// The low bits of an integer register as an integer or pointer of type
/// `ty`; `None` for a type of another kind.
fn integer(bits: u64, ty: &Type) -> Option<Value> {
    if !ty.is_integer() {
        return None;
    }
    Value::from_int(ty, bits.into())
}

/// Why [`Signature::from_native`] has no register signature for a native
/// one: a hook that saves registers can't read or return all of it. A
/// native hook ([`HookBuilder::detour_native`](crate::HookBuilder::detour_native))
/// can.
#[cfg_attr(docsrs, doc(cfg(feature = "native")))]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum NotInRegisters {
    /// An argument's type has no [`ArgClass`]: a struct passed by value.
    #[error("argument {index}, a `{ty}`, isn't passed in a register of its own")]
    Argument {
        /// Which argument it is, from 0.
        index: usize,
        /// Its type.
        ty: Type,
    },
    /// An argument is passed on the stack, as the registers are taken.
    #[error("argument {index} is passed on the stack, which isn't saved")]
    ArgumentOnStack {
        /// Which argument it is, from 0.
        index: usize,
    },
    /// The return type has no [`ReturnClass`]: a struct returned by value.
    #[error("a `{ty}` isn't returned in one register")]
    Return {
        /// The return type.
        ty: Type,
    },
    /// The function is variadic: its signature doesn't say what every call
    /// passes.
    #[error("a variadic function's arguments differ per call")]
    Variadic,
    /// The function follows a convention of 32-bit x86, which isn't a
    /// [`RegisterConvention`].
    #[error("{convention:?} is not an x86-64 calling convention")]
    Convention {
        /// The signature's convention.
        convention: native::CallConv,
    },
}

impl Signature {
    /// The register signature of a function with this native signature, in
    /// its convention: for
    /// [`HookBuilder::detour_save_registers_call`](crate::HookBuilder::detour_save_registers_call).
    /// Fails if any argument, or the return value, isn't wholly in registers
    /// that such a hook reads and writes.
    ///
    /// ```
    /// use hooking::native::{self, Type};
    /// use hooking::{ArgClass, NotInRegisters, ReturnClass, Signature};
    ///
    /// let of = |args: Vec<Type>| {
    ///     let signature = native::Signature::builder().args(args).ret(Type::F32).build()?;
    ///     Ok::<_, hooking::HookingError>(Signature::from_native(&signature)?)
    /// };
    /// let signature = of(vec![Type::Pointer, Type::I16])?;
    /// assert_eq!(signature.args(), [ArgClass::Ptr, ArgClass::Int]);
    /// assert_eq!(signature.return_class(), ReturnClass::F32);
    ///
    /// // More arguments than there are registers.
    /// assert!(of(vec![Type::I64; 9]).is_err());
    /// # Ok::<(), hooking::HookingError>(())
    /// ```
    #[cfg_attr(docsrs, doc(cfg(feature = "native")))]
    pub fn from_native(signature: &native::Signature) -> Result<Self, NotInRegisters> {
        let convention =
            RegisterConvention::of(signature.conv()).ok_or_else(|| NotInRegisters::Convention {
                convention: signature.conv(),
            })?;
        if signature.is_variadic() {
            return Err(NotInRegisters::Variadic);
        }
        let args = signature
            .args()
            .iter()
            .enumerate()
            .map(|(index, ty)| {
                ArgClass::of(ty).ok_or_else(|| NotInRegisters::Argument {
                    index,
                    ty: ty.clone(),
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let return_class =
            ReturnClass::of(signature.ret()).ok_or_else(|| NotInRegisters::Return {
                ty: signature.ret().clone(),
            })?;
        let signature = Self::with_convention(convention, args, return_class);
        match signature
            .slots()
            .iter()
            .position(|slot| *slot == ArgSlot::Stack)
        {
            Some(index) => Err(NotInRegisters::ArgumentOnStack { index }),
            None => Ok(signature),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use native::CallConv;

    const INTEGERS: [Type; 9] = [
        Type::I8,
        Type::U8,
        Type::I16,
        Type::U16,
        Type::I32,
        Type::U32,
        Type::I64,
        Type::U64,
        Type::Pointer,
    ];

    fn structure(fields: impl IntoIterator<Item = Type>) -> Type {
        Struct::builder().fields(fields).build().into()
    }

    /// Structs no class holds: smaller and larger than a pair, of the same
    /// size with other fields, and laid out in another way.
    fn other_structs() -> [Type; 7] {
        [
            structure([Type::U64]),
            structure(vec![Type::U64; 3]),
            structure([Type::F64, Type::F64]),
            structure([Type::U64, Type::F64]),
            structure([Type::U64, Type::U32]),
            structure([structure([Type::U64, Type::U64])]),
            Struct::builder()
                .fields([Type::U64, Type::U64])
                .align(16)
                .build()
                .into(),
        ]
    }

    #[test]
    fn a_class_is_only_for_a_type_its_registers_hold() {
        for ty in other_structs() {
            assert_eq!(ArgClass::of(&ty), None, "{ty}");
            assert_eq!(ReturnClass::of(&ty), None, "{ty}");
        }
        let pair = structure([Type::U64, Type::U64]);
        assert_eq!(ArgClass::of(&pair), Some(ArgClass::IntPair));
        assert_eq!(ReturnClass::of(&pair), None);
        assert_eq!(ArgClass::of(&Type::Void), None);
    }

    #[test]
    fn a_register_is_read_only_as_a_type_it_holds() {
        let registers = [
            ArgValue::Int(u64::MAX),
            ArgValue::Ptr(usize::MAX),
            ArgValue::F32(1.0),
            ArgValue::F64(1.0),
            ArgValue::IntPair([1, 2]),
        ];
        let pair = structure([Type::U64, Type::U64]);
        let types = INTEGERS
            .into_iter()
            .chain([Type::F32, Type::F64, Type::Void, pair])
            .chain(other_structs());
        for ty in types {
            for register in registers {
                let same_kind = match (register, ArgClass::of(&ty)) {
                    (ArgValue::Int(_) | ArgValue::Ptr(_), class) => {
                        matches!(class, Some(ArgClass::Int | ArgClass::Ptr))
                    }
                    (ArgValue::F32(_), class) => class == Some(ArgClass::F32),
                    (ArgValue::F64(_), class) => class == Some(ArgClass::F64),
                    (ArgValue::IntPair(_), class) => class == Some(ArgClass::IntPair),
                };
                let value = register.to_native(&ty);
                assert_eq!(value.is_some(), same_kind, "{register:?} as {ty}");
                if let Some(value) = value {
                    assert_eq!(value.ty(), ty);
                }
            }
        }
    }

    #[test]
    fn integers_go_through_a_register_at_every_width() {
        for ty in INTEGERS {
            for number in [0i128, 1, 0x7f, -1, -128] {
                let value = Value::from_int(&ty, number).unwrap();
                let argument = ArgValue::from_native(&value).unwrap();
                assert_eq!(argument.to_native(&ty), Some(value.clone()));
                let returned = ReturnValue::from_native(&value).unwrap();
                assert_eq!(returned.to_native(&ty), Some(value));
            }
        }
        // A negative number fills the register, a large unsigned one keeps
        // its bits.
        assert_eq!(
            ArgValue::from_native(&Value::I16(-2)),
            Some(ArgValue::Int(u64::MAX - 1))
        );
        assert_eq!(
            ReturnValue::from_native(&Value::U64(u64::MAX)),
            Some(ReturnValue::Int(u64::MAX))
        );
        assert_eq!(
            ReturnValue::from_native(&Value::U32(u32::MAX)),
            Some(ReturnValue::Int(u32::MAX.into()))
        );
    }

    #[test]
    fn a_pair_keeps_its_halves_and_other_structs_are_refused() {
        let halves = [0x0102_0304_0506_0708, u64::MAX];
        let pair = ArgValue::IntPair(halves);
        let value = pair.to_native(&structure([Type::U64, Type::U64])).unwrap();
        let Value::Struct(fields) = &value else {
            panic!("{value:?}");
        };
        assert_eq!(fields.field(0).unwrap(), Value::U64(halves[0]));
        assert_eq!(fields.field(1).unwrap(), Value::U64(halves[1]));
        assert_eq!(ArgValue::from_native(&value), Some(pair));
        assert_eq!(ReturnValue::from_native(&value), None);

        for ty in other_structs() {
            let Type::Struct(ty) = ty else { unreachable!() };
            let value = Value::Struct(StructValue::zeroed(ty));
            assert_eq!(ArgValue::from_native(&value), None, "{value:?}");
        }
    }

    fn register_signature(
        conv: CallConv,
        args: Vec<Type>,
        ret: Type,
    ) -> Result<Signature, NotInRegisters> {
        let signature = native::Signature::builder()
            .conv(conv)
            .args(args)
            .ret(ret)
            .build()
            .unwrap();
        Signature::from_native(&signature)
    }

    #[test]
    fn a_native_signature_keeps_its_convention() {
        let pair = structure([Type::U64, Type::U64]);
        let args = vec![Type::I32, Type::F64, pair];
        let sysv = register_signature(CallConv::SysV64, args.clone(), Type::Void).unwrap();
        assert_eq!(sysv.convention(), RegisterConvention::SysV64);
        assert_eq!(
            sysv.slots(),
            [ArgSlot::Int(0), ArgSlot::Sse(0), ArgSlot::IntPair(1)]
        );
        let win64 = register_signature(CallConv::Win64, args, Type::Void).unwrap();
        assert_eq!(win64.convention(), RegisterConvention::Win64);
        assert_eq!(
            win64.slots(),
            [ArgSlot::Int(0), ArgSlot::Sse(1), ArgSlot::IntPairByRef(2)]
        );
    }

    #[test]
    fn what_is_not_in_registers_is_named() {
        let vector = structure(vec![Type::F32; 3]);
        assert_eq!(
            register_signature(
                CallConv::SysV64,
                vec![Type::I32, vector.clone()],
                Type::Void
            ),
            Err(NotInRegisters::Argument {
                index: 1,
                ty: vector.clone()
            })
        );
        assert_eq!(
            register_signature(CallConv::SysV64, vec![], vector.clone()),
            Err(NotInRegisters::Return { ty: vector })
        );
        for (conv, count) in [(CallConv::SysV64, 6), (CallConv::Win64, 4)] {
            assert!(register_signature(conv, vec![Type::I64; count], Type::Void).is_ok());
            assert_eq!(
                register_signature(conv, vec![Type::I64; count + 1], Type::Void),
                Err(NotInRegisters::ArgumentOnStack { index: count })
            );
        }
        // One register is left, so the pair goes on the stack whole.
        let mut args = vec![Type::I64; 5];
        args.push(structure([Type::U64, Type::U64]));
        assert_eq!(
            register_signature(CallConv::SysV64, args, Type::Void),
            Err(NotInRegisters::ArgumentOnStack { index: 5 })
        );
        assert_eq!(
            register_signature(CallConv::Stdcall, vec![], Type::Void),
            Err(NotInRegisters::Convention {
                convention: CallConv::Stdcall
            })
        );
        let printf = native::Signature::builder()
            .arg(Type::Pointer)
            .variadic()
            .build()
            .unwrap();
        assert_eq!(
            Signature::from_native(&printf),
            Err(NotInRegisters::Variadic)
        );
    }
}
