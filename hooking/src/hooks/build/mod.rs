//! Building hooks: [`HookBuilder`] (where to hook, which original slot to
//! fill, which writer to use), [`HookWriter`] (the arena and patcher a hook is
//! written with), the one-call free functions, and [`PlacedCode`], the code a
//! hook places.

pub(in crate::hooks) mod builder;
pub(in crate::hooks) mod free_fns;
pub(in crate::hooks) mod placed_code;
pub(in crate::hooks) mod writer;
