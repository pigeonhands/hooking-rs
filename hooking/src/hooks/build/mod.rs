//! Building hooks: [`HookBuilder`] (where to hook, which original slot to
//! fill, which writer to use), [`HookWriter`] (the arena and patcher a hook is
//! written with), and the one-call free functions.

pub(in crate::hooks) mod builder;
pub(in crate::hooks) mod free_fns;
pub(in crate::hooks) mod writer;
