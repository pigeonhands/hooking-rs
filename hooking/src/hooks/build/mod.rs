//! Building hooks: [`HookTarget`] (where to hook), [`HookBuilder`] (which
//! original slot to fill, which writer to use), [`HookWriter`] (the arena and patcher a hook is
//! written with), and the one-call free functions.

pub(in crate::hooks) mod builder;
pub(in crate::hooks) mod free_fns;
pub(in crate::hooks) mod target;
pub(in crate::hooks) mod writer;
