//! Compile-time reflection via [`facet`], for registering hooking's types
//! with an external consumer such as a scripting runtime or inspector.
//! Enabled by the `reflect` feature.
//!
//! A save-registers dispatch returns a
//! [`DispatchResult`](crate::DispatchResult), and calling the original
//! from one gives a [`CallResult`](crate::CallResult); both derive
//! [`facet::Facet`] (on x86_64, where save-registers hooks exist), so a
//! scripting runtime can return and read them as native values. So do the
//! [`Call`](crate::Call) detour's types: the [`ArgClass`](crate::ArgClass) and
//! [`ReturnClass`](crate::ReturnClass) a signature is built from, the
//! [`ArgValue`](crate::ArgValue)/[`ReturnValue`](crate::ReturnValue) it reads
//! and writes, the [`Outcome`](crate::Outcome) it returns, and the
//! [`RegisterConvention`](crate::RegisterConvention) of the hooked code. A consumer
//! starts from the shapes in [`roots`].
//!
//! The feature also enables `stubbing`'s, so the types hooking re-exports
//! from it (such as [`Protection`](crate::mem::Protection)) are reflected
//! too; their roots are in `stubbing::reflect::roots()`.
//!
//! Hooks themselves aren't reflected: they own placed code and patches.
//!
//! ```
//! let names: Vec<&str> = hooking::reflect::roots()
//!     .iter()
//!     .map(|shape| shape.type_identifier)
//!     .collect();
//! # #[cfg(target_arch = "x86_64")]
//! assert_eq!(
//!     names,
//!     [
//!         "DispatchResult",
//!         "CallResult",
//!         "ArgClass",
//!         "ReturnClass",
//!         "ArgValue",
//!         "ReturnValue",
//!         "Outcome",
//!         "RegisterConvention",
//!     ]
//! );
//! ```

use facet::Shape;

/// The shapes of hooking's own reflected types. Empty on x86, which has no
/// save-registers hooks.
pub fn roots() -> &'static [&'static Shape] {
    &[
        #[cfg(target_arch = "x86_64")]
        <crate::DispatchResult as facet::Facet>::SHAPE,
        #[cfg(target_arch = "x86_64")]
        <crate::CallResult as facet::Facet>::SHAPE,
        #[cfg(target_arch = "x86_64")]
        <crate::ArgClass as facet::Facet>::SHAPE,
        #[cfg(target_arch = "x86_64")]
        <crate::ReturnClass as facet::Facet>::SHAPE,
        #[cfg(target_arch = "x86_64")]
        <crate::ArgValue as facet::Facet>::SHAPE,
        #[cfg(target_arch = "x86_64")]
        <crate::ReturnValue as facet::Facet>::SHAPE,
        #[cfg(target_arch = "x86_64")]
        <crate::Outcome as facet::Facet>::SHAPE,
        #[cfg(target_arch = "x86_64")]
        <crate::RegisterConvention as facet::Facet>::SHAPE,
    ]
}
