#![cfg(feature = "reflect")]
//! The `reflect` feature derives `facet::Facet` on hooking's dispatch types
//! and on the types it re-exports from stubbing.

use facet::Facet;

fn assert_facet<'a, T: Facet<'a>>() {}

#[test]
fn types_are_reflected() {
    #[cfg(target_arch = "x86_64")]
    {
        assert_facet::<hooking::DispatchResult>();
        assert_facet::<hooking::CallResult>();
        assert_facet::<hooking::ArgClass>();
        assert_facet::<hooking::ReturnClass>();
        assert_facet::<hooking::ArgValue>();
        assert_facet::<hooking::ReturnValue>();
        assert_facet::<hooking::Outcome>();
    }
    assert_facet::<hooking::mem::Protection>();
}

#[test]
fn roots_are_exposed() {
    let names: Vec<&str> = hooking::reflect::roots()
        .iter()
        .map(|shape| shape.type_identifier)
        .collect();
    #[cfg(target_arch = "x86_64")]
    assert_eq!(
        names,
        [
            "DispatchResult",
            "CallResult",
            "ArgClass",
            "ReturnClass",
            "ArgValue",
            "ReturnValue",
            "Outcome",
            "RegisterConvention",
        ]
    );
    #[cfg(target_arch = "x86")]
    assert!(names.is_empty());
}
