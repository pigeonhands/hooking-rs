//! The attribute macros of the [`hooking`](https://docs.rs/hooking) crate:
//! [`#[hook]`](macro@hook) and [`#[mini_hook]`](macro@mini_hook) turn a
//! function into the detour of a named, exported function.
//!
//! Use them through `hooking` with its `macros` feature, which re-exports
//! them (the code they generate names `::hooking`):
//!
//! ```toml
//! [dependencies]
//! hooking = { version = "0.9", features = ["macros"] }
//! ```
//!
//! The annotated function stays as written, and a module of the same name
//! is generated beside it. The hook is created before `main` runs, and the
//! module drives it:
//!
//! | Item | What it does |
//! | --- | --- |
//! | `enable_hook()` | patch the target so calls run the function |
//! | `disable_hook()` | restore the target |
//! | `original_function()` | the target's original code, to call from the function (`None` if the hook wasn't created) |
//! | `init_error()` | why the hook wasn't created, if it wasn't |
//! | `get_hook()` | the hook itself, locked |
//! | `FunctionSignature` | the function's type, as a function pointer |
//!
//! ```
//! # #[cfg(target_os = "linux")] mod linux {
//! use std::ffi::c_long;
//!
//! use hooking::hook;
//!
//! unsafe extern "C" {
//!     fn labs(value: c_long) -> c_long;
//! }
//!
//! /// `labs`, but never more than 100.
//! #[hook(method = "labs")]
//! unsafe extern "C" fn capped_labs(value: c_long) -> c_long {
//!     let labs = unsafe { capped_labs::original_function() }.expect("the hook was created");
//!     unsafe { labs(value) }.min(100)
//! }
//!
//! pub fn main() {
//!     assert!(capped_labs::init_error().is_none());
//!     let call = std::hint::black_box(labs as unsafe extern "C" fn(c_long) -> c_long);
//!     assert_eq!(unsafe { call(-250) }, 250);
//!
//!     unsafe { capped_labs::enable_hook().unwrap() };
//!     assert_eq!(unsafe { call(-250) }, 100);
//!     assert_eq!(unsafe { call(-7) }, 7);
//!
//!     unsafe { capped_labs::disable_hook().unwrap() };
//!     assert_eq!(unsafe { call(-250) }, 250);
//! }
//! # }
//! # #[cfg(target_os = "linux")] fn main() { linux::main() }
//! # #[cfg(not(target_os = "linux"))] fn main() {}
//! ```
//!
//! Both macros take the name of the function to hook as `method`, and
//! optionally the library that exports it as `lib` (otherwise every loaded
//! module is searched):
//!
//! ```no_run
//! # #[cfg(windows)] mod windows {
//! use std::ffi::c_void;
//!
//! #[hooking::hook(lib = "user32.dll", method = "MessageBoxA")]
//! unsafe extern "system" fn message_box(
//!     window: *mut c_void,
//!     text: *const u8,
//!     caption: *const u8,
//!     kind: u32,
//! ) -> i32 {
//!     let original = unsafe { message_box::original_function() }.unwrap();
//!     unsafe { original(window, c"hooked".as_ptr().cast(), caption, kind) }
//! }
//! # }
//! # fn main() {}
//! ```
//!
//! The function needs the target's ABI (`extern "C"`, `extern "system"`, …)
//! and can't be generic, variadic, `async` or a method. It has to be written
//! in a module (not inside another function's body), and its parameter and
//! return types may be any that module can name.

use std::ffi::CString;

use darling::FromMeta;
use proc_macro::TokenStream;
use proc_macro2::Literal;
use quote::quote;
use syn::{ItemFn, parse_macro_input};

#[derive(FromMeta)]
#[darling(derive_syn_parse)]
struct HookArgs {
    lib: Option<String>,
    method: String,
}

/// Which kind of hook a macro creates.
enum Kind {
    /// A `hooking::Hook`, which can call the original function.
    Hook,
    /// A `hooking::MiniHook`, which has no trampoline.
    Mini,
}

/// Hook `method` in `lib` (or any loaded module) with the annotated function,
/// using a `hooking::Hook`. Generates a module of the same name with
/// `original_function`, `enable_hook`, `disable_hook`, `init_error` and
/// `get_hook`; see the [crate documentation](crate).
///
/// ```
/// # #[cfg(target_os = "linux")] mod linux {
/// use std::ffi::c_long;
///
/// #[hooking::hook(method = "labs")]
/// unsafe extern "C" fn negated_labs(value: c_long) -> c_long {
///     let labs = unsafe { negated_labs::original_function() }.unwrap();
///     -unsafe { labs(value) }
/// }
///
/// unsafe extern "C" {
///     fn labs(value: c_long) -> c_long;
/// }
///
/// pub fn main() {
///     unsafe { negated_labs::enable_hook().unwrap() };
///     let call = std::hint::black_box(labs as unsafe extern "C" fn(c_long) -> c_long);
///     assert_eq!(unsafe { call(5) }, -5);
///     unsafe { negated_labs::disable_hook().unwrap() };
/// }
/// # }
/// # #[cfg(target_os = "linux")] fn main() { linux::main() }
/// # #[cfg(not(target_os = "linux"))] fn main() {}
/// ```
#[proc_macro_attribute]
pub fn hook(attr: TokenStream, item: TokenStream) -> TokenStream {
    expand(attr, item, Kind::Hook)
}

/// Like [`#[hook]`](macro@hook), but uses a `hooking::MiniHook`: the target
/// jumps straight to the annotated function, with no trampoline, so
/// `hooking::original_function_ptr` isn't available in it. The generated
/// `original_function` still is.
///
/// ```
/// # #[cfg(target_os = "linux")] mod linux {
/// #[hooking::mini_hook(method = "getppid")]
/// unsafe extern "C" fn no_parent() -> i32 {
///     1
/// }
///
/// pub fn main() {
///     unsafe { no_parent::enable_hook().unwrap() };
///     assert_eq!(std::os::unix::process::parent_id(), 1);
///     unsafe { no_parent::disable_hook().unwrap() };
/// }
/// # }
/// # #[cfg(target_os = "linux")] fn main() { linux::main() }
/// # #[cfg(not(target_os = "linux"))] fn main() {}
/// ```
#[proc_macro_attribute]
pub fn mini_hook(attr: TokenStream, item: TokenStream) -> TokenStream {
    expand(attr, item, Kind::Mini)
}

fn expand(attr: TokenStream, item: TokenStream, kind: Kind) -> TokenStream {
    let args: HookArgs = match syn::parse(attr) {
        Ok(v) => v,
        Err(e) => {
            return e.to_compile_error().into();
        }
    };

    let func = parse_macro_input!(item as ItemFn);
    if let Err(error) = check_signature(&func.sig) {
        return error.to_compile_error().into();
    }
    let vis = &func.vis;

    let func_name = &func.sig.ident;
    let ctor_name = quote::format_ident!("__hook_register_{}", func_name);

    let c_string = |name: String| match CString::new(name) {
        Ok(name) => Ok(Literal::c_string(&name)),
        Err(_) => Err(syn::Error::new(
            proc_macro2::Span::call_site(),
            "a module or symbol name can't contain a NUL byte",
        )),
    };
    let target_method = match c_string(args.method) {
        Ok(method) => method,
        Err(error) => return error.to_compile_error().into(),
    };
    let target_lib = match args.lib.map(c_string).transpose() {
        Ok(Some(lib)) => quote! { Some(#lib) },
        Ok(None) => quote! { None },
        Err(error) => return error.to_compile_error().into(),
    };

    // check_signature refused receivers.
    let inputs: Vec<_> = func
        .sig
        .inputs
        .iter()
        .filter_map(|arg| match arg {
            syn::FnArg::Typed(pat_type) => Some(&*pat_type.ty),
            syn::FnArg::Receiver(_) => None,
        })
        .collect();

    let output = &func.sig.output;
    let abi = &func.sig.abi;
    let unsafety = &func.sig.unsafety;

    let fn_ptr_type = quote! {
        #unsafety #abi fn(#(#inputs),*) #output
    };

    let hook_type = match kind {
        Kind::Hook => quote! { ::hooking::Hook<'static> },
        Kind::Mini => quote! { ::hooking::MiniHook<'static> },
    };

    let original_function = quote! {
            /// The hooked function's original code, which can be called while
            /// the hook is applied.
            ///
            /// This will return None if the hook failed to be created.
            pub unsafe fn original_function() -> Option<FunctionSignature> {
                __macro_support::original_function(&__HOOK).map(|f| unsafe {
                    ::core::mem::transmute::<*mut ::core::ffi::c_void, FunctionSignature>(f.as_ptr())
                })
            }
    };

    let macro_out = quote! {
        #func


        #vis mod #func_name {
            // The signature's types are named as they are beside the
            // function; the two imports below win over anything this
            // brings in.
            #[allow(unused_imports)]
            use super::*;
            use ::hooking::error::Result;
            use ::hooking::__macro_support;

            static __HOOK: __macro_support::StaticHook<#hook_type> = __macro_support::StaticHook::new();

            pub type FunctionSignature = #fn_ptr_type;

            #original_function

            pub unsafe fn enable_hook() -> Result<()> {
                unsafe {__macro_support::enable_hook(&__HOOK) }
            }

            pub unsafe fn disable_hook() -> Result<()> {
                unsafe { __macro_support::disable_hook(&__HOOK) }
            }

            /// Why the hook couldn't be created when the program started,
            /// or `None` if it was (or the program hasn't got that far).
            pub fn init_error() -> Option<&'static ::hooking::error::HookingError> {
                __macro_support::init_error(&__HOOK)
            }

            /// The hook itself, locked.
            ///
            /// # Safety
            /// Applying or removing it through the guard must meet the
            /// requirements of `apply_hook` and `remove_hook`.
            pub unsafe fn get_hook() -> Result<__macro_support::StaticHookGuard<#hook_type>> {
                unsafe { __macro_support::get_hook(&__HOOK) }
            }


            #[::hooking::__macro_support::ctor::ctor(unsafe, crate_path = ::hooking::__macro_support::ctor)]
            fn #ctor_name() {
                let ptr = ::core::ptr::NonNull::new(super::#func_name as *mut ::core::ffi::c_void)
                    .expect("a function has an address");

                unsafe { ::hooking::__macro_support::init_hook(&__HOOK, #target_lib, #target_method, ptr) };
            }
        }


    };

    macro_out.into()
}

/// Refuse a function the hook can't stand in for: the target is a native
/// function, so the detour needs an explicit non-Rust ABI and a signature a
/// function pointer can name.
fn check_signature(sig: &syn::Signature) -> syn::Result<()> {
    let abi_name = sig.abi.as_ref().map(|abi| {
        abi.name
            .as_ref()
            .map_or("C".to_owned(), |name| name.value())
    });
    match abi_name.as_deref() {
        None | Some("Rust") => {
            return Err(syn::Error::new_spanned(
                sig.fn_token,
                "a hook function needs the target's ABI, such as `extern \"C\"` or \
                 `extern \"system\"`",
            ));
        }
        Some(_) => {}
    }
    if !sig.generics.params.is_empty() || sig.generics.where_clause.is_some() {
        return Err(syn::Error::new_spanned(
            &sig.generics,
            "a hook function can't be generic: it stands in for one native function",
        ));
    }
    if let Some(variadic) = &sig.variadic {
        return Err(syn::Error::new_spanned(
            variadic,
            "a hook function can't be variadic",
        ));
    }
    if let Some(syn::FnArg::Receiver(receiver)) = sig.inputs.first() {
        return Err(syn::Error::new_spanned(
            receiver,
            "a hook function can't take `self`",
        ));
    }
    if sig.asyncness.is_some() {
        return Err(syn::Error::new_spanned(
            sig.asyncness,
            "a hook function can't be async",
        ));
    }
    Ok(())
}
