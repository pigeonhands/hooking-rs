use std::ffi::CString;

// lib.rs of proc macro crate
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
    /// A `hooking::MiniHook`, which replaces the function outright.
    Mini,
}

/// Hook `method` in `lib` (or any loaded module) with the annotated function,
/// using a `hooking::Hook`. Generates a module of the same name with
/// `original_function`, `enable_hook`, `disable_hook` and `get_hook`.
#[proc_macro_attribute]
pub fn hook(attr: TokenStream, item: TokenStream) -> TokenStream {
    expand(attr, item, Kind::Hook)
}

/// Like `#[hook]`, but uses a `hooking::MiniHook`: the target jumps straight
/// to the annotated function, and the original can't be called, so the
/// generated module has no `original_function`.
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
    let vis = &func.vis;

    let func_name = &func.sig.ident;
    let ctor_name = quote::format_ident!("__hook_register_{}", func_name);

    let target_method = Literal::c_string(&CString::new(args.method).unwrap());
    let target_lib = if let Some(lib) = args.lib {
        let lib = Literal::c_string(&CString::new(lib).unwrap());
        quote! { Some(#lib) }
    } else {
        quote! { None }
    };

    let inputs: Vec<_> = func
        .sig
        .inputs
        .iter()
        .map(|arg| match arg {
            syn::FnArg::Typed(pat_type) => &*pat_type.ty,
            syn::FnArg::Receiver(_) => panic!("hook function cannot have self"),
        })
        .collect();

    let output = &func.sig.output;
    let abi = &func.sig.abi;

    let fn_ptr_type = quote! {
        #abi fn(#(#inputs),*) #output
    };

    let hook_type = match kind {
        Kind::Hook => quote! { ::hooking::Hook<'static> },
        Kind::Mini => quote! { ::hooking::MiniHook<'static> },
    };

    let original_function = match kind {
        Kind::Hook => quote! {
            /// The hooked function's original code, which can be called while
            /// the hook is applied.
            ///
            /// This will return None if the hook failed to be created.
            pub unsafe fn original_function() -> Option<FunctionSignature> {
                __macro_support::original_function(&__HOOK).map(|f| {
                    std::mem::transmute(f.as_ptr())
                })
            }
        },
        Kind::Mini => quote! {},
    };

    let macro_out = quote! {
        #func


        #vis mod #func_name {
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

            pub fn get_hook() -> Result<__macro_support::StaticHookGuard<#hook_type>> {
                unsafe { __macro_support::get_hook(&__HOOK) }
            }


            #[::hooking::__macro_support::ctor::ctor(unsafe, crate_path = ::hooking::__macro_support::ctor)]
            fn #ctor_name() {
                let ptr = super::#func_name as *mut u8;

                unsafe { ::hooking::__macro_support::init_hook(&__HOOK, #target_lib, #target_method, ptr) };
            }
        }


    };

    macro_out.into()
}
