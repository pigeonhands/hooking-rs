//! `#[mini_hook]`: replace a library function outright.
//!
//! Like `#[hook]`, but creates a `MiniHook`, so the target jumps straight to
//! the annotated function and the original can't be called. glibc's
//! `getpid` is only a few instructions long, a good fit for a mini hook.
//! `std::process::id` calls it, so Rust code sees the fake pid too.

#[cfg(target_os = "linux")]
mod example {
    use hooking::mini_hook;

    /// `#[mini_hook]` copies these types into a generated module, so they
    /// are written as full paths.
    #[mini_hook(method = "getpid")]
    extern "C" fn fake_getpid() -> std::ffi::c_int {
        1234
    }

    pub fn main() {
        println!("before hooking: pid {}", std::process::id());

        unsafe { fake_getpid::enable_hook().unwrap() };
        println!("hooked: pid {}", std::process::id());

        unsafe { fake_getpid::disable_hook().unwrap() };
        println!("unhooked: pid {}", std::process::id());
    }
}

#[cfg(target_os = "linux")]
fn main() {
    example::main();
}

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("this example needs linux");
}
