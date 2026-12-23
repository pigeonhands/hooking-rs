//! `SlotHook::import` on a library whose imports the dynamic linker binds at
//! their first call. The libraries are compiled here, so the tests pass
//! without running where there is no C compiler.

#![cfg(all(target_os = "linux", target_env = "gnu"))]

use std::ffi::{CStr, CString, c_void};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicUsize, Ordering};

use hooking::{HookingError, SlotHook};
use stubbing::module::ModuleInfo;

type Function = extern "C" fn() -> i32;

/// Has two versions of one function; the later is the default.
const PROVIDER: &str = r#"
int provided_first(void) { return 1; }
int provided_second(void) { return 2; }
__asm__(".symver provided_first, provided@FIRST");
__asm__(".symver provided_second, provided@@SECOND");
"#;

const PROVIDER_VERSIONS: &str = "
FIRST { global: provided; local: *; };
SECOND { global: provided; } FIRST;
";

/// Calls the first version, `getppid`, and a function nothing has.
const IMPORTER: &str = r#"
int provided(void);
__asm__(".symver provided, provided@FIRST");
int getppid(void);
int absent(void);
int call_provided(void) { return provided(); }
int call_getppid(void) { return getppid(); }
int call_absent(void) { return absent(); }
"#;

/// Compile `source` to the shared library `library`. `None` if there is no
/// compiler (for the architecture of the tests, on x86).
fn compile(library: &Path, source: &str, arguments: &[&str]) -> Option<()> {
    let source_file = library.with_extension("c");
    std::fs::write(&source_file, source).unwrap();
    let compiler = std::env::var_os("CC").unwrap_or_else(|| "cc".into());
    let output = Command::new(compiler)
        .args(["-shared", "-fPIC", "-fplt", "-Wl,-z,lazy"])
        .arg(if cfg!(target_arch = "x86") {
            "-m32"
        } else {
            "-m64"
        })
        .arg("-o")
        .args([library, &source_file])
        .args(arguments)
        .output();
    let output = match output {
        Ok(output) => output,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            eprintln!("skipping: no C compiler");
            return None;
        }
        Err(error) => panic!("{error}"),
    };
    let message = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() && cfg!(target_arch = "x86") {
        eprintln!("skipping: the C compiler makes no x86 libraries: {message}");
        return None;
    }
    assert!(output.status.success(), "{message}");
    Some(())
}

/// A library with lazily bound imports, loaded for the rest of the process.
struct Importer {
    path: CString,
    handle: NonNull<c_void>,
}

impl Importer {
    /// `name` keeps the files of each test apart.
    fn load(name: &str) -> Option<Self> {
        if std::env::var_os("LD_BIND_NOW").is_some() {
            eprintln!("skipping: LD_BIND_NOW turns lazy binding off");
            return None;
        }
        let directory: PathBuf = [env!("CARGO_TARGET_TMPDIR"), "lazy_import", name]
            .iter()
            .collect();
        std::fs::create_dir_all(&directory).unwrap();
        let versions = directory.join("versions");
        std::fs::write(&versions, PROVIDER_VERSIONS).unwrap();
        let provider = directory.join("libprovider.so");
        let version_script = format!("-Wl,--version-script={}", versions.display());
        compile(&provider, PROVIDER, &[&version_script])?;
        let library = directory.join("libimporter.so");
        // Named by its path, the provider is found there again.
        compile(&library, IMPORTER, &[provider.to_str().unwrap()])?;

        let path = CString::new(library.to_str().unwrap()).unwrap();
        // SAFETY: loading the library runs nothing of its own.
        let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL) };
        let handle = NonNull::new(handle).expect("the library loads");
        Some(Self { path, handle })
    }

    fn info(&self) -> ModuleInfo {
        ModuleInfo::find(self.path.to_str().unwrap()).unwrap()
    }

    fn function(&self, name: &CStr) -> Function {
        // SAFETY: every function the library exports has this type.
        unsafe {
            let address = libc::dlsym(self.handle.as_ptr(), name.as_ptr());
            assert!(!address.is_null());
            std::mem::transmute::<*mut c_void, Function>(address)
        }
    }

    /// The slot of the import `name`, checked to be unbound.
    fn unbound_slot(&self, name: &CStr) -> NonNull<*const c_void> {
        let info = self.info();
        // SAFETY: the library stays loaded.
        let slot = unsafe { info.import_slot(None, name.to_str().unwrap()) }.unwrap();
        // SAFETY: an import slot is a mapped, aligned pointer.
        let held = unsafe { slot.read() };
        assert!(info.contains(held as usize), "{name:?} is bound");
        slot
    }

    fn hook(&self, name: &CStr, detour: Function) -> hooking::Result<SlotHook> {
        let detour = NonNull::new(detour as *mut c_void).unwrap();
        // SAFETY: every import hooked here has the type `Function`.
        unsafe { SlotHook::import(Some(&self.path), None, name, detour) }
    }
}

/// Hook the import `name`, which `caller` calls, with a detour that adds 100
/// to what the original returns, found through `original`.
fn check_hook(
    importer: &Importer,
    name: &CStr,
    caller: &CStr,
    detour: Function,
    original: &AtomicUsize,
) {
    let slot = importer.unbound_slot(name);
    let call = importer.function(caller);
    let mut hook = importer.hook(name, detour).unwrap();
    let function = hook.original_function().as_ptr();
    original.store(function as usize, Ordering::Release);

    unsafe { hook.apply_hook().unwrap() };
    let hooked = call();
    // The original has run now, and the slot still leads to the detour.
    assert_eq!(unsafe { slot.read() }, detour as *const c_void);
    assert_eq!(call(), hooked);
    unsafe { hook.remove_hook().unwrap() };
    assert_eq!(call(), hooked - 100);
    // The original is the function, not the library's stub for it.
    assert!(!importer.info().contains(function as usize));
    assert_eq!(unsafe { slot.read() }, function.cast_const());
}

#[test]
fn the_detour_keeps_running_after_the_first_call_of_the_original() {
    static GETPPID: AtomicUsize = AtomicUsize::new(0);
    extern "C" fn detour() -> i32 {
        // SAFETY: set to the original before the hook is applied.
        let original: Function = unsafe { std::mem::transmute(GETPPID.load(Ordering::Acquire)) };
        original() + 100
    }
    let Some(importer) = Importer::load("libc") else {
        return;
    };
    check_hook(&importer, c"getppid", c"call_getppid", detour, &GETPPID);
    assert_eq!(
        importer.function(c"call_getppid")(),
        std::os::unix::process::parent_id() as i32
    );
}

/// The function is only in a library that this one needs, which other modules
/// don't see, and in a version that isn't the default.
#[test]
fn the_original_is_what_the_linker_would_have_bound() {
    static PROVIDED: AtomicUsize = AtomicUsize::new(0);
    extern "C" fn detour() -> i32 {
        // SAFETY: set to the original before the hook is applied.
        let original: Function = unsafe { std::mem::transmute(PROVIDED.load(Ordering::Acquire)) };
        original() + 100
    }
    let Some(importer) = Importer::load("versioned") else {
        return;
    };
    check_hook(&importer, c"provided", c"call_provided", detour, &PROVIDED);
    assert_eq!(importer.function(c"call_provided")(), 1);

    // Bound now, it is hooked as any import is.
    let mut hook = importer.hook(c"provided", detour).unwrap();
    unsafe { hook.apply_hook().unwrap() };
    assert_eq!(importer.function(c"call_provided")(), 101);
    unsafe { hook.remove_hook().unwrap() };
}

#[test]
fn an_import_nothing_provides_is_refused() {
    extern "C" fn detour() -> i32 {
        100
    }
    let Some(importer) = Importer::load("absent") else {
        return;
    };
    let slot = importer.unbound_slot(c"absent");
    let stub = unsafe { slot.read() };
    let refused = importer.hook(c"absent", detour);
    assert!(
        matches!(
            refused,
            Err(HookingError::MemoryError(
                hooking::mem::MemoryError::CantFindSymbol(_)
            ))
        ),
        "{refused:?}"
    );
    assert_eq!(unsafe { slot.read() }, stub);
}
