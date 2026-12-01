//! A libtcc given by a relative path: its support files (libtcc1.a,
//! include/) are found next to it, and still found once the current directory
//! has changed, since tcc is told where they are on every compile. Its own
//! process: it changes the current directory. Runs only if C_AOT_TEST_TCC_DIR
//! holds a built libtcc with its support files.

use c_aot_compile::{Candidate, Compiler};

#[test]
fn relative_libtcc_path_survives_a_change_of_directory() {
    let Some(dir) = std::env::var_os("C_AOT_TEST_TCC_DIR").filter(|d| !d.is_empty()) else {
        eprintln!("skipping (C_AOT_TEST_TCC_DIR is not set)");
        return;
    };
    let name = if cfg!(windows) {
        "libtcc.dll"
    } else if cfg!(target_os = "macos") {
        "libtcc.dylib"
    } else {
        "libtcc.so"
    };
    let cwd = std::env::current_dir().unwrap();
    std::env::set_current_dir(&dir).unwrap();
    let compiler = Compiler::resolve(&[Candidate::tcc_library(std::path::Path::new(".").join(name))]);
    std::env::set_current_dir(&cwd).unwrap();
    let compiler = compiler.unwrap_or_else(|e| panic!("{e}"));

    let lib = compiler
        .compile("#include <stddef.h>\nC_AOT_EXPORT int f(void) { return (int)sizeof(size_t); }")
        .unwrap_or_else(|e| panic!("{e}"));
    // SAFETY: f is defined as int f(void).
    let f = unsafe { lib.get::<extern "C" fn() -> i32>(c"f") }.expect("f");
    assert_eq!(f() as usize, std::mem::size_of::<usize>());
}
