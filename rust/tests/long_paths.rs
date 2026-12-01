//! Paths have no length limit of their own: a temp directory deeper than the
//! old limits (Windows: MAX_PATH; the C header once cut paths at 1024 bytes).
//! Its own process: it changes TMPDIR (Windows: TMP).

use c_aot_compile::{memory_first_candidates, Candidate, Compiler};

/// The compiler under test, as in compile.rs: `C_AOT_TEST_COMPILER`, else the
/// memory first preset's programs.
fn compiler() -> Compiler {
    let mut candidates = vec![Candidate::env("C_AOT_TEST_COMPILER")];
    candidates.extend(memory_first_candidates(None).into_iter().filter(|c| !matches!(c, Candidate::TccLibrary { .. })));
    Compiler::resolve(&candidates).unwrap_or_else(|e| panic!("{e}"))
}

#[test]
fn a_long_temp_directory_works() {
    // resolved first, in the usual temp directory
    let compiler = compiler();
    let root = std::env::temp_dir().join(format!("c_aot_test_long_{}", std::process::id()));
    let mut deep = root.clone();
    // Windows: over MAX_PATH (6 levels of 50). Elsewhere names of 250 (a name
    // may be 255 at most), to at most 1500 bytes, leaving 200 bytes of the
    // system's own limit (PATH_MAX: 4096 on Linux, 1024 on macOS) for what
    // goes in it: the base and private directories, and the compiler's files
    #[cfg(unix)]
    let (levels, name_len) = ((((libc::PATH_MAX as usize) - 200).min(1500) - root.as_os_str().len()) / 251, 250);
    #[cfg(not(unix))]
    let (levels, name_len) = (6, 50);
    assert!(levels >= 1);
    for _ in 0..levels {
        deep.push("d".repeat(name_len));
    }
    std::fs::create_dir_all(&deep).unwrap();
    let var = if cfg!(windows) { "TMP" } else { "TMPDIR" };
    let saved = std::env::var_os(var);
    // SAFETY: this is the only test in this process.
    unsafe { std::env::set_var(var, &deep) };

    let base = c_aot_compile::__base_dir().unwrap_or_else(|e| panic!("{e}"));
    if !base.starts_with(&deep) {
        // Windows may not hand out a TMP that long (GetTempPath documents
        // MAX_PATH + 1 as its most): not this crate's to test
        if !cfg!(windows) {
            panic!("{} isn't in {}", base.display(), deep.display());
        }
        eprintln!("Windows doesn't hand out a TMP that long here: skipped");
    } else {
        assert!(base.is_dir());
        match compiler.compile("C_AOT_EXPORT int f(void) { return 3; }") {
            Ok(lib) => {
                // SAFETY: f is defined as int f(void).
                let f = unsafe { lib.get::<extern "C" fn() -> i32>(c"f") }.expect("f");
                assert_eq!(f(), 3);
            }
            // not every Windows compiler takes paths that long: its own limit
            Err(e) if cfg!(windows) => eprintln!("the compiler can't take a temp path that long: {e}"),
            Err(e) => panic!("{e}"),
        }
    }

    // SAFETY: this is the only test in this process.
    unsafe {
        match saved {
            Some(v) => std::env::set_var(var, v),
            None => std::env::remove_var(var),
        }
    }
    std::fs::remove_dir_all(&root).unwrap();
}
