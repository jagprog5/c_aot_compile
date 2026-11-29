//! Own test binary: it changes the temp directory environment variable, which
//! would race with other tests in the same process, and its first compile is
//! the one that sweeps.

use c_aot_compile::{memory_first_candidates, Candidate, Compiler};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

fn compiler() -> Compiler {
    let mut candidates = vec![Candidate::env("C_AOT_TEST_COMPILER")];
    // the preset's programs: this test is about their temp directory
    candidates.extend(memory_first_candidates(None).into_iter().filter(|c| !matches!(c, Candidate::TccLibrary { .. })));
    Compiler::resolve(&candidates).unwrap_or_else(|e| panic!("{e}"))
}

/// The base directory compiles use now, found the way the crate finds it: so
/// the test expects what the crate does, wherever that is.
fn base() -> PathBuf {
    c_aot_compile::__base_dir().unwrap_or_else(|e| panic!("{e}"))
}

/// Sets the directory at `path`'s timestamp to `age` ago.
fn set_age(path: &Path, age: Duration) {
    let dir = open_for_times(path);
    dir.set_modified(SystemTime::now() - age).unwrap();
}

#[cfg(unix)]
fn open_for_times(path: &Path) -> std::fs::File {
    std::fs::File::open(path).unwrap()
}

#[cfg(windows)]
fn open_for_times(path: &Path) -> std::fs::File {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::File::options()
        .access_mode(0x100) // FILE_WRITE_ATTRIBUTES
        .custom_flags(0x0200_0000) // FILE_FLAG_BACKUP_SEMANTICS: a directory
        .open(path)
        .unwrap()
}

#[test]
fn temp_directory_is_removed_after_use() {
    // a dead process's leftover in the real base directory: the first compile
    // (resolving's test compile) sweeps it
    let leftover = base().join(format!("c_aot_test_leftover_{}", std::process::id()));
    std::fs::create_dir(&leftover).unwrap();
    std::fs::write(leftover.join("ccLEFT.o"), "x").unwrap();
    set_age(&leftover, Duration::from_secs(15 * 24 * 60 * 60)); // past the leftover age (14 days)
    let compiler = compiler();
    assert!(!leftover.exists(), "the first compile didn't sweep {}", leftover.display());

    // a private TMPDIR (TMP), so the entries can be counted
    let root = std::env::temp_dir().join(format!("c_aot_compile_test_{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let var = if cfg!(windows) { "TMP" } else { "TMPDIR" };
    // SAFETY: this is the only test in this process.
    unsafe { std::env::set_var(var, &root) };
    let base = base();
    let count = |dir: &Path| std::fs::read_dir(dir).map_or(0, |d| d.count());
    // where the base directory is in TMPDIR (TMP), only it is there, which
    // stays, and holds nothing between compiles. with use_shm it is usually
    // elsewhere (/dev/shm), and nothing goes in TMPDIR at all
    let base_in_root = base.starts_with(&root);
    let left = |in_base: usize| {
        if base_in_root {
            assert_eq!(count(&root), 1);
            assert_eq!(count(&base), in_base);
        } else {
            assert_eq!(count(&root), 0);
        }
    };

    // a failed compile leaves nothing behind
    assert!(compiler.compile("int f(void){ syntax error }").is_err());
    left(0);

    // a successful one leaves nothing once unloaded. while it's loaded: on
    // unix nothing either; on windows its private directory, holding the
    // library (a loaded dll can't be deleted)
    let lib = compiler.compile("C_AOT_EXPORT int f(void){return 1;}").unwrap();
    left(if cfg!(windows) { 1 } else { 0 });
    if cfg!(windows) {
        // and it holds only the library
        let private = std::fs::read_dir(&base).unwrap().next().unwrap().unwrap().path();
        let names: Vec<_> = std::fs::read_dir(&private).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, ["lib.dll"], "{}", private.display());
        // a library loaded for longer than the leftover age: a sweep would
        // take its directory for a leftover, but Windows won't delete a loaded
        // dll, so that fails, and both stay, and the library still works
        set_age(&private, Duration::from_secs(15 * 24 * 60 * 60));
        c_aot_compile::__sweep(&base);
        assert!(private.join("lib.dll").exists(), "{}", private.display());
    }
    // SAFETY: f is defined as int f(void)
    assert_eq!(unsafe { lib.get::<extern "C" fn() -> i32>(c"f") }.map(|f| f()), Some(1));
    drop(lib);
    left(0);

    // only a base directory made in root is this test's to remove: elsewhere
    // (/dev/shm) it is the real one, shared with other processes
    if base_in_root {
        let _ = std::fs::remove_dir(&base);
    }
    let _ = std::fs::remove_dir(&root);
}
