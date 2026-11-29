//! Own test binary: it changes environment variables, which would race with
//! other tests in the same process.
#![cfg(unix)]

use c_aot_compile::{Candidate, Compiler};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// The `TMPDIR` the compiler is started with: a private directory of its own,
/// removed with whatever the compiler left in it, even when the compiler was
/// killed before it could clean up (as gcc's driver leaves its temp files).
/// Compilers that record their `TMPDIR`, litter it, then run the real one or
/// die.
#[test]
fn compiler_gets_a_private_tmpdir() {
    let dir = std::env::temp_dir().join(format!("c_aot_tmpdir_test_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let record = dir.join("record");
    let script = |name: &str, ending: &str| {
        let path = dir.join(name);
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\nprintf '%s' \"$TMPDIR\" > {}\n\
                 echo x > \"$TMPDIR/ccLEFT.o\"\nmkdir \"$TMPDIR/sub\"\necho x > \"$TMPDIR/sub/f\"\n{ending}\n",
                record.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    };
    let works = script("cc.sh", "exec cc \"$@\"");
    let killed = script("killed.sh", "kill -KILL $$");

    let saved = std::env::var_os("TMPDIR");
    // whether the base directory is in /dev/shm, not under TMPDIR
    let shm = cfg!(all(target_os = "linux", feature = "use_shm"));
    for caller_sets_it in [false, true] {
        // SAFETY: this is the only test in this process.
        unsafe {
            if caller_sets_it {
                std::env::set_var("TMPDIR", &dir);
            } else {
                std::env::remove_var("TMPDIR");
            }
        }
        // where the per-user base directory goes: with use_shm, /dev/shm
        // (if usable), whatever the caller set; else $TMPDIR, or /tmp. found
        // the way the crate finds it, wherever that is
        let expected = format!("{}/", c_aot_compile::__base_dir().unwrap_or_else(|e| panic!("{e}")).display());

        let check = || {
            let seen = std::fs::read_to_string(&record).unwrap();
            assert!(seen.starts_with(&expected), "{seen}");
            // gone, litter and all, as soon as the compile returns
            assert!(!Path::new(&seen).exists(), "{seen} is left");
        };

        let compiler = Compiler::resolve(&[Candidate::executable(works.clone())]).unwrap_or_else(|e| panic!("{e}"));
        let lib = compiler.compile("C_AOT_EXPORT int f(void){return 1;}").unwrap();
        check(); // even while the library is loaded
        drop(lib);

        let err = c_aot_compile::__compile_with_executable(&killed, &[], "int f(void){return 1;}").unwrap_err();
        assert!(err.to_string().contains("signal: 9"), "{err}");
        check();
    }

    // without /dev/shm, the base directory is under TMPDIR: if it isn't a
    // real directory, owned by this user and private, compiling fails rather
    // than work elsewhere
    if !shm {
        let root = dir.join("root");
        std::fs::create_dir(&root).unwrap();
        // SAFETY: this is the only test in this process.
        unsafe { std::env::set_var("TMPDIR", &root) };
        // SAFETY: geteuid can't fail.
        let base = root.join(format!("{}-{}", c_aot_compile::__TEMP_NAME, unsafe { libc::geteuid() }));
        let compiler = Compiler::resolve(&[Candidate::executable("cc")]).unwrap_or_else(|e| panic!("{e}"));
        let fails = |what: &str| {
            let err = compiler.compile("int f(void){return 1;}").unwrap_err().to_string();
            assert!(err.contains("private to it"), "{what}: {err}");
        };
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        fails("open to others");
        std::fs::remove_dir(&base).unwrap();
        let other = root.join("other");
        std::fs::create_dir(&other).unwrap();
        std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&other, &base).unwrap();
        fails("a link");
        std::fs::remove_file(&base).unwrap();
        std::fs::write(&base, "").unwrap();
        fails("a file");
    }

    // SAFETY: this is the only test in this process.
    unsafe {
        match saved {
            Some(v) => std::env::set_var("TMPDIR", v),
            None => std::env::remove_var("TMPDIR"),
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
