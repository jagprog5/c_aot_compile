//! The sweep removes the private directories older than the leftover age
//! (14 days by default), and nothing else: not a younger one (it may be in
//! use), and not a file or a link.

use std::fs::{self, File};
use std::path::Path;
use std::time::{Duration, SystemTime};

fn open_for_times(path: &Path) -> File {
    #[cfg(unix)]
    return File::open(path).unwrap();
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        File::options()
            .access_mode(0x100) // FILE_WRITE_ATTRIBUTES
            .custom_flags(0x0200_0000) // FILE_FLAG_BACKUP_SEMANTICS: a directory
            .open(path)
            .unwrap()
    }
}

/// Sets the directory at `path`'s timestamp to `age` seconds ago (negative:
/// ahead).
fn set_age(path: &Path, age: i64) {
    let now = SystemTime::now();
    let when = if age >= 0 { now - Duration::from_secs(age as u64) } else { now + Duration::from_secs((-age) as u64) };
    open_for_times(path).set_modified(when).unwrap();
}

#[test]
fn sweep_removes_only_dead_leftovers() {
    let base = std::env::temp_dir().join(format!("c_aot_test_sweep_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir(&base).unwrap();

    const DAY: i64 = 24 * 60 * 60;
    let max_age = 14 * DAY; // the default leftover age

    // a dead process's: past the leftover age, with a file and a directory in
    // it (aged last, since adding them touches it)
    let old = base.join("old");
    fs::create_dir_all(old.join("sub")).unwrap();
    fs::write(old.join("f"), "x").unwrap();
    fs::write(old.join("sub").join("f"), "x").unwrap();
    set_age(&old, max_age + 3600);
    // that far ahead (a clock that jumped back): gone too, so it can't stay forever
    let future = base.join("future");
    fs::create_dir(&future).unwrap();
    set_age(&future, -(max_age + 3600));
    // just made, and not quite the leftover age: maybe in use, so kept
    let fresh = base.join("fresh");
    fs::create_dir(&fresh).unwrap();
    let young = base.join("young");
    fs::create_dir(&young).unwrap();
    set_age(&young, max_age - 3600);
    // not a directory: kept
    let file = base.join("file");
    fs::write(&file, "x").unwrap();
    // a link to an old directory outside, with a file in it: neither may go
    #[cfg(unix)]
    let outside = std::env::temp_dir().join(format!("c_aot_test_outside_{}", std::process::id()));
    #[cfg(unix)]
    {
        let _ = fs::remove_dir_all(&outside);
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("keep"), "x").unwrap();
        set_age(&outside, max_age + 3600);
        std::os::unix::fs::symlink(&outside, base.join("link")).unwrap();
    }

    c_aot_compile::__sweep(&base);
    assert!(!old.exists());
    assert!(!future.exists());
    assert!(fresh.exists());
    assert!(young.exists());
    assert!(file.exists());
    #[cfg(unix)]
    {
        assert!(fs::symlink_metadata(base.join("link")).is_ok());
        assert!(outside.join("keep").exists());
        fs::remove_dir_all(&outside).unwrap();
    }

    // a shorter leftover age takes the young one too (this test binary is its
    // own process, so setting it here affects nothing else)
    c_aot_compile::set_leftover_max_age(Duration::from_secs((max_age - 2 * 3600) as u64));
    c_aot_compile::__sweep(&base);
    assert!(!young.exists());
    assert!(fresh.exists());

    fs::remove_dir_all(&base).unwrap();
}
