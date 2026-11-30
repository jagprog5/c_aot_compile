//! Windows: the base directory is made private (its access list set) only when
//! it isn't. Setting it walks everything in it, other processes' compiles too,
//! so a compile that finds it private, as made, leaves it be, and one made by
//! something else, with what it inherited from TMP, is made private once. Its
//! own process: it changes TMP.
#![cfg(windows)]

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;

#[link(name = "advapi32")]
extern "system" {
    fn InitializeAcl(acl: *mut c_void, length: u32, revision: u32) -> i32;
    fn SetNamedSecurityInfoW(
        name: *const u16,
        object_type: i32,
        info: u32,
        owner: *mut c_void,
        group: *mut c_void,
        dacl: *mut c_void,
        sacl: *mut c_void,
    ) -> u32;
}

const ACL_REVISION: u32 = 2;
const SE_FILE_OBJECT: i32 = 1;
const DACL_SECURITY_INFORMATION: u32 = 0x4;
const UNPROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x2000_0000;

fn base() -> std::path::PathBuf {
    c_aot_compile::__base_dir().unwrap_or_else(|e| panic!("{e}"))
}

#[test]
fn base_dir_is_made_private_once() {
    // the real one: private already, so left be
    base();
    let before = c_aot_compile::__made_private();
    base();
    base();
    assert_eq!(c_aot_compile::__made_private(), before);

    // in a TMP of its own, so the real base directory is never opened up
    let saved = std::env::var_os("TMP");
    let root = std::env::temp_dir().join(format!("c_aot_test_acl_{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    // SAFETY: this is the only test in this process.
    unsafe { std::env::set_var("TMP", &root) };

    // made here, private from the start: nothing to set, then or later
    let before = c_aot_compile::__made_private();
    let made = base();
    assert!(made.starts_with(&root), "{}", made.display());
    base();
    assert_eq!(c_aot_compile::__made_private(), before);

    // as if something else made it: inheriting from TMP, not protected. Made
    // private once, then left be
    let mut empty = [0u64; 1]; // an ACL header is 8 bytes
    let name: Vec<u16> = made.as_os_str().encode_wide().chain([0]).collect();
    let null = std::ptr::null_mut();
    // SAFETY: room for an empty ACL, and a NUL terminated path.
    unsafe {
        assert_ne!(InitializeAcl(empty.as_mut_ptr().cast(), 8, ACL_REVISION), 0);
        let rc = SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
            null,
            null,
            empty.as_mut_ptr().cast(),
            null,
        );
        assert_eq!(rc, 0);
    }
    base();
    assert_eq!(c_aot_compile::__made_private(), before + 1);
    base();
    assert_eq!(c_aot_compile::__made_private(), before + 1);

    // SAFETY: this is the only test in this process.
    unsafe {
        match saved {
            Some(v) => std::env::set_var("TMP", v),
            None => std::env::remove_var("TMP"),
        }
    }
    std::fs::remove_dir(&made).unwrap();
    std::fs::remove_dir(&root).unwrap();
}
