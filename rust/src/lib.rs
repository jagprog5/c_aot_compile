//! Compile C source at runtime with a C compiler, then load it.
//!
//! Linux, macOS (likely other Unix systems too) and Windows. On Windows the
//! compiler must have a gcc style driver (mingw gcc, clang, tcc), and symbols
//! must be exported to be found: mingw exports every global symbol unless
//! something is marked `__declspec(dllexport)`, other toolchains need it on
//! whatever you look up. Every compile defines `C_AOT_EXPORT`, which is that on
//! Windows and nothing elsewhere: mark what you look up with it, and the same
//! source works everywhere.
//!
//! Find a compiler once with [`Compiler::resolve`], from a list of
//! [`Candidate`]s (an executable, given as a path or a name in `PATH`, an
//! environment variable such as `CC`, or a libtcc shared object), then compile with it as often as you like:
//!
//! ```no_run
//! let compiler = c_aot_compile::Compiler::resolve_memory_first(None)?; // $CC, cc, gcc, clang, ...
//! let lib = compiler.compile("C_AOT_EXPORT int add(int a, int b) { return a + b; }")?;
//! // SAFETY: `add` really is `int add(int, int)`.
//! let add = unsafe { lib.get::<extern "C" fn(i32, i32) -> i32>(c"add") }.unwrap();
//! assert_eq!(add(1, 2), 3); // `add` borrows `lib`, so it can't outlive it
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! If no compiler is found, [`ResolveError`] says what was tried and why each
//! candidate failed. The list is the whole policy: nothing is searched beyond
//! it, so "only this tcc" or "only this path" is a list of one.
//!
//! # Which compiler first
//! You rarely need to write the list yourself. There are two presets:
//! [`fast_candidates`] puts the fastest generated code first (the system
//! compilers with `-O2 -march=native ...`, libtcc after them), and
//! [`memory_first_candidates`] avoids writing to disk first and then speed.
//! Both take the path of an optional libtcc you bundle with your app, or
//! `None`, and put it where it belongs ([`memory_first_candidates`] also tries
//! the system's after it). [`Compiler::resolve_fast`] and
//! [`Compiler::resolve_memory_first`] resolve them.
//! An executable or environment variable candidate can carry its own compiler
//! args ([`Candidate::executable_with_args`]), which come after the fixed ones.
//! A tcc library has no args: it
//! takes a configure function ([`Candidate::tcc_library_with`]) instead, to
//! set options on the tcc state directly. Every compile gets a fresh tcc
//! state, so it runs before every compile, not once.
//!
//! # libtcc
//! A [`Candidate::TccLibrary`] is a libtcc shared object you provide (build it
//! from tcc's source: distro packages often ship only a static one, which can't
//! be loaded at run time). It is loaded at run time
//! with `dlopen` / `LoadLibrary`, never linked, so a program using this crate
//! starts without it. Code is then compiled in this process, to memory: no
//! files, no child process. tcc doesn't optimize, so its code is slower than
//! an optimizing compiler's. Compiles with tcc are serialized, since libtcc
//! has global state.
//!
//! A [`Symbol`] borrows its [`Library`], so using one after the library is
//! unloaded is a compile error:
//!
//! ```compile_fail,E0597
//! let add = {
//!     let compiler = c_aot_compile::Compiler::resolve_memory_first(None).unwrap();
//!     let lib = compiler.compile("C_AOT_EXPORT int f(void) { return 1; }").unwrap();
//!     unsafe { lib.get::<extern "C" fn() -> i32>(c"f") }.unwrap()
//! }; // error: `lib` dropped here while still borrowed
//! add();
//! ```
//!
//! Design of the executable backend (mirrors the C header):
//! - the source is a file given to the compiler as stdin (no pipe to feed, so
//!   no deadlock or `SIGPIPE` handling);
//! - the compiler writes the library to a file. On Unix, [`Library`] keeps
//!   that file open while loaded, so its inode can't be reused;
//! - the name the library is loaded by is always unique (`dlopen` /
//!   `LoadLibrary` return an already loaded library for a repeated name);
//! - each compile gets a fresh private directory, which is the compiler's
//!   `TMPDIR` (Windows: `TMP`, `TEMP` and `TMPDIR`), so what the compiler
//!   writes itself while it works (gcc's driver makes intermediate files even
//!   with `-pipe`) goes there too. It is removed with everything in it before
//!   [`Compiler::compile`] returns, whether it succeeded or not (Windows: when
//!   the [`Library`] drops, since a loaded dll can't be deleted). Setting these
//!   variables is the only change to the compiler's environment;
//! - the private directories are in one base directory per user, see below.
//!   If the process dies during a compile, its private directory is left
//!   there, and a later process's first compile removes it once it is old
//!   enough (14 days by default, see [`set_leftover_max_age`]);
//! - everything is spawned through `std::process::Command`, so there is no
//!   `fork` + custom code in a possibly threaded process.
//!
//! The compiler is run as
//! `<compiler> -pipe -fPIC -shared -O1 -DC_AOT_EXPORT=... -xc -o <library> - <args>`
//! (no `-fPIC` on Windows), where `args` are the candidate's. They come last, so
//! a later `-O2` or `-O0` overrides the `-O1`.
//!
//! Where the files are depends on the system:
//! - **Linux:** the source and the library are memory files (`memfd_create`)
//!   and never touch disk. The compiler writes the library to its stdout, a
//!   memory file, by the path `/dev/fd/1`, and it is loaded from
//!   `/proc/self/fd/<fd>`. So a compiler program (or a wrapper around one, such
//!   as a `CC` script) must not write anything to its stdout: that would land
//!   in the library and corrupt it (resolving then fails with "invalid ELF
//!   header"). Compilers don't, and their diagnostics go to stderr. Resolving
//!   tries every compiler program with memory files first, and if its test
//!   program fails that way (no `memfd_create` or `/dev/fd`, a wrapper that
//!   writes to stdout, a linker that can't write to `/dev/fd/1`), it tries the
//!   same candidate again with files in the private directory, as everywhere
//!   else, before moving on to the next candidate.
//!   [`Compiler::memory_files`] says which it uses. The compiler's own temp
//!   files are files under `<tmp>` either way.
//! - **macOS, other Unix, Windows:** the source and the library are files in
//!   the private directory. There is no memory file a compiler can open by
//!   path.
//! - **The base directory:** `<tmp>/4273fd1d-78b1-4674-9608-17e5409d0bba-<uid>`
//!   (mode `0700`), where `<tmp>` is the system's temp directory (`TMPDIR` if
//!   set; else the per-user temp directory on macOS, `/data/local/tmp` on
//!   Android, `/tmp` elsewhere), and `<uid>` is the user's numeric user id
//!   (`id -u`), so each user has one of their own;
//!   `%TEMP%\4273fd1d-78b1-4674-9608-17e5409d0bba-<SID>` on Windows, where
//!   `<SID>` is the user's security id, and the directory is made accessible
//!   to that user only. It must be a real directory owned by this user (on
//!   Unix also private to it), or compiling fails. See the "temporary
//!   directories" comment in the source for why there is a sweep, and how it
//!   decides what is a leftover.
//!
//! Between the compiler exiting and the load, a process running as the same
//! user could modify a library on disk. A memory file has no path to open by.
//!
//! # Security
//! This is a JIT: an avenue for arbitrary code execution. The source and the
//! compiler must be trusted. Also:
//! - the environment is passed to the compiler as it is, except `TMPDIR`
//!   (Windows: `TMP`, `TEMP` and `TMPDIR`), see above. `GCC_EXEC_PREFIX`,
//!   `COMPILER_PATH`, `CPATH`, `LIBRARY_PATH`, `LD_PRELOAD`, ... change what it
//!   runs or includes. Resolving reads `PATH` and any [`Candidate::Env`] you
//!   give it (both presets have `CC`);
//! - a [`Candidate::Executable`] without a directory separator is looked up in `PATH`;
//!   prefer a path;
//! - compiler diagnostics are returned in [`Error`]; with outside-influenced
//!   source, `#include "/secret"` can leak file fragments through them;
//! - between the compiler exiting and `dlopen`, a process running as the same
//!   user could modify the library file;
//! - the source and the compiled code are not hidden from the user running the
//!   program: on Windows the source is a file while the compiler runs and the
//!   library a file while it is loaded (macOS, other Unix, and Linux with a
//!   compiler that can't use memory files: both during the compile), readable by that user and by administrators. Memory files
//!   can be opened through `/proc`, and loaded code read from memory. Don't
//!   use this to keep C code secret from whoever runs it.

use std::ffi::{c_char, c_int, c_void, CStr, CString, OsStr};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::marker::PhantomData;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr::NonNull;
use std::sync::{Arc, Mutex};

/// How much of the compiler's stderr is kept for error messages.
const STDERR_CAPACITY: usize = 1024;

/// Why compiling or loading failed.
#[derive(Debug)]
pub enum Error {
    /// A system call or process operation failed.
    Io {
        context: &'static str,
        source: io::Error,
    },
    /// The compiler ran but failed. `stderr` is truncated to 1024 bytes.
    Compiler { status: String, stderr: String },
    /// The loader (`dlopen` / `LoadLibrary`) rejected the compiled library.
    Load(String),
    /// The tcc backend failed: a compile error (with tcc's diagnostics), or an
    /// argument tcc doesn't support.
    Tcc(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io { context, source } => write!(f, "{context}: {source}"),
            Error::Compiler { status, stderr } => write!(f, "compiler {status}. stderr:\n{stderr}"),
            Error::Load(reason) => write!(f, "loading library: {reason}"),
            Error::Tcc(reason) => write!(f, "tcc: {reason}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

fn io_err(context: &'static str) -> impl FnOnce(io::Error) -> Error {
    move |source| Error::Io { context, source }
}

/// Compiled, loaded code. Unloaded on drop.
pub struct Library {
    repr: Repr,
}

enum Repr {
    /// Compiled by an executable: a shared library, loaded.
    Loaded {
        handle: NonNull<c_void>,
        // The library file. Closed only after unloading (drop body runs before
        // fields drop): on Unix (already deleted) so its inode isn't reused
        // while loaded; on Windows it is delete-on-close, so closing it
        // deletes the dll, and usually the process ending does too (see
        // `sys::open_library_file`).
        _file: File,
        // Windows: the private directory holding the library, which can't be
        // deleted while loaded. Removed after unloading, and after `_file`.
        _dir: Option<TempDir>,
    },
    /// Compiled in memory by tcc.
    Tcc(TccCode),
}

// dlsym/dlclose are thread safe, the handle is never mutated, and tcc code is
// only touched under the tcc lock.
unsafe impl Send for Library {}
unsafe impl Sync for Library {}

impl Library {
    /// Looks up a symbol of type `T`. Returns `None` if it doesn't exist.
    ///
    /// The returned [`Symbol`] borrows `self`, so it can't outlive the library.
    ///
    /// `T` must be a function pointer (or other pointer-sized `Copy` type),
    /// e.g. `extern "C" fn(i32) -> i32`. Panics if `T` isn't pointer-sized.
    ///
    /// # Safety
    /// `T` must match the C definition of the symbol (arguments, return type,
    /// calling convention). The compiler can't check this.
    pub unsafe fn get<T: Copy>(&self, name: &CStr) -> Option<Symbol<'_, T>> {
        assert_eq!(
            std::mem::size_of::<T>(),
            std::mem::size_of::<*mut c_void>(),
            "T must be pointer-sized"
        );
        let found = match &self.repr {
            // SAFETY: handle is a live library handle, name is NUL terminated.
            Repr::Loaded { handle, .. } => unsafe { sys::symbol(handle.as_ptr(), name) },
            Repr::Tcc(code) => code.symbol(name),
        };
        let ptr = NonNull::new(found)?;
        // SAFETY: T is pointer-sized (asserted) and, per the caller, the right type.
        let value = unsafe { std::mem::transmute_copy::<*mut c_void, T>(&ptr.as_ptr()) };
        Some(Symbol {
            value,
            _library: PhantomData,
        })
    }
}

/// A symbol looked up with [`Library::get`]. Derefs to the function pointer
/// (so `symbol(args)` calls it). Borrows the library it came from.
pub struct Symbol<'lib, T> {
    value: T,
    _library: PhantomData<&'lib Library>,
}

impl<T> Deref for Symbol<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.value
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        if let Repr::Loaded { handle, .. } = &self.repr {
            // SAFETY: handle came from the loader and is unloaded exactly once.
            unsafe { sys::unload(handle.as_ptr()) };
        }
    }
}

impl fmt::Debug for Library {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.repr {
            Repr::Loaded { handle, .. } => f.debug_struct("Library").field("handle", handle).finish(),
            Repr::Tcc(_) => f.debug_struct("Library").field("backend", &"tcc").finish(),
        }
    }
}

// ======================== temporary directories ========================
//
// A compile by a compiler program works in a private directory of its own:
// the compiler's TMPDIR (Windows: TMP, TEMP and TMPDIR), which also holds the
// source and the library where those aren't memory files. The compile removes
// it, with everything in it, before it returns (Windows: once the library is
// unloaded, since a loaded dll can't be deleted). Best effort: only the
// compiler itself is waited for, so if it is killed while one of its helpers
// (cc1, as, ld) runs on, what that writes afterwards is left to the sweep.
//
// Why there is a sweep as well: if this process dies while a private
// directory exists (it is killed, it crashes, the machine loses power, or it
// returns from main while another thread compiles), nothing removes that
// directory, and it stays with whatever the compiler wrote into it. This
// process can't prevent that: no code runs after SIGKILL or a crash, and the
// compiler makes its files itself, by name, so they can't be made to vanish
// with the process. Nor does the system clean up reliably (Windows doesn't
// clean %TEMP% at all by default). So the cleanup has to happen later, in a
// process that is alive: once per process, at its first compile by a compiler
// program, the sweep removes the private directories that are older than the
// leftover age (14 days by default, see `set_leftover_max_age`). It only ever
// looks inside the base directory below, which holds nothing but this crate's
// private directories.
//
// How old means dead: no compile takes anywhere near 14 days, so a private
// directory that old has no live owner. Age is the directory's timestamp,
// compared with that of the private directory this process just made (one
// clock, the file system's), either way: a directory dated far in the future
// (the clock jumped back since) is removed too, so that it can't stay
// forever. A timestamp that can't be read keeps the directory. What can go
// wrong, rarely, with a spurious compile error as the result: a compile
// paused for longer than the leftover age (a stopped process, a debugger, a
// machine asleep) or a clock that jumps ahead by that much mid-compile. On
// Windows, a library loaded for longer than that is safe all the same: its
// directory holds only the dll, which Windows won't delete while it is
// loaded, so the sweep's attempt fails and leaves it be.
//
// The leftover age is set per process, but the base directory is shared by
// every program of this user, and by every version of this crate and of the C
// header: different programs, or different versions, may well use different
// leftover ages, and the shortest one in use wins. That is intended: no
// compile comes near any sensible leftover age, so it only matters if a
// program sets a very short one, which can then remove another program's long
// compile.
//
// The base directory's name is predictable, so another user on the same
// machine can make it first. Compiling then fails until it is removed: a
// compile never writes into a directory someone else controls.
//
// The base directory, one per user, is made when first needed and never
// removed: <tmp>/<NAME>-<uid> (Unix, mode 0700, where <tmp> is the system's
// temp directory, see sys::temp_root, and <uid> is the user's numeric user id, so each user has one of their own), or
// %TEMP%\<NAME>-<SID> (Windows: the user's security id, and made accessible
// to that user only, in case TMP / TEMP is a shared directory). If it isn't a
// real directory owned by this user (Unix: and private), compiling fails
// rather than work somewhere else.
mod temp {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::SystemTime;

    /// The base directory's name (Unix: followed by `-<uid>`). A fixed random
    /// uuid, so that nothing else ever uses it. Never change it: every version
    /// of this crate, and of the C header (which uses the same name), must
    /// agree on it, so that each one's sweep sees the others' leftovers.
    pub const NAME: &str = "4273fd1d-78b1-4674-9608-17e5409d0bba";

    /// The leftover age, in seconds (see above).
    pub static LEFTOVER_MAX_AGE: AtomicU64 = AtomicU64::new(14 * 24 * 60 * 60);

    /// Whether this process has swept yet.
    static SWEPT: AtomicBool = AtomicBool::new(false);

    /// A private directory, removed with everything in it on drop.
    pub struct TempDir {
        pub path: PathBuf,
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            sys::remove_private_dir(&self.path);
        }
    }

    /// A fresh private directory for one compile, in the per-user base
    /// directory. The first one in this process sweeps the base directory
    /// first.
    pub fn private_dir() -> Result<TempDir, Error> {
        let base = sys::base_dir()?;
        let dir = TempDir { path: sys::private_dir(&base)? };
        // At most once per process, even if this sweep can't run (the
        // reference time can't be read). Deliberately: the sweep is a passive
        // cleanup that a later process does as well, not something to retry
        // on every compile.
        if !SWEPT.swap(true, Ordering::AcqRel) {
            if let Ok(reference) = fs::metadata(&dir.path).and_then(|m| m.modified()) {
                sweep(&base, reference);
            }
        }
        Ok(dir)
    }

    /// Is a directory with timestamp `t` older, either way, than the leftover
    /// age?
    fn leftover(t: SystemTime, reference: SystemTime) -> bool {
        // in whole seconds, as the C header compares, so both agree exactly
        let max = LEFTOVER_MAX_AGE.load(Ordering::Relaxed).min(i64::MAX as u64) as i64;
        let diff = seconds(t).saturating_sub(seconds(reference));
        diff > max || diff < -max
    }

    /// `t` in whole seconds since 1970, rounded down (as a time_t is).
    fn seconds(t: SystemTime) -> i64 {
        match t.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(d) => d.as_secs().min(i64::MAX as u64) as i64,
            Err(e) => {
                let before = e.duration();
                -(before.as_secs().min(i64::MAX as u64) as i64) - i64::from(before.subsec_nanos() > 0)
            }
        }
    }

    /// The sweep (see above): removes the private directories in `base` older
    /// than the leftover age. `reference`: the timestamp of the private
    /// directory just made. Errors are ignored: whatever is left is for a
    /// later sweep.
    pub fn sweep(base: &Path, reference: SystemTime) {
        let Ok(entries) = fs::read_dir(base) else { return };
        for entry in entries.flatten() {
            // the listing's metadata doesn't follow links
            if !entry.metadata().and_then(|m| m.modified()).is_ok_and(|t| leftover(t, reference)) {
                continue;
            }
            let path = entry.path();
            // only a real directory of this user. (On Windows, a live one holds
            // only its loaded dll, which can't be deleted: then removing it
            // fails, and leaves it be.)
            if sys::sweepable(&path) {
                sys::remove_private_dir(&path);
            }
        }
    }
}

/// Sets the leftover age: private directories older than `age` are removed by
/// this process's sweep (default: 14 days). The sweep runs once per process,
/// at its first compile by a compiler program, and removes what crashed
/// processes left behind. The base directory is shared by every program of
/// this user, and by every version of this crate and of the C header, so
/// different leftover ages may be in use at once, and the shortest one wins:
/// intended, since no compile comes near any sensible leftover age. Keep it
/// large: well above the longest a compile could take (or be paused), or the
/// sweep removes live compiles' directories. It counts whole seconds. Call it
/// before resolving: resolving's test compile is the first compile, and
/// sweeps.
pub fn set_leftover_max_age(age: std::time::Duration) {
    temp::LEFTOVER_MAX_AGE.store(age.as_secs(), std::sync::atomic::Ordering::Relaxed);
}

use temp::TempDir;

/// The base directory's name, for tests.
#[doc(hidden)]
pub const __TEMP_NAME: &str = temp::NAME;

/// The base directory compiles use now (made if missing), for tests.
#[doc(hidden)]
pub fn __base_dir() -> Result<PathBuf, String> {
    sys::base_dir().map_err(|e| e.to_string())
}

/// How many times this process made the base directory private (set its
/// access list), for tests.
#[cfg(windows)]
#[doc(hidden)]
pub fn __made_private() -> u32 {
    sys::MADE_PRIVATE.load(std::sync::atomic::Ordering::Relaxed)
}

/// Sweeps `base` now, as the first compile does with the real base directory.
#[doc(hidden)]
pub fn __sweep(base: &Path) {
    temp::sweep(base, std::time::SystemTime::now());
}

#[cfg(unix)]
mod sys {
    use super::*;
    use std::ffi::{CString, OsString};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    use std::path::Path;

    pub const SYSTEM_COMPILERS: &[&str] = &["cc", "gcc", "clang"];
    pub const LIB_NAME: &str = "lib.so";
    pub const EXTRA_FLAGS: &[&str] = &["-fPIC"];
    /// what `C_AOT_EXPORT` is defined as, in every compile
    pub const EXPORT: &str = "";
    /// what the compiler's temp directory is set with
    pub const TEMP_VARIABLES: &[&str] = &["TMPDIR"];

    fn euid() -> u32 {
        // SAFETY: geteuid can't fail.
        unsafe { libc::geteuid() }
    }

    /// Opens a directory itself, never a link to one.
    fn open_dir(path: &Path) -> io::Result<File> {
        File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)
    }

    fn not_private(path: &Path) -> Error {
        Error::Io {
            context: "the temp base directory must be a directory (not a link) owned by this user and private to it (mode 0700)",
            source: io::Error::new(io::ErrorKind::PermissionDenied, path.display().to_string()),
        }
    }

    /// The directory the base directory goes in: the system's temp
    /// directory, found as `std::env::temp_dir()` does, and as the C header
    /// does, so both find the same base directory: `TMPDIR` if set (and not
    /// empty, unlike std); else, on Apple systems, the per-user temp
    /// directory; else `/data/local/tmp` on Android, `/tmp` elsewhere. Known
    /// and accepted: where that isn't writable (a container with a read-only
    /// root file system), compiling fails until `TMPDIR` names a directory
    /// that is.
    pub(crate) fn temp_root() -> PathBuf {
        // std::env::temp_dir()'s rule, written out so that an empty TMPDIR
        // counts as unset (std would return ""), and so it is the C header's
        match std::env::var_os("TMPDIR") {
            Some(dir) if !dir.is_empty() => return PathBuf::from(dir),
            _ => {}
        }
        #[cfg(target_vendor = "apple")]
        {
            // the per-user temp directory
            let mut buf = vec![0u8; 1024];
            // SAFETY: a buffer of buf.len() bytes.
            let n = unsafe { libc::confstr(libc::_CS_DARWIN_USER_TEMP_DIR, buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 && n <= buf.len() {
                buf.truncate(n - 1); // without the NUL
                return PathBuf::from(OsString::from_vec(buf));
            }
        }
        if cfg!(target_os = "android") {
            PathBuf::from("/data/local/tmp")
        } else {
            PathBuf::from("/tmp")
        }
    }

    /// The per-user base directory (see "temporary directories") under
    /// [`temp_root`], made if missing. An error if it isn't a real directory
    /// owned by this user and private to it. Known and accepted: a TMPDIR on
    /// a file system that keeps no Unix owners or modes (vfat, exFAT, WSL's
    /// /mnt/c, some SMB mounts) always fails this, so it isn't supported. Nor
    /// is a TMPDIR others can rename in (world-writable without the sticky
    /// bit, which /tmp always has): the private directory is then made in the
    /// checked base directory by its path, which someone else could swap for
    /// a link meanwhile.
    pub fn base_dir() -> Result<PathBuf, Error> {
        let root = temp_root();
        let base = root.join(format!("{}-{}", temp::NAME, euid()));
        match fs::DirBuilder::new().mode(0o700).create(&base) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(source) => {
                return Err(Error::Io {
                    context: "creating the temp base directory",
                    source,
                })
            }
        }
        let meta = open_dir(&base).and_then(|d| d.metadata()).map_err(|_| not_private(&base))?;
        if !meta.is_dir() || meta.uid() != euid() || meta.mode() & 0o077 != 0 {
            return Err(not_private(&base));
        }
        Ok(base)
    }

    /// A fresh private (0700) directory in `base`.
    pub fn private_dir(base: &Path) -> Result<PathBuf, Error> {
        let mut template = base.join("XXXXXX").into_os_string().into_vec();
        template.push(0);
        // SAFETY: template is NUL terminated and writable; mkdtemp only
        // replaces the trailing XXXXXX.
        if unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) }.is_null() {
            return Err(Error::Io {
                context: "creating temp directory",
                source: io::Error::last_os_error(),
            });
        }
        template.pop(); // the NUL
        Ok(PathBuf::from(OsString::from_vec(template)))
    }

    /// For the sweep: is `path` a real directory (not a link) of this user?
    pub fn sweepable(path: &Path) -> bool {
        open_dir(path).and_then(|d| d.metadata()).is_ok_and(|m| m.is_dir() && m.uid() == euid())
    }

    /// Removes the private directory at `path`, not following links.
    pub fn remove_private_dir(path: &Path) {
        let _ = fs::remove_dir_all(path);
    }

    /// The source file, read + write, already unlinked: a crash then doesn't
    /// leave the source on disk until the sweep.
    pub fn create_source(path: &Path) -> io::Result<File> {
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        let _ = fs::remove_file(path);
        Ok(file)
    }

    /// The library file, held open while it is loaded.
    pub fn open_library_file(path: &Path) -> io::Result<File> {
        File::open(path)
    }

    /// Loads a compiled library.
    pub fn load(path: &Path) -> Result<NonNull<c_void>, String> {
        load_with(path, libc::RTLD_NOW)
    }

    /// Loads a libtcc: its symbols stay out of the global namespace (the
    /// default on macOS is the opposite), as the C header does.
    pub fn load_tcc(path: &Path) -> Result<NonNull<c_void>, String> {
        load_with(path, libc::RTLD_NOW | libc::RTLD_LOCAL)
    }

    fn load_with(path: &Path, flags: libc::c_int) -> Result<NonNull<c_void>, String> {
        // a path the caller gave (a libtcc) may contain a NUL: an error, not a panic
        let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| "the path contains a NUL byte".to_owned())?;
        // SAFETY: path is NUL terminated.
        let handle = unsafe { libc::dlopen(path.as_ptr(), flags) };
        NonNull::new(handle).ok_or_else(|| {
            // SAFETY: dlerror returns NULL or a valid C string.
            unsafe {
                let msg = libc::dlerror();
                if msg.is_null() {
                    "unknown error".to_owned()
                } else {
                    CStr::from_ptr(msg).to_string_lossy().into_owned()
                }
            }
        })
    }

    pub unsafe fn symbol(handle: *mut c_void, name: &CStr) -> *mut c_void {
        unsafe { libc::dlsym(handle, name.as_ptr()) }
    }

    pub unsafe fn unload(handle: *mut c_void) {
        unsafe { libc::dlclose(handle) };
    }

    pub fn configure(_command: &mut Command) {}

    /// Did starting a program fail because the file is still open for writing?
    pub fn busy(e: &io::Error) -> bool {
        e.raw_os_error() == Some(libc::ETXTBSY)
    }

    /// Nothing on Unix: the private directory is removed when the compile
    /// returns.
    pub fn keep_only_library(_dir: &Path) {}

    /// `path` as a C string for libtcc: its bytes as they are (a Unix path
    /// needn't be UTF-8), as the C header passes them. An error (why) if it
    /// has a NUL byte.
    pub fn c_path(path: &Path) -> Result<CString, &'static str> {
        CString::new(path.as_os_str().as_bytes()).map_err(|_| "contains a NUL byte")
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// The base directory goes under the system's temp directory (never
        /// /dev/shm).
        #[test]
        fn temp_root_is_the_system_temp_dir() {
            // TMPDIR if set and not empty, else the system's default: the
            // per-user directory on Apple systems (only checked to be absolute
            // here), /data/local/tmp on Android, /tmp elsewhere
            let tmpdir = match std::env::var_os("TMPDIR").filter(|d| !d.is_empty()) {
                Some(dir) => PathBuf::from(dir),
                None if cfg!(target_vendor = "apple") => {
                    let found = temp_root();
                    assert!(found.is_absolute(), "{}", found.display());
                    found
                }
                None if cfg!(target_os = "android") => PathBuf::from("/data/local/tmp"),
                None => PathBuf::from("/tmp"),
            };
            assert_eq!(temp_root(), tmpdir);
        }
    }
}

#[cfg(windows)]
mod sys {
    use super::*;
    use std::ffi::c_char;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::process::CommandExt;
    use std::path::Path;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(name: *const u16) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const c_char) -> *mut c_void;
        fn FreeLibrary(module: *mut c_void) -> i32;
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
        fn LocalFree(memory: *mut c_void) -> *mut c_void;
        fn GetTempPathW(size: u32, buffer: *mut u16) -> u32;
        fn GetModuleHandleW(name: *const u16) -> *mut c_void;
        fn AreFileApisANSI() -> i32;
        fn GetACP() -> u32;
        fn GetOEMCP() -> u32;
        fn WideCharToMultiByte(
            code_page: u32,
            flags: u32,
            wide: *const u16,
            wide_len: i32,
            out: *mut u8,
            out_len: i32,
            default_char: *const u8,
            used_default: *mut i32,
        ) -> i32;
        fn CreateDirectoryW(path: *const u16, attributes: *const SecurityAttributes) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(process: *mut c_void, access: u32, token: *mut *mut c_void) -> i32;
        fn GetTokenInformation(token: *mut c_void, class: i32, info: *mut c_void, size: u32, needed: *mut u32) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl: *const u16, revision: u32, sd: *mut *mut c_void, size: *mut u32) -> i32;
        fn GetSecurityInfo(
            handle: *mut c_void,
            object_type: i32,
            info: u32,
            owner: *mut *mut c_void,
            group: *mut *mut c_void,
            dacl: *mut *mut c_void,
            sacl: *mut *mut c_void,
            sd: *mut *mut c_void,
        ) -> u32;
        fn EqualSid(a: *mut c_void, b: *mut c_void) -> i32;
        fn GetAclInformation(acl: *mut c_void, info: *mut c_void, length: u32, class: i32) -> i32;
        fn GetAce(acl: *mut c_void, index: u32, ace: *mut *mut c_void) -> i32;
        fn GetSecurityDescriptorDacl(sd: *mut c_void, present: *mut i32, dacl: *mut *mut c_void, defaulted: *mut i32) -> i32;
        fn GetSecurityDescriptorControl(sd: *mut c_void, control: *mut u16, revision: *mut u32) -> i32;
        fn SetSecurityInfo(
            handle: *mut c_void,
            object_type: i32,
            info: u32,
            owner: *mut c_void,
            group: *mut c_void,
            dacl: *mut c_void,
            sacl: *mut c_void,
        ) -> u32;
        fn CreateWellKnownSid(kind: i32, domain: *mut c_void, sid: *mut c_void, size: *mut u32) -> i32;
    }

    #[repr(C)]
    #[derive(Default)]
    struct AclSizeInformation {
        ace_count: u32,
        bytes_in_use: u32,
        bytes_free: u32,
    }

    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        security_descriptor: *mut c_void,
        inherit_handle: i32,
    }

    const TOKEN_QUERY: u32 = 0x8;
    const TOKEN_USER: i32 = 1; // TokenUser
    const TOKEN_OWNER: i32 = 4; // TokenOwner
    const SDDL_REVISION_1: u32 = 1;
    const SE_FILE_OBJECT: i32 = 1;
    const OWNER_SECURITY_INFORMATION: u32 = 0x1;
    const DACL_SECURITY_INFORMATION: u32 = 0x4;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const READ_CONTROL: u32 = 0x0002_0000;
    const WRITE_DAC: u32 = 0x0004_0000;
    const WIN_BUILTIN_ADMINISTRATORS_SID: i32 = 26;
    const WIN_LOCAL_SYSTEM_SID: i32 = 22;
    const SECURITY_MAX_SID_SIZE: usize = 68;

    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    const FILE_SHARE_READ: u32 = 0x1;
    const FILE_SHARE_WRITE: u32 = 0x2;
    const FILE_SHARE_DELETE: u32 = 0x4;
    const FILE_ATTRIBUTE_TEMPORARY: u32 = 0x100;
    const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const DELETE: u32 = 0x0001_0000;
    const SE_DACL_PROTECTED: u16 = 0x1000;
    const ACL_SIZE_INFORMATION_CLASS: i32 = 2; // AclSizeInformation
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;

    /// How many times [`base_dir`] made the base directory private (set its
    /// access list), for the tests: once it is, compiles leave it be.
    pub static MADE_PRIVATE: AtomicU32 = AtomicU32::new(0);

    /// Do the access lists `a` and `b` say the same: the same entries, in the
    /// same order? By what each entry means (its type, flags, access mask and
    /// SID), not byte for byte: Windows doesn't promise to hand a stored list
    /// back with the size and layout it was given.
    ///
    /// # Safety
    /// `a` and `b` are null or valid ACLs.
    unsafe fn same_acl(a: *mut c_void, b: *mut c_void) -> bool {
        if a.is_null() || b.is_null() {
            return false;
        }
        let count = |acl: *mut c_void| {
            let mut info = AclSizeInformation::default();
            let size = std::mem::size_of::<AclSizeInformation>() as u32;
            // SAFETY: a valid ACL, and room for the information.
            (unsafe { GetAclInformation(acl, (&mut info as *mut AclSizeInformation).cast(), size, ACL_SIZE_INFORMATION_CLASS) } != 0).then_some(info.ace_count)
        };
        let (Some(n), Some(m)) = (count(a), count(b)) else { return false };
        if n != m {
            return false;
        }
        for i in 0..n {
            let (mut x, mut y) = (std::ptr::null_mut::<c_void>(), std::ptr::null_mut::<c_void>());
            // SAFETY: valid ACLs with n entries, and out pointers.
            if unsafe { GetAce(a, i, &mut x) == 0 || GetAce(b, i, &mut y) == 0 } {
                return false;
            }
            // an entry starts with its header: type (u8), flags (u8), size (u16)
            let (x, y) = (x.cast::<u8>(), y.cast::<u8>());
            // SAFETY: each entry is at least its 4 byte header long.
            let (kind, flags, size) = unsafe { (*x, *x.add(1), u16::from_le_bytes([*x.add(2), *x.add(3)]) as usize) };
            // SAFETY: as above.
            if unsafe { kind != *y || flags != *y.add(1) || size != u16::from_le_bytes([*y.add(2), *y.add(3)]) as usize } {
                return false;
            }
            let same = if kind == ACCESS_ALLOWED_ACE_TYPE || kind == ACCESS_DENIED_ACE_TYPE {
                // the same layout: the header, a mask (u32), then the SID
                // SAFETY: such an entry holds a mask and a valid SID after its header.
                unsafe { x.add(4).cast::<u32>().read_unaligned() == y.add(4).cast::<u32>().read_unaligned() && EqualSid(x.add(8).cast(), y.add(8).cast()) != 0 }
            } else {
                // a kind the private list never has: then only identical counts
                // SAFETY: both entries are size bytes long.
                unsafe { std::slice::from_raw_parts(x, size) == std::slice::from_raw_parts(y, size) }
            };
            if !same {
                return false;
            }
        }
        true
    }
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000; // needed to open a directory
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000; // a link itself, not its target
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    pub const SYSTEM_COMPILERS: &[&str] = &["gcc", "clang", "cc"];
    pub const LIB_NAME: &str = "lib.dll";
    pub const EXTRA_FLAGS: &[&str] = &[];
    /// what `C_AOT_EXPORT` is defined as, in every compile
    pub const EXPORT: &str = "__declspec(dllexport)";
    /// what the compiler's temp directory is set with: gcc's driver reads
    /// TMPDIR first, then TMP, then TEMP; others GetTempPath (TMP, then TEMP)
    pub const TEMP_VARIABLES: &[&str] = &["TMP", "TEMP", "TMPDIR"];

    /// Is `meta` a real directory, not a link (a symlink or a junction)?
    fn real_dir(meta: &fs::Metadata) -> bool {
        use std::os::windows::fs::MetadataExt;
        meta.is_dir() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
    }

    /// Opens the directory at `path` itself (not a link's target).
    fn open_dir(path: &Path, access: u32, share: u32) -> io::Result<File> {
        File::options()
            .access_mode(access)
            .share_mode(share)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    }

    /// Removes everything in `dir` except the entry named `keep`, not
    /// following links. Best effort.
    fn empty_dir(dir: &Path, keep: Option<&str>) {
        let Ok(entries) = fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            if keep.is_some_and(|k| entry.file_name().eq_ignore_ascii_case(k)) {
                continue;
            }
            let path = entry.path();
            match fs::symlink_metadata(&path) {
                Ok(meta) if real_dir(&meta) => {
                    let _ = fs::remove_dir_all(&path);
                }
                Ok(meta) if std::os::windows::fs::FileTypeExt::is_symlink_dir(&meta.file_type()) => {
                    let _ = fs::remove_dir(&path); // a link to a directory: removes the link, not its target
                }
                _ => {
                    let _ = fs::remove_file(&path);
                }
            }
        }
    }

    /// The temp directory, as the C header finds it, so both find the same
    /// base directory, and as `std::env::temp_dir()` does: `GetTempPath2W`
    /// where Windows has it (it gives processes running as SYSTEM a directory
    /// of their own), else `GetTempPathW` (TMP, then TEMP, ...). Of any
    /// length, and made absolute and normalized (see [`long_path`]).
    fn temp_root() -> io::Result<PathBuf> {
        use std::os::windows::ffi::OsStringExt;
        type GetTempPath = unsafe extern "system" fn(u32, *mut u16) -> u32;
        // SAFETY: a NUL terminated name, and kernel32 is always loaded.
        let newer = unsafe { GetProcAddress(GetModuleHandleW(wide(OsStr::new("kernel32.dll")).as_ptr()), c"GetTempPath2W".as_ptr()) };
        let get_temp_path: GetTempPath = if newer.is_null() {
            GetTempPathW
        } else {
            // SAFETY: GetTempPath2W has GetTempPathW's signature.
            unsafe { std::mem::transmute::<*mut c_void, GetTempPath>(newer) }
        };
        // call, and if it says it needs more room, make it and call again
        let mut size = 261usize;
        for _ in 0..8 {
            let mut buffer = vec![0u16; size];
            // SAFETY: the buffer holds size u16s.
            let n = unsafe { get_temp_path(size as u32, buffer.as_mut_ptr()) } as usize;
            if n == 0 {
                return Err(io::Error::last_os_error());
            }
            if n < size {
                return std::path::absolute(PathBuf::from(std::ffi::OsString::from_wide(&buffer[..n])));
            }
            size = n; // the room it needs, with the NUL
        }
        Err(io::Error::other("the temp directory kept changing length"))
    }

    /// The form of `path`, NUL terminated, to hand this crate's own raw calls
    /// of Windows' file functions (never the compiler): an absolute path long
    /// enough to hit their old limit (MAX_PATH, or MAX_PATH - 12 for
    /// `CreateDirectoryW`) gets the `\\?\` prefix (`\\?\C:\...`,
    /// `\\?\UNC\server\share\...`), with which they take any length, as the C
    /// header does (std does the same in its own calls). `path` must then be
    /// normalized, as `std::path::absolute` makes it, since Windows takes a
    /// prefixed path as it is. A shorter path, a relative one, or one
    /// prefixed already: as it is.
    fn long_path(path: &Path) -> Vec<u16> {
        let w: Vec<u16> = path.as_os_str().encode_wide().collect();
        let unit = |c: char| c as u16;
        let starts = |prefix: &str| w.len() >= prefix.len() && w.iter().zip(prefix.encode_utf16()).all(|(a, b)| *a == b);
        let drive = w.len() >= 3 && w[1] == unit(':') && w[2] == unit('\\');
        let unc = starts("\\\\");
        let as_it_is = w.len() < 260 - 12 || !(drive || unc) || w.contains(&unit('/')) || starts("\\\\?\\") || starts("\\\\.\\");
        let prefixed: Vec<u16> = if as_it_is {
            w
        } else if unc {
            "\\\\?\\UNC".encode_utf16().chain(w[1..].iter().copied()).collect() // \\server -> \\?\UNC\server
        } else {
            "\\\\?\\".encode_utf16().chain(w).collect()
        };
        prefixed.into_iter().chain([0]).collect()
    }

    /// This process's token information `class` (TOKEN_USER, TOKEN_OWNER), in
    /// a buffer aligned for it. Both start with a pointer to a SID.
    fn token_info(class: i32) -> Option<Vec<u64>> {
        let mut token = std::ptr::null_mut();
        // SAFETY: the current process's pseudo handle, and an out pointer.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return None;
        }
        let mut size = 0u32;
        // SAFETY: asks for the size only.
        unsafe { GetTokenInformation(token, class, std::ptr::null_mut(), 0, &mut size) };
        let mut buffer = vec![0u64; (size as usize).div_ceil(8).max(1)];
        // SAFETY: the buffer holds at least size bytes.
        let ok = unsafe { GetTokenInformation(token, class, buffer.as_mut_ptr().cast(), size, &mut size) } != 0;
        // SAFETY: the token handle from OpenProcessToken.
        unsafe { CloseHandle(token) };
        ok.then_some(buffer)
    }

    /// The SID at the start of a TOKEN_USER / TOKEN_OWNER.
    fn sid_of(info: &[u64]) -> *mut c_void {
        info[0] as usize as *mut c_void
    }

    /// May `owner` own the base directory? This user; the owner of what this
    /// process creates (the administrators group, for an elevated
    /// administrator); and the administrators group and the system, which can
    /// do anything anyway.
    fn owner_ok(owner: *mut c_void, user: &[u64], default_owner: Option<&[u64]>) -> bool {
        // SAFETY: valid SIDs, from the token and GetSecurityInfo.
        if unsafe { EqualSid(owner, sid_of(user)) } != 0 || default_owner.is_some_and(|o| unsafe { EqualSid(owner, sid_of(o)) } != 0) {
            return true;
        }
        [WIN_BUILTIN_ADMINISTRATORS_SID, WIN_LOCAL_SYSTEM_SID].into_iter().any(|kind| {
            let mut sid = [0u64; SECURITY_MAX_SID_SIZE.div_ceil(8)];
            let mut size = SECURITY_MAX_SID_SIZE as u32;
            // SAFETY: a buffer of size bytes for the SID, compared once made.
            unsafe { CreateWellKnownSid(kind, std::ptr::null_mut(), sid.as_mut_ptr().cast(), &mut size) != 0 && EqualSid(owner, sid.as_mut_ptr().cast()) != 0 }
        })
    }

    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain([0]).collect()
    }

    /// The per-user base directory (see "temporary directories"),
    /// `%TEMP%\<NAME>-<the user's SID>`, made if missing, at any length (a
    /// compiler may still have limits of its own). Like Unix's `<uid>`, the SID gives each user one of their own, even if
    /// TMP / TEMP is a shared directory. It is made private: only this user has
    /// access, and that is inherited by everything in it. An error if it can't
    /// be made, isn't a real directory, or someone else owns it.
    pub fn base_dir() -> Result<PathBuf, Error> {
        let err = |context| move |source| Error::Io { context, source };
        let root = temp_root().map_err(err("getting the temp directory"))?;
        let user = token_info(TOKEN_USER).ok_or_else(|| err("getting this user's SID")(io::Error::last_os_error()))?;
        let default_owner = token_info(TOKEN_OWNER);
        let sid = {
            let mut string = std::ptr::null_mut();
            // SAFETY: the user's SID, and an out pointer freed below.
            if unsafe { ConvertSidToStringSidW(sid_of(&user), &mut string) } == 0 {
                return Err(err("getting this user's SID")(io::Error::last_os_error()));
            }
            // SAFETY: a NUL terminated string from ConvertSidToStringSidW.
            let len = (0..).take_while(|&i| unsafe { *string.add(i) } != 0).count();
            // SAFETY: len u16s, then freed once.
            let sid = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(string, len) });
            unsafe { LocalFree(string.cast()) };
            sid
        };
        let base = root.join(format!("{}-{}", temp::NAME, sid));
        // only this user, not inherited from TMP (P), and passed on to what's
        // in it (OICI)
        struct LocalMemory(*mut c_void);
        impl Drop for LocalMemory {
            fn drop(&mut self) {
                // SAFETY: from a function that hands back LocalAlloc'd memory.
                unsafe { LocalFree(self.0) };
            }
        }
        let private_sd = {
            let sddl = wide(OsStr::new(&format!("D:P(A;OICI;FA;;;{sid})")));
            let mut sd = std::ptr::null_mut();
            // SAFETY: a NUL terminated string, and an out pointer freed on drop.
            if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) } == 0 {
                return Err(err("making a private security descriptor")(io::Error::last_os_error()));
            }
            LocalMemory(sd)
        };
        let attributes = SecurityAttributes {
            length: std::mem::size_of::<SecurityAttributes>() as u32,
            security_descriptor: private_sd.0,
            inherit_handle: 0,
        };
        // SAFETY: a NUL terminated path, and valid security attributes.
        let made = unsafe { CreateDirectoryW(long_path(&base).as_ptr(), &attributes) } != 0;
        let error = io::Error::last_os_error();
        if !made && error.kind() != io::ErrorKind::AlreadyExists {
            return Err(err("creating the temp base directory")(error));
        }
        // what is there now: a real directory (not a link), with a trusted owner
        let not_ours = || Error::Io {
            context: "the temp base directory must be a directory (not a file or a link) owned by this user",
            source: io::Error::new(io::ErrorKind::PermissionDenied, base.display().to_string()),
        };
        let dir = open_dir(&base, READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).map_err(|_| not_ours())?;
        if !dir.metadata().is_ok_and(|m| real_dir(&m)) {
            return Err(not_ours());
        }
        use std::os::windows::io::AsRawHandle;
        let mut owner = std::ptr::null_mut();
        let mut existing_dacl: *mut c_void = std::ptr::null_mut();
        let mut sd = std::ptr::null_mut();
        let null = std::ptr::null_mut();
        // SAFETY: a live handle with READ_CONTROL, and out pointers; sd freed on drop.
        let rc = unsafe {
            GetSecurityInfo(dir.as_raw_handle().cast(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &mut owner, null, &mut existing_dacl, null, &mut sd)
        };
        let existing_sd = LocalMemory(sd);
        if rc != 0 || !owner_ok(owner, &user, default_owner.as_deref()) {
            return Err(not_ours());
        }
        // private whatever made it, not only when made here: something else
        // may have, with what it inherited from TMP. (Directories made in it
        // from now on inherit this.) Only when it isn't already: setting it
        // walks everything in the directory, to pass it on.
        let (mut present, mut defaulted, mut dacl) = (0, 0, std::ptr::null_mut());
        // SAFETY: the security descriptor made above, and out pointers into it.
        let rc = if unsafe { GetSecurityDescriptorDacl(private_sd.0, &mut present, &mut dacl, &mut defaulted) } != 0 {
            let (mut control, mut revision) = (0u16, 0u32);
            // SAFETY: the existing security descriptor, and out pointers.
            let protected = unsafe { GetSecurityDescriptorControl(existing_sd.0, &mut control, &mut revision) } != 0 && control & SE_DACL_PROTECTED != 0;
            // SAFETY: both are null or the ACLs of live security descriptors.
            let already = protected && unsafe { same_acl(existing_dacl, dacl) };
            if already {
                0
            } else {
                MADE_PRIVATE.fetch_add(1, Ordering::Relaxed);
                let null = std::ptr::null_mut();
                // SAFETY: a live handle with WRITE_DAC, and the DACL from above.
                unsafe { SetSecurityInfo(dir.as_raw_handle().cast(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, null, null, dacl, null) }
            }
        } else {
            io::Error::last_os_error().raw_os_error().unwrap_or(1) as u32
        };
        if rc != 0 {
            return Err(err("making the temp base directory private")(io::Error::from_raw_os_error(rc as i32)));
        }
        Ok(base)
    }

    /// A fresh directory in `base` (with base's permissions).
    pub fn private_dir(base: &Path) -> Result<PathBuf, Error> {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let err = |source| Error::Io { context: "creating temp directory", source };
        for _ in 0..100 {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let name = format!("{:x}.{:x}.{:x}", std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed), nanos);
            let path = base.join(name);
            match fs::create_dir(&path) {
                Ok(()) => return Ok(path),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(source) => return Err(err(source)),
            }
        }
        Err(err(io::Error::new(io::ErrorKind::AlreadyExists, "names kept colliding")))
    }

    /// For the sweep: is `path` a real directory (not a link)?
    pub fn sweepable(path: &Path) -> bool {
        fs::symlink_metadata(path).is_ok_and(|m| real_dir(&m))
    }

    /// Removes the private directory at `path`, not following links. A
    /// loaded dll in it can't be deleted, so then the directory stays (see
    /// "temporary directories").
    pub fn remove_private_dir(path: &Path) {
        empty_dir(path, None);
        let _ = fs::remove_dir(path);
    }

    /// The source file, read + write, deleted when its last handle closes
    /// (the compiler's too), so a crash doesn't leave the source on disk
    /// until the sweep.
    pub fn create_source(path: &Path) -> io::Result<File> {
        File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .access_mode(GENERIC_READ | GENERIC_WRITE | DELETE)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
            .attributes(FILE_ATTRIBUTE_TEMPORARY)
            .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
            .open(path)
    }

    /// The library file, held open delete-on-close while it is loaded: a
    /// loaded dll can't be deleted, so Windows deletes it once it is unloaded
    /// and this is closed, by drop. If the process ends without dropping it,
    /// Windows usually deletes it too, leaving only the empty directory (if
    /// it unmaps the dll before closing this; that order isn't documented,
    /// nor tested here), and else the sweep removes the lot.
    pub fn open_library_file(path: &Path) -> io::Result<File> {
        File::options()
            .access_mode(GENERIC_READ | DELETE)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
            .open(path)
    }

    /// Loads a libtcc. On Windows there is no global namespace to keep it out of.
    pub fn load_tcc(path: &Path) -> Result<NonNull<c_void>, String> {
        load(path)
    }

    /// Loads the library at `path`. A relative path or a bare name goes to
    /// the loader as it is (it searches for it); an absolute one may be long
    /// (see [`long_path`]).
    pub fn load(path: &Path) -> Result<NonNull<c_void>, String> {
        if path.as_os_str().encode_wide().any(|c| c == 0) {
            // it would silently cut the path short
            return Err("the path contains a NUL character".to_owned());
        }
        let wide = if path.is_absolute() {
            long_path(&std::path::absolute(path).map_err(|e| e.to_string())?)
        } else {
            wide(path.as_os_str())
        };
        // SAFETY: wide is NUL terminated.
        let handle = unsafe { LoadLibraryW(wide.as_ptr()) };
        NonNull::new(handle).ok_or_else(|| io::Error::last_os_error().to_string())
    }

    pub unsafe fn symbol(handle: *mut c_void, name: &CStr) -> *mut c_void {
        unsafe { GetProcAddress(handle, name.as_ptr()) }
    }

    pub unsafe fn unload(handle: *mut c_void) {
        unsafe { FreeLibrary(handle) };
    }

    pub fn configure(command: &mut Command) {
        command.creation_flags(CREATE_NO_WINDOW);
    }

    /// Windows has no ETXTBSY.
    pub fn busy(_e: &io::Error) -> bool {
        false
    }

    /// Deletes all but the library in the private directory `dir` once the
    /// compiler is done (the source, and what the compiler made besides, such
    /// as the import library lib.lib and lib.exp that MSVC style linkers
    /// write), so that while the library is loaded its directory holds only
    /// the library.
    pub fn keep_only_library(dir: &Path) {
        empty_dir(dir, Some(LIB_NAME));
    }

    /// `path` as a C string for libtcc, which opens files with the `*A`
    /// functions: in their code page (as the C header has its `char` paths),
    /// exactly. An error (why) if a character has no exact equivalent there
    /// (rather than one changed to `?` or a look-alike, which would name
    /// another path), or it has a NUL.
    pub fn c_path(path: &Path) -> Result<CString, &'static str> {
        const CP_ACP: u32 = 0;
        const CP_OEMCP: u32 = 1;
        const CP_UTF8: u32 = 65001;
        const WC_NO_BEST_FIT_CHARS: u32 = 0x400;
        const WC_ERR_INVALID_CHARS: u32 = 0x80;
        let wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err("contains a NUL character");
        }
        if wide.is_empty() {
            return Ok(CString::default());
        }
        let not_held = "has a character the system's code page can't hold";
        // SAFETY: no arguments.
        let code_page = if unsafe { AreFileApisANSI() } != 0 { CP_ACP } else { CP_OEMCP };
        // SAFETY: no arguments.
        let actual = unsafe { if code_page == CP_ACP { GetACP() } else { GetOEMCP() } };
        // UTF-8 holds everything but a lone surrogate, and takes no default character
        let utf8 = actual == CP_UTF8;
        let flags = if utf8 { WC_ERR_INVALID_CHARS } else { WC_NO_BEST_FIT_CHARS };
        let mut used_default = 0i32;
        let check = if utf8 { std::ptr::null_mut() } else { &mut used_default as *mut i32 };
        let len = i32::try_from(wide.len()).map_err(|_| "is too long")?;
        let null = std::ptr::null();
        // SAFETY: wide holds len u16s; asks for the size only.
        let size = unsafe { WideCharToMultiByte(code_page, flags, wide.as_ptr(), len, std::ptr::null_mut(), 0, null, check) };
        if size <= 0 || used_default != 0 {
            return Err(not_held);
        }
        let mut out = vec![0u8; size as usize];
        // SAFETY: out holds size bytes.
        let written = unsafe { WideCharToMultiByte(code_page, flags, wide.as_ptr(), len, out.as_mut_ptr(), size, null, check) };
        if written != size || used_default != 0 {
            return Err(not_held);
        }
        CString::new(out).map_err(|_| not_held)
    }
}


// ============================ candidates ===============================

/// One way to find a compiler. [`Compiler::resolve`] tries a list of these in
/// order, and the first that really works wins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Candidate {
    /// An executable, found like a shell does: with a directory separator it
    /// is a path (a relative one is relative to the current directory), else
    /// it is a name looked up in `PATH`. `program` must be a program only, no
    /// arguments: those are `args`, extra compiler arguments that come after
    /// the fixed ones (`-pipe -fPIC -shared -O1 -DC_AOT_EXPORT=... -xc -o
    /// <library> -`), so a
    /// later `-O2` overrides the `-O1`. `test`: see [`Candidate::with_test`].
    Executable { program: PathBuf, args: Vec<String>, test: Option<String> },
    /// The name of an environment variable (like `CC`), whose value is an
    /// executable as above, with its own `args`. Not set or empty: skipped.
    Env { variable: String, args: Vec<String>, test: Option<String> },
    /// A libtcc shared object. Either a path (it has a directory separator:
    /// used as given, and tcc's support files are looked for next to it) or a
    /// bare name (searched for by the system loader, like `dlopen` /
    /// `LoadLibrary`, so no folder is known to look in). tcc also needs its
    /// support files, `libtcc1.a` and `include/`: if they are next to the
    /// library (`libtcc1.a`, or `lib/libtcc1.a` as on Windows), that directory
    /// is used, as in an app that ships them together. Otherwise tcc's own
    /// built-in location is used, as in a tcc that is installed. The compile
    /// then happens in this process, to memory, with no files or child
    /// process.
    ///
    /// A tcc library has no args: `configure` sets options on the tcc state
    /// directly instead. Every compile gets a fresh tcc state, so it runs
    /// before every compile, not once. `test`: see [`Candidate::with_test`].
    TccLibrary {
        library: PathBuf,
        configure: Option<TccConfigure>,
        test: Option<String>,
    },
}

impl Candidate {
    /// An executable (a path, or a name looked up in `PATH`), with no extra
    /// args.
    pub fn executable(program: impl Into<PathBuf>) -> Candidate {
        Candidate::Executable { program: program.into(), args: Vec::new(), test: None }
    }

    /// An executable with extra compiler args, which come after the fixed ones.
    pub fn executable_with_args(program: impl Into<PathBuf>, args: impl IntoIterator<Item = impl Into<String>>) -> Candidate {
        Candidate::Executable { program: program.into(), args: args.into_iter().map(Into::into).collect(), test: None }
    }

    /// A libtcc shared object (a path, or a bare name for the system loader),
    /// with no configure function.
    pub fn tcc_library(library: impl Into<PathBuf>) -> Candidate {
        Candidate::TccLibrary { library: library.into(), configure: None, test: None }
    }

    /// A libtcc shared object with a `configure` function, which sets options
    /// on the tcc state directly. It runs before every single compile (each
    /// gets a fresh tcc state), including the test compile when resolving,
    /// not once. See [`TccConfigure`].
    pub fn tcc_library_with(
        library: impl Into<PathBuf>,
        configure: impl Fn(&TccState<'_>) -> Result<(), String> + Send + Sync + 'static,
    ) -> Candidate {
        Candidate::TccLibrary { library: library.into(), configure: Some(TccConfigure::new(configure)), test: None }
    }

    /// The executable named by an environment variable, with no extra args.
    pub fn env(variable: impl Into<String>) -> Candidate {
        Candidate::Env { variable: variable.into(), args: Vec::new(), test: None }
    }

    /// The executable named by an environment variable, with extra compiler
    /// args, which come after the fixed ones.
    pub fn env_with_args(variable: impl Into<String>, args: impl IntoIterator<Item = impl Into<String>>) -> Candidate {
        Candidate::Env { variable: variable.into(), args: args.into_iter().map(Into::into).collect(), test: None }
    }

    /// Proves this candidate works with your own test program instead of the
    /// built-in one. `source` is C that defines `C_AOT_EXPORT int
    /// c_aot_test(void)`: resolving compiles it with the candidate, loads it
    /// and calls `c_aot_test`, which must return 0 (ok) for the candidate to be
    /// accepted. Anything else fails the candidate, and the value is reported.
    /// `C_AOT_EXPORT`, which every compile defines, exports it on Windows too.
    pub fn with_test(mut self, source: impl Into<String>) -> Candidate {
        match &mut self {
            Candidate::Executable { test, .. } | Candidate::Env { test, .. } | Candidate::TccLibrary { test, .. } => *test = Some(source.into()),
        }
        self
    }

    fn test(&self) -> Option<&str> {
        match self {
            Candidate::Executable { test, .. } | Candidate::Env { test, .. } | Candidate::TccLibrary { test, .. } => test.as_deref(),
        }
    }

    fn describe(&self) -> String {
        match self {
            Candidate::Executable { program, .. } => format!("executable \"{}\"", program.display()),
            Candidate::Env { variable, .. } => format!("environment variable \"{variable}\""),
            Candidate::TccLibrary { library, .. } => format!("tcc library \"{}\"", library.display()),
        }
    }
}

/// The memory first preset: the candidates to try when keeping source and
/// compiled code in memory matters most, then speed. It is a priority, not a guarantee: where only
/// a compiler program that writes temporary files exists, that program is
/// still used, last. Only libtcc writes nothing to disk, so the order is: your
/// bundled libtcc and the system's first, then `tcc` as a program (it compiles
/// fastest; last on Linux), then `$CC`, then `cc`, `gcc`, `clang` (Windows:
/// `gcc`, `clang`, `cc`). On Linux the compilers' source and library are
/// memory files where they can be (see the crate docs), but their own
/// temporary files are on disk.
///
/// Why `tcc` as a program is last on Linux: a tcc older than `mob@772dc70d`
/// (2026-11-26; that includes 0.9.27, the last release, and so most installed
/// ones) builds libraries with no `PT_GNU_STACK` header, which the loader reads
/// as "needs an executable stack", and glibc 2.41 and later refuse to `dlopen`
/// such a library (older glibc made the stack executable instead). A newer tcc,
/// or an older glibc, works. Where neither is the case, resolving fails it with
/// the loader's own message and moves on, so it costs nothing but a test
/// compile at the end of the list. libtcc, in process, has no such problem.
///
/// `bundled_tcc_library` is optional: a libtcc you bundle with your app (a
/// path, or a bare name for the system loader), or `None` for none. "The
/// system's" libtcc is an installed one, found by the loader; it is skipped if
/// there is none.
pub fn memory_first_candidates(bundled_tcc_library: Option<&Path>) -> Vec<Candidate> {
    let tcc_libraries: Vec<Candidate> = bundled_tcc_library
        .into_iter()
        .chain([Path::new(SYSTEM_TCC_LIBRARY)])
        .map(Candidate::tcc_library)
        .collect();
    let programs = sys::SYSTEM_COMPILERS.iter().map(|n| Candidate::executable(*n));

    let tcc_program = Candidate::executable("tcc");
    let tcc_last = cfg!(target_os = "linux"); // see above

    // only libtcc keeps nothing on disk: it comes first
    let mut list = tcc_libraries;
    if !tcc_last {
        list.push(tcc_program.clone());
    }
    list.push(Candidate::env("CC"));
    list.extend(programs);
    if tcc_last {
        list.push(tcc_program);
    }
    list
}

// the system's libtcc, as a bare name for the loader: an installed tcc's
const SYSTEM_TCC_LIBRARY: &str = if cfg!(windows) {
    "libtcc.dll"
} else if cfg!(target_vendor = "apple") {
    "libtcc.dylib"
} else {
    "libtcc.so"
};

/// The "go fast" compiler args of [`fast_candidates`].
pub const FAST_ARGS: &[&str] = &["-O2", "-march=native", "-fno-semantic-interposition"];

/// The fast preset: the candidates to try when you want the fastest generated
/// code, whatever it costs. The system compilers, each first with "go fast" args ([`FAST_ARGS`]),
/// and then without them if it turns out to reject them: `$CC`, then `cc`,
/// `gcc`, `clang` (Windows: `gcc`, `clang`, `cc`). Then your bundled libtcc, and then
/// `tcc` as a program, last: tcc doesn't optimize (and on Linux, its libraries
/// may not load: see [`memory_first_candidates`]).
///
/// The args are `-O2` (over the default `-O1`), `-march=native` (this
/// machine's instructions: the code is built here and runs here) and
/// `-fno-semantic-interposition` (calls inside the library are direct). Not
/// included, because they change what a program means or remove protection:
/// `-ffast-math`, `-DNDEBUG`, `-fno-stack-protector`. Add them with
/// [`Candidate::executable_with_args`] if you want them. Compiling takes
/// longer.
///
/// `bundled_tcc_library` is optional: a libtcc you bundle with your app, or
/// `None` for none.
pub fn fast_candidates(bundled_tcc_library: Option<&Path>) -> Vec<Candidate> {
    let mut list = vec![Candidate::env_with_args("CC", FAST_ARGS.iter().copied()), Candidate::env("CC")];
    for name in sys::SYSTEM_COMPILERS {
        list.push(Candidate::executable_with_args(*name, FAST_ARGS.iter().copied()));
        list.push(Candidate::executable(*name));
    }
    list.extend(bundled_tcc_library.map(Candidate::tcc_library));
    list.push(Candidate::executable("tcc"));
    list
}

/// No candidate worked. Displays what was tried, and why each failed.
#[derive(Debug)]
pub struct ResolveError {
    /// Each candidate tried, with the reason it didn't work.
    pub attempts: Vec<(Candidate, String)>,
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "no working compiler. tried:")?;
        if self.attempts.is_empty() {
            write!(f, " nothing (no candidates)")?;
        }
        for (i, (candidate, reason)) in self.attempts.iter().enumerate() {
            write!(f, "\n  {}. {}: {}", i + 1, candidate.describe(), reason.replace('\n', "\n      "))?;
        }
        Ok(())
    }
}

impl std::error::Error for ResolveError {}

// ============================ the compiler =============================

/// What a [`Compiler`] runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompilerKind {
    /// A compiler program, run for each compile.
    Executable,
    /// libtcc, loaded into this process.
    Tcc,
}

/// A resolved compiler: it has been found and has passed its test.
/// Cheap to clone and share between threads; compile with it as often as you
/// like. A [`Library`] keeps what it needs alive, so it can outlive this.
#[derive(Clone)]
pub struct Compiler {
    backend: Backend,
    candidate: usize,
}

#[derive(Clone)]
enum Backend {
    /// A compiler program, with the candidate's extra args. `memory_files`:
    /// see [`Compiler::memory_files`].
    Executable { path: PathBuf, args: Vec<String>, memory_files: bool },
    Tcc(Arc<Tcc>),
}

// the built-in test program. stddef.h: tcc needs its support files (include/) for it
const BUILTIN_TEST: &str = "#include <stddef.h>\nC_AOT_EXPORT int c_aot_test(void) { return 0; }\n";

impl Compiler {
    /// Tries the candidates in order and returns the first that works: one
    /// whose test program (its own, see [`Candidate::with_test`], or the
    /// built-in one) compiles, loads and returns 0. Nothing
    /// is searched beyond the candidates, so "only tcc" is a list of one
    /// [`Candidate::TccLibrary`]. Resolving isn't cheap (it compiles a test
    /// program): do it once.
    pub fn resolve(candidates: &[Candidate]) -> Result<Compiler, ResolveError> {
        let mut attempts = Vec::new();
        for (index, candidate) in candidates.iter().enumerate() {
            match try_candidate(candidate, index) {
                Ok(compiler) => return Ok(compiler),
                Err(reason) => attempts.push((candidate.clone(), reason)),
            }
        }
        Err(ResolveError { attempts })
    }

    /// [`Compiler::resolve`] with [`fast_candidates`]: the fastest generated
    /// code. `bundled_tcc_library` is optional: a libtcc you bundle with your
    /// app, or `None`.
    pub fn resolve_fast(bundled_tcc_library: Option<&Path>) -> Result<Compiler, ResolveError> {
        Compiler::resolve(&fast_candidates(bundled_tcc_library))
    }

    /// [`Compiler::resolve`] with [`memory_first_candidates`].
    /// `bundled_tcc_library` is optional: a libtcc you bundle with your app, or
    /// `None`.
    pub fn resolve_memory_first(bundled_tcc_library: Option<&Path>) -> Result<Compiler, ResolveError> {
        Compiler::resolve(&memory_first_candidates(bundled_tcc_library))
    }

    /// The index of the candidate that was chosen.
    pub fn candidate(&self) -> usize {
        self.candidate
    }

    /// Whether this runs a program or is libtcc.
    pub fn kind(&self) -> CompilerKind {
        match self.backend {
            Backend::Executable { .. } => CompilerKind::Executable,
            Backend::Tcc(_) => CompilerKind::Tcc,
        }
    }

    /// Linux: whether a compiler program is handed the source and the library
    /// as memory files (`true`), or as files in its private temp directory
    /// (`false`: resolving tried memory files first, and they failed the test
    /// program). Always `false` elsewhere, and for libtcc, which compiles in
    /// this process.
    pub fn memory_files(&self) -> bool {
        matches!(self.backend, Backend::Executable { memory_files: true, .. })
    }

    /// Hands a compiler program the source and the library as memory files or
    /// not, whatever resolving found. Only for this crate's tests, which test
    /// both ways with one compiler.
    #[doc(hidden)]
    pub fn __set_memory_files(&mut self, memory: bool) {
        if let Backend::Executable { memory_files, .. } = &mut self.backend {
            *memory_files = memory && MEMORY_FILES;
        }
    }

    /// The executable (made absolute, symlinks kept), or the libtcc as given.
    pub fn path(&self) -> &Path {
        match &self.backend {
            Backend::Executable { path, .. } => path,
            Backend::Tcc(tcc) => &tcc.library_path,
        }
    }

    /// Compiles `source` (C) and loads it.
    ///
    /// There are no args here: what a compiler is given is part of its
    /// candidate (extra args for a program, a configure function for tcc). To
    /// vary something per compile, put it in the source (a `#define` line).
    ///
    /// See the crate docs for the security caveats.
    pub fn compile(&self, source: &str) -> Result<Library, Error> {
        match &self.backend {
            Backend::Executable { path, args, memory_files } => compile_executable(path, args, source, *memory_files),
            Backend::Tcc(tcc) => compile_tcc(tcc, source),
        }
    }
}

impl fmt::Debug for Compiler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Compiler")
            .field("kind", &self.kind())
            .field("path", &self.path())
            .field("candidate", &self.candidate)
            .field("memory_files", &self.memory_files())
            .finish()
    }
}

/// Whether this system has memory files a compiler program can be handed.
const MEMORY_FILES: bool = cfg!(target_os = "linux");

/// Resolves one candidate, then proves it works. A compiler program is tried
/// with memory files first, then with temp files (Linux; elsewhere only temp
/// files), and the reason then says how each went.
fn try_candidate(candidate: &Candidate, index: usize) -> Result<Compiler, String> {
    let (path, args, prefix) = match candidate {
        Candidate::Executable { program, args, .. } => (exe_from_value(program.as_os_str())?, args, String::new()),
        Candidate::Env { variable, args, .. } => {
            let value = match std::env::var_os(variable) {
                Some(v) if !v.is_empty() => v,
                _ => return Err("not set".to_owned()),
            };
            let prefix = format!("set to \"{}\": ", value.to_string_lossy());
            let path = exe_from_value(&value).map_err(|why| format!("{prefix}{why}"))?;
            (path, args, prefix)
        }
        Candidate::TccLibrary { library, configure, .. } => {
            let compiler = Compiler { backend: Backend::Tcc(Arc::new(Tcc::load(library, configure.clone())?)), candidate: index };
            return prove(compiler, candidate);
        }
    };
    let modes: &[bool] = if MEMORY_FILES { &[true, false] } else { &[false] };
    let mut reasons = prefix;
    for &memory_files in modes {
        let backend = Backend::Executable { path: path.clone(), args: args.clone(), memory_files };
        match prove(Compiler { backend, candidate: index }, candidate) {
            Ok(compiler) => return Ok(compiler),
            Err(reason) if modes.len() > 1 => {
                let how = if memory_files { "with memory files" } else { "with temp files" };
                reasons.push_str(&format!("\n{how}: {}", reason.replace('\n', "\n  ")));
            }
            Err(reason) => reasons.push_str(&reason),
        }
    }
    Err(reasons)
}

/// Compiles the candidate's test program with `compiler`, loads it and runs it.
fn prove(compiler: Compiler, candidate: &Candidate) -> Result<Compiler, String> {
    let lib = compiler
        .compile(candidate.test().unwrap_or(BUILTIN_TEST))
        .map_err(|e| format!("failed to compile the test program:\n{e}"))?;
    // SAFETY: the test program's contract: it defines `int c_aot_test(void)`.
    let test = unsafe { lib.get::<extern "C" fn() -> c_int>(c"c_aot_test") }
        .ok_or("the test program compiled, but has no c_aot_test function")?;
    match test() {
        0 => Ok(compiler),
        returned => Err(format!("the test program's c_aot_test returned {returned}, not 0")),
    }
}

#[cfg(windows)]
const DIR_SEPARATORS: &[char] = &['/', '\\', ':'];
#[cfg(not(windows))]
const DIR_SEPARATORS: &[char] = &['/'];

/// Like a shell: a name with a directory separator is a path, not searched.
fn has_dir_separator(s: &OsStr) -> bool {
    s.to_string_lossy().contains(DIR_SEPARATORS)
}

/// A regular file (links followed) that this user may run: `access(X_OK)`,
/// as the C header checks, not just an x bit, which may be someone else's
/// (a mode 0700 compiler of another user). Such a file is skipped, as a shell
/// skips it, rather than picked and then failing to start.
#[cfg(unix)]
fn is_executable(p: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c_path) = CString::new(p.as_os_str().as_bytes()) else { return false };
    // SAFETY: a NUL terminated path.
    p.metadata().is_ok_and(|m| m.is_file()) && unsafe { libc::access(c_path.as_ptr(), libc::X_OK) } == 0
}

#[cfg(windows)]
fn is_executable(p: &Path) -> bool {
    p.is_file()
}

/// The executable at `path` (Windows: also `path.exe`), made absolute. Symlinks
/// are kept: a compiler may go by the name it was started under (`cc` -> clang).
fn exe_at(path: &Path) -> Result<PathBuf, String> {
    // Windows: `path.exe` first. An extensionless file of the same name next to
    // it (a shell script, as Git Bash and MSYS have) can't be started.
    #[cfg(windows)]
    let found = {
        let mut with_exe = path.as_os_str().to_owned();
        with_exe.push(".exe");
        let with_exe = PathBuf::from(with_exe);
        if is_executable(&with_exe) {
            Some(with_exe)
        } else {
            is_executable(path).then(|| path.to_path_buf())
        }
    };
    #[cfg(not(windows))]
    let found = is_executable(path).then(|| path.to_path_buf());
    let found = found.ok_or("no such executable file")?;
    std::path::absolute(&found).map_err(|e| format!("making the path absolute: {e}"))
}

/// Finds an executable like a shell: a value with a directory separator is a
/// path, any other is searched for in `PATH`.
fn exe_from_value(value: &OsStr) -> Result<PathBuf, String> {
    let found = if has_dir_separator(value) {
        exe_at(Path::new(value))
    } else {
        exe_in_path(value)
    };
    found.map_err(|why| {
        if value.to_string_lossy().contains([' ', '\t']) {
            format!("{why} (note: arguments aren't supported, it must be a program only)")
        } else {
            why
        }
    })
}

/// The first executable called `name` in `PATH`. Empty `PATH` entries (the
/// current directory, in a shell) are skipped on purpose.
fn exe_in_path(name: &OsStr) -> Result<PathBuf, String> {
    let path = std::env::var_os("PATH").ok_or("PATH is not set")?;
    std::env::split_paths(&path)
        .filter(|dir| !dir.as_os_str().is_empty())
        .find_map(|dir| exe_at(&dir.join(name)).ok())
        .ok_or_else(|| "not found in PATH".to_owned())
}

// ================================= tcc =================================

/// libtcc keeps global state, so everything that uses it holds this lock.
static TCC_LOCK: Mutex<()> = Mutex::new(());

fn tcc_lock() -> std::sync::MutexGuard<'static, ()> {
    TCC_LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

const TCC_OUTPUT_MEMORY: c_int = 1;


pub type ErrorFunc = unsafe extern "C" fn(*mut c_void, *const c_char);

/// The libtcc entry points, resolved by name from the loaded library. The
/// first group is always there; a libtcc without one of the second group (an
/// older one) leaves it `None`. Calling any of them is unsafe: the state must be
/// a live tcc state, the strings NUL terminated.
#[derive(Debug, Clone, Copy)]
pub struct TccApi {
    pub new: unsafe extern "C" fn() -> *mut c_void,
    pub delete: unsafe extern "C" fn(*mut c_void),
    pub set_lib_path: unsafe extern "C" fn(*mut c_void, *const c_char),
    pub set_error_func: unsafe extern "C" fn(*mut c_void, *mut c_void, Option<ErrorFunc>),
    pub set_output_type: unsafe extern "C" fn(*mut c_void, c_int) -> c_int,
    pub add_include_path: unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int,
    pub define_symbol: unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char),
    pub add_library_path: unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int,
    pub add_library: unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int,
    pub compile_string: unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int,
    // tcc 0.9.27 takes (state, ptr), newer versions (state). it's called with
    // both: the extra argument is harmless to the newer one
    pub relocate: unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int,
    pub get_symbol: unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void,

    /// gcc style options in one string, as on tcc's command line. An option
    /// tcc doesn't know makes tcc 0.9.27 exit the whole process (newer ones
    /// return -1), and that version returns nothing: don't rely on the result.
    pub set_options: Option<unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int>,
    pub add_sysinclude_path: Option<unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int>,
    pub undefine_symbol: Option<unsafe extern "C" fn(*mut c_void, *const c_char)>,
    /// Makes a symbol of your program visible to the compiled code.
    pub add_symbol: Option<unsafe extern "C" fn(*mut c_void, *const c_char, *const c_void) -> c_int>,
    pub add_file: Option<unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int>,
}

/// A new tcc state, as passed to a [`TccConfigure`] function.
#[derive(Debug, Clone, Copy)]
pub struct TccState<'a> {
    /// The non-null result of `tcc_new()`. It has its error function, support
    /// directory and memory output already set.
    pub state: NonNull<c_void>,
    /// libtcc's functions, to call on `state`.
    pub api: &'a TccApi,
}

/// A function called before every single compile, not once: each compile
/// gets a fresh tcc state, and this sets options on it directly (through
/// [`TccState::api`]) before the source is compiled. Return `Ok` to
/// carry on and compile the source, or `Err` to stop before it is compiled
/// (the compile then returns an error saying so). It runs for the test program
/// when resolving too, and
/// under libtcc's global lock: don't compile from inside it. A panic in it is
/// turned into an error. Build one with [`TccConfigure::new`], or use
/// [`Candidate::tcc_library_with`].
#[derive(Clone)]
pub struct TccConfigure(Arc<ConfigureFn>);

type ConfigureFn = dyn Fn(&TccState<'_>) -> Result<(), String> + Send + Sync;

impl TccConfigure {
    pub fn new(configure: impl Fn(&TccState<'_>) -> Result<(), String> + Send + Sync + 'static) -> TccConfigure {
        TccConfigure(Arc::new(configure))
    }
}

impl fmt::Debug for TccConfigure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TccConfigure(..)")
    }
}

/// Two are equal if they are the same function (the same `Arc`).
impl PartialEq for TccConfigure {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for TccConfigure {}

/// A loaded libtcc.
struct Tcc {
    library: NonNull<c_void>,
    library_path: PathBuf,
    api: TccApi,
    support_dir: Option<PathBuf>,
    configure: Option<TccConfigure>,
}

// The library handle is never mutated, and the api is only called under the lock.
unsafe impl Send for Tcc {}
unsafe impl Sync for Tcc {}

impl Drop for Tcc {
    fn drop(&mut self) {
        // SAFETY: the handle came from the loader and is unloaded exactly once.
        unsafe { sys::unload(self.library.as_ptr()) };
    }
}

impl Tcc {
    fn load(library_path: &Path, configure: Option<TccConfigure>) -> Result<Tcc, String> {
        let library = sys::load_tcc(library_path)?;
        let handle = library.as_ptr();
        /// # Safety
        /// `T` must be the type of the libtcc function called `name`.
        unsafe fn function<T: Copy>(handle: *mut c_void, name: &'static CStr) -> Result<T, String> {
            // SAFETY: handle is a live library handle.
            let ptr = unsafe { sys::symbol(handle, name) };
            if ptr.is_null() {
                return Err(format!("not a usable libtcc: no {}", name.to_string_lossy()));
            }
            // SAFETY: T is a function pointer, the same size as a data pointer.
            Ok(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&ptr) })
        }
        /// # Safety
        /// `T` must be the type of the libtcc function called `name`.
        unsafe fn optional<T: Copy>(handle: *mut c_void, name: &'static CStr) -> Option<T> {
            // SAFETY: as for `function`.
            unsafe { function(handle, name) }.ok()
        }
        // SAFETY: the types are libtcc's (see libtcc.h).
        let api = unsafe {
            (|| {
                Ok(TccApi {
                    new: function(handle, c"tcc_new")?,
                    delete: function(handle, c"tcc_delete")?,
                    set_lib_path: function(handle, c"tcc_set_lib_path")?,
                    set_error_func: function(handle, c"tcc_set_error_func")?,
                    set_output_type: function(handle, c"tcc_set_output_type")?,
                    add_include_path: function(handle, c"tcc_add_include_path")?,
                    define_symbol: function(handle, c"tcc_define_symbol")?,
                    add_library_path: function(handle, c"tcc_add_library_path")?,
                    add_library: function(handle, c"tcc_add_library")?,
                    compile_string: function(handle, c"tcc_compile_string")?,
                    relocate: function(handle, c"tcc_relocate")?,
                    get_symbol: function(handle, c"tcc_get_symbol")?,
                    set_options: optional(handle, c"tcc_set_options"),
                    add_sysinclude_path: optional(handle, c"tcc_add_sysinclude_path"),
                    undefine_symbol: optional(handle, c"tcc_undefine_symbol"),
                    add_symbol: optional(handle, c"tcc_add_symbol"),
                    add_file: optional(handle, c"tcc_add_file"),
                })
            })()
        };
        let api = match api {
            Ok(api) => api,
            Err(reason) => {
                // SAFETY: just loaded, nothing else uses it.
                unsafe { sys::unload(handle) };
                return Err(reason);
            }
        };
        let support_dir = support_files_next_to(library_path);
        Ok(Tcc {
            library,
            library_path: library_path.to_path_buf(),
            api,
            support_dir,
            configure,
        })
    }
}

/// The directory of the libtcc at `library_path`, if tcc's support files are
/// in it (`libtcc1.a`, or `lib/libtcc1.a` as on Windows), made absolute:
/// tcc is given it on every compile, and a relative one would then mean
/// something else once the current directory changes (it is kept as given
/// only if it can't be made absolute). Otherwise (also for a bare name, whose
/// directory isn't known) `None`: tcc then uses its own built-in location,
/// which is right for an installed tcc.
fn support_files_next_to(library_path: &Path) -> Option<PathBuf> {
    let dir = library_path.parent().filter(|d| !d.as_os_str().is_empty())?;
    (dir.join("libtcc1.a").is_file() || dir.join("lib").join("libtcc1.a").is_file())
        .then(|| std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf()))
}

/// Code compiled in memory by tcc. The state owns the code.
struct TccCode {
    state: NonNull<c_void>,
    tcc: Arc<Tcc>,
}

impl TccCode {
    fn symbol(&self, name: &CStr) -> *mut c_void {
        let _guard = tcc_lock();
        // SAFETY: the state is live, name is NUL terminated.
        unsafe { (self.tcc.api.get_symbol)(self.state.as_ptr(), name.as_ptr()) }
    }
}

impl Drop for TccCode {
    fn drop(&mut self) {
        let _guard = tcc_lock();
        // SAFETY: the state is deleted exactly once; `tcc` (the library) is
        // dropped after this body.
        unsafe { (self.tcc.api.delete)(self.state.as_ptr()) };
    }
}

/// libtcc's error callback: keeps the first bytes of what it reports.
unsafe extern "C" fn on_tcc_error(opaque: *mut c_void, message: *const c_char) {
    // SAFETY: opaque is the `Vec` passed to set_error_func, message a C string.
    let (errors, message) = unsafe { (&mut *opaque.cast::<Vec<u8>>(), CStr::from_ptr(message)) };
    let room = STDERR_CAPACITY.saturating_sub(errors.len());
    errors.extend(message.to_bytes().iter().take(room));
    if errors.len() < STDERR_CAPACITY {
        errors.push(b'\n');
    }
}

fn compile_tcc(tcc: &Arc<Tcc>, source: &str) -> Result<Library, Error> {
    let text = CString::new(source).map_err(|_| Error::Tcc("source contains a NUL byte".to_owned()))?; // tcc wants a C string
    let api = &tcc.api;
    let mut errors: Vec<u8> = Vec::new();

    let guard = tcc_lock();
    // SAFETY: tcc_new has no preconditions.
    let state = NonNull::new(unsafe { (api.new)() }).ok_or_else(|| Error::Tcc("tcc_new failed".to_owned()))?;
    let state_ptr = state.as_ptr();
    let compiled = (|| {
        // SAFETY: the state is live and the lock is held. `errors` outlives
        // every call that can report to it (the state is deleted or handed to
        // the result, which replaces the callback's target below, before it
        // is dropped).
        unsafe {
            (api.set_error_func)(state_ptr, (&mut errors as *mut Vec<u8>).cast(), Some(on_tcc_error));
            if let Some(dir) = &tcc.support_dir {
                let dir = sys::c_path(dir).map_err(|why| Error::Tcc(format!("the support directory {why}")))?;
                (api.set_lib_path)(state_ptr, dir.as_ptr());
            }
            if (api.set_output_type)(state_ptr, TCC_OUTPUT_MEMORY) < 0 {
                return Err(Error::Tcc("tcc_set_output_type failed".to_owned()));
            }
            // as for a compiler program
            let export = CString::new(sys::EXPORT).expect("no NUL in it");
            (api.define_symbol)(state_ptr, c"C_AOT_EXPORT".as_ptr(), export.as_ptr());
            // the candidate's configure function sets options on the state, as
            // a compiler program gets the candidate's args
            if let Some(configure) = &tcc.configure {
                let state = TccState { state, api };
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (configure.0)(&state))) {
                    Ok(Ok(())) => {}
                    Ok(Err(why)) => {
                        return Err(Error::Tcc(format!("the configure function stopped the compile: {why}. diagnostics:\n{}", String::from_utf8_lossy(&errors))))
                    }
                    Err(_) => return Err(Error::Tcc("the configure function panicked".to_owned())),
                }
            }
            if (api.compile_string)(state_ptr, text.as_ptr()) < 0 || (api.relocate)(state_ptr, std::ptr::without_provenance_mut(1) /* TCC_RELOCATE_AUTO */) < 0 {
                return Err(Error::Tcc(format!("failed. diagnostics:\n{}", String::from_utf8_lossy(&errors))));
            }
            // no more errors to report: don't leave the callback pointing at `errors`
            (api.set_error_func)(state_ptr, std::ptr::null_mut(), None);
        }
        Ok(())
    })();
    match compiled {
        Ok(()) => {
            drop(guard);
            Ok(Library {
                repr: Repr::Tcc(TccCode { state, tcc: Arc::clone(tcc) }),
            })
        }
        Err(e) => {
            // SAFETY: the state is live, deleted exactly once, under the lock.
            unsafe { (api.delete)(state_ptr) };
            Err(e)
        }
    }
}

// ============================= executables =============================

/// Runs `compiler` (a path) without resolving it first. Only for this crate's
/// tests, which need a compiler that dies mid-compile.
#[doc(hidden)]
pub fn __compile_with_executable(compiler: &Path, args: &[&str], source: &str) -> Result<Library, Error> {
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    compile_executable(compiler, &args, source, MEMORY_FILES)
}

/// Linux: the source and the library of a compiler program can live in
/// memory files (`memfd_create`), so neither touches disk. Everywhere else
/// they are files in the private temp directory.
#[cfg(target_os = "linux")]
mod memory {
    use super::*;
    use std::os::fd::{AsRawFd, FromRawFd};

    fn memfd(name: &CStr) -> io::Result<File> {
        // SAFETY: name is a C string; the new fd is owned by the File.
        let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(unsafe { File::from_raw_fd(fd) })
        }
    }

    /// The source's and the library's memory files. If the system has none
    /// (or no `/dev/fd`, which the compiler writes its output through), this
    /// compile fails, and resolving then tries temp files.
    pub fn files() -> Result<(File, File), Error> {
        let err = |source| Error::Io {
            context: "creating memory files",
            source,
        };
        let (source, library) = (memfd(c"c_aot_source").map_err(err)?, memfd(c"c_aot_library").map_err(err)?);
        // the compiler writes through /dev/fd/1: check /dev/fd with a memory
        // file just made (not /dev/fd/0, which is missing if this process
        // closed stdin)
        if !Path::new(&format!("/dev/fd/{}", source.as_raw_fd())).exists() {
            return Err(Error::Io {
                context: "memory files need /dev/fd",
                source: io::Error::new(io::ErrorKind::NotFound, "/dev/fd"),
            });
        }
        Ok((source, library))
    }

    /// Loads the library in a memory file. The loader names a library by the
    /// path it was opened with and hands back the library already loaded under
    /// that name, so a name used before (an fd number reused while an earlier
    /// library is still mapped, because `dlclose` doesn't always unload) can't
    /// be used again: `./` components make a new name for the same file.
    pub fn load(file: &File) -> Result<NonNull<c_void>, String> {
        for extra in 0..64 {
            let path = format!("/proc/self/fd/{}{}", "./".repeat(extra), file.as_raw_fd());
            let c_path = CString::new(path.as_str()).expect("no NUL in the path");
            // SAFETY: c_path is NUL terminated.
            let taken = unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD) };
            if !taken.is_null() {
                // SAFETY: taken is a handle we were just given.
                unsafe { libc::dlclose(taken) };
                continue;
            }
            return sys::load(Path::new(&path));
        }
        Err("no unused name for the library".to_owned())
    }
}

#[cfg(not(target_os = "linux"))]
mod memory {
    use super::*;

    pub fn files() -> Result<(File, File), Error> {
        unreachable!("no memory files on this system")
    }

    #[allow(dead_code)]
    pub fn load(_file: &File) -> Result<NonNull<c_void>, String> {
        unreachable!("no memory files on this system")
    }
}

/// `memory_files`: the source and the library as memory files (Linux only),
/// else as files in the private directory.
fn compile_executable(compiler: &Path, candidate_args: &[String], source: &str, memory_files: bool) -> Result<Library, Error> {
    let memory_files = if memory_files && MEMORY_FILES { Some(memory::files()?) } else { None };
    // The compile's private directory (see "temporary directories"). The
    // compiler's TMPDIR (Windows: TMP, TEMP and TMPDIR) is set to it, so what
    // the compiler writes there itself is removed with it. Declared before
    // everything in it, so it's dropped (removed) last: after the child is
    // waited on and every file in it is closed.
    // Memory files or not, a compile needs this writable directory: it is the
    // compiler's TMPDIR, and gcc and clang write their object file there
    // anyway. So there is deliberately no route without one.
    let dir = temp::private_dir()?;
    let mut src: File;
    let lib_arg: PathBuf; // what the compiler is told to write to
    let stdout: Stdio;
    let memory_library: Option<File>;
    match memory_files {
        Some((memory_source, library)) => {
            // the compiler writes the library to its stdout, a memory file
            src = memory_source;
            lib_arg = PathBuf::from("/dev/fd/1");
            stdout = Stdio::from(library.try_clone().map_err(io_err("duplicating the library file"))?);
            memory_library = Some(library);
        }
        None => {
            // source -> a file in the directory, which becomes the compiler's stdin
            src = sys::create_source(&dir.path.join("src.c")).map_err(io_err("creating source file"))?;
            lib_arg = dir.path.join(sys::LIB_NAME);
            stdout = Stdio::null();
            memory_library = None;
        }
    }
    src.write_all(source.as_bytes())
        .map_err(io_err("writing source"))?;
    src.rewind().map_err(io_err("rewinding source"))?;

    let mut command = Command::new(compiler);
    command
        .args(["-pipe", "-shared", "-O1"])
        .arg(format!("-DC_AOT_EXPORT={}", sys::EXPORT))
        .arg("-xc")
        .args(sys::EXTRA_FLAGS)
        .arg("-o")
        .arg(&lib_arg)
        .arg("-")
        .args(candidate_args)
        .stdin(Stdio::from(src))
        .stdout(stdout)
        .stderr(Stdio::piped());
    for variable in sys::TEMP_VARIABLES {
        command.env(variable, &dir.path);
    }
    sys::configure(&mut command);
    // ETXTBSY: the compiler is a file some process still has open for
    // writing, such as a script just written while another thread started a
    // program (whose child holds a copy of the write handle until it execs).
    // That passes within moments, so retry for a while (half a second at most)
    let mut busy = 0;
    let mut child = loop {
        match command.spawn() {
            Err(e) if sys::busy(&e) && busy < 50 => {
                busy += 1;
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            result => break result.map_err(io_err("starting compiler"))?,
        }
    };
    drop(command); // releases its copy of the source file handle

    // read stderr to EOF: keep the first bytes (constant space), but keep
    // reading so the compiler never blocks on a full pipe
    let mut stderr = child.stderr.take().expect("stderr is piped");
    let mut kept = Vec::new();
    let read_result = (&mut stderr)
        .take(STDERR_CAPACITY as u64)
        .read_to_end(&mut kept)
        .and_then(|_| io::copy(&mut stderr, &mut io::sink()).map(|rest| rest > 0));
    // drop the pipe before waiting: if reading failed, the compiler gets EPIPE
    // instead of blocking forever
    drop(stderr);
    // Waiting only fails (ECHILD) when the compiler was already reaped by
    // someone else: SIGCHLD ignored (the kernel reaps, after the compiler
    // exits), or another thread's waitpid(-1). Either way it has exited, so
    // returning removes `dir` without pulling it out from under a compiler
    // that is still running.
    let status = child.wait().map_err(io_err("waiting for compiler"))?;
    sys::keep_only_library(&dir.path); // Windows (the source's handle was dropped after spawning)
    let truncated = read_result.map_err(io_err("reading compiler's stderr"))?;

    if !status.success() {
        let mut stderr = String::from_utf8_lossy(&kept).into_owned();
        if truncated {
            stderr.push_str("\n... (truncated)\n");
        }
        return Err(Error::Compiler {
            status: status.to_string(),
            stderr,
        });
    }

    // the library file, held while loaded (Unix: so its inode can't be reused
    // meanwhile; Windows: delete-on-close, so the dll goes once unloaded and
    // this is closed, by drop, and usually when the process ends too)
    let handle;
    let file;
    match memory_library {
        Some(library) => {
            handle = memory::load(&library).map_err(Error::Load)?;
            file = library;
        }
        None => {
            file = sys::open_library_file(&lib_arg).map_err(io_err("opening library"))?;
            handle = sys::load(&lib_arg).map_err(Error::Load)?; // in a fresh directory, so a unique path
        }
    }
    // Unix: the private directory is removed here, when `dir` drops
    let keep_dir = cfg!(windows).then_some(dir);
    Ok(Library {
        repr: Repr::Loaded {
            handle,
            _file: file,
            _dir: keep_dir,
        },
    })
}
