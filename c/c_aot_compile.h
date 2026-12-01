#pragma once

/**
 * ahead of time compilation using a c compiler. c source is compiled, then loaded.
 *
 * linux and macos (posix_spawn, mkdtemp, dlopen; likely other posix systems
 * too) and windows (CreateProcess, LoadLibrary; needs a gcc style compiler
 * driver such as mingw gcc, clang or tcc, see the windows notes below). link
 * with -ldl -lpthread on linux with glibc < 2.34 (nothing extra newer, or on
 * macos or windows). _GNU_SOURCE is defined here if
 * missing, but only works if this header comes before any system header;
 * otherwise define it yourself. on 32-bit linux with glibc, build your
 * program with -D_FILE_OFFSET_BITS=64 -D_TIME_BITS=64 (glibc 2.34 and later):
 * with the default 32-bit time_t, timestamps after 2038 can't be read, and
 * the sweep of leftover temp directories (see "temporary directories") can't
 * run. compiling works either way. 64-bit systems, musl 1.2 and later, macos
 * and windows need nothing.
 *
 * usage: resolve a compiler once (a preset: c_aot_compiler_resolve_fast or
 * c_aot_compiler_resolve_memory_first, or your own list of candidates), then
 * c_aot_compile(&compiler, source, size) any
 * number of times. a candidate is a path, a program name looked up in PATH, an
 * environment variable (like CC), or a libtcc shared object. libtcc is not
 * part of this header and is loaded at run time with dlopen / LoadLibrary, so
 * a program using this header runs (and says what is missing) without it.
 * with a libtcc, code is compiled in this process, to memory.
 *
 * design of the executable backend (each point removes a class of bugs).
 * the compiler is run as:
 *   <compiler> -pipe -fPIC -shared -O1 -DC_AOT_EXPORT=... -xc -o <library> - <candidate's args>
 * (no -fPIC on windows). the candidate's args come last, so a later -O2 or -O0
 * overrides the -O1. C_AOT_EXPORT is defined in every compile (libtcc too):
 * mark what your code must export with it, as in
 *   C_AOT_EXPORT int f(void) { return 1; }
 * it is __declspec(dllexport) on windows (which toolchains other than mingw
 * gcc need), and nothing elsewhere.
 * - the source is a file, which is the compiler's stdin: no pipe to feed, so
 *   no deadlock, short write or SIGPIPE handling.
 * - the compiler writes the library to a file. on unix the library's fd is
 *   kept open while it is loaded, so its inode can't be reused.
 * - where those files are depends on the system (see "files" below). the
 *   name the library is loaded by is always unique (dlopen would otherwise
 *   return an already loaded library of the same name).
 * - the compiler is started with posix_spawn, so no code runs in a forked
 *   child of this (possibly threaded) process.
 * - every fd is close-on-exec and numbered >= 10, so nothing leaks into our
 *   child and nothing collides with the standard fds. (the stderr pipe is
 *   made close-on-exec just after it's created, so another thread spawning a
 *   program at that very instant could inherit it.)
 *
 * files:
 * - every compile by a compiler program gets a fresh private directory, which
 *   is the compiler's TMPDIR (windows: TMP, TEMP and TMPDIR), so what a
 *   compiler writes itself while it works (gcc's driver makes intermediate
 *   files even with -pipe) goes there too. it is removed with everything in
 *   it before the compile returns, whether it succeeded or not (windows: when
 *   the result is destroyed, since a loaded dll can't be deleted). setting
 *   these variables is the only change to the compiler's environment.
 * - the private directories are in one base directory per user:
 *   <tmp>/<C_AOT_TEMP_NAME>-<uid> (0700), where <tmp> is the system's temp
 *   directory (TMPDIR if set; else the per-user temp directory on macos,
 *   /data/local/tmp on android, /tmp elsewhere), and <uid> is the user's
 *   numeric user id (id -u), so each user has one of their own; %TEMP%\<C_AOT_TEMP_NAME>-<sid> on windows (the user's security id, and
 *   made accessible to that user only). if the process dies during a compile,
 *   its private directory is left there, and a later process's first compile
 *   removes it once it is old enough. see "temporary directories" below.
 * - linux: the source and the library are memory files (memfd_create), and
 *   never touch disk. the compiler writes the library to its stdout, a memory
 *   file, by the path /dev/fd/1, and the library is loaded from
 *   /proc/self/fd/<fd>. so a compiler program (or a wrapper around one, such as
 *   a CC script) must not write anything to its stdout: that would land in the
 *   library and corrupt it. compilers don't, and their diagnostics go to
 *   stderr. resolving tries every compiler program with memory files first,
 *   and if its test program fails that way (no memfd_create or /dev/fd, a
 *   wrapper that writes to stdout, a linker that can't write to /dev/fd/1), it
 *   tries the same candidate again with files in the private directory, as
 *   everywhere else, before moving on to the next candidate. the resolved
 *   compiler says which it uses (c_aot_compiler_executable.memory_files). the
 *   compiler's own temp files are files under <tmp> either way.
 * - everywhere else (macos, other unix, windows): the source and the library
 *   are files in the private directory. these systems have no memory file a
 *   compiler can open by path.
 * between the compiler exiting and dlopen, a process running as the same user
 * could modify a library on disk. a memory file has no path to open by.
 *
 * windows notes: the same design, with these differences.
 * - the base directory is under GetTempPath (TMP / TEMP), and is made
 *   accessible to this user only, whatever the permissions of TMP / TEMP
 *   (which may be a shared directory). the private directories in it inherit
 *   that. see "temporary directories".
 * - the compiler inherits exactly three handles (stdin, stdout, stderr),
 *   listed explicitly, so nothing else leaks into it.
 * - a loaded dll can't be deleted, so a library's private directory is kept
 *   until c_aot_compile_result_destroy unloads it.
 * - the presets try gcc, clang, cc in that order (not cc, gcc, clang), and
 *   the compiler writes the library as lib.dll. -fPIC isn't passed.
 * - symbols must be exported to be found: mingw gcc exports every global
 *   symbol unless something is marked dllexport; clang (msvc target) and
 *   others need __declspec(dllexport) on what you look up. C_AOT_EXPORT (see
 *   above) is that on windows, and nothing elsewhere: use it and the same
 *   source works everywhere.
 * - paths: the char strings you give (candidate paths and names, compiler
 *   args) are in the code page of the *A file functions, as for those
 *   functions. inside, every path is utf-16 and goes to the wide (W)
 *   functions, at any length (long ones with the \\?\ prefix), so the temp
 *   directory may have any characters and be any length. the compiler itself
 *   may still have limits of its own (some won't take a path over MAX_PATH).
 * - use c_aot_compile_symbol instead of dlsym.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

// both were removed: memory files are always tried first on linux (with
// files as the fallback, per candidate, see "files" above), and the base
// directory is never put in /dev/shm, where what a crash leaves takes memory
#if defined(C_AOT_NO_MEMORY_FILES) || defined(C_AOT_USE_SHM)
#error "C_AOT_NO_MEMORY_FILES and C_AOT_USE_SHM no longer exist: see \"files\" at the top of c_aot_compile.h"
#endif

// internal: linux, where a compiler program can be handed memory files
#if defined(__linux__)
#define C_AOT_MEMORY_FILES 1
#endif

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600 // vista: PROC_THREAD_ATTRIBUTE_HANDLE_LIST
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <aclapi.h> // GetSecurityInfo
#include <sddl.h>   // the security descriptor of the base directory
#include <wchar.h>
#if defined(_MSC_VER)
#pragma comment(lib, "advapi32") // mingw links it by default
#endif
#else
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <spawn.h>
#ifdef C_AOT_MEMORY_FILES
#include <sys/mman.h>
#include <sys/syscall.h>
#endif
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef __APPLE__
#include <crt_externs.h> // _NSGetEnviron: environ isn't declared, nor usable from a dylib
#endif
#endif

// ============================ compilers ================================

// the libtcc entry points (resolved by name from the loaded library). the
// first group is always there; a libtcc without one of the second group (an
// older one) leaves it NULL, so check before calling
struct c_aot_tcc_api {
  void* (*tcc_new)(void);
  void (*tcc_delete)(void*);
  void (*tcc_set_lib_path)(void*, const char*);
  void (*tcc_set_error_func)(void*, void*, void (*)(void*, const char*));
  int (*tcc_set_output_type)(void*, int);
  int (*tcc_add_include_path)(void*, const char*);
  void (*tcc_define_symbol)(void*, const char*, const char*);
  int (*tcc_add_library_path)(void*, const char*);
  int (*tcc_add_library)(void*, const char*);
  int (*tcc_compile_string)(void*, const char*);
  // tcc 0.9.27 takes (state, ptr), newer versions (state). it's called with
  // both: the extra argument is harmless to the newer one
  int (*tcc_relocate)(void*, void*);
  void* (*tcc_get_symbol)(void*, const char*);

  // may be NULL:
  // gcc style options in one string, as on tcc's command line. an option tcc
  // doesn't know makes tcc 0.9.27 exit the whole process (newer ones return
  // -1), and that version returns nothing: don't rely on the result
  int (*tcc_set_options)(void*, const char*);
  int (*tcc_add_sysinclude_path)(void*, const char*);
  void (*tcc_undefine_symbol)(void*, const char*);
  // makes a symbol of your program visible to the compiled code
  int (*tcc_add_symbol)(void*, const char*, const void*);
  int (*tcc_add_file)(void*, const char*);
};

// called before every single compile, not once: each compile gets a fresh
// tcc state, and this sets options on it directly, before the source is
// compiled (analogous to CLI args for the executable candidates,
// but for the lib instead). tcc_state is the non-NULL result of tcc_new(). it
// has its error function, support directory and memory output already set.
// return 0 to carry on and compile the source, or nonzero to stop before it is
// compiled (the compile then returns an error saying so). runs under libtcc's
// global lock: don't compile from inside it. it also runs for the test program
// when resolving
typedef int (*c_aot_tcc_configure)(void* tcc_state, const struct c_aot_tcc_api* api, void* user_data);

// a compiler is found by trying candidates in order (c_aot_compiler_resolve);
// the first that really works wins. each candidate is one of these, and has
// only what that kind can use:
enum c_aot_candidate_type {
  C_AOT_CANDIDATE_EXECUTABLE,
  C_AOT_CANDIDATE_ENV,
  C_AOT_CANDIDATE_TCC_LIBRARY,
};

// an executable, found like a shell does: with a directory separator it is a
// path (a relative one is relative to the current directory), else it is a name
// looked up in PATH. a program only: its args are separate
struct c_aot_candidate_executable {
  const char* compiler_exe_path_or_name;
  // extra compiler args: a NULL terminated list, or NULL for none. they come
  // after the fixed ones (-pipe -fPIC -shared -O1 -DC_AOT_EXPORT=... -xc -o
  // <library> -), so a
  // later -O2 overrides the -O1. copied when resolving, so the list need not
  // outlive it
  const char* const* args;
};

// the name of an environment variable, whose value is an executable as above.
// not set or empty: skipped
struct c_aot_candidate_env {
  const char* variable;
  const char* const* args; // as for an executable
};

// a libtcc shared object, found the same way (a path, or a bare name the system
// loader searches for). tcc also needs its support files, libtcc1.a and
// include/: if they are next to the library (libtcc1.a, or lib/libtcc1.a as on
// windows), that directory is used, as in an app that ships them together.
// otherwise tcc's own built-in location is used, as in a tcc that is
// installed. tcc then compiles in this process: no files, no child process
struct c_aot_candidate_tcc_library {
  const char* library_path_or_name;
  // sets options on each new tcc state, however you like. NULL: none
  c_aot_tcc_configure configure;
  // passed to configure, on every compile. only the pointer is copied, not what
  // it points to (and it is never freed here): that must stay valid until the
  // c_aot_resolve_result that holds the compiler is destroyed, not only until
  // resolving returns. the candidate list itself need not outlive resolving
  void* user_data;
};

union c_aot_candidate_value {
  struct c_aot_candidate_executable executable;
  struct c_aot_candidate_env env;
  struct c_aot_candidate_tcc_library tcc_library;
};

struct c_aot_candidate {
  enum c_aot_candidate_type type;
  union c_aot_candidate_value value;
  // the test program that proves this candidate works, or NULL for the
  // built-in one. C source (NUL terminated) that defines
  //   C_AOT_EXPORT int c_aot_test(void)
  // resolving compiles it with the candidate, loads it and calls c_aot_test:
  // it must return 0 (ok) to be accepted; anything else fails the candidate,
  // and the value is reported. C_AOT_EXPORT, which every compile defines,
  // exports it on windows too. only used while resolving: it need not outlive
  // it. the constructors below set NULL: set it on the result afterwards
  const char* test_source;
};

// args: NULL terminated, or NULL for none
static inline struct c_aot_candidate c_aot_candidate_executable(const char* compiler_exe_path_or_name, const char* const* args) {
  struct c_aot_candidate c;
  c.type = C_AOT_CANDIDATE_EXECUTABLE;
  c.value.executable.compiler_exe_path_or_name = compiler_exe_path_or_name;
  c.value.executable.args = args;
  c.test_source = NULL;
  return c;
}
static inline struct c_aot_candidate c_aot_candidate_env(const char* variable, const char* const* args) {
  struct c_aot_candidate c;
  c.type = C_AOT_CANDIDATE_ENV;
  c.value.env.variable = variable;
  c.value.env.args = args;
  c.test_source = NULL;
  return c;
}
// configure: may be NULL
static inline struct c_aot_candidate c_aot_candidate_tcc_library(const char* library_path_or_name, c_aot_tcc_configure configure, void* user_data) {
  struct c_aot_candidate c;
  c.type = C_AOT_CANDIDATE_TCC_LIBRARY;
  c.value.tcc_library.library_path_or_name = library_path_or_name;
  c.value.tcc_library.configure = configure;
  c.value.tcc_library.user_data = user_data;
  c.test_source = NULL;
  return c;
}

enum c_aot_compiler_type {
  C_AOT_COMPILER_EXECUTABLE, // a compiler program: see value.executable
  C_AOT_COMPILER_TCC,        // libtcc, in this process: see value.tcc
};

struct c_aot_compiler_executable {
  // the program: a path, made absolute (symlinks are kept). malloc'd
  char* path;
  // the candidate's extra args: a NULL terminated list, or NULL for none. malloc'd
  char** args;
  // linux: true if the source and the library are memory files, false if
  // they are files in the private directory (resolving tried memory files
  // first, and they failed the test program). always false elsewhere
  bool memory_files;
};

struct c_aot_compiler_tcc {
  void* library;            // the loaded libtcc
  struct c_aot_tcc_api api; // the functions looked up in it
  c_aot_tcc_configure configure; // the candidate's, or NULL
  void* configure_user_data;
  // where tcc's support files (libtcc1.a, include/) are, applied on every
  // compile: the directory next to the library (see C_AOT_CANDIDATE_TCC_LIBRARY).
  // NULL: tcc's own built-in location. malloc'd
  char* support_dir;
};

union c_aot_compiler_value {
  // only if C_AOT_COMPILER_EXECUTABLE
  struct c_aot_compiler_executable executable;
  // only if C_AOT_COMPILER_TCC
  struct c_aot_compiler_tcc tcc;
};

// a working compiler. it can be used from several threads at once, and must
// outlive every c_aot_compile_result made with it (and must not be moved
// while one lives: tcc results point into it). it is owned by the
// c_aot_resolve_result that holds it
struct c_aot_compiler {
  enum c_aot_compiler_type type;
  // the index of the candidate that worked
  size_t candidate;
  union c_aot_compiler_value value;
};

enum c_aot_resolve_result_type {
  C_AOT_RESOLVE_OK,
  C_AOT_RESOLVE_ERR,
};

union c_aot_resolve_result_value {
  // only if C_AOT_RESOLVE_OK
  struct c_aot_compiler compiler;
  // only if C_AOT_RESOLVE_ERR: why no candidate worked, one line per
  // candidate. malloc'd. NULL only on alloc failure
  char* error_msg;
};

// an error message, or a compiler. free with c_aot_resolve_result_destroy, in
// both cases.
struct c_aot_resolve_result {
  enum c_aot_resolve_result_type type;
  union c_aot_resolve_result_value value;
};

// the code that was compiled, and what keeps it alive. it is one of these:
enum c_aot_code_type {
  C_AOT_CODE_LIBRARY, // a shared library, loaded (a compiler program made it)
  C_AOT_CODE_TCC,     // code in memory, owned by a tcc state (libtcc made it)
};

struct c_aot_code_library {
  void* handle; // dlopen / LoadLibrary
#ifdef _WIN32
  // the private directory holding the library (see "temporary directories"),
  // kept while the library is loaded, since a loaded dll can't be deleted.
  // removed by destroy. malloc'd
  wchar_t* dir;
  // the library file (a HANDLE), held open delete-on-close: if the program
  // exits (or dies) without destroying this, windows usually deletes the dll
  // as it ends (if it unmaps the dll before closing this; that order isn't
  // documented, nor tested here), leaving only the empty directory, and else
  // the sweep removes the lot
  void* file;
#else
  // the (already deleted) library file, kept open as long as the library is loaded
  int fd;
#endif
};

struct c_aot_code_tcc {
  // the compiler's libtcc functions: they live in the compiler, which
  // must outlive this
  const struct c_aot_tcc_api* api;
  // the tcc state that owns the code
  void* state;
};

union c_aot_code_value {
  // only if C_AOT_CODE_LIBRARY
  struct c_aot_code_library library;
  // only if C_AOT_CODE_TCC
  struct c_aot_code_tcc tcc;
};

struct c_aot_code {
  enum c_aot_code_type type;
  union c_aot_code_value value;
};

enum c_aot_compile_result_type {
  C_AOT_COMPILE_OK,
  C_AOT_COMPILE_ERR,
};

union c_aot_compile_result_value {
  // only if C_AOT_COMPILE_OK
  struct c_aot_code code;
  // only if C_AOT_COMPILE_ERR. malloc'd. NULL only on alloc failure
  char* error_msg;
};

// an error message, or the compiled code. free with c_aot_compile_result_destroy,
// in both cases.
struct c_aot_compile_result {
  enum c_aot_compile_result_type type;
  union c_aot_compile_result_value value;
};

static inline void c_aot_result_init(struct c_aot_compile_result* result) {
  result->type = C_AOT_COMPILE_ERR;
  result->value.error_msg = NULL;
}

#ifdef _WIN32
static void c_aot_remove_private_dir(const wchar_t* dir);
#endif

// libtcc keeps global state, so everything that uses it holds this lock. (one
// per translation unit that includes this header; use the header from one
// translation unit if tcc is used from several threads)
static void c_aot_tcc_lock(void);
static void c_aot_tcc_unlock(void);

// ok: unload the library, then close the library file (or free the tcc
// state). err: free the message. the result must not be used afterwards.
static void c_aot_compile_result_destroy(struct c_aot_compile_result* result) {
  if (result->type == C_AOT_COMPILE_OK) {
    struct c_aot_code* code = &result->value.code;
    switch (code->type) {
    case C_AOT_CODE_LIBRARY: {
      struct c_aot_code_library* library = &code->value.library;
#ifdef _WIN32
      FreeLibrary((HMODULE)library->handle);
      CloseHandle((HANDLE)library->file); // deletes the dll
      c_aot_remove_private_dir(library->dir);
      free(library->dir);
#else
      dlclose(library->handle);
      close(library->fd);
#endif
      break;
    }
    case C_AOT_CODE_TCC:
      c_aot_tcc_lock();
      code->value.tcc.api->tcc_delete(code->value.tcc.state);
      c_aot_tcc_unlock();
      break;
    }
  } else {
    free(result->value.error_msg);
  }
  c_aot_result_init(result);
}

// looks up a symbol in the compiled code (dlsym / GetProcAddress / tcc_get_symbol).
// NULL if it's not found, or result isn't ok. the pointer is valid until
// c_aot_compile_result_destroy is called on this result. for tcc code it also
// needs the c_aot_resolve_result whose compiler made it: that must not be
// destroyed or moved yet (this result points into it).
static inline void* c_aot_compile_symbol(const struct c_aot_compile_result* result, const char* name) {
  if (result->type != C_AOT_COMPILE_OK) {
    return NULL;
  }
  const struct c_aot_code* code = &result->value.code;
  switch (code->type) {
  case C_AOT_CODE_LIBRARY: {
#ifdef _WIN32
    FARPROC proc = GetProcAddress((HMODULE)code->value.library.handle, name);
    void* symbol = NULL;
    memcpy(&symbol, &proc, sizeof(symbol)); // function pointer -> void*
    return symbol;
#else
    return dlsym(code->value.library.handle, name);
#endif
  }
  case C_AOT_CODE_TCC: {
    c_aot_tcc_lock();
    void* symbol = code->value.tcc.api->tcc_get_symbol(code->value.tcc.state, name);
    c_aot_tcc_unlock();
    return symbol;
  }
  }
  return NULL;
}

// ============================== internals ==============================

// getenv, without the deprecation warning msvc's headers give for it (an error
// under -Werror, which would make every user define _CRT_SECURE_NO_WARNINGS)
static const char* c_aot_getenv(const char* name) {
#if defined(_MSC_VER) && defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#elif defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#endif
  const char* value = getenv(name);
#if defined(_MSC_VER) && defined(__clang__)
#pragma clang diagnostic pop
#elif defined(_MSC_VER)
#pragma warning(pop)
#endif
  return value;
}

// errno / GetLastError as text. passed as an argument to c_aot_set_err (macos
// printf has no %m), so it's evaluated before anything in there could change
// the error. on windows it needs a char c_aot_errbuf[C_AOT_ERRBUF_SIZE] local
#ifdef _WIN32
enum { C_AOT_ERRBUF_SIZE = 256 };
static const char* c_aot_win_strerror(char* buf, size_t size, DWORD code) {
  DWORD n = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, code, 0, buf, (DWORD)size, NULL);
  while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r' || buf[n - 1] == ' ' || buf[n - 1] == '.')) {
    buf[--n] = '\0';
  }
  if (n == 0) {
    snprintf(buf, size, "error %lu", (unsigned long)code);
  }
  return buf;
}
#define C_AOT_ERRNO c_aot_win_strerror(c_aot_errbuf, sizeof(c_aot_errbuf), GetLastError())
#else
#define C_AOT_ERRNO strerror(errno)
#endif

// sets result to err with a printf-style message
static void c_aot_set_err(struct c_aot_compile_result* result, const char* format, ...) {
  va_list args, args_again;
  va_start(args, format);
  va_copy(args_again, args);
  int needed = vsnprintf(NULL, 0, format, args);
  va_end(args);
  char* msg = NULL;
  if (needed >= 0 && (msg = malloc((size_t)needed + 1)) != NULL) {
    vsnprintf(msg, (size_t)needed + 1, format, args_again);
  }
  va_end(args_again);
  result->type = C_AOT_COMPILE_ERR;
  result->value.error_msg = msg;
}

// paths are never cut to a fixed size here: each is a string made to measure
// (malloc'd), however long it is. what the system itself can't take fails
// there, with its own error

// a copy of s. malloc'd, NULL if out of memory
static char* c_aot_copy(const char* s) {
  size_t n = strlen(s) + 1;
  char* copy = malloc(n);
  if (copy) memcpy(copy, s, n);
  return copy;
}

// the end of the strings given to c_aot_cat (a null pointer of the right type:
// a plain NULL may be an int, which va_arg can't read as a pointer)
#define C_AOT_END ((const char*)NULL)

// the strings up to C_AOT_END, one after the other. malloc'd, NULL if out of
// memory
static char* c_aot_cat(const char* first, ...) {
  va_list args;
  size_t size = 1;
  va_start(args, first);
  for (const char* part = first; part; part = va_arg(args, const char*)) {
    size += strlen(part);
  }
  va_end(args);
  char* out = malloc(size);
  if (!out) {
    return NULL;
  }
  char* end = out;
  va_start(args, first);
  for (const char* part = first; part; part = va_arg(args, const char*)) {
    size_t n = strlen(part);
    memcpy(end, part, n);
    end += n;
  }
  va_end(args);
  *end = '\0';
  return out;
}

// the first n bytes of s. malloc'd, NULL if out of memory
static char* c_aot_copy_n(const char* s, size_t n) {
  char* copy = malloc(n + 1);
  if (copy) {
    memcpy(copy, s, n);
    copy[n] = '\0';
  }
  return copy;
}

#ifdef _WIN32
// windows paths are utf-16 here, and go to the wide (W) functions, which take
// a path of any length (see c_aot_win_long). the strings given to this header
// (candidate paths and names, compiler args) are char strings in the code page
// of the *A file functions, as before, and are converted at the edge; what
// the header finds itself (the temp directory, and everything in it) is never
// converted, so it works whatever characters it has

// the code page of the char strings given to this header: the one the *A
// file functions use
static UINT c_aot_win_code_page(void) { return AreFileApisANSI() ? CP_ACP : CP_OEMCP; }

// s, from that code page, as utf-16. malloc'd; NULL if it isn't valid there,
// or out of memory (GetLastError says which)
static wchar_t* c_aot_win_widen(const char* s) {
  UINT code_page = c_aot_win_code_page();
  int n = MultiByteToWideChar(code_page, MB_ERR_INVALID_CHARS, s, -1, NULL, 0); // with the NUL
  if (n <= 0) {
    return NULL;
  }
  wchar_t* wide = malloc((size_t)n * sizeof(wchar_t));
  if (!wide) {
    SetLastError(ERROR_NOT_ENOUGH_MEMORY);
    return NULL;
  }
  if (MultiByteToWideChar(code_page, MB_ERR_INVALID_CHARS, s, -1, wide, n) != n) {
    DWORD error = GetLastError();
    free(wide);
    SetLastError(error);
    return NULL;
  }
  return wide;
}

// s in that code page. exact: NULL if a character has no exact equivalent
// there (for a path that is used again, which must not change); not exact,
// such characters become '?' (for messages). malloc'd; NULL if out of memory
static char* c_aot_win_narrow(const wchar_t* s, bool exact) {
  UINT code_page = c_aot_win_code_page();
  UINT actual = code_page == CP_ACP ? GetACP() : GetOEMCP();
  DWORD flags = 0;
  BOOL used_default = FALSE;
  BOOL* check = NULL; // utf-8 takes no default character, and needs none
  if (exact) {
    if (actual == CP_UTF8) {
      flags = WC_ERR_INVALID_CHARS; // everything but a lone surrogate
    } else {
      flags = WC_NO_BEST_FIT_CHARS; // no look-alike stand-ins either
      check = &used_default;
    }
  }
  int n = WideCharToMultiByte(code_page, flags, s, -1, NULL, 0, NULL, check); // with the NUL
  if (n <= 0 || used_default) {
    return NULL;
  }
  char* out = malloc((size_t)n);
  if (out && WideCharToMultiByte(code_page, flags, s, -1, out, n, NULL, check) != n) {
    free(out);
    out = NULL;
  }
  return out;
}

#define C_AOT_WIDE2(s) L##s
#define C_AOT_WIDE(s) C_AOT_WIDE2(s) // a string literal, as a wide one
#define C_AOT_WEND ((const wchar_t*)NULL) // the end of the strings given to c_aot_win_cat

// the strings up to C_AOT_WEND, one after the other. malloc'd; NULL if out of
// memory (and GetLastError says so)
static wchar_t* c_aot_win_cat(const wchar_t* first, ...) {
  va_list args;
  size_t size = 1;
  va_start(args, first);
  for (const wchar_t* part = first; part; part = va_arg(args, const wchar_t*)) {
    size += wcslen(part);
  }
  va_end(args);
  wchar_t* out = malloc(size * sizeof(wchar_t));
  if (!out) {
    SetLastError(ERROR_NOT_ENOUGH_MEMORY);
    return NULL;
  }
  wchar_t* end = out;
  va_start(args, first);
  for (const wchar_t* part = first; part; part = va_arg(args, const wchar_t*)) {
    size_t n = wcslen(part);
    memcpy(end, part, n * sizeof(wchar_t));
    end += n;
  }
  va_end(args);
  *end = L'\0';
  return out;
}

// path made absolute and normalized (GetFullPathNameW: the current directory
// put in front of a relative one, / made \, . and .. resolved). malloc'd;
// NULL on failure (GetLastError says why)
static wchar_t* c_aot_win_full_path(const wchar_t* path) {
  DWORD size = MAX_PATH;
  // call, and if it says it needs more room, make it and call again (more
  // than twice only if the current directory changes meanwhile)
  for (int attempt = 0; attempt < 8; ++attempt) {
    wchar_t* buf = malloc((size_t)size * sizeof(wchar_t));
    if (!buf) {
      SetLastError(ERROR_NOT_ENOUGH_MEMORY);
      return NULL;
    }
    DWORD n = GetFullPathNameW(path, size, buf, NULL);
    if (n > 0 && n < size) {
      return buf;
    }
    DWORD error = GetLastError();
    free(buf);
    if (n == 0) {
      SetLastError(error);
      return NULL;
    }
    size = n; // the room it needs, with the NUL
  }
  SetLastError(ERROR_INSUFFICIENT_BUFFER);
  return NULL;
}

// is path absolute: a drive's ("C:\...") or a share's ("\\server\share\...")?
static bool c_aot_win_is_absolute(const wchar_t* path) {
  return (path[0] && path[1] == L':' && (path[2] == L'\\' || path[2] == L'/')) || (path[0] == L'\\' && path[1] == L'\\');
}

// the form of path to hand this header's own calls of the file functions
// (never the compiler): an absolute path long enough to hit their old limit
// (MAX_PATH, or MAX_PATH - 12 for CreateDirectoryW) gets the \\?\ prefix
// (\\?\C:\..., \\?\UNC\server\share\...), with which they take any length,
// on every windows (it needs no opt-in). path must then be normalized, as
// c_aot_win_full_path makes it, since windows takes a prefixed path as it is.
// a shorter path, a relative one, or one prefixed already: as it is, as
// before. malloc'd; NULL if out of memory (and GetLastError says so)
static wchar_t* c_aot_win_long(const wchar_t* path) {
  // (a / in it: not normalized, which the prefix would need)
  if (wcslen(path) < MAX_PATH - 12 || !c_aot_win_is_absolute(path) || wcschr(path, L'/') || wcsncmp(path, L"\\\\?\\", 4) == 0 ||
      wcsncmp(path, L"\\\\.\\", 4) == 0) {
    return c_aot_win_cat(path, C_AOT_WEND);
  }
  if (path[0] == L'\\') {
    return c_aot_win_cat(L"\\\\?\\UNC", path + 1, C_AOT_WEND); // \\server\share -> \\?\UNC\server\share
  }
  return c_aot_win_cat(L"\\\\?\\", path, C_AOT_WEND);
}

// the file functions this header calls itself, through c_aot_win_long, so
// that any length works. each fails (with GetLastError set) as the function
// does, or if out of memory
static BOOL c_aot_win_create_dir(const wchar_t* path, SECURITY_ATTRIBUTES* attributes) {
  wchar_t* long_path = c_aot_win_long(path);
  if (!long_path) return FALSE;
  BOOL ok = CreateDirectoryW(long_path, attributes);
  DWORD error = GetLastError();
  free(long_path);
  SetLastError(error);
  return ok;
}
static BOOL c_aot_win_remove_dir(const wchar_t* path) {
  wchar_t* long_path = c_aot_win_long(path);
  if (!long_path) return FALSE;
  BOOL ok = RemoveDirectoryW(long_path);
  DWORD error = GetLastError();
  free(long_path);
  SetLastError(error);
  return ok;
}
static BOOL c_aot_win_delete_file(const wchar_t* path) {
  wchar_t* long_path = c_aot_win_long(path);
  if (!long_path) return FALSE;
  BOOL ok = DeleteFileW(long_path);
  DWORD error = GetLastError();
  free(long_path);
  SetLastError(error);
  return ok;
}
static BOOL c_aot_win_attributes(const wchar_t* path, WIN32_FILE_ATTRIBUTE_DATA* info) {
  wchar_t* long_path = c_aot_win_long(path);
  if (!long_path) return FALSE;
  BOOL ok = GetFileAttributesExW(long_path, GetFileExInfoStandard, info);
  DWORD error = GetLastError();
  free(long_path);
  SetLastError(error);
  return ok;
}
static HANDLE c_aot_win_create_file(const wchar_t* path, DWORD access, DWORD share, SECURITY_ATTRIBUTES* attributes, DWORD disposition, DWORD flags) {
  wchar_t* long_path = c_aot_win_long(path);
  if (!long_path) return INVALID_HANDLE_VALUE;
  HANDLE file = CreateFileW(long_path, access, share, attributes, disposition, flags, NULL);
  DWORD error = GetLastError();
  free(long_path);
  SetLastError(error);
  return file;
}
static HANDLE c_aot_win_find_first(const wchar_t* pattern, WIN32_FIND_DATAW* entry) {
  wchar_t* long_pattern = c_aot_win_long(pattern);
  if (!long_pattern) return INVALID_HANDLE_VALUE;
  HANDLE find = FindFirstFileW(long_pattern, entry);
  DWORD error = GetLastError();
  free(long_pattern);
  SetLastError(error);
  return find;
}
static HMODULE c_aot_win_load_library(const wchar_t* path) {
  wchar_t* long_path = c_aot_win_long(path);
  if (!long_path) return NULL;
  HMODULE module = LoadLibraryW(long_path);
  DWORD error = GetLastError();
  free(long_path);
  SetLastError(error);
  return module;
}
#endif

enum { C_AOT_STDERR_CAPACITY = 1024 };

#ifndef _WIN32

// moves fd to a number >= 10 with close-on-exec (the standard fds can then
// never collide). consumes fd, returns -1 on failure
static int c_aot_fd_high(int fd) {
  if (fd == -1) {
    return -1;
  }
  int moved = fcntl(fd, F_DUPFD_CLOEXEC, 10);
  int saved_errno = errno;
  close(fd);
  errno = saved_errno;
  return moved;
}

static bool c_aot_write_all(int fd, const char* data, size_t size) {
  while (size > 0) {
    ssize_t n = write(fd, data, size);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    data += n;
    size -= (size_t)n;
  }
  return true;
}

static char** c_aot_environ(void) {
#ifdef __APPLE__
  return *_NSGetEnviron();
#else
  return environ;
#endif
}

// a copy of the environment with name set to value, for a child. one
// allocation: free it with free(). NULL if out of memory
static char** c_aot_environ_with(const char* name, const char* value) {
  char** env = c_aot_environ();
  size_t count = 0;
  while (env[count]) {
    ++count;
  }
  size_t name_len = strlen(name);
  size_t entry_size = name_len + 1 + strlen(value) + 1;
  char** copy = malloc((count + 2) * sizeof(*copy) + entry_size);
  if (!copy) {
    return NULL;
  }
  char* entry = (char*)(copy + count + 2); // the new entry lives after the pointers
  snprintf(entry, entry_size, "%s=%s", name, value);
  size_t n = 0;
  for (size_t i = 0; i < count; ++i) {
    if (strncmp(env[i], name, name_len) != 0 || env[i][name_len] != '=') {
      copy[n++] = env[i];
    }
  }
  copy[n++] = entry;
  copy[n] = NULL;
  return copy;
}

// empties the directory open as fd (and closes fd): everything in it,
// subdirectories too, without following symlinks. depth bounds the recursion.
// known and accepted: it deletes while reading the directory, which some file
// systems (apfs) may answer by skipping an entry. the directory then stays,
// and a later sweep removes it
static void c_aot_empty_dir_fd(int fd, int depth) {
  DIR* d = fdopendir(fd);
  if (!d) {
    close(fd);
    return;
  }
  struct dirent* entry;
  while ((entry = readdir(d)) != NULL) {
    if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
      continue;
    }
    // a directory first emptied, then removed as one: never unlink(2) it,
    // which some systems allow a privileged process, orphaning what's in it.
    // (AT_SYMLINK_NOFOLLOW: a symlink is unlinked, never its target)
    struct stat st;
    if (fstatat(dirfd(d), entry->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISDIR(st.st_mode)) {
      int sub = depth > 0 ? openat(dirfd(d), entry->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
      if (sub != -1) {
        c_aot_empty_dir_fd(sub, depth - 1);
        unlinkat(dirfd(d), entry->d_name, AT_REMOVEDIR);
      }
    } else {
      unlinkat(dirfd(d), entry->d_name, 0);
    }
  }
  closedir(d); // closes fd
}

// removes dir and everything in it (what the compiler leaves behind, e.g. if
// it crashed). errors are ignored: best effort
static void c_aot_remove_dir(const char* dir) {
  int fd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (fd != -1) {
    c_aot_empty_dir_fd(fd, 16);
  }
  rmdir(dir);
}
#endif // !_WIN32

// ======================== temporary directories ========================
//
// a compile by a compiler program works in a private directory of its own:
// the compiler's TMPDIR (windows: TMP, TEMP and TMPDIR), which also holds the
// source and the library where those aren't memory files. the compile removes
// it, with everything in it, before it returns (windows: once the library is
// unloaded, since a loaded dll can't be deleted). best effort: only the
// compiler itself is waited for, so if it is killed while one of its helpers
// (cc1, as, ld) runs on, what that writes afterwards is left to the sweep.
//
// why there is a sweep as well: if this process dies while a private
// directory exists (it is killed, it crashes, the machine loses power, or it
// returns from main while another thread compiles), nothing removes that
// directory, and it stays with whatever the compiler wrote into it. this
// process can't prevent that: no code runs after SIGKILL or a crash, and the
// compiler makes its files itself, by name, so they can't be made to vanish
// with the process. nor does the system clean up reliably (windows doesn't
// clean %TEMP% at all by default). so the cleanup has to happen later, in a
// process that is alive: once per process, at its first compile by a compiler
// program, the sweep removes the private directories that are older than the
// leftover age (14 days by default, see c_aot_set_leftover_max_age). it only
// ever looks inside the base directory below, which holds nothing but this
// header's private directories.
//
// how old means dead: no compile takes anywhere near 14 days, so a private
// directory that old has no live owner. age is the directory's timestamp,
// compared with that of the private directory this process just made (one
// clock, the file system's), in 64 bits, either way: a directory dated far in
// the future (the clock jumped back since) is removed too, so that it can't
// stay forever. a timestamp that can't be read (a 32-bit time_t after 2038)
// keeps the directory. what can go wrong, rarely, with a spurious compile
// error as the result: a compile paused for longer than the leftover age (a
// stopped process, a debugger, a machine asleep) or a clock that jumps ahead
// by that much mid-compile. on windows, a library loaded for longer than that
// is safe all the same: its directory holds only the dll, which windows won't
// delete while it is loaded, so the sweep's attempt fails and leaves it be.
//
// the leftover age is set per process, but the base directory is shared by
// every program of this user, and by every version of this header and of the
// rust crate: different programs, or different versions, may well use
// different leftover ages, and the shortest one in use wins. that is
// intended: no compile comes near any sensible leftover age, so it only
// matters if a program sets a very short one, which can then remove another
// program's long compile.
//
// the base directory's name is predictable, so another user on the same
// machine can make it first. compiling then fails until it is removed: a
// compile never writes into a directory someone else controls.
//
// the base directory, one per user, is made when first needed and never
// removed: <tmp>/<C_AOT_TEMP_NAME>-<uid> (unix, mode 0700, where <tmp> is
// the system's temp directory, see c_aot_temp_root, and <uid> is the user's
// numeric user id, so each user has one of their own), or
// %TEMP%\<C_AOT_TEMP_NAME>-<sid> (windows: the user's security id, and made
// accessible to that user only, in case TMP / TEMP is a shared directory). if
// it isn't a real directory owned by this user (unix: and private), compiling
// fails rather than work somewhere else.

// the base directory's name (unix: followed by "-<uid>"). a fixed random uuid,
// so that nothing else ever uses it. never change it: every version of this
// header, and of the rust crate (which uses the same name), must agree on it,
// so that each one's sweep sees the others' leftovers
#define C_AOT_TEMP_NAME "4273fd1d-78b1-4674-9608-17e5409d0bba"

// the leftover age, in seconds (see above). one per translation unit that
// includes this header, deliberately: the header has no other place for state
// (the tcc lock and the sweep flag are the same), and it only needs setting
// where compiles happen
static int64_t c_aot_leftover_max_age = 14 * 24 * 60 * 60;

// sets the leftover age: private directories older than seconds are removed
// by this process's sweep (see "temporary directories": the base directory is
// shared, so the shortest one in use wins). keep it large: well above the
// longest a compile could take (or be paused), or the sweep removes live
// compiles' directories. call it before resolving: resolving's test compile
// is the first compile, and sweeps.
// it sets this translation unit's copy only: where several .c files include
// this header, call it in each one that compiles (or compile from one). other
// programs, and other versions of this library, may use other leftover ages
// on the same base directory: intended, see above
static inline void c_aot_set_leftover_max_age(int64_t seconds) {
  c_aot_leftover_max_age = seconds < 0 ? 0 : seconds; // (-INT64_MIN would overflow)
}

// is a directory with timestamp t (seconds) older, either way, than the
// leftover age?
static bool c_aot_leftover(int64_t t, int64_t reference) {
  int64_t diff = t - reference;
  return diff > c_aot_leftover_max_age || diff < -c_aot_leftover_max_age;
}

// whether this process has swept yet (one flag per translation unit that
// includes this header, which only means an extra sweep)
static bool c_aot_swept = false;
#ifdef _WIN32
static SRWLOCK c_aot_sweep_mutex = SRWLOCK_INIT;
#else
static pthread_mutex_t c_aot_sweep_mutex = PTHREAD_MUTEX_INITIALIZER;
#endif

// true only the first time it is called: a process sweeps at most once, at its
// first compile by a compiler program, even if that sweep can't run (the
// reference time can't be read, see c_aot_dir_time). deliberately: the sweep
// is a passive cleanup that a later process does as well, not something to
// retry on every compile
static bool c_aot_sweep_first(void) {
#ifdef _WIN32
  AcquireSRWLockExclusive(&c_aot_sweep_mutex);
#else
  pthread_mutex_lock(&c_aot_sweep_mutex);
#endif
  bool first = !c_aot_swept;
  c_aot_swept = true;
#ifdef _WIN32
  ReleaseSRWLockExclusive(&c_aot_sweep_mutex);
#else
  pthread_mutex_unlock(&c_aot_sweep_mutex);
#endif
  return first;
}

#ifdef _WIN32

// removes everything in dir except the entry named keep (if not NULL), not
// following links. depth bounds the recursion. errors are ignored: best effort
static void c_aot_empty_dir(const wchar_t* dir, const wchar_t* keep, int depth) {
  wchar_t* pattern = c_aot_win_cat(dir, L"\\*", C_AOT_WEND);
  if (!pattern) {
    return;
  }
  WIN32_FIND_DATAW entry;
  HANDLE find = c_aot_win_find_first(pattern, &entry);
  free(pattern);
  if (find == INVALID_HANDLE_VALUE) {
    return;
  }
  do {
    if (wcscmp(entry.cFileName, L".") == 0 || wcscmp(entry.cFileName, L"..") == 0 || (keep && _wcsicmp(entry.cFileName, keep) == 0)) {
      continue;
    }
    wchar_t* path = c_aot_win_cat(dir, L"\\", entry.cFileName, C_AOT_WEND);
    if (!path) {
      continue;
    }
    bool is_dir = (entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    bool is_link = (entry.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    if (is_dir && !is_link && depth > 0) {
      c_aot_empty_dir(path, NULL, depth - 1);
    }
    if (is_dir) {
      c_aot_win_remove_dir(path); // a link: removes the link, not its target
    } else {
      c_aot_win_delete_file(path);
    }
    free(path);
  } while (FindNextFileW(find, &entry));
  FindClose(find);
}

// removes the private directory dir, with everything in it. a loaded dll in
// it can't be deleted, so then the directory stays (see "temporary
// directories")
static void c_aot_remove_private_dir(const wchar_t* dir) {
  c_aot_empty_dir(dir, NULL, 16);
  c_aot_win_remove_dir(dir);
}

// a FILETIME in seconds (since 1601)
static int64_t c_aot_filetime_seconds(FILETIME time) {
  uint64_t t = ((uint64_t)time.dwHighDateTime << 32) | time.dwLowDateTime;
  return (int64_t)(t / 10000000u); // from 100 ns units
}

// when the directory dir was last written, in seconds (since 1601)
static bool c_aot_dir_time(const wchar_t* dir, int64_t* seconds) {
  WIN32_FILE_ATTRIBUTE_DATA info;
  if (!c_aot_win_attributes(dir, &info)) {
    return false;
  }
  *seconds = c_aot_filetime_seconds(info.ftLastWriteTime);
  return true;
}

// malloc'd information about this process's token (TOKEN_USER, TOKEN_OWNER),
// or NULL
static void* c_aot_win_token_info(TOKEN_INFORMATION_CLASS what) {
  HANDLE token;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
    return NULL;
  }
  DWORD size = 0;
  GetTokenInformation(token, what, NULL, 0, &size); // fails, sets the size
  void* info = size ? malloc(size) : NULL;
  if (info && !GetTokenInformation(token, what, info, size, &size)) {
    free(info);
    info = NULL;
  }
  CloseHandle(token);
  return info;
}

// may owner own the base directory? this user; the owner of what this
// process creates (the administrators group, for an elevated administrator);
// and the administrators group and the system, which can do anything anyway
static bool c_aot_win_owner_ok(PSID owner, const TOKEN_USER* user, const TOKEN_OWNER* default_owner) {
  if (EqualSid(owner, user->User.Sid) || (default_owner && EqualSid(owner, default_owner->Owner))) {
    return true;
  }
  WELL_KNOWN_SID_TYPE trusted[] = {WinBuiltinAdministratorsSid, WinLocalSystemSid};
  for (size_t i = 0; i < sizeof(trusted) / sizeof(trusted[0]); ++i) {
    BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD sid_size = sizeof(sid);
    if (CreateWellKnownSid(trusted[i], NULL, sid, &sid_size) && EqualSid(owner, sid)) {
      return true;
    }
  }
  return false;
}

// do the access lists a and b say the same: the same entries, in the same
// order? by what each entry means (its type, flags, access mask and sid), not
// byte for byte: windows doesn't promise to hand a stored list back with the
// size and layout it was given
static bool c_aot_win_same_acl(PACL a, PACL b) {
  ACL_SIZE_INFORMATION info_a, info_b;
  if (!a || !b || !GetAclInformation(a, &info_a, sizeof(info_a), AclSizeInformation) ||
      !GetAclInformation(b, &info_b, sizeof(info_b), AclSizeInformation) || info_a.AceCount != info_b.AceCount) {
    return false;
  }
  for (DWORD i = 0; i < info_a.AceCount; ++i) {
    void* x = NULL;
    void* y = NULL;
    if (!GetAce(a, i, &x) || !GetAce(b, i, &y)) {
      return false;
    }
    const ACE_HEADER* hx = (const ACE_HEADER*)x;
    const ACE_HEADER* hy = (const ACE_HEADER*)y;
    if (hx->AceType != hy->AceType || hx->AceFlags != hy->AceFlags) {
      return false;
    }
    if (hx->AceType == ACCESS_ALLOWED_ACE_TYPE || hx->AceType == ACCESS_DENIED_ACE_TYPE) {
      // the same layout: a mask, then the sid
      const ACCESS_ALLOWED_ACE* ex = (const ACCESS_ALLOWED_ACE*)x;
      const ACCESS_ALLOWED_ACE* ey = (const ACCESS_ALLOWED_ACE*)y;
      if (ex->Mask != ey->Mask || !EqualSid((PSID)&ex->SidStart, (PSID)&ey->SidStart)) {
        return false;
      }
    } else if (hx->AceSize != hy->AceSize || memcmp(x, y, hx->AceSize) != 0) {
      return false; // a kind the private list never has: then only identical counts
    }
  }
  return true;
}

// how many times c_aot_base_dir made the base directory private (set its
// access list), for the tests: once it is, compiles leave it be
static volatile LONG c_aot_win_made_private = 0;

// the system's temp directory, found as rust's std::env::temp_dir() finds
// it, so that the rust crate finds the same base directory: GetTempPath2W
// where windows has it (it gives processes running as SYSTEM a directory of
// their own), else GetTempPathW. made absolute and normalized (see
// c_aot_win_long). malloc'd; NULL on failure (GetLastError says why)
static wchar_t* c_aot_win_temp_dir(void) {
  typedef DWORD(WINAPI * get_temp_path_fn)(DWORD, LPWSTR);
  get_temp_path_fn get_temp_path = GetTempPathW;
  HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
  FARPROC newer = kernel32 ? GetProcAddress(kernel32, "GetTempPath2W") : NULL;
  if (newer) {
    memcpy(&get_temp_path, &newer, sizeof(get_temp_path)); // FARPROC -> its real type
  }
  DWORD size = MAX_PATH + 1;
  // call, and if it says it needs more room, make it and call again
  for (int attempt = 0; attempt < 8; ++attempt) {
    wchar_t* buf = malloc((size_t)size * sizeof(wchar_t));
    if (!buf) {
      SetLastError(ERROR_NOT_ENOUGH_MEMORY);
      return NULL;
    }
    DWORD n = get_temp_path(size, buf);
    if (n > 0 && n < size) {
      wchar_t* full = c_aot_win_full_path(buf);
      DWORD error = GetLastError();
      free(buf);
      SetLastError(error);
      return full;
    }
    DWORD error = GetLastError();
    free(buf);
    if (n == 0) {
      SetLastError(error);
      return NULL;
    }
    size = n; // the room it needs, with the NUL
  }
  SetLastError(ERROR_INSUFFICIENT_BUFFER);
  return NULL;
}

// the base directory, %TEMP%\<C_AOT_TEMP_NAME>-<the user's sid> (made if
// missing), into *base_out (malloc'd). like unix's <uid>, the sid gives each
// user one of their own, even if TMP / TEMP is a shared directory. it is made
// private: only this user has access, and that is inherited by everything in
// it. false (result set) if it can't be made, isn't a directory (a link
// isn't), or someone else owns it
static bool c_aot_base_dir(wchar_t** base_out, struct c_aot_compile_result* result) {
  char c_aot_errbuf[C_AOT_ERRBUF_SIZE];
  *base_out = NULL;
  TOKEN_USER* user = NULL;
  TOKEN_OWNER* default_owner = NULL;
  wchar_t* temp = NULL;
  wchar_t* sid = NULL; // LocalAlloc'd
  wchar_t* base = NULL;
  char* shown = NULL; // base, for messages
  wchar_t* sddl = NULL;
  PSECURITY_DESCRIPTOR private_sd = NULL;
  PSECURITY_DESCRIPTOR existing_sd = NULL;
  HANDLE dir = INVALID_HANDLE_VALUE;
  bool ok = false;
  temp = c_aot_win_temp_dir();
  if (!temp) {
    c_aot_set_err(result, "getting temp path: %s\n", C_AOT_ERRNO);
    goto end;
  }
  user = c_aot_win_token_info(TokenUser);
  default_owner = c_aot_win_token_info(TokenOwner);
  if (!user || !ConvertSidToStringSidW(user->User.Sid, &sid)) {
    c_aot_set_err(result, "getting this user's sid: %s\n", C_AOT_ERRNO);
    goto end;
  }
  {
    size_t temp_len = wcslen(temp);
    const wchar_t* sep = temp_len > 0 && temp[temp_len - 1] == L'\\' ? L"" : L"\\";
    base = c_aot_win_cat(temp, sep, C_AOT_WIDE(C_AOT_TEMP_NAME) L"-", sid, C_AOT_WEND);
    // only this user, not inherited from TMP (P), and passed on to what's in it (OICI)
    sddl = c_aot_win_cat(L"D:P(A;OICI;FA;;;", sid, L")", C_AOT_WEND);
    shown = base ? c_aot_win_narrow(base, false) : NULL;
    if (!base || !sddl || !shown) {
      c_aot_set_err(result, "out of memory\n");
      goto end;
    }
  }
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &private_sd, NULL)) {
    c_aot_set_err(result, "making a private security descriptor: %s\n", C_AOT_ERRNO);
    goto end;
  }
  {
    SECURITY_ATTRIBUTES attributes;
    attributes.nLength = sizeof(attributes);
    attributes.lpSecurityDescriptor = private_sd;
    attributes.bInheritHandle = FALSE;
    if (!c_aot_win_create_dir(base, &attributes) && GetLastError() != ERROR_ALREADY_EXISTS) {
      c_aot_set_err(result, "creating directory \"%s\": %s\n", shown, C_AOT_ERRNO);
      goto end;
    }
  }
  // what is there now: a real directory (not a link), with a trusted owner
  dir = c_aot_win_create_file(base, READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                              OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
  BY_HANDLE_FILE_INFORMATION info;
  PSID owner = NULL;
  PACL existing_dacl = NULL;
  if (dir == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(dir, &info) || !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
      (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
      GetSecurityInfo(dir, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, NULL, &existing_dacl, NULL,
                      &existing_sd) != ERROR_SUCCESS ||
      !c_aot_win_owner_ok(owner, user, default_owner)) {
    c_aot_set_err(result, "\"%s\" must be a directory (not a file or a link) owned by this user\n", shown);
    goto end;
  }
  {
    // private whatever made it, not only when made here: something else may
    // have, with what it inherited from TMP. (directories made in it from now
    // on inherit this.) only when it isn't already: setting it walks
    // everything in the directory, to pass it on
    PACL dacl = NULL;
    BOOL present = FALSE, defaulted = FALSE;
    DWORD rc = ERROR_INVALID_SECURITY_DESCR;
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    if (GetSecurityDescriptorDacl(private_sd, &present, &dacl, &defaulted)) {
      bool already = GetSecurityDescriptorControl(existing_sd, &control, &revision) && (control & SE_DACL_PROTECTED) &&
                     c_aot_win_same_acl(existing_dacl, dacl);
      if (already) {
        rc = ERROR_SUCCESS;
      } else {
        InterlockedIncrement(&c_aot_win_made_private);
        rc = SetSecurityInfo(dir, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, dacl, NULL);
      }
    }
    if (rc != ERROR_SUCCESS) {
      SetLastError(rc); // SetSecurityInfo returns its error, for C_AOT_ERRNO
      c_aot_set_err(result, "making \"%s\" private: %s\n", shown, C_AOT_ERRNO);
      goto end;
    }
  }
  ok = true;
  *base_out = base;
  base = NULL;
end:
  if (dir != INVALID_HANDLE_VALUE) CloseHandle(dir);
  if (existing_sd) LocalFree(existing_sd);
  if (private_sd) LocalFree(private_sd);
  if (sid) LocalFree(sid);
  free(sddl);
  free(shown);
  free(base);
  free(temp);
  free(user);
  free(default_owner);
  return ok;
}

// makes a fresh private directory in base (its path into *dir_out,
// malloc'd). false (result set) if it can't
static bool c_aot_private_dir(const wchar_t* base, wchar_t** dir_out, struct c_aot_compile_result* result) {
  char c_aot_errbuf[C_AOT_ERRBUF_SIZE];
  static volatile LONG counter = 0;
  *dir_out = NULL;
  DWORD error = ERROR_ALREADY_EXISTS;
  for (int attempt = 0; attempt < 100 && error == ERROR_ALREADY_EXISTS; ++attempt) {
    LARGE_INTEGER ticks;
    QueryPerformanceCounter(&ticks);
    unsigned long unique = (unsigned long)InterlockedIncrement(&counter);
    // at most 8 + 1 + 8 + 1 + 16 hex digits and dots
    char name[48];
    snprintf(name, sizeof(name), "%lx.%lx.%llx", (unsigned long)GetCurrentProcessId(), unique, (unsigned long long)ticks.QuadPart);
    wchar_t wide_name[sizeof(name)];
    size_t i = 0;
    for (; name[i]; ++i) wide_name[i] = (wchar_t)name[i]; // ascii
    wide_name[i] = L'\0';
    wchar_t* dir = c_aot_win_cat(base, L"\\", wide_name, C_AOT_WEND);
    if (!dir) {
      c_aot_set_err(result, "out of memory\n");
      return false;
    }
    if (c_aot_win_create_dir(dir, NULL)) {
      *dir_out = dir;
      return true;
    }
    error = GetLastError();
    free(dir);
  }
  char* shown = c_aot_win_narrow(base, false);
  if (error == ERROR_ALREADY_EXISTS) {
    c_aot_set_err(result, "creating temp directory in \"%s\": names kept colliding\n", shown ? shown : "?");
  } else {
    SetLastError(error);
    c_aot_set_err(result, "creating temp directory in \"%s\": %s\n", shown ? shown : "?", C_AOT_ERRNO);
  }
  free(shown);
  return false;
}

// the sweep (see above): removes the private directories in base older than
// the leftover age. reference: the timestamp of the private directory just
// made. errors are ignored: whatever is left is for a later sweep
static void c_aot_sweep(const wchar_t* base, int64_t reference) {
  wchar_t* pattern = c_aot_win_cat(base, L"\\*", C_AOT_WEND);
  if (!pattern) {
    return;
  }
  WIN32_FIND_DATAW entry;
  HANDLE find = c_aot_win_find_first(pattern, &entry);
  free(pattern);
  if (find == INVALID_HANDLE_VALUE) {
    return;
  }
  do {
    bool is_dir = (entry.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    bool is_link = (entry.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    if (!is_dir || is_link || wcscmp(entry.cFileName, L".") == 0 || wcscmp(entry.cFileName, L"..") == 0 ||
        !c_aot_leftover(c_aot_filetime_seconds(entry.ftLastWriteTime), reference)) {
      continue;
    }
    wchar_t* path = c_aot_win_cat(base, L"\\", entry.cFileName, C_AOT_WEND);
    if (path) {
      // a live one holds only its loaded dll, which can't be deleted: then
      // this fails, and leaves it be
      c_aot_remove_private_dir(path);
      free(path);
    }
  } while (FindNextFileW(find, &entry));
  FindClose(find);
}

#else // !_WIN32

// the directory the base directory goes in (malloc'd; NULL if out of
// memory): the system's temp directory, found as rust's
// std::env::temp_dir() does, so that the rust crate finds the same one:
// TMPDIR if set (and not empty, unlike std); else, on apple systems, the
// per-user temp directory (confstr _CS_DARWIN_USER_TEMP_DIR); else
// /data/local/tmp on android, /tmp elsewhere. known and accepted: where that
// isn't writable (a container with a read-only root file system), compiling
// fails until TMPDIR names a directory that is
static char* c_aot_temp_root(void) {
  const char* root = c_aot_getenv("TMPDIR");
  if (root && root[0]) {
    return c_aot_copy(root);
  }
#if defined(__APPLE__)
  size_t n = confstr(_CS_DARWIN_USER_TEMP_DIR, NULL, 0); // the room it needs, with the NUL
  if (n > 0) {
    char* buf = malloc(n);
    if (!buf) {
      return NULL;
    }
    if (confstr(_CS_DARWIN_USER_TEMP_DIR, buf, n) == n) {
      return buf;
    }
    free(buf);
  }
#endif
#if defined(__ANDROID__)
  return c_aot_copy("/data/local/tmp");
#else
  return c_aot_copy("/tmp");
#endif
}

// when the directory dir was last written, in seconds. false if that can't
// be read (stat fails with EOVERFLOW for a 32-bit time_t after 2038)
static bool c_aot_dir_time(const char* dir, int64_t* seconds) {
  struct stat st;
  if (stat(dir, &st) != 0) {
    return false;
  }
  *seconds = (int64_t)st.st_mtime;
  return true;
}

// the base directory, <root>/<C_AOT_TEMP_NAME>-<uid> (made if missing), into
// *base_out (malloc'd). false (result set) if it can't be made, or isn't a real directory
// owned by this user and private to it. known and accepted: a TMPDIR on a
// file system that keeps no unix owners or modes (vfat, exfat, wsl's
// /mnt/c, some smb mounts) always fails this, so it isn't supported. nor is a
// TMPDIR others can rename in (world-writable without the sticky bit, which
// /tmp always has): the private directory is then made in the checked base
// directory by its path, which someone else could swap for a link meanwhile
static bool c_aot_base_dir(const char* root, char** base_out, struct c_aot_compile_result* result) {
  *base_out = NULL;
  const char* sep = root[0] && root[strlen(root) - 1] == '/' ? "" : "/";
  char uid[24]; // the digits of an unsigned long: at most 20
  snprintf(uid, sizeof(uid), "%lu", (unsigned long)geteuid());
  char* base = c_aot_cat(root, sep, C_AOT_TEMP_NAME "-", uid, C_AOT_END);
  if (!base) {
    c_aot_set_err(result, "out of memory\n");
    return false;
  }
  if (mkdir(base, 0700) == -1 && errno != EEXIST) {
    c_aot_set_err(result, "creating directory \"%s\": %s\n", base, C_AOT_ERRNO);
    free(base);
    return false;
  }
  int fd = open(base, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  struct stat st;
  bool ok = fd != -1 && fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == geteuid() && (st.st_mode & 077) == 0;
  if (fd != -1) close(fd);
  if (!ok) {
    c_aot_set_err(result, "\"%s\" must be a directory (not a link) owned by this user and private to it (mode 0700)\n", base);
    free(base);
    return false;
  }
  *base_out = base;
  return true;
}

// makes a fresh private directory in base (its path into *dir_out,
// malloc'd). false (result set) if it can't
static bool c_aot_private_dir(const char* base, char** dir_out, struct c_aot_compile_result* result) {
  *dir_out = NULL;
  char* dir = c_aot_cat(base, "/XXXXXX", C_AOT_END);
  if (!dir) {
    c_aot_set_err(result, "out of memory\n");
    return false;
  }
  if (!mkdtemp(dir)) { // creates it 0700
    c_aot_set_err(result, "creating temp directory in \"%s\": %s\n", base, C_AOT_ERRNO);
    free(dir);
    return false;
  }
  *dir_out = dir;
  return true;
}

// the sweep (see above): removes the private directories in base older than
// the leftover age. reference: the timestamp of the private directory just
// made. errors are ignored: whatever is left is for a later sweep. known and
// accepted: what can't be removed (a subdirectory the compiler left without
// write permission, or nested deeper than 16) stays, and every sweep tries
// again; compilers don't leave such things
static void c_aot_sweep(const char* base, int64_t reference) {
  int base_fd = open(base, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (base_fd == -1) {
    return;
  }
  DIR* d = fdopendir(base_fd);
  if (!d) {
    close(base_fd);
    return;
  }
  struct dirent* entry;
  while ((entry = readdir(d)) != NULL) {
    if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
      continue;
    }
    // only a real directory: O_NOFOLLOW refuses a link
    int fd = openat(dirfd(d), entry->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd == -1) {
      continue;
    }
    struct stat st;
    if (fstat(fd, &st) == 0 && st.st_uid == geteuid() && c_aot_leftover((int64_t)st.st_mtime, reference)) {
      c_aot_empty_dir_fd(fd, 16); // closes fd
      unlinkat(dirfd(d), entry->d_name, AT_REMOVEDIR);
    } else {
      close(fd);
    }
  }
  closedir(d); // closes base_fd
}

#endif // _WIN32

// ============================ executables ==============================

// compiles with the executable at c_compiler (a path; already resolved). see
// c_aot_compile for the rest. the platform specific part:
#ifdef _WIN32

// is entry ("NAME=value") the variable name? case-insensitive, as windows is
static bool c_aot_win_env_is(const wchar_t* entry, const wchar_t* name) {
  size_t len = wcslen(name);
  return _wcsnicmp(entry, name, len) == 0 && entry[len] == L'=';
}

// the length of an environment entry's name ("NAME=value"; a name may start
// with '=', as the "=C:=C:\\dir" entries do)
static size_t c_aot_win_env_name_len(const wchar_t* entry) {
  const wchar_t* equals = wcschr(entry + 1, L'=');
  return equals ? (size_t)(equals - entry) : wcslen(entry);
}

// qsort order for environment entries: by name, case-insensitively and by
// code unit, as windows documents for an environment block
static int c_aot_win_env_compare(const void* a, const void* b) {
  const wchar_t* x = *(const wchar_t* const*)a;
  const wchar_t* y = *(const wchar_t* const*)b;
  int order = CompareStringOrdinal(x, (int)c_aot_win_env_name_len(x), y, (int)c_aot_win_env_name_len(y), TRUE);
  return order - CSTR_EQUAL; // CSTR_LESS_THAN, CSTR_EQUAL, CSTR_GREATER: 1, 2, 3
}

// a copy of the environment block with TMP, TEMP and TMPDIR all set to dir,
// for CreateProcessW with CREATE_UNICODE_ENVIRONMENT: the compiler's temporary
// files then go there (gcc's driver reads TMPDIR first, then TMP, then TEMP;
// others GetTempPath, which reads TMP, then TEMP). in utf-16, as windows keeps
// it, so that no variable is changed by a trip through a code page, and
// sorted by name, as windows documents. malloc'd; NULL on failure
// (GetLastError says why: out of memory, or no environment to copy)
static wchar_t* c_aot_win_environ_with_tmp(const wchar_t* dir) {
  static const wchar_t* const names[] = {L"TMP", L"TEMP", L"TMPDIR"};
  enum { num_names = sizeof(names) / sizeof(names[0]) };
  size_t dir_len = wcslen(dir) + 1; // with the NUL
  wchar_t* env = GetEnvironmentStringsW();
  if (!env) {
    return NULL; // not a block with only the three: the compiler needs PATH and the rest
  }
  size_t count = num_names; // entries in the result
  size_t size = 1;          // wchar_ts in the result, with the final NUL
  for (const wchar_t* entry = env; *entry; entry += wcslen(entry) + 1) {
    ++count;
    size += wcslen(entry) + 1;
  }
  for (int i = 0; i < num_names; ++i) {
    size += wcslen(names[i]) + 1 + dir_len;
  }
  // the list of entries, and after it the new entries, in one allocation
  wchar_t** list = malloc(count * sizeof(*list) + size * sizeof(wchar_t));
  wchar_t* block = NULL;
  if (list) {
    wchar_t* added = (wchar_t*)(list + count);
    size_t n = 0;
    for (int i = 0; i < num_names; ++i) {
      list[n++] = added;
      size_t len = wcslen(names[i]);
      memcpy(added, names[i], len * sizeof(wchar_t));
      added += len;
      *added++ = L'=';
      memcpy(added, dir, dir_len * sizeof(wchar_t)); // with its NUL
      added += dir_len;
    }
    for (wchar_t* entry = env; *entry; entry += wcslen(entry) + 1) {
      bool replaced = false;
      for (int i = 0; i < num_names; ++i) {
        replaced = replaced || c_aot_win_env_is(entry, names[i]);
      }
      if (!replaced) {
        list[n++] = entry;
      }
    }
    qsort(list, n, sizeof(*list), c_aot_win_env_compare);
    // the result goes into a fresh allocation (the list lives in this one)
    block = malloc(size * sizeof(wchar_t));
    if (block) {
      wchar_t* out = block;
      for (size_t i = 0; i < n; ++i) {
        size_t len = wcslen(list[i]) + 1;
        memcpy(out, list[i], len * sizeof(wchar_t));
        out += len;
      }
      *out = L'\0'; // the block ends with an empty entry
    }
    free(list);
  }
  FreeEnvironmentStringsW(env);
  if (!block) {
    SetLastError(ERROR_NOT_ENOUGH_MEMORY);
  }
  return block;
}

// appends arg to out, quoted so that CommandLineToArgvW / the msvc crt parse
// it back to exactly arg. out needs room for 2 * wcslen(arg) + 3 wchar_ts.
// returns the end
static wchar_t* c_aot_win_append_arg(wchar_t* out, const wchar_t* arg) {
  bool plain = arg[0] != L'\0' && wcspbrk(arg, L" \t\n\v\"") == NULL;
  if (plain) {
    size_t len = wcslen(arg);
    memcpy(out, arg, len * sizeof(wchar_t));
    return out + len;
  }
  *out++ = L'"';
  while (true) {
    size_t backslashes = 0;
    while (*arg == L'\\') {
      ++arg;
      ++backslashes;
    }
    if (*arg == L'\0') {
      // the closing quote follows: double the backslashes before it
      for (size_t i = 0; i < backslashes * 2; ++i) *out++ = L'\\';
      break;
    } else if (*arg == L'"') {
      // double them, and escape the quote
      for (size_t i = 0; i < backslashes * 2 + 1; ++i) *out++ = L'\\';
      *out++ = L'"';
    } else {
      for (size_t i = 0; i < backslashes; ++i) *out++ = L'\\';
      *out++ = *arg;
    }
    ++arg;
  }
  *out++ = L'"';
  return out;
}

static struct c_aot_compile_result c_aot_compile_exec(const char* source, size_t source_size, const char* c_compiler, const char* const* compiler_args,
                                                    bool memory_files) {
  (void)memory_files; // windows has none
  struct c_aot_compile_result result;
  c_aot_result_init(&result);

  static const char* const no_args[] = {NULL};
  if (!compiler_args) {
    compiler_args = no_args;
  }

  char c_aot_errbuf[C_AOT_ERRBUF_SIZE];
  HANDLE src = INVALID_HANDLE_VALUE;      // compiler's stdin
  HANDLE nul = INVALID_HANDLE_VALUE;      // compiler's stdout
  HANDLE err_read = INVALID_HANDLE_VALUE; // compiler's stderr
  HANDLE err_write = INVALID_HANDLE_VALUE;
  PROCESS_INFORMATION process;
  memset(&process, 0, sizeof(process));
  bool started = false; // process.hProcess is valid and unwaited
  LPPROC_THREAD_ATTRIBUTE_LIST attrs = NULL;
  bool attrs_init = false;
  // all malloc'd, or NULL
  wchar_t* command_line = NULL;
  wchar_t* env_block = NULL; // the compiler's environment: ours, with TMP / TEMP / TMPDIR set
  wchar_t* base = NULL;      // the per-user base directory, see "temporary directories"
  wchar_t* tmp_dir = NULL;   // the private directory, also the compiler's TMP
  bool tmp_dir_made = false; // while this function owns tmp_dir (the directory, on disk)
  wchar_t* src_path = NULL;
  wchar_t* lib_path = NULL;
  wchar_t** wide_args = NULL; // the compiler and its args, as utf-16
  size_t num_extra = 0;
  while (compiler_args[num_extra]) {
    ++num_extra;
  }

  if (!c_aot_base_dir(&base, &result)) {
    goto end;
  }
  if (!c_aot_private_dir(base, &tmp_dir, &result)) {
    goto end;
  }
  tmp_dir_made = true;
  if (c_aot_sweep_first()) {
    int64_t reference;
    if (c_aot_dir_time(tmp_dir, &reference)) {
      c_aot_sweep(base, reference);
    }
  }
  src_path = c_aot_win_cat(tmp_dir, L"\\src.c", C_AOT_WEND);
  lib_path = c_aot_win_cat(tmp_dir, L"\\lib.dll", C_AOT_WEND);
  if (!src_path || !lib_path) {
    c_aot_set_err(&result, "out of memory\n");
    goto end;
  }

  // the compiler's own temporary files (gcc's driver makes some even with
  // -pipe) go in the private directory, so they are removed with it even
  // when the compiler doesn't remove them itself (it crashed, or was killed)
  env_block = c_aot_win_environ_with_tmp(tmp_dir);
  if (!env_block) {
    c_aot_set_err(&result, "copying the environment for the compiler: %s\n", C_AOT_ERRNO);
    goto end;
  }

  // the compiler and its args, from the code page of the *A file functions
  wide_args = calloc(num_extra + 1, sizeof(*wide_args));
  if (!wide_args) {
    c_aot_set_err(&result, "out of memory\n");
    goto end;
  }
  for (size_t i = 0; i < num_extra + 1; ++i) {
    const char* arg = i == 0 ? c_compiler : compiler_args[i - 1];
    wide_args[i] = c_aot_win_widen(arg);
    if (!wide_args[i]) {
      c_aot_set_err(&result, "converting \"%s\" to utf-16: %s\n", arg, C_AOT_ERRNO);
      goto end;
    }
  }

  // command line: 9 fixed + extras. the paths in it are as they are, never
  // \\?\ prefixed: that is for this header's own file calls, and compilers
  // may not take it
  {
    const wchar_t* fixed[] = {wide_args[0], L"-pipe", L"-shared", L"-O1", L"-DC_AOT_EXPORT=__declspec(dllexport)", L"-xc", L"-o", lib_path, L"-"};
    const size_t num_fixed = sizeof(fixed) / sizeof(fixed[0]);
    size_t capacity = 1;
    for (size_t i = 0; i < num_fixed + num_extra; ++i) {
      capacity += 2 * wcslen(i < num_fixed ? fixed[i] : wide_args[i - num_fixed + 1]) + 3;
    }
    command_line = malloc(capacity * sizeof(wchar_t));
    if (!command_line) {
      c_aot_set_err(&result, "out of memory\n");
      goto end;
    }
    wchar_t* out = command_line;
    for (size_t i = 0; i < num_fixed + num_extra; ++i) {
      if (i != 0) *out++ = L' ';
      out = c_aot_win_append_arg(out, i < num_fixed ? fixed[i] : wide_args[i - num_fixed + 1]);
    }
    *out = L'\0';
    if ((size_t)(out - command_line) >= 32767) { // CreateProcess limit
      c_aot_set_err(&result, "compiler command line too long\n");
      goto end;
    }
  }

  // inheritable, but only the handles in the attribute list below are inherited
  SECURITY_ATTRIBUTES inheritable;
  inheritable.nLength = sizeof(inheritable);
  inheritable.lpSecurityDescriptor = NULL;
  inheritable.bInheritHandle = TRUE;

  // source -> a file in tmp_dir, which becomes the compiler's stdin. deleted
  // when its last handle closes (the compiler's too), so a crash doesn't
  // leave the source on disk until the sweep
  src = c_aot_win_create_file(src_path, GENERIC_READ | GENERIC_WRITE | DELETE, FILE_SHARE_READ | FILE_SHARE_DELETE, &inheritable, CREATE_NEW,
                              FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE);
  if (src == INVALID_HANDLE_VALUE) {
    c_aot_set_err(&result, "creating source file: %s\n", C_AOT_ERRNO);
    goto end;
  }
  {
    const char* data = source;
    size_t size = source_size;
    while (size > 0) {
      DWORD chunk = size > (1u << 30) ? (1u << 30) : (DWORD)size;
      DWORD written = 0;
      if (!WriteFile(src, data, chunk, &written, NULL)) {
        c_aot_set_err(&result, "writing source: %s\n", C_AOT_ERRNO);
        goto end;
      }
      data += written;
      size -= written;
    }
    if (SetFilePointer(src, 0, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER) {
      c_aot_set_err(&result, "rewinding source: %s\n", C_AOT_ERRNO);
      goto end;
    }
  }

  nul = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &inheritable, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  if (nul == INVALID_HANDLE_VALUE) {
    c_aot_set_err(&result, "opening NUL: %s\n", C_AOT_ERRNO);
    goto end;
  }
  if (!CreatePipe(&err_read, &err_write, &inheritable, 0)) {
    err_read = err_write = INVALID_HANDLE_VALUE;
    c_aot_set_err(&result, "pipe: %s\n", C_AOT_ERRNO);
    goto end;
  }
  if (!SetHandleInformation(err_read, HANDLE_FLAG_INHERIT, 0)) { // our end
    c_aot_set_err(&result, "SetHandleInformation: %s\n", C_AOT_ERRNO);
    goto end;
  }

  // the child inherits exactly: stdin = source, stdout = NUL, stderr = pipe
  {
    HANDLE inherited[3] = {src, nul, err_write};
    SIZE_T attrs_size = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attrs_size); // fails, sets the size
    attrs = malloc(attrs_size);
    if (!attrs) {
      c_aot_set_err(&result, "out of memory\n");
      goto end;
    }
    if (!InitializeProcThreadAttributeList(attrs, 1, 0, &attrs_size)) {
      c_aot_set_err(&result, "InitializeProcThreadAttributeList: %s\n", C_AOT_ERRNO);
      goto end;
    }
    attrs_init = true;
    if (!UpdateProcThreadAttribute(attrs, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited, sizeof(inherited), NULL, NULL)) {
      c_aot_set_err(&result, "UpdateProcThreadAttribute: %s\n", C_AOT_ERRNO);
      goto end;
    }

    STARTUPINFOEXW info;
    memset(&info, 0, sizeof(info));
    info.StartupInfo.cb = sizeof(info);
    info.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    info.StartupInfo.hStdInput = src;
    info.StartupInfo.hStdOutput = nul;
    info.StartupInfo.hStdError = err_write;
    info.lpAttributeList = attrs;
    // the program is searched in PATH (and the application / current directory
    // first: prefer an absolute path)
    if (!CreateProcessW(NULL, command_line, NULL, NULL, TRUE, EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT, env_block,
                        NULL, &info.StartupInfo, &process)) {
      c_aot_set_err(&result, "starting compiler \"%s\": %s\n", c_compiler, C_AOT_ERRNO);
      goto end;
    }
    started = true;
    CloseHandle(process.hThread);
    process.hThread = NULL;
  }

  // our copy of the write end must go, or the read below never sees EOF
  CloseHandle(err_write);
  err_write = INVALID_HANDLE_VALUE;

  // read the compiler's stderr until EOF. keep only the first bytes (constant
  // space), but keep reading so the compiler never blocks on a full pipe
  char stderr_buf[C_AOT_STDERR_CAPACITY];
  size_t stderr_size = 0;
  bool stderr_truncated = false;
  while (true) {
    char chunk[C_AOT_STDERR_CAPACITY];
    DWORD n = 0;
    if (!ReadFile(err_read, chunk, (DWORD)sizeof(chunk), &n, NULL)) {
      if (GetLastError() == ERROR_BROKEN_PIPE) { // write end closed: EOF
        break;
      }
      c_aot_set_err(&result, "reading compiler's stderr: %s\n", C_AOT_ERRNO);
      goto end;
    }
    if (n == 0) {
      break;
    }
    size_t room = sizeof(stderr_buf) - stderr_size;
    size_t take = (size_t)n < room ? (size_t)n : room;
    memcpy(stderr_buf + stderr_size, chunk, take);
    stderr_size += take;
    if (take < (size_t)n) {
      stderr_truncated = true;
    }
  }

  DWORD exit_code = 0;
  if (WaitForSingleObject(process.hProcess, INFINITE) != WAIT_OBJECT_0 || !GetExitCodeProcess(process.hProcess, &exit_code)) {
    c_aot_set_err(&result, "waiting for compiler: %s\n", C_AOT_ERRNO);
    goto end;
  }
  CloseHandle(process.hProcess);
  process.hProcess = NULL;
  started = false;
  // the compiler is done: delete all but the library now (the source, and
  // what the compiler made besides, such as the import library lib.lib and
  // lib.exp that msvc style linkers write), so that while the library is
  // loaded its directory holds only the library
  CloseHandle(src);
  src = INVALID_HANDLE_VALUE;
  c_aot_empty_dir(tmp_dir, L"lib.dll", 16);

  if (exit_code != 0) {
    c_aot_set_err(&result, "compiler \"%s\" exited with code %lu. stderr:\n%.*s%s", c_compiler, (unsigned long)exit_code, (int)stderr_size, stderr_buf,
                  stderr_truncated ? "\n... (truncated)\n" : "");
    goto end;
  }

  {
    // delete-on-close, before loading: windows then deletes the dll once it
    // is unloaded and this handle closed, by destroy, and usually when the
    // process ends too (see c_aot_code_library.file)
    HANDLE lib_file = c_aot_win_create_file(lib_path, GENERIC_READ | DELETE, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                                            FILE_FLAG_DELETE_ON_CLOSE);
    if (lib_file == INVALID_HANDLE_VALUE) {
      c_aot_set_err(&result, "opening library: %s\n", C_AOT_ERRNO);
      goto end;
    }
    HMODULE handle = c_aot_win_load_library(lib_path); // in a fresh directory, so a unique path
    if (!handle) {
      c_aot_set_err(&result, "LoadLibrary: %s\n", C_AOT_ERRNO);
      CloseHandle(lib_file);
      goto end;
    }
    result.type = C_AOT_COMPILE_OK;
    result.value.code.type = C_AOT_CODE_LIBRARY;
    result.value.code.value.library.handle = (void*)handle;
    // the directory and the file move to the result: a loaded dll can't be deleted
    result.value.code.value.library.dir = tmp_dir;
    result.value.code.value.library.file = (void*)lib_file;
    tmp_dir = NULL;
    tmp_dir_made = false;
  }

end:
  // pipe first: an unreaped child (error paths) then gets a broken pipe
  // instead of blocking on stderr, so the wait below can't hang on it
  if (err_read != INVALID_HANDLE_VALUE) CloseHandle(err_read);
  if (err_write != INVALID_HANDLE_VALUE) CloseHandle(err_write);
  if (src != INVALID_HANDLE_VALUE) CloseHandle(src);
  if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
  if (started) {
    WaitForSingleObject(process.hProcess, INFINITE);
    CloseHandle(process.hProcess);
  }
  if (process.hThread) {
    CloseHandle(process.hThread);
  }
  if (attrs_init) {
    DeleteProcThreadAttributeList(attrs);
  }
  free(attrs);
  free(command_line);
  free(env_block);
  if (wide_args) {
    for (size_t i = 0; i < num_extra + 1; ++i) free(wide_args[i]);
    free(wide_args);
  }
  // after the wait, so the compiler can't still be writing into it
  if (tmp_dir_made) {
    c_aot_remove_private_dir(tmp_dir);
  }
  free(tmp_dir);
  free(src_path);
  free(lib_path);
  free(base);
  return result;
}

#else // !_WIN32

#ifdef C_AOT_MEMORY_FILES
// an anonymous file in memory (close-on-exec), or -1 if the kernel has none
static int c_aot_memfd(const char* name) {
#if defined(__GLIBC__) && !__GLIBC_PREREQ(2, 27)
  return (int)syscall(SYS_memfd_create, name, 1u); // MFD_CLOEXEC
#else
  return memfd_create(name, 1u); // MFD_CLOEXEC
#endif
}

// dlopen the file behind fd (a memory file). the loader names a library by
// the path it was opened with and hands back the library already loaded under
// that name, so a name used before (an fd number reused while an earlier
// library is still mapped, because dlclose doesn't always unload) can't be
// used again: "./" components make a new name for the same file. NULL
// (result set, with the loader's message) if it can't be loaded
static void* c_aot_dlopen_fd(int fd, struct c_aot_compile_result* result) {
  for (int extra = 0; extra < 64; ++extra) {
    // always fits: 14 for "/proc/self/fd/", at most 63 * 2 for "./", and at
    // most 11 for the number
    char path[256];
    int n = snprintf(path, sizeof(path), "/proc/self/fd/");
    for (int i = 0; i < extra; ++i) {
      n += snprintf(path + n, sizeof(path) - (size_t)n, "./");
    }
    snprintf(path + n, sizeof(path) - (size_t)n, "%d", fd);
    void* taken = dlopen(path, RTLD_NOW | RTLD_NOLOAD);
    if (taken) {
      dlclose(taken);
      continue;
    }
    void* handle = dlopen(path, RTLD_NOW);
    if (!handle) {
      const char* why = dlerror();
      c_aot_set_err(result, "dlopen: %s\n", why ? why : "unknown error");
    }
    return handle;
  }
  c_aot_set_err(result, "dlopen: no unused name for the library\n");
  return NULL;
}
#endif // C_AOT_MEMORY_FILES

// memory_files: the source and the library as memory files (linux only;
// false elsewhere), else as files in the private directory
static struct c_aot_compile_result c_aot_compile_exec(const char* source, size_t source_size, const char* c_compiler, const char* const* compiler_args,
                                                    bool memory_files) {
  struct c_aot_compile_result result;
  c_aot_result_init(&result);

  static const char* const no_args[] = {NULL};
  if (!compiler_args) {
    compiler_args = no_args;
  }

  int src_fd = -1;            // compiler's stdin
  int lib_fd = -1;            // the library, once compiled
  int err_pipe[2] = {-1, -1}; // compiler's stderr
  char** argv = NULL;
  char** envp = NULL; // the child's environment: ours, with TMPDIR set
  pid_t pid = 0; // nonzero while the child is unreaped
  posix_spawn_file_actions_t actions;
  bool actions_init = false;
  int rc;
  // all malloc'd, or NULL
  char* root = NULL;     // where the base directory goes
  char* base = NULL;     // the per-user base directory, see "temporary directories"
  char* tmp_dir = NULL;  // the private directory (the compiler's TMPDIR), removed at the end
  bool tmp_dir_made = false;
  char* src_path = NULL; // in tmp_dir (without memory files)
  char* lib_path = NULL; // what the compiler is told to write to

  // linux, with memory_files: the source and the library are memory files, so
  // neither touches disk. the compiler writes the library to its stdout, a
  // memory file, by the path /dev/fd/1. if the system has none, this compile
  // fails (resolving then tries files). otherwise they are files in the
  // private directory
#ifdef C_AOT_MEMORY_FILES
  const bool in_memory = memory_files;
#else
  const bool in_memory = false;
  (void)memory_files;
#endif
  int mem_lib_fd = -1; // the library's memory file, the compiler's stdout
#ifdef C_AOT_MEMORY_FILES
  if (in_memory) {
    src_fd = c_aot_fd_high(c_aot_memfd("c_aot_source"));
    if (src_fd != -1) {
      mem_lib_fd = c_aot_fd_high(c_aot_memfd("c_aot_library"));
    }
    if (src_fd == -1 || mem_lib_fd == -1) {
      c_aot_set_err(&result, "creating memory files: %s\n", C_AOT_ERRNO);
      goto end;
    }
    // the compiler writes through /dev/fd/1: check /dev/fd with a memory file
    // just made (not /dev/fd/0, which is missing if this process closed stdin)
    char fd_path[32];
    snprintf(fd_path, sizeof(fd_path), "/dev/fd/%d", src_fd);
    if (access(fd_path, F_OK) != 0) {
      c_aot_set_err(&result, "memory files need /dev/fd, which is missing\n");
      goto end;
    }
  }
#endif

  {
    // memory files or not, a compile needs this writable directory: it is the
    // compiler's TMPDIR, and gcc and clang write their object file there
    // anyway. so there is deliberately no route without one, even where only
    // the source and library would have been in memory
    root = c_aot_temp_root();
    if (!root) {
      c_aot_set_err(&result, "out of memory\n");
      goto end;
    }
    if (!c_aot_base_dir(root, &base, &result)) {
      goto end;
    }
    if (!c_aot_private_dir(base, &tmp_dir, &result)) {
      goto end;
    }
    tmp_dir_made = true;
    if (c_aot_sweep_first()) {
      int64_t reference;
      if (c_aot_dir_time(tmp_dir, &reference)) {
        c_aot_sweep(base, reference);
      }
    }
    if (in_memory) {
      lib_path = c_aot_copy("/dev/fd/1");
    } else {
      src_path = c_aot_cat(tmp_dir, "/src.c", C_AOT_END);
      lib_path = c_aot_cat(tmp_dir, "/lib.so", C_AOT_END);
    }
    if (!lib_path || (!in_memory && !src_path)) {
      c_aot_set_err(&result, "out of memory\n");
      goto end;
    }
  }

  // argv: 10 fixed + extras + NULL
  size_t num_extra = 0;
  while (compiler_args[num_extra]) {
    ++num_extra;
  }
  argv = malloc((11 + num_extra) * sizeof(*argv));
  if (!argv) {
    c_aot_set_err(&result, "out of memory\n");
    goto end;
  }
  argv[0] = (char*)c_compiler;
  argv[1] = (char*)"-pipe"; // fewer intermediate files
  argv[2] = (char*)"-fPIC";
  argv[3] = (char*)"-shared";
  argv[4] = (char*)"-O1"; // modest. later args win, so -O2 or -O0 in the candidate's args overrides it
  argv[5] = (char*)"-DC_AOT_EXPORT="; // see the top of this header
  argv[6] = (char*)"-xc"; // stdin is c
  argv[7] = (char*)"-o";
  argv[8] = lib_path;
  argv[9] = (char*)"-"; // source is stdin only
  for (size_t i = 0; i < num_extra; ++i) {
    argv[10 + i] = (char*)compiler_args[i];
  }
  argv[10 + num_extra] = NULL;

  // source -> a memory file, or a file in tmp_dir, which becomes the
  // compiler's stdin
  if (!in_memory) {
    src_fd = c_aot_fd_high(open(src_path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
    if (src_fd == -1) {
      c_aot_set_err(&result, "creating source file: %s\n", C_AOT_ERRNO);
      goto end;
    }
    unlink(src_path); // at once: a crash then doesn't leave the source on disk until the sweep
  }
  if (!c_aot_write_all(src_fd, source, source_size) || lseek(src_fd, 0, SEEK_SET) == -1) {
    c_aot_set_err(&result, "writing source: %s\n", C_AOT_ERRNO);
    goto end;
  }

  // plain pipe (pipe2 isn't on macos): c_aot_fd_high below makes both ends
  // close-on-exec before our child is spawned. another thread's fork/exec in
  // that instant could still inherit them
  if (pipe(err_pipe) == -1) {
    err_pipe[0] = err_pipe[1] = -1;
    c_aot_set_err(&result, "pipe: %s\n", C_AOT_ERRNO);
    goto end;
  }
  err_pipe[0] = c_aot_fd_high(err_pipe[0]);
  err_pipe[1] = c_aot_fd_high(err_pipe[1]);
  if (err_pipe[0] == -1 || err_pipe[1] == -1) {
    c_aot_set_err(&result, "fcntl: %s\n", C_AOT_ERRNO);
    goto end;
  }

  // wire up the child: stdin = source, stdout = the library's memory file or
  // /dev/null, stderr = pipe.
  // (all our fds are close-on-exec; dup2 clears it on the new numbers)
  if ((rc = posix_spawn_file_actions_init(&actions)) != 0) {
    errno = rc;
    c_aot_set_err(&result, "posix_spawn_file_actions_init: %s\n", C_AOT_ERRNO);
    goto end;
  }
  actions_init = true;
  if ((rc = posix_spawn_file_actions_adddup2(&actions, src_fd, STDIN_FILENO)) != 0 ||       //
      (rc = posix_spawn_file_actions_adddup2(&actions, err_pipe[1], STDERR_FILENO)) != 0 || //
      (rc = in_memory ? posix_spawn_file_actions_adddup2(&actions, mem_lib_fd, STDOUT_FILENO)
                      : posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0)) != 0) {
    errno = rc;
    c_aot_set_err(&result, "posix_spawn_file_actions: %s\n", C_AOT_ERRNO);
    goto end;
  }

  // the compiler's own temporary files (gcc's driver makes some even with
  // -pipe) go where TMPDIR says: the private directory, so they are removed
  // with it even when the compiler doesn't remove them itself (it crashed, or
  // was killed)
  envp = c_aot_environ_with("TMPDIR", tmp_dir);
  if (!envp) {
    c_aot_set_err(&result, "out of memory\n");
    goto end;
  }

  // ETXTBSY: the compiler is a file some process still has open for writing,
  // such as a script just written while another thread started a program
  // (whose child holds a copy of the write handle until it execs). that
  // passes within moments, so retry for a while (half a second at most)
  for (int busy = 0; (rc = posix_spawnp(&pid, c_compiler, &actions, NULL, argv, envp)) == ETXTBSY && busy < 50; ++busy) {
    struct timespec pause = {0, 10 * 1000 * 1000};
    nanosleep(&pause, NULL);
  }
  if (rc != 0) {
    pid = 0; // not started
    errno = rc;
    c_aot_set_err(&result, "starting compiler \"%s\": %s\n", c_compiler, C_AOT_ERRNO);
    goto end;
  }

  // our copy of the write end must go, or the read below never sees EOF
  close(err_pipe[1]);
  err_pipe[1] = -1;

  // read the compiler's stderr until EOF. keep only the first bytes (constant
  // space), but keep reading so the compiler never blocks on a full pipe
  char stderr_buf[C_AOT_STDERR_CAPACITY];
  size_t stderr_size = 0;
  bool stderr_truncated = false;
  while (true) {
    char chunk[C_AOT_STDERR_CAPACITY];
    ssize_t n = read(err_pipe[0], chunk, sizeof(chunk));
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      c_aot_set_err(&result, "reading compiler's stderr: %s\n", C_AOT_ERRNO);
      goto end;
    }
    if (n == 0) {
      break;
    }
    size_t room = sizeof(stderr_buf) - stderr_size;
    size_t take = (size_t)n < room ? (size_t)n : room;
    memcpy(stderr_buf + stderr_size, chunk, take);
    stderr_size += take;
    if (take < (size_t)n) {
      stderr_truncated = true;
    }
  }

  int status;
  pid_t waited;
  do {
    waited = waitpid(pid, &status, 0);
  } while (waited == -1 && errno == EINTR);
  pid = 0; // reaped (or can't be, e.g. ECHILD)
  // waitpid only fails (ECHILD) when the compiler was already reaped by
  // someone else: SIGCHLD ignored (the kernel reaps, and waitpid first waits
  // for it to exit), or another thread's waitpid(-1). either way it has
  // exited, so removing tmp_dir below can't pull it out from under a
  // compiler that is still running
  if (waited == -1) {
    c_aot_set_err(&result, "waitpid: %s\n", C_AOT_ERRNO);
    goto end;
  }

  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    char how[64];
    if (WIFSIGNALED(status)) {
      snprintf(how, sizeof(how), "killed by signal %d", WTERMSIG(status));
    } else {
      snprintf(how, sizeof(how), "exited with code %d", WEXITSTATUS(status));
    }
    c_aot_set_err(&result, "compiler \"%s\" %s. stderr:\n%.*s%s", c_compiler, how, (int)stderr_size, stderr_buf,
                  stderr_truncated ? "\n... (truncated)\n" : "");
    goto end;
  }

  // hold the library's inode while it's loaded, so it can't be reused for a
  // later library while this one is still loaded
  if (in_memory) {
    lib_fd = mem_lib_fd;
    mem_lib_fd = -1;
  } else {
    lib_fd = c_aot_fd_high(open(lib_path, O_RDONLY | O_CLOEXEC));
    if (lib_fd == -1) {
      c_aot_set_err(&result, "opening library: %s\n", C_AOT_ERRNO);
      goto end;
    }
  }

  {
    void* handle;
#ifdef C_AOT_MEMORY_FILES
    if (in_memory) {
      handle = c_aot_dlopen_fd(lib_fd, &result);
      if (!handle) {
        goto end;
      }
    } else
#endif
    {
      handle = dlopen(lib_path, RTLD_NOW); // random directory, so unique
      if (!handle) {
        const char* reason = dlerror();
        c_aot_set_err(&result, "dlopen: %s\n", reason ? reason : "unknown error");
        goto end;
      }
    }
    result.type = C_AOT_COMPILE_OK;
    result.value.code.type = C_AOT_CODE_LIBRARY;
    result.value.code.value.library.handle = handle;
    result.value.code.value.library.fd = lib_fd; // ownership moves to the result
    lib_fd = -1;
  }

end:
  // close failures are ignored on purpose: the fd is released regardless, and
  // they must not turn a loaded library into an error.
  // pipe first: an unreaped child (error paths) then gets EPIPE instead of
  // blocking on stderr, so waitpid can't hang on it
  if (err_pipe[0] != -1) close(err_pipe[0]);
  if (err_pipe[1] != -1) close(err_pipe[1]);
  if (src_fd != -1) close(src_fd);
  if (lib_fd != -1) close(lib_fd);
  if (mem_lib_fd != -1) close(mem_lib_fd);
  if (pid != 0) {
    while (waitpid(pid, NULL, 0) == -1 && errno == EINTR) {}
  }
  if (actions_init) {
    posix_spawn_file_actions_destroy(&actions);
  }
  // after waitpid, so the compiler can't still be writing into it. a loaded
  // library stays mapped (and its fd open), so removing its file is fine
  if (tmp_dir_made) {
    c_aot_remove_dir(tmp_dir);
  }
  free(root);
  free(base);
  free(tmp_dir);
  free(src_path);
  free(lib_path);
  free(argv);
  free(envp);
  return result;
}

#endif // _WIN32

// ================================ tcc ==================================

#ifdef _WIN32
static SRWLOCK c_aot_tcc_mutex = SRWLOCK_INIT;
static void c_aot_tcc_lock(void) { AcquireSRWLockExclusive(&c_aot_tcc_mutex); }
static void c_aot_tcc_unlock(void) { ReleaseSRWLockExclusive(&c_aot_tcc_mutex); }
#else
static pthread_mutex_t c_aot_tcc_mutex = PTHREAD_MUTEX_INITIALIZER;
static void c_aot_tcc_lock(void) { pthread_mutex_lock(&c_aot_tcc_mutex); }
static void c_aot_tcc_unlock(void) { pthread_mutex_unlock(&c_aot_tcc_mutex); }
#endif

enum { C_AOT_TCC_OUTPUT_MEMORY = 1 };

struct c_aot_tcc_errors {
  char text[C_AOT_STDERR_CAPACITY];
  size_t size;
};

// libtcc's error callback: keeps the first bytes of what it reports
static void c_aot_tcc_on_error(void* opaque, const char* message) {
  struct c_aot_tcc_errors* errors = opaque;
  size_t room = sizeof(errors->text) - errors->size - 1;
  size_t take = strlen(message);
  if (take > room) take = room;
  memcpy(errors->text + errors->size, message, take);
  errors->size += take;
  if (errors->size < sizeof(errors->text) - 1) {
    errors->text[errors->size++] = '\n';
  }
  errors->text[errors->size] = '\0';
}

static struct c_aot_compile_result c_aot_compile_tcc(const struct c_aot_compiler* compiler, const char* source, size_t source_size) {
  struct c_aot_compile_result result;
  c_aot_result_init(&result);
  // (source may be NULL when source_size is 0, and memchr and memcpy must not
  // be given NULL, even for 0 bytes)
  if (source_size > 0 && memchr(source, '\0', source_size)) {
    c_aot_set_err(&result, "source contains a NUL byte\n");
    return result;
  }
  char* text = malloc(source_size + 1); // tcc wants a C string
  if (!text) {
    c_aot_set_err(&result, "out of memory\n");
    return result;
  }
  if (source_size > 0) {
    memcpy(text, source, source_size);
  }
  text[source_size] = '\0';

  const struct c_aot_tcc_api* tcc = &compiler->value.tcc.api;
  struct c_aot_tcc_errors errors;
  errors.size = 0;
  errors.text[0] = '\0';
  bool ok = false;

  c_aot_tcc_lock();
  void* state = tcc->tcc_new();
  if (!state) {
    c_aot_set_err(&result, "tcc_new failed\n");
  } else {
    tcc->tcc_set_error_func(state, &errors, c_aot_tcc_on_error);
    if (compiler->value.tcc.support_dir) {
      tcc->tcc_set_lib_path(state, compiler->value.tcc.support_dir);
    }
    bool output_set = tcc->tcc_set_output_type(state, C_AOT_TCC_OUTPUT_MEMORY) >= 0;
    // as for a compiler program (see the top of this header)
#ifdef _WIN32
    tcc->tcc_define_symbol(state, "C_AOT_EXPORT", "__declspec(dllexport)");
#else
    tcc->tcc_define_symbol(state, "C_AOT_EXPORT", "");
#endif
    // the candidate's configure function sets options on the state, as a
    // compiler program gets the candidate's args
    int configured = 0;
    if (output_set && compiler->value.tcc.configure) {
      configured = compiler->value.tcc.configure(state, tcc, compiler->value.tcc.configure_user_data);
    }
    if (!output_set) {
      c_aot_set_err(&result, "tcc: tcc_set_output_type failed\n");
    } else if (configured != 0) {
      c_aot_set_err(&result, "tcc: the configure function stopped the compile (returned %d). diagnostics:\n%s", configured, errors.text);
    } else if (tcc->tcc_compile_string(state, text) < 0 || tcc->tcc_relocate(state, (void*)1 /* TCC_RELOCATE_AUTO */) < 0) {
      c_aot_set_err(&result, "tcc failed. diagnostics:\n%s", errors.text);
    } else {
      ok = true;
    }
    if (ok) {
      // the state lives on in the result, `errors` doesn't: nothing may report to it
      tcc->tcc_set_error_func(state, NULL, NULL);
    } else {
      tcc->tcc_delete(state);
    }
  }
  c_aot_tcc_unlock();
  free(text);

  if (ok) {
    result.type = C_AOT_COMPILE_OK;
    result.value.code.type = C_AOT_CODE_TCC;
    result.value.code.value.tcc.api = tcc;
    result.value.code.value.tcc.state = state;
  }
  return result;
}

// ============================= resolution ==============================

// a growing string
struct c_aot_text {
  char* data; // NULL until something is added
  size_t size;
  bool failed; // out of memory
};

static void c_aot_text_add(struct c_aot_text* text, const char* format, ...) {
  va_list args, args_again;
  va_start(args, format);
  va_copy(args_again, args);
  int needed = vsnprintf(NULL, 0, format, args);
  va_end(args);
  if (needed >= 0 && !text->failed) {
    char* grown = realloc(text->data, text->size + (size_t)needed + 1);
    if (grown) {
      vsnprintf(grown + text->size, (size_t)needed + 1, format, args_again);
      text->data = grown;
      text->size += (size_t)needed;
    } else {
      text->failed = true;
    }
  }
  va_end(args_again);
}

#ifdef _WIN32
#define C_AOT_DIR_SEPARATORS "/\\:"
#define C_AOT_PATH_LIST_SEPARATOR ';'
#else
#define C_AOT_DIR_SEPARATORS "/"
#define C_AOT_PATH_LIST_SEPARATOR ':'
#endif

// like a shell: a name with a directory separator is a path, not searched
static bool c_aot_has_dir_separator(const char* s) { return strpbrk(s, C_AOT_DIR_SEPARATORS) != NULL; }

#ifdef _WIN32
// the attributes of path (a char string, in the code page of the *A file
// functions; relative to the current directory), at any length.
// INVALID_FILE_ATTRIBUTES if it can't be read
static DWORD c_aot_win_attributes_of(const char* path) {
  DWORD attributes = INVALID_FILE_ATTRIBUTES;
  wchar_t* wide = c_aot_win_widen(path);
  wchar_t* full = wide ? c_aot_win_full_path(wide) : NULL;
  WIN32_FILE_ATTRIBUTE_DATA info;
  if (full && c_aot_win_attributes(full, &info)) {
    attributes = info.dwFileAttributes;
  }
  free(full);
  free(wide);
  return attributes;
}
#endif

static bool c_aot_is_file(const char* path) {
#ifdef _WIN32
  DWORD attributes = c_aot_win_attributes_of(path);
  return attributes != INVALID_FILE_ATTRIBUTES && !(attributes & FILE_ATTRIBUTE_DIRECTORY);
#else
  struct stat st;
  return stat(path, &st) == 0 && S_ISREG(st.st_mode) && access(path, X_OK) == 0;
#endif
}

// path made absolute (symlinks are kept: a compiler may go by the name it was
// started under, like cc -> clang). malloc'd; NULL if that can't be done (no
// current directory; on windows, the result has a character the code page of
// the *A file functions can't hold) or out of memory
static char* c_aot_make_absolute(const char* path) {
#ifdef _WIN32
  wchar_t* wide = c_aot_win_widen(path);
  wchar_t* full = wide ? c_aot_win_full_path(wide) : NULL;
  char* out = full ? c_aot_win_narrow(full, true) : NULL;
  free(full);
  free(wide);
  return out;
#else
  if (path[0] == '/') {
    return c_aot_copy(path);
  }
  // getcwd into a buffer that grows until it fits
  for (size_t size = 256; size <= ((size_t)-1) / 4; size *= 2) {
    char* cwd = malloc(size);
    if (!cwd) {
      return NULL;
    }
    if (getcwd(cwd, size)) {
      char* out = c_aot_cat(cwd, "/", path, C_AOT_END);
      free(cwd);
      return out;
    }
    free(cwd);
    if (errno != ERANGE) {
      return NULL;
    }
  }
  return NULL;
#endif
}

// *out = the executable at path (windows: also path + ".exe"), made absolute
// (malloc'd). NULL if found, else why not
static const char* c_aot_exe_at(const char* path, char** out) {
  *out = NULL;
#ifdef _WIN32
  // path.exe first: an extensionless file of the same name next to it (a shell
  // script, as git bash and msys have) can't be started by CreateProcess
  char* with_exe = c_aot_cat(path, ".exe", C_AOT_END);
  if (!with_exe) {
    return "out of memory";
  }
  if (c_aot_is_file(with_exe)) {
    *out = c_aot_make_absolute(with_exe);
    free(with_exe);
    return *out ? NULL : "can't make the path absolute";
  }
  free(with_exe);
#endif
  if (!c_aot_is_file(path)) {
    return "no such executable file";
  }
  *out = c_aot_make_absolute(path);
  return *out ? NULL : "can't make the path absolute";
}

// *out = the first executable called name in PATH (malloc'd). empty PATH
// entries (the current directory, in a shell) are skipped on purpose. NULL if
// found, else why not
static const char* c_aot_exe_in_path(const char* name, char** out) {
  *out = NULL;
  const char* path = c_aot_getenv("PATH");
  if (!path) {
    return "PATH is not set";
  }
  const char* dir = path;
  while (*dir) {
    const char* end = strchr(dir, C_AOT_PATH_LIST_SEPARATOR);
    size_t len = end ? (size_t)(end - dir) : strlen(dir);
    const char* entry = dir;
    size_t entry_len = len;
#ifdef _WIN32
    // an entry may be in double quotes ("C:\Program Files\LLVM\bin"): without them
    if (entry_len >= 2 && entry[0] == '"' && entry[entry_len - 1] == '"') {
      ++entry;
      entry_len -= 2;
    }
#endif
    if (entry_len) {
      char* entry_copy = c_aot_copy_n(entry, entry_len);
      char* candidate = entry_copy ? c_aot_cat(entry_copy, "/", name, C_AOT_END) : NULL;
      free(entry_copy);
      if (!candidate) {
        return "out of memory";
      }
      const char* why = c_aot_exe_at(candidate, out);
      free(candidate);
      if (!why) {
        return NULL;
      }
    }
    dir = end ? end + 1 : dir + len;
  }
  return "not found in PATH";
}

static const char* c_aot_exe_from_value(const char* value, char** out) {
  return c_aot_has_dir_separator(value) ? c_aot_exe_at(value, out) : c_aot_exe_in_path(value, out);
}

// loads the library name. NULL (and why added to report) if it can't
static void* c_aot_load_library(const char* name, struct c_aot_text* report) {
#ifdef _WIN32
  char c_aot_errbuf[C_AOT_ERRBUF_SIZE];
  // a relative path or a bare name goes to the loader as it is (it searches
  // for it); an absolute one may be long (see c_aot_win_long)
  void* handle = NULL;
  wchar_t* wide = c_aot_win_widen(name);
  wchar_t* full = wide && c_aot_win_is_absolute(wide) ? c_aot_win_full_path(wide) : NULL;
  if (wide) {
    handle = (void*)c_aot_win_load_library(full ? full : wide);
  }
  if (!handle) c_aot_text_add(report, "LoadLibrary: %s", C_AOT_ERRNO);
  free(full);
  free(wide);
  return handle;
#else
  void* handle = dlopen(name, RTLD_NOW | RTLD_LOCAL);
  if (!handle) {
    const char* why = dlerror();
    c_aot_text_add(report, "dlopen: %s", why ? why : "unknown error");
  }
  return handle;
#endif
}

static void c_aot_unload_library(void* handle) {
#ifdef _WIN32
  FreeLibrary((HMODULE)handle);
#else
  dlclose(handle);
#endif
}

static void* c_aot_library_symbol(void* handle, const char* name) {
#ifdef _WIN32
  FARPROC proc = GetProcAddress((HMODULE)handle, name);
  void* symbol = NULL;
  memcpy(&symbol, &proc, sizeof(symbol));
  return symbol;
#else
  return dlsym(handle, name);
#endif
}

// fills api from the library. returns the name of the first function it's
// missing, or NULL
static const char* c_aot_tcc_bind(void* library, struct c_aot_tcc_api* api) {
  struct slot {
    const char* name;
    void* slot; // the address of the function pointer to fill
  };
  const struct slot slots[] = {
      {"tcc_new", &api->tcc_new},
      {"tcc_delete", &api->tcc_delete},
      {"tcc_set_lib_path", &api->tcc_set_lib_path},
      {"tcc_set_error_func", &api->tcc_set_error_func},
      {"tcc_set_output_type", &api->tcc_set_output_type},
      {"tcc_add_include_path", &api->tcc_add_include_path},
      {"tcc_define_symbol", &api->tcc_define_symbol},
      {"tcc_add_library_path", &api->tcc_add_library_path},
      {"tcc_add_library", &api->tcc_add_library},
      {"tcc_compile_string", &api->tcc_compile_string},
      {"tcc_relocate", &api->tcc_relocate},
      {"tcc_get_symbol", &api->tcc_get_symbol},
  };
  for (size_t i = 0; i < sizeof(slots) / sizeof(slots[0]); ++i) {
    void* symbol = c_aot_library_symbol(library, slots[i].name);
    if (!symbol) {
      return slots[i].name;
    }
    memcpy(slots[i].slot, &symbol, sizeof(symbol)); // void* -> function pointer
  }
  // the ones an older libtcc may lack stay NULL
  const struct slot optional[] = {
      {"tcc_set_options", &api->tcc_set_options},
      {"tcc_add_sysinclude_path", &api->tcc_add_sysinclude_path},
      {"tcc_undefine_symbol", &api->tcc_undefine_symbol},
      {"tcc_add_symbol", &api->tcc_add_symbol},
      {"tcc_add_file", &api->tcc_add_file},
  };
  for (size_t i = 0; i < sizeof(optional) / sizeof(optional[0]); ++i) {
    void* symbol = c_aot_library_symbol(library, optional[i].name);
    memcpy(optional[i].slot, &symbol, sizeof(symbol));
  }
  return NULL;
}

// a copy of a NULL terminated list of strings: NULL for an empty or NULL list.
// false if out of memory
static bool c_aot_copy_args(const char* const* args, char*** out) {
  *out = NULL;
  size_t count = 0;
  while (args && args[count]) {
    ++count;
  }
  if (count == 0) {
    return true;
  }
  char** copy = calloc(count + 1, sizeof(*copy));
  if (!copy) {
    return false;
  }
  for (size_t i = 0; i < count; ++i) {
    copy[i] = c_aot_copy(args[i]);
    if (!copy[i]) {
      for (size_t j = 0; j < i; ++j) free(copy[j]);
      free(copy);
      return false;
    }
  }
  *out = copy;
  return true;
}

static void c_aot_free_args(char** args) {
  for (size_t i = 0; args && args[i]; ++i) {
    free(args[i]);
  }
  free(args);
}

// true if path is a regular file (c_aot_is_file also wants it executable)
static bool c_aot_file_exists(const char* path) {
#ifdef _WIN32
  DWORD attributes = c_aot_win_attributes_of(path);
  return attributes != INVALID_FILE_ATTRIBUTES && !(attributes & FILE_ATTRIBUTE_DIRECTORY);
#else
  struct stat st;
  return stat(path, &st) == 0 && S_ISREG(st.st_mode);
#endif
}

// the directory of the libtcc at library_path, if tcc's support files are in
// it (libtcc1.a, or lib/libtcc1.a as on windows), made absolute: malloc'd.
// absolute because tcc is given it on every compile, and a relative one would
// then mean something else once the current directory changes (it is kept as
// given only if it can't be made absolute). else NULL (also for a bare name,
// whose directory isn't known): tcc then uses its own built-in location,
// which is right for an installed tcc
static char* c_aot_tcc_neighbors(const char* library_path) {
  if (!c_aot_has_dir_separator(library_path)) {
    return NULL;
  }
  size_t dir_len = strlen(library_path);
  while (dir_len > 0 && !strchr(C_AOT_DIR_SEPARATORS, library_path[dir_len - 1])) --dir_len;
  // drop the trailing separator, except where that changes what the directory
  // is: the root "/", a drive root "C:\" ("C:" alone is that drive's current
  // directory), or a drive prefix "C:" itself
  bool drive_root = dir_len == 3 && library_path[1] == ':';
  if (dir_len > 1 && library_path[dir_len - 1] != ':' && !drive_root) --dir_len;
  char* dir = c_aot_copy_n(library_path, dir_len);
  if (!dir) {
    return NULL;
  }
  static const char* const names[] = {"/libtcc1.a", "/lib/libtcc1.a"};
  bool found = false;
  for (size_t i = 0; i < sizeof(names) / sizeof(names[0]) && !found; ++i) {
    char* probe = c_aot_cat(dir, names[i], C_AOT_END);
    found = probe && c_aot_file_exists(probe);
    free(probe);
  }
  if (!found) {
    free(dir);
    return NULL;
  }
  char* absolute = c_aot_make_absolute(dir);
  if (!absolute) {
    return dir;
  }
  free(dir);
  return absolute;
}

// runs the test program (test_source, or the built-in one if NULL) with
// compiler, to know it works: compiles and loads it, then calls c_aot_test,
// which must return 0. appends why not to text (indented) and returns false if
// it doesn't
static bool c_aot_probe(const struct c_aot_compiler* compiler, const char* test_source, struct c_aot_text* text) {
  // stddef.h: tcc needs its support files (include/) for it
  static const char builtin[] = "#include <stddef.h>\nC_AOT_EXPORT int c_aot_test(void) { return 0; }\n";
  const char* source = test_source ? test_source : builtin;
  size_t source_size = strlen(source);
  struct c_aot_compile_result result;
  if (compiler->type == C_AOT_COMPILER_TCC) {
    result = c_aot_compile_tcc(compiler, source, source_size);
  } else {
    result = c_aot_compile_exec(source, source_size, compiler->value.executable.path, (const char* const*)compiler->value.executable.args,
                                compiler->value.executable.memory_files);
  }
  bool ok = false;
  if (result.type != C_AOT_COMPILE_OK) {
    const char* message = result.value.error_msg ? result.value.error_msg : "out of memory\n";
    c_aot_text_add(text, "failed to compile the test program: ");
    // indent the lines of the message
    for (const char* line = message; *line;) {
      const char* nl = strchr(line, '\n');
      size_t n = nl ? (size_t)(nl - line) : strlen(line);
      if (n) c_aot_text_add(text, "\n      %.*s", (int)n, line);
      line += n + (nl ? 1 : 0);
    }
  } else {
    void* symbol = c_aot_compile_symbol(&result, "c_aot_test");
    if (!symbol) {
      c_aot_text_add(text, "the test program compiled, but has no c_aot_test function");
    } else {
      int (*test)(void);
      memcpy(&test, &symbol, sizeof(test)); // object to function pointer, without a cast warning
      int returned = test();
      ok = returned == 0;
      if (!ok) c_aot_text_add(text, "the test program's c_aot_test returned %d, not 0", returned);
    }
  }
  c_aot_compile_result_destroy(&result);
  return ok;
}

enum { C_AOT_PRESET_CANDIDATES_MAX = 12 };

// the memory first preset: the candidates to try when keeping source and
// compiled code in memory matters most, then speed. writes them to out (room for
// C_AOT_PRESET_CANDIDATES_MAX) and returns how many. it is a priority, not a
// guarantee: where only a compiler program that writes temporary files exists
// that program is still used, last. only libtcc writes nothing to disk, so
// the order is: your bundled libtcc and the system's first, then tcc as a
// program (it compiles fastest; last on linux), then $CC, then cc, gcc, clang
// (windows: gcc, clang, cc). on linux the compilers' source and library are
// memory files where they can be (see "files" at the top), but their own
// temporary files are on disk.
// why tcc as a program is last on linux: a tcc older than mob@772dc70d
// (2026-11-26; that includes 0.9.27, the last release, and so most installed
// ones) builds libraries with no PT_GNU_STACK header, which the loader reads as
// "needs an executable stack", and glibc 2.41 and later refuse to dlopen such a
// library (older glibc made the stack executable instead). a newer tcc, or an
// older glibc, works. where neither is the case, resolving fails it with the
// loader's own message and moves on, so it costs nothing but a test compile at
// the end of the list. libtcc, in process, has no such problem
// bundled_tcc_library: optional, a libtcc you bundle with your app (a path, or
// a bare name for the loader), or NULL for none. "the system's" libtcc is an
// installed one, found by the loader; it is skipped if there is none. to give a
// libtcc a configure function, set value.tcc_library.configure of the
// candidates of type C_AOT_CANDIDATE_TCC_LIBRARY in out afterwards
static inline size_t c_aot_memory_first_candidates(struct c_aot_candidate* out, const char* bundled_tcc_library) {
#ifdef _WIN32
  static const char* const names[] = {"gcc", "clang", "cc"};
  static const char system_tcc[] = "libtcc.dll";
#elif defined(__APPLE__)
  static const char* const names[] = {"cc", "gcc", "clang"};
  static const char system_tcc[] = "libtcc.dylib";
#else
  static const char* const names[] = {"cc", "gcc", "clang"};
  static const char system_tcc[] = "libtcc.so";
#endif
  size_t n = 0;
  // only libtcc keeps nothing on disk: it comes first
  if (bundled_tcc_library) {
    out[n++] = c_aot_candidate_tcc_library(bundled_tcc_library, NULL, NULL);
  }
  out[n++] = c_aot_candidate_tcc_library(system_tcc, NULL, NULL);
#ifndef __linux__
  out[n++] = c_aot_candidate_executable("tcc", NULL);
#endif
  out[n++] = c_aot_candidate_env("CC", NULL);
  for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
    out[n++] = c_aot_candidate_executable(names[i], NULL);
  }
#ifdef __linux__
  out[n++] = c_aot_candidate_executable("tcc", NULL); // last, see above
#endif
  return n;
}

// frees what a compiler owns. users free it through its c_aot_resolve_result
static void c_aot_compiler_free(struct c_aot_compiler* compiler) {
  switch (compiler->type) {
  case C_AOT_COMPILER_EXECUTABLE:
    free(compiler->value.executable.path);
    c_aot_free_args(compiler->value.executable.args);
    break;
  case C_AOT_COMPILER_TCC:
    free(compiler->value.tcc.support_dir);
    c_aot_unload_library(compiler->value.tcc.library);
    break;
  }
}

// ok: frees the compiler (and unloads libtcc, if that's what it is), after
// which every result made with it must already be destroyed. err: frees the
// message. the result must not be used afterwards.
static inline void c_aot_resolve_result_destroy(struct c_aot_resolve_result* result) {
  if (result->type == C_AOT_RESOLVE_OK) {
    c_aot_compiler_free(&result->value.compiler);
  } else {
    free(result->value.error_msg);
  }
  result->type = C_AOT_RESOLVE_ERR;
  result->value.error_msg = NULL;
}

// tries the candidates in order and returns the first that works: one whose
// test program (its test_source, or the built-in one) compiles, loads and
// returns 0. nothing is
// searched beyond the candidates (so "only tcc" is a list of one tcc library).
// if none works, the result is an error that says why, for each.
// resolving is not cheap (it compiles a test program), so do it once
static inline struct c_aot_resolve_result c_aot_compiler_resolve(const struct c_aot_candidate* candidates, size_t count) {
  struct c_aot_compiler compiler;
  memset(&compiler, 0, sizeof(compiler)); // only read once found
  bool found = false;
  struct c_aot_text report = {NULL, 0, false};
  c_aot_text_add(&report, "no working compiler. tried:");

  for (size_t i = 0; i < count && !found; ++i) {
    const struct c_aot_candidate* c = &candidates[i];
    // what the candidate names, and its args (an executable or an environment variable)
    const char* named = NULL;
    const char* const* args = NULL;
    const char* kind = NULL;
    switch (c->type) {
    case C_AOT_CANDIDATE_EXECUTABLE:
      kind = "executable";
      named = c->value.executable.compiler_exe_path_or_name;
      args = c->value.executable.args;
      break;
    case C_AOT_CANDIDATE_ENV:
      kind = "environment variable";
      named = c->value.env.variable;
      args = c->value.env.args;
      break;
    case C_AOT_CANDIDATE_TCC_LIBRARY:
      kind = "tcc library";
      named = c->value.tcc_library.library_path_or_name;
      break;
    }
    c_aot_text_add(&report, "\n  %lu. %s \"%s\": ", (unsigned long)(i + 1), kind, named);

    if (c->type == C_AOT_CANDIDATE_TCC_LIBRARY) {
      void* library = c_aot_load_library(named, &report);
      if (!library) {
        continue;
      }
      struct c_aot_compiler attempt;
      memset(&attempt, 0, sizeof(attempt));
      attempt.type = C_AOT_COMPILER_TCC;
      struct c_aot_compiler_tcc* tcc = &attempt.value.tcc;
      tcc->library = library;
      tcc->configure = c->value.tcc_library.configure;
      tcc->configure_user_data = c->value.tcc_library.user_data;
      const char* missing = c_aot_tcc_bind(library, &tcc->api);
      if (missing) {
        c_aot_text_add(&report, "not a usable libtcc: no %s", missing);
      } else {
        tcc->support_dir = c_aot_tcc_neighbors(named);
        attempt.candidate = i;
        if (c_aot_probe(&attempt, c->test_source, &report)) {
          compiler = attempt;
          found = true;
          continue;
        }
        free(tcc->support_dir);
      }
      c_aot_unload_library(library);
      continue;
    }

    // an executable: named directly, or by an environment variable
    const char* value = named;
    char* exe = NULL; // malloc'd, once found
    const char* why = NULL;
    if (c->type == C_AOT_CANDIDATE_ENV) {
      value = c_aot_getenv(named);
      if (!value || !value[0]) {
        c_aot_text_add(&report, "not set");
        continue;
      }
      c_aot_text_add(&report, "set to \"%s\": ", value);
    }
    why = c_aot_exe_from_value(value, &exe);
    if (why) {
      c_aot_text_add(&report, "%s", why);
      if (strpbrk(value, " \t")) {
        c_aot_text_add(&report, " (note: arguments aren't supported, it must be a program only)");
      }
      continue;
    }
    struct c_aot_compiler attempt;
    memset(&attempt, 0, sizeof(attempt));
    attempt.type = C_AOT_COMPILER_EXECUTABLE;
    attempt.value.executable.path = exe;
    attempt.candidate = i;
    if (!attempt.value.executable.path || !c_aot_copy_args(args, &attempt.value.executable.args)) {
      c_aot_text_add(&report, "out of memory");
    } else {
      // linux: memory files first, then files in the private directory. the
      // report then says how each went
#ifdef C_AOT_MEMORY_FILES
      static const bool modes[] = {true, false};
#else
      static const bool modes[] = {false};
#endif
      enum { num_modes = sizeof(modes) / sizeof(modes[0]) };
      for (size_t m = 0; m < num_modes && !found; ++m) {
        attempt.value.executable.memory_files = modes[m];
        if (num_modes > 1) {
          c_aot_text_add(&report, "\n    %s: ", modes[m] ? "with memory files" : "with temp files");
        }
        found = c_aot_probe(&attempt, c->test_source, &report);
      }
      if (found) {
        compiler = attempt;
        continue;
      }
    }
    free(attempt.value.executable.path);
    c_aot_free_args(attempt.value.executable.args);
  }

  struct c_aot_resolve_result result;
  if (found) {
    free(report.data);
    result.type = C_AOT_RESOLVE_OK;
    result.value.compiler = compiler;
  } else {
    if (count == 0) {
      c_aot_text_add(&report, " nothing (no candidates)");
    }
    c_aot_text_add(&report, "\n");
    result.type = C_AOT_RESOLVE_ERR;
    result.value.error_msg = report.failed ? NULL : report.data;
    if (report.failed) free(report.data);
  }
  return result;
}

// the fast preset: the candidates to try when you want the fastest generated
// code, whatever it costs. writes them to out (room for C_AOT_PRESET_CANDIDATES_MAX) and returns
// how many. the system compilers, each first with "go fast" args, and then
// without them if it turns out to reject them: $CC, then cc, gcc, clang
// (windows: gcc, clang, cc). then your bundled libtcc, and then tcc as a program, last:
// tcc doesn't optimize (and on linux, its libraries may not load: see
// c_aot_memory_first_candidates). the args are -O2 (over the default -O1),
// -march=native (this machine's instructions; the code is built here and runs
// here) and -fno-semantic-interposition (calls inside the library are direct).
// not included, because they change what a program means or remove protection:
// -ffast-math, -DNDEBUG, -fno-stack-protector. add them with
// a candidate's args if you want them. compiling takes longer.
// bundled_tcc_library: optional, a libtcc you bundle with your app, or NULL for none
static inline size_t c_aot_fast_candidates(struct c_aot_candidate* out, const char* bundled_tcc_library) {
  static const char* const fast[] = {"-O2", "-march=native", "-fno-semantic-interposition", NULL};
#ifdef _WIN32
  static const char* const names[] = {"gcc", "clang", "cc"};
#else
  static const char* const names[] = {"cc", "gcc", "clang"};
#endif
  size_t n = 0;
  out[n++] = c_aot_candidate_env("CC", fast);
  out[n++] = c_aot_candidate_env("CC", NULL);
  for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
    out[n++] = c_aot_candidate_executable(names[i], fast);
    out[n++] = c_aot_candidate_executable(names[i], NULL);
  }
  if (bundled_tcc_library) {
    out[n++] = c_aot_candidate_tcc_library(bundled_tcc_library, NULL, NULL);
  }
  out[n++] = c_aot_candidate_executable("tcc", NULL);
  return n;
}

// c_aot_compiler_resolve with c_aot_fast_candidates. bundled_tcc_library:
// optional, a libtcc you bundle with your app, or NULL
static inline struct c_aot_resolve_result c_aot_compiler_resolve_fast(const char* bundled_tcc_library) {
  struct c_aot_candidate candidates[C_AOT_PRESET_CANDIDATES_MAX];
  size_t count = c_aot_fast_candidates(candidates, bundled_tcc_library);
  return c_aot_compiler_resolve(candidates, count);
}

// c_aot_compiler_resolve with c_aot_memory_first_candidates.
// bundled_tcc_library: optional, a libtcc you bundle with your app, or NULL
static inline struct c_aot_resolve_result c_aot_compiler_resolve_memory_first(const char* bundled_tcc_library) {
  struct c_aot_candidate candidates[C_AOT_PRESET_CANDIDATES_MAX];
  size_t count = c_aot_memory_first_candidates(candidates, bundled_tcc_library);
  return c_aot_compiler_resolve(candidates, count);
}

// ================================ api ==================================

// compiles the c source in source[0, source_size) and loads it. the source
// need not be NUL terminated.
//
// compiler: the compiler of an ok c_aot_resolve_result. it must outlive the
//   result. an executable compiles to a shared library in a private
//   temporary directory; tcc compiles in this process, to memory.
//
// there are no args here: what a compiler is given is part of its candidate
// (extra args for a program, a configure function for tcc). to vary something
// per compile, put it in the source (a #define line).
//
// warning! this is a JIT: an avenue for arbitrary code execution. the source
// and the compiler must be trusted/constant. also:
// - the environment is passed to the compiler as it is, except TMPDIR
//   (windows: TMP, TEMP and TMPDIR), see the top of this file. variables such as
//   GCC_EXEC_PREFIX, COMPILER_PATH, CPATH, LIBRARY_PATH, LD_PRELOAD change
//   what it runs or includes. resolving reads PATH, and any environment
//   variable candidate you give it (both presets: CC).
// - compiler diagnostics are returned in the error message; with outside
//   influenced source, #include "/secret" can leak file fragments through it.
// - the source and the compiled code are not hidden from the user running the
//   program: on windows the source is a file while the compiler runs and the
//   library a file while it is loaded (macos, other unix, and linux with a
//   compiler that can't use memory files: both during the compile), readable by that user and by administrators. memory
//   files can be opened through /proc, and loaded code read from memory.
//   don't use this to keep c code secret from whoever runs it.
// - SIGCHLD must not be ignored / children not reaped elsewhere (waitpid would
//   fail with ECHILD).
static inline struct c_aot_compile_result c_aot_compile(const struct c_aot_compiler* compiler, const char* source, size_t source_size) {
  switch (compiler->type) {
  case C_AOT_COMPILER_EXECUTABLE:
    return c_aot_compile_exec(source, source_size, compiler->value.executable.path, (const char* const*)compiler->value.executable.args,
                              compiler->value.executable.memory_files);
  case C_AOT_COMPILER_TCC:
    return c_aot_compile_tcc(compiler, source, source_size);
  }
  struct c_aot_compile_result result; // every type is handled above
  c_aot_result_init(&result);
  c_aot_set_err(&result, "invalid compiler type\n");
  return result;
}
