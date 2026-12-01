// build (linux, macos): cc tests/test.c -I. -ldl -lpthread -o /tmp/c_aot_test && /tmp/c_aot_test
// build (windows, mingw): gcc tests/test.c -I. -o c_aot_test.exe && ./c_aot_test.exe
// msvc's headers deprecate getenv and friends (an error with -Werror)
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
// the header goes first: it defines _GNU_SOURCE, which only works before any system header
#include "../c_aot_compile.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#ifndef _WIN32
#include <sys/time.h> // utimes
#endif


// the compiler under test, resolved once in main: C_AOT_TEST_COMPILER (a name
// or path; skipped when unset or empty), else the memory first preset
// what a candidate names, and its args (none for a tcc library)
static const char* named(const struct c_aot_candidate* c) {
  switch (c->type) {
  case C_AOT_CANDIDATE_EXECUTABLE: return c->value.executable.compiler_exe_path_or_name;
  case C_AOT_CANDIDATE_ENV: return c->value.env.variable;
  case C_AOT_CANDIDATE_TCC_LIBRARY: return c->value.tcc_library.library_path_or_name;
  }
  return NULL;
}
static const char* const* args_of(const struct c_aot_candidate* c) {
  switch (c->type) {
  case C_AOT_CANDIDATE_EXECUTABLE: return c->value.executable.args;
  case C_AOT_CANDIDATE_ENV: return c->value.env.args;
  case C_AOT_CANDIDATE_TCC_LIBRARY: return NULL;
  }
  return NULL;
}

static struct c_aot_resolve_result g_resolved; // kept for the whole run
static const struct c_aot_compiler* g_compiler; // the ok compiler in it

static struct c_aot_compile_result compile(const char* src) {
  return c_aot_compile(g_compiler, src, strlen(src));
}

static int call_f(struct c_aot_compile_result* r) {
  int (*f)(void);
  *(void**)&f = c_aot_compile_symbol(r, "f");
  assert(f);
  return f();
}

// number of entries in dir (not counting . and ..)
static int count_entries(const char* dir) {
  int count = 0;
#ifdef _WIN32
  char pattern[1024];
  snprintf(pattern, sizeof(pattern), "%s\\*", dir);
  WIN32_FIND_DATAA entry;
  HANDLE find = FindFirstFileA(pattern, &entry);
  assert(find != INVALID_HANDLE_VALUE);
  do {
    if (strcmp(entry.cFileName, ".") != 0 && strcmp(entry.cFileName, "..") != 0) {
      ++count;
    }
  } while (FindNextFileA(find, &entry));
  FindClose(find);
#else
  DIR* d = opendir(dir);
  assert(d);
  struct dirent* entry;
  while ((entry = readdir(d)) != NULL) {
    if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0) {
      ++count;
    }
  }
  closedir(d);
#endif
  return count;
}

// the base directory compiles use now (made if missing), found the way the
// library finds it: so the tests expect what the library does, wherever that is
static void library_base(char* base, size_t size) {
  struct c_aot_compile_result r;
  c_aot_result_init(&r);
#ifdef _WIN32
  wchar_t* found = NULL;
  bool ok = c_aot_base_dir(&found, &r);
  char* narrow = ok ? c_aot_win_narrow(found, true) : NULL; // the tests' temp paths have no exotic characters
  free(found);
#else
  char* root = c_aot_temp_root();
  char* narrow = NULL;
  bool ok = root && c_aot_base_dir(root, &narrow, &r);
  free(root);
#endif
  if (!ok) {
    fputs(r.value.error_msg ? r.value.error_msg : "out of memory\n", stderr);
  }
  assert(ok && narrow && strlen(narrow) < size);
  memcpy(base, narrow, strlen(narrow) + 1);
  free(narrow);
}

// the sweep of base, now (windows: base as utf-16, as the library has it)
static void sweep_now(const char* base, int64_t now) {
#ifdef _WIN32
  wchar_t* wide = c_aot_win_widen(base);
  assert(wide);
  c_aot_sweep(wide, now);
  free(wide);
#else
  c_aot_sweep(base, now);
#endif
}

#ifdef _WIN32
// the base directory is made private (its access list set) only when it
// isn't: setting it walks everything in it, other processes' compiles too. so
// a compile that finds it private, as made, leaves it be, and one made by
// something else, with what it inherited from TMP, is made private once
static void test_base_dir_made_private_once(void) {
  char base[1024];
  library_base(base, sizeof(base));
  LONG before = c_aot_win_made_private;
  library_base(base, sizeof(base));
  library_base(base, sizeof(base));
  assert(c_aot_win_made_private == before);

  // in a TMP of its own, so the real base directory is never opened up
  char saved[MAX_PATH];
  DWORD had = GetEnvironmentVariableA("TMP", saved, (DWORD)sizeof(saved));
  assert(had < sizeof(saved));
  char temp[MAX_PATH], dir[MAX_PATH + 64];
  assert(GetTempPathA((DWORD)sizeof(temp), temp));
  snprintf(dir, sizeof(dir), "%sc_aot_test_acl_%lu", temp, (unsigned long)GetCurrentProcessId());
  assert(CreateDirectoryA(dir, NULL));
  assert(SetEnvironmentVariableA("TMP", dir));

  // made here, private from the start: nothing to set, then or later
  before = c_aot_win_made_private;
  library_base(base, sizeof(base));
  library_base(base, sizeof(base));
  assert(c_aot_win_made_private == before);

  // as if something else made it: inheriting from TMP, not protected. made
  // private once, then left be
  ACL empty;
  assert(InitializeAcl(&empty, sizeof(empty), ACL_REVISION));
  assert(SetNamedSecurityInfoA(base, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION, NULL, NULL, &empty, NULL) ==
         ERROR_SUCCESS);
  library_base(base, sizeof(base));
  assert(c_aot_win_made_private == before + 1);
  library_base(base, sizeof(base));
  assert(c_aot_win_made_private == before + 1);

  assert(SetEnvironmentVariableA("TMP", had ? saved : NULL));
  assert(RemoveDirectoryA(base));
  assert(RemoveDirectoryA(dir));
}
#endif

static void test_no_alias(void) {
  // two libraries loaded at once must not alias each other
  struct c_aot_compile_result a = compile("C_AOT_EXPORT int f(void){return 1;}");
  struct c_aot_compile_result b = compile("C_AOT_EXPORT int f(void){return 2;}");
  assert(a.type == C_AOT_COMPILE_OK && b.type == C_AOT_COMPILE_OK);
  assert(call_f(&a) == 1);
  assert(call_f(&b) == 2);
  c_aot_compile_result_destroy(&a);
  c_aot_compile_result_destroy(&b);
}

#ifdef C_AOT_MEMORY_FILES
static void test_reused_fd_number_does_not_alias(void) {
  // -z nodelete: dlclose leaves the first library mapped, still known to the
  // loader under the name it was opened with. the next library gets the same
  // fd number, and must not be mistaken for it
  static const char* const keep[] = {"-Wl,-z,nodelete", NULL};
  struct c_aot_candidate list[] = {c_aot_candidate_executable(g_compiler->value.executable.path, keep)};
  struct c_aot_resolve_result resolved = c_aot_compiler_resolve(list, 1);
  assert(resolved.type == C_AOT_RESOLVE_OK);
  struct c_aot_compiler* compiler = &resolved.value.compiler;
  compiler->value.executable.memory_files = true; // what this tests
  const char* a_src = "C_AOT_EXPORT int f(void){return 1;}";
  const char* b_src = "C_AOT_EXPORT int f(void){return 2;}";
  struct c_aot_compile_result a = c_aot_compile(compiler, a_src, strlen(a_src));
  assert(a.type == C_AOT_COMPILE_OK && call_f(&a) == 1);
  c_aot_compile_result_destroy(&a);
  struct c_aot_compile_result b = c_aot_compile(compiler, b_src, strlen(b_src));
  assert(b.type == C_AOT_COMPILE_OK);
  assert(call_f(&b) == 2);
  c_aot_compile_result_destroy(&b);
  c_aot_resolve_result_destroy(&resolved);
}
#endif

#ifdef C_AOT_MEMORY_FILES
// resolving tries a compiler program with memory files first, then with temp
// files: a wrapper that writes to its stdout once the compiler is done
// corrupts a library in a memory file (its stdout), so it falls back to temp
// files, and works
static void test_memory_files_fall_back_to_temp_files(void) {
  // a real compiler works with memory files
  struct c_aot_candidate direct[] = {c_aot_candidate_executable(g_compiler->value.executable.path, NULL)};
  struct c_aot_resolve_result fine = c_aot_compiler_resolve(direct, 1);
  assert(fine.type == C_AOT_RESOLVE_OK && fine.value.compiler.value.executable.memory_files);
  c_aot_resolve_result_destroy(&fine);

  char dir[] = "/tmp/c_aot_test_fallback_XXXXXX";
  assert(mkdtemp(dir));
  char noisy[256], broken[256], body[1024];
  snprintf(noisy, sizeof(noisy), "%s/noisy.sh", dir);
  snprintf(broken, sizeof(broken), "%s/broken.sh", dir);
  // after the compiler: before it, the linker's open of /dev/fd/1 (O_TRUNC)
  // would wipe it
  snprintf(body, sizeof(body), "#!/bin/sh\n\"%s\" \"$@\" || exit\necho 'not a library'\n", g_compiler->value.executable.path);
  FILE* f = fopen(noisy, "w");
  assert(f);
  fputs(body, f);
  fclose(f);
  assert(chmod(noisy, 0755) == 0);
  f = fopen(broken, "w");
  assert(f);
  fputs("#!/bin/sh\necho nope >&2\nexit 1\n", f);
  fclose(f);
  assert(chmod(broken, 0755) == 0);

  struct c_aot_candidate list[] = {c_aot_candidate_executable(noisy, NULL)};
  struct c_aot_resolve_result fell = c_aot_compiler_resolve(list, 1);
  assert(fell.type == C_AOT_RESOLVE_OK);
  assert(fell.value.compiler.candidate == 0);
  assert(!fell.value.compiler.value.executable.memory_files);
  const char* src = "C_AOT_EXPORT int f(void){return 7;}";
  struct c_aot_compile_result r = c_aot_compile(&fell.value.compiler, src, strlen(src));
  assert(r.type == C_AOT_COMPILE_OK && call_f(&r) == 7);
  c_aot_compile_result_destroy(&r);
  c_aot_resolve_result_destroy(&fell);

  // failing both ways: the report says how each went
  struct c_aot_candidate none[] = {c_aot_candidate_executable(broken, NULL)};
  struct c_aot_resolve_result failed = c_aot_compiler_resolve(none, 1);
  assert(failed.type == C_AOT_RESOLVE_ERR && failed.value.error_msg);
  const char* memory = strstr(failed.value.error_msg, "with memory files: failed to compile the test program");
  const char* files = strstr(failed.value.error_msg, "with temp files: failed to compile the test program");
  assert(memory && files && memory < files);
  c_aot_resolve_result_destroy(&failed);

  unlink(noisy);
  unlink(broken);
  rmdir(dir);
}
#endif

// the compile tests, for the compiler under test as it was resolved and, on
// linux, with temp files too (memory files are the default there)
static void test_no_alias(void);
static void test_source_need_not_be_nul_terminated(void);
static void test_extra_args(void);
static void test_large_and_empty_source(void);
static void test_compile_error(void);

static void test_compiles_both_ways(void) {
#ifdef C_AOT_MEMORY_FILES
  struct c_aot_compiler* compiler = &g_resolved.value.compiler;
  bool resolved_with = compiler->value.executable.memory_files;
  compiler->value.executable.memory_files = !resolved_with;
  test_no_alias();
  test_compile_error();
  test_source_need_not_be_nul_terminated();
  test_extra_args();
  test_large_and_empty_source();
  compiler->value.executable.memory_files = resolved_with;
  printf("compiles with %s files too\n", resolved_with ? "temp" : "memory");
#endif
}

static void test_compile_error(void) {
  // compile error is reported, with the compiler's stderr
  struct c_aot_compile_result bad = compile("int f(void){ syntax error }");
  assert(bad.type == C_AOT_COMPILE_ERR);
  assert(bad.value.error_msg && strstr(bad.value.error_msg, "error"));
  c_aot_compile_result_destroy(&bad);
}

static void set_env(const char* name, const char* value) {
#ifdef _WIN32
  assert(_putenv_s(name, value) == 0);
#else
  assert(setenv(name, value, 1) == 0);
#endif
}

static void test_resolution_diagnostics(void) {
  // a nonexistent path, an unset variable, a relative path that is not there,
  // a name not in PATH, a variable holding arguments: each is reported by itself
  set_env("C_AOT_TEST_ARGS", "gcc -O2");
  struct c_aot_candidate list[] = {
      c_aot_candidate_executable("/nonexistent/cc", NULL),
      c_aot_candidate_env("C_AOT_TEST_SURELY_UNSET", NULL),
      c_aot_candidate_executable("./some/where", NULL),
      c_aot_candidate_executable("no-such-compiler-xyz", NULL),
      c_aot_candidate_env("C_AOT_TEST_ARGS", NULL),
  };
  struct c_aot_resolve_result none = c_aot_compiler_resolve(list, 5);
  assert(none.type == C_AOT_RESOLVE_ERR);
  assert(none.value.error_msg);
  assert(strstr(none.value.error_msg, "/nonexistent/cc"));
  assert(strstr(none.value.error_msg, "not set"));
  assert(strstr(none.value.error_msg, "no such executable file"));
  assert(strstr(none.value.error_msg, "not found in PATH"));
  assert(strstr(none.value.error_msg, "arguments aren't supported"));
  c_aot_resolve_result_destroy(&none);

  // no candidates at all
  struct c_aot_resolve_result empty = c_aot_compiler_resolve(NULL, 0);
  assert(empty.type == C_AOT_RESOLVE_ERR && empty.value.error_msg);
  c_aot_resolve_result_destroy(&empty);
}

// true if the candidate is the program tcc
static bool is_tcc_program(const struct c_aot_candidate* c) {
  return c->type == C_AOT_CANDIDATE_EXECUTABLE && strcmp(named(c), "tcc") == 0;
}

// true if the candidate is the system's libtcc
static bool is_system_tcc_library(const struct c_aot_candidate* c) {
#if defined(_WIN32)
  const char* system_tcc = "libtcc.dll";
#elif defined(__APPLE__)
  const char* system_tcc = "libtcc.dylib";
#else
  const char* system_tcc = "libtcc.so";
#endif
  return c->type == C_AOT_CANDIDATE_TCC_LIBRARY && strcmp(named(c), system_tcc) == 0;
}

static void test_memory_first_candidates_order(void) {
  struct c_aot_candidate list[C_AOT_PRESET_CANDIDATES_MAX];

  // without your libtcc, the system's is the only one
  size_t n = c_aot_memory_first_candidates(list, NULL);
  size_t system_at = n;
  for (size_t i = 0; i < n; ++i) {
    if (list[i].type == C_AOT_CANDIDATE_TCC_LIBRARY) {
      assert(system_at == n && is_system_tcc_library(&list[i]));
      system_at = i;
    }
  }
  assert(system_at < n);

  size_t with = c_aot_memory_first_candidates(list, "/some/libtcc.so");
  assert(with == n + 1);
  // yours, then the system's right after it, wherever they go
  assert(list[system_at].type == C_AOT_CANDIDATE_TCC_LIBRARY && strcmp(named(&list[system_at]), "/some/libtcc.so") == 0);
  assert(is_system_tcc_library(&list[system_at + 1]));
  bool cc_first_with = list[0].type == C_AOT_CANDIDATE_ENV && strcmp(named(&list[0]), "CC") == 0;
  // the compilers' own temp files are on disk: only libtcc keeps nothing
  // there, so they come first, before $CC
  assert(!cc_first_with && system_at == 0);
#ifdef __linux__
  // tcc as a program stays last on linux (its libraries may not load there)
  assert(is_tcc_program(&list[with - 1]));
  assert(list[2].type == C_AOT_CANDIDATE_ENV);
#else
  // elsewhere: tcc as a program right after the libtccs (it compiles fastest), then $CC
  assert(is_tcc_program(&list[2]));
  assert(list[3].type == C_AOT_CANDIDATE_ENV && strcmp(named(&list[3]), "CC") == 0);
  c_aot_memory_first_candidates(list, NULL);
  assert(is_system_tcc_library(&list[0]) && is_tcc_program(&list[1]) && list[2].type == C_AOT_CANDIDATE_ENV);
#endif
  // tcc as a program is in the list exactly once, wherever it is
  with = c_aot_memory_first_candidates(list, "/some/libtcc.so");
  int tcc_programs = 0;
  for (size_t i = 0; i < with; ++i) tcc_programs += is_tcc_program(&list[i]);
  assert(tcc_programs == 1);
}

#ifndef _WIN32
// writes an executable shell script to path
static void write_script(const char* path, const char* body) {
  FILE* f = fopen(path, "w");
  assert(f);
  fputs(body, f);
  fclose(f);
  assert(chmod(path, 0755) == 0);
}

static void test_candidate_args(void) {
  char dir[] = "/tmp/c_aot_test_args_XXXXXX";
  assert(mkdtemp(dir));
  char script[256], record[256], picky[256], body[1024];
  snprintf(script, sizeof(script), "%s/cc.sh", dir);
  snprintf(record, sizeof(record), "%s/record", dir);
  snprintf(picky, sizeof(picky), "%s/picky.sh", dir);

  // 1. a candidate's args come after the fixed ones
  snprintf(body, sizeof(body), "#!/bin/sh\nprintf '%%s\\n' \"$@\" > %s\nexec cc \"$@\"\n", record);
  write_script(script, body);
  const char* const candidate_args[] = {"-DFROM_CANDIDATE=1", NULL};
  struct c_aot_candidate list[] = {c_aot_candidate_executable(script, candidate_args)};
  struct c_aot_resolve_result resolved = c_aot_compiler_resolve(list, 1);
  assert(resolved.type == C_AOT_RESOLVE_OK);
  const char* src = "C_AOT_EXPORT int f(void){return FROM_CANDIDATE;}";
  struct c_aot_compile_result r = c_aot_compile(&resolved.value.compiler, src, strlen(src));
  assert(r.type == C_AOT_COMPILE_OK);
  assert(call_f(&r) == 1);
  c_aot_compile_result_destroy(&r);
  c_aot_resolve_result_destroy(&resolved);
  char seen[2048];
  FILE* in = fopen(record, "r");
  assert(in);
  size_t n = fread(seen, 1, sizeof(seen) - 1, in);
  fclose(in);
  seen[n] = '\0';
  // the fixed core ends with "-" (stdin): then the candidate's
  const char* after_stdin = strstr(seen, "\n-\n");
  assert(after_stdin);
  assert(strcmp(after_stdin, "\n-\n-DFROM_CANDIDATE=1\n") == 0);
  assert(strstr(seen, "-O1\n")); // the default optimization is still there, before them

  // 2. a compiler that rejects the candidate's args: the next candidate wins
  write_script(picky, "#!/bin/sh\nfor a in \"$@\"; do [ \"$a\" = -march=native ] && { echo 'unknown option' >&2; exit 1; }; done\nexec cc \"$@\"\n");
  const char* const fast[] = {"-O2", "-march=native", NULL};
  struct c_aot_candidate with_and_without[] = {c_aot_candidate_executable(picky, fast), c_aot_candidate_executable(picky, NULL)};
  struct c_aot_resolve_result fell = c_aot_compiler_resolve(with_and_without, 2);
  assert(fell.type == C_AOT_RESOLVE_OK);
  assert(fell.value.compiler.candidate == 1); // the first was tried, and failed the test program
  assert(fell.value.compiler.value.executable.args == NULL);
  c_aot_resolve_result_destroy(&fell);

  unlink(script);
  unlink(record);
  unlink(picky);
  rmdir(dir);
}
#endif

static void test_fast_candidates(void) {
  struct c_aot_candidate list[C_AOT_PRESET_CANDIDATES_MAX];
  size_t n = c_aot_fast_candidates(list, NULL);
  assert(n == 9); // $CC and three programs, each with the fast args and then without, then tcc
  for (size_t i = 0; i + 1 < n - 1; i += 2) {
    assert(args_of(&list[i]) && strcmp(args_of(&list[i])[0], "-O2") == 0); // fast args first
    assert(args_of(&list[i + 1]) == NULL);                                 // then without, if rejected
    assert(list[i].type == list[i + 1].type && strcmp(named(&list[i]), named(&list[i + 1])) == 0);
  }
  assert(list[0].type == C_AOT_CANDIDATE_ENV && strcmp(named(&list[0]), "CC") == 0);
  assert(is_tcc_program(&list[n - 1])); // last, everywhere: it doesn't optimize

  // libtcc, if given, comes just before it
  size_t with = c_aot_fast_candidates(list, "/some/libtcc.so");
  assert(with == n + 1);
  assert(list[with - 2].type == C_AOT_CANDIDATE_TCC_LIBRARY);
  assert(is_tcc_program(&list[with - 1]));

  // on this machine it resolves, with the fast args if the compiler takes them
  struct c_aot_resolve_result r = c_aot_compiler_resolve_fast(NULL);
  assert(r.type == C_AOT_RESOLVE_OK);
  assert(r.value.compiler.type == C_AOT_COMPILER_EXECUTABLE);
  c_aot_resolve_result_destroy(&r);
}

// a candidate's own test program: accepted only if its c_aot_test returns 0
static void test_candidate_test_program(void) {
  const char* exe = g_compiler->value.executable.path;
  struct c_aot_candidate pass = c_aot_candidate_executable(exe, NULL);
  pass.test_source = "C_AOT_EXPORT int c_aot_test(void) { return sizeof(long) >= 4 ? 0 : 1; }";
  struct c_aot_candidate refuses = c_aot_candidate_executable(exe, NULL);
  refuses.test_source = "C_AOT_EXPORT int c_aot_test(void) { return 7; }";
  struct c_aot_candidate missing = c_aot_candidate_executable(exe, NULL);
  missing.test_source = "C_AOT_EXPORT int something_else(void) { return 0; }";
  struct c_aot_candidate broken = c_aot_candidate_executable(exe, NULL);
  broken.test_source = "this is not C";

  // the failing ones are tried and reported, the passing one wins
  struct c_aot_candidate list[] = {refuses, missing, broken, pass};
  struct c_aot_resolve_result r = c_aot_compiler_resolve(list, 4);
  assert(r.type == C_AOT_RESOLVE_OK && r.value.compiler.candidate == 3);
  c_aot_resolve_result_destroy(&r);

  struct c_aot_resolve_result none = c_aot_compiler_resolve(list, 3);
  assert(none.type == C_AOT_RESOLVE_ERR && none.value.error_msg);
  assert(strstr(none.value.error_msg, "c_aot_test returned 7, not 0"));
  assert(strstr(none.value.error_msg, "has no c_aot_test function"));
  assert(strstr(none.value.error_msg, "failed to compile the test program"));
  c_aot_resolve_result_destroy(&none);

  // NULL (what the constructors set): the built-in test program
  struct c_aot_candidate builtin[] = {c_aot_candidate_executable(exe, NULL)};
  assert(builtin[0].test_source == NULL);
  struct c_aot_resolve_result b = c_aot_compiler_resolve(builtin, 1);
  assert(b.type == C_AOT_RESOLVE_OK);
  c_aot_resolve_result_destroy(&b);
}

static void test_resolution_falls_through(void) {
  // the first candidates fail, the last works: the winner is reported
  struct c_aot_candidate preset[C_AOT_PRESET_CANDIDATES_MAX];
  size_t count = c_aot_memory_first_candidates(preset, NULL);
  struct c_aot_candidate list[C_AOT_PRESET_CANDIDATES_MAX + 2];
  list[0] = c_aot_candidate_executable("/nonexistent/cc", NULL);
  list[1] = c_aot_candidate_tcc_library("/nonexistent/libtcc.so", NULL, NULL);
  for (size_t i = 0; i < count; ++i) list[2 + i] = preset[i];
  struct c_aot_resolve_result c = c_aot_compiler_resolve(list, 2 + count);
  assert(c.type == C_AOT_RESOLVE_OK);
  assert(c.value.compiler.candidate >= 2);
  // the system's libtcc may win, if it is installed
  assert(c.value.compiler.type == C_AOT_COMPILER_TCC || (c.value.compiler.value.executable.path && c.value.compiler.value.executable.path[0]));
  c_aot_resolve_result_destroy(&c);

  // C_AOT_TEST_COMPILER can be a relative path too: made absolute
  // (not tested: it depends on the environment)
}

// the configure functions of the tcc tests
struct configure_log {
  int calls;
  bool state_was_null;
  bool has_set_options;
};

// sets options on the new tcc state directly: a define through the function
// for it, another one as a command line option
static int configure_defines(void* state, const struct c_aot_tcc_api* api, void* user_data) {
  struct configure_log* log = user_data;
  ++log->calls;
  log->state_was_null |= state == NULL;
  log->has_set_options = api->tcc_set_options != NULL;
  api->tcc_define_symbol(state, "FROM_DEFINE", "4");
  if (api->tcc_set_options) {
    api->tcc_set_options(state, "-DFROM_OPTIONS=5");
  }
  return 0;
}

static int configure_fails(void* state, const struct c_aot_tcc_api* api, void* user_data) {
  (void)state;
  (void)api;
  (void)user_data;
  return 7;
}

// a function of this program, for the compiled code to call
static int host_double(int x) { return 2 * x; }

// what the configure function below reads on every compile
struct host_setup {
  int value;
};

// gives the compiled code a function of this program (tcc_add_symbol), and a
// define taken from user_data, which the caller may change between compiles
static int configure_host(void* state, const struct c_aot_tcc_api* api, void* user_data) {
  const struct host_setup* setup = user_data;
  if (!api->tcc_add_symbol) {
    return 1; // an old libtcc without it: stop
  }
  int (*function)(int) = host_double;
  const void* address;
  memcpy(&address, &function, sizeof(address)); // function pointer -> data pointer
  api->tcc_add_symbol(state, "host_double", address);
  char value[16];
  snprintf(value, sizeof(value), "%d", setup->value);
  api->tcc_define_symbol(state, "VALUE", value);
  return 0;
}

// the directory holding a built libtcc (+ libtcc1.a and include/): tcc tests
// run only if C_AOT_TEST_TCC_DIR is set
static void test_tcc(void) {
  const char* dir = getenv("C_AOT_TEST_TCC_DIR");
  if (!dir || !dir[0]) {
    puts("skipping tcc tests (C_AOT_TEST_TCC_DIR is not set)");
    return;
  }
#if defined(_WIN32)
  const char* name = "libtcc.dll";
#elif defined(__APPLE__)
  const char* name = "libtcc.dylib";
#else
  const char* name = "libtcc.so";
#endif
  char library[1024];
  snprintf(library, sizeof(library), "%s/%s", dir, name);

  struct c_aot_candidate list[] = {c_aot_candidate_tcc_library(library, NULL, NULL)};
  struct c_aot_resolve_result resolved = c_aot_compiler_resolve(list, 1);
  if (resolved.type == C_AOT_RESOLVE_ERR) {
    fputs(resolved.value.error_msg ? resolved.value.error_msg : "?", stderr);
  }
  assert(resolved.type == C_AOT_RESOLVE_OK);
  const struct c_aot_compiler* tcc = &resolved.value.compiler;
  assert(tcc->type == C_AOT_COMPILER_TCC);

  // no source at all (NULL, 0) is the same as "": whatever tcc makes of an
  // empty program (an empty library on linux; windows' tcc refuses it)
  struct c_aot_compile_result none = c_aot_compile(tcc, NULL, 0);
  struct c_aot_compile_result empty = c_aot_compile(tcc, "", 0);
  assert(none.type == empty.type);
  c_aot_compile_result_destroy(&none);
  c_aot_compile_result_destroy(&empty);

  // compiles in memory, finds symbols; two at once don't alias
  const char* src_a = "#include <stddef.h>\nint f(void){return 7;}";
  struct c_aot_compile_result a = c_aot_compile(tcc, src_a, strlen(src_a));
  struct c_aot_compile_result b = c_aot_compile(tcc, "int f(void){return 2;}", strlen("int f(void){return 2;}"));
  assert(a.type == C_AOT_COMPILE_OK && b.type == C_AOT_COMPILE_OK);
  assert(call_f(&a) == 7);
  assert(call_f(&b) == 2);
  assert(c_aot_compile_symbol(&a, "no_such_symbol") == NULL);
  c_aot_compile_result_destroy(&a);
  c_aot_compile_result_destroy(&b);

  // a compile error carries tcc's diagnostics
  struct c_aot_compile_result bad = c_aot_compile(tcc, "int f(void){ syntax error }", strlen("int f(void){ syntax error }"));
  assert(bad.type == C_AOT_COMPILE_ERR && bad.value.error_msg && strstr(bad.value.error_msg, "error"));
  c_aot_compile_result_destroy(&bad);

  // a configure function sets options on every new tcc state, directly. it
  // runs for the test program when resolving, then for each compile
  struct configure_log log = {0, false, false};
  struct c_aot_candidate with_configure[] = {c_aot_candidate_tcc_library(library, configure_defines, &log)};
  struct c_aot_resolve_result configured = c_aot_compiler_resolve(with_configure, 1);
  assert(configured.type == C_AOT_RESOLVE_OK);
  assert(log.calls == 1 && !log.state_was_null); // the test program
  const char* sum = "C_AOT_EXPORT int f(void){return FROM_DEFINE * 10 + FROM_OPTIONS;}";
  struct c_aot_compile_result sum_result = c_aot_compile(&configured.value.compiler, sum, strlen(sum));
  assert(sum_result.type == C_AOT_COMPILE_OK);
  assert(log.calls == 2 && log.has_set_options);
  assert(call_f(&sum_result) == 45);
  c_aot_compile_result_destroy(&sum_result);
  c_aot_resolve_result_destroy(&configured);

  // a test program of your own sees what the configure function set
  struct configure_log seen = {0, false, false};
  struct c_aot_candidate checks_define = c_aot_candidate_tcc_library(library, configure_defines, &seen);
  checks_define.test_source = "C_AOT_EXPORT int c_aot_test(void) { return FROM_DEFINE == 4 ? 0 : 1; }";
  struct c_aot_resolve_result checked = c_aot_compiler_resolve(&checks_define, 1);
  assert(checked.type == C_AOT_RESOLVE_OK && seen.calls == 1);
  c_aot_resolve_result_destroy(&checked);

  // a configure function that returns nonzero stops before the source is compiled: the
  // test program then fails, and so the candidate
  struct c_aot_candidate failing[] = {c_aot_candidate_tcc_library(library, configure_fails, NULL)};
  struct c_aot_resolve_result refused = c_aot_compiler_resolve(failing, 1);
  assert(refused.type == C_AOT_RESOLVE_ERR);
  assert(strstr(refused.value.error_msg, "configure function stopped the compile (returned 7)"));
  c_aot_resolve_result_destroy(&refused);

  // a preset has no configure function; set it on the tcc entry
  struct c_aot_candidate preset[C_AOT_PRESET_CANDIDATES_MAX];
  size_t preset_count = c_aot_memory_first_candidates(preset, library);
  int tcc_entries = 0;
  for (size_t i = 0; i < preset_count; ++i) {
    if (preset[i].type == C_AOT_CANDIDATE_TCC_LIBRARY && strcmp(named(&preset[i]), library) == 0) {
      assert(preset[i].value.tcc_library.configure == NULL);
      preset[i].value.tcc_library.configure = configure_defines;
      preset[i].value.tcc_library.user_data = &log;
      ++tcc_entries;
    }
  }
  assert(tcc_entries == 1);

  // something that loads but isn't libtcc (libc / the c runtime)
  struct c_aot_candidate wrong[] = {c_aot_candidate_tcc_library(
#if defined(_WIN32)
      "kernel32.dll"
#elif defined(__APPLE__)
      "libSystem.dylib"
#else
      "libm.so.6"
#endif
      , NULL, NULL)};
  struct c_aot_resolve_result not_tcc = c_aot_compiler_resolve(wrong, 1);
  assert(not_tcc.type == C_AOT_RESOLVE_ERR && strstr(not_tcc.value.error_msg, "not a usable libtcc"));
  c_aot_resolve_result_destroy(&not_tcc);

  // compiled code calls a function of this program, and the configure function
  // reads user_data on every compile, so a change between compiles is seen
  struct host_setup setup = {5};
  struct c_aot_candidate with_host[] = {c_aot_candidate_tcc_library(library, configure_host, &setup)};
  struct c_aot_resolve_result hosted = c_aot_compiler_resolve(with_host, 1);
  assert(hosted.type == C_AOT_RESOLVE_OK);
  const char* calls_host = "C_AOT_EXPORT int host_double(int);\n" "C_AOT_EXPORT int f(void){return host_double(VALUE);}";
  struct c_aot_compile_result first = c_aot_compile(&hosted.value.compiler, calls_host, strlen(calls_host));
  assert(first.type == C_AOT_COMPILE_OK && call_f(&first) == 10);
  setup.value = 7;
  struct c_aot_compile_result second = c_aot_compile(&hosted.value.compiler, calls_host, strlen(calls_host));
  assert(second.type == C_AOT_COMPILE_OK && call_f(&second) == 14);
  assert(call_f(&first) == 10); // the first is its own code
  c_aot_compile_result_destroy(&first);
  c_aot_compile_result_destroy(&second);
  c_aot_resolve_result_destroy(&hosted);

  // given by a relative path: its support files are found next to it, if
  // they are there (as when the absolute path is given; an installed tcc has
  // them elsewhere, in its built-in location), and still found once the
  // current directory has changed (tcc is told where they are on every
  // compile, so that must be an absolute path)
  char cwd[1024];
#ifdef _WIN32
  assert(GetCurrentDirectoryA((DWORD)sizeof(cwd), cwd) > 0);
  assert(SetCurrentDirectoryA(dir));
#else
  assert(getcwd(cwd, sizeof(cwd)));
  assert(chdir(dir) == 0);
#endif
  char relative[64];
  snprintf(relative, sizeof(relative), "./%s", name);
  struct c_aot_candidate by_relative_path[] = {c_aot_candidate_tcc_library(relative, NULL, NULL)};
  struct c_aot_resolve_result moved = c_aot_compiler_resolve(by_relative_path, 1);
  assert(moved.type == C_AOT_RESOLVE_OK);
  assert((moved.value.compiler.value.tcc.support_dir != NULL) == (tcc->value.tcc.support_dir != NULL));
  assert(!moved.value.compiler.value.tcc.support_dir || moved.value.compiler.value.tcc.support_dir[0] == '/' ||
         moved.value.compiler.value.tcc.support_dir[1] == ':'); // absolute
#ifdef _WIN32
  assert(SetCurrentDirectoryA(cwd));
#else
  assert(chdir(cwd) == 0);
#endif
  const char* includes = "#include <stddef.h>\nC_AOT_EXPORT int f(void){return (int)sizeof(size_t);}";
  struct c_aot_compile_result after = c_aot_compile(&moved.value.compiler, includes, strlen(includes));
  if (after.type != C_AOT_COMPILE_OK) fputs(after.value.error_msg ? after.value.error_msg : "?", stderr);
  assert(after.type == C_AOT_COMPILE_OK && call_f(&after) == (int)sizeof(size_t));
  c_aot_compile_result_destroy(&after);
  c_aot_resolve_result_destroy(&moved);

  c_aot_resolve_result_destroy(&resolved);
}

#ifdef __linux__
// tcc as a compiler program (C_AOT_TEST_TCC_PROGRAM: an installed tcc). on
// glibc 2.41 and later it needs a tcc from mob@772dc70d on (see
// c_aot_memory_first_candidates), such as the bundled example's
static void test_tcc_as_a_program(void) {
  const char* program = getenv("C_AOT_TEST_TCC_PROGRAM");
  if (!program || !program[0]) {
    puts("skipping the tcc as a program test (C_AOT_TEST_TCC_PROGRAM is not set)");
    return;
  }
  struct c_aot_candidate list[] = {c_aot_candidate_executable(program, NULL)};
  struct c_aot_resolve_result r = c_aot_compiler_resolve(list, 1);
  if (r.type == C_AOT_RESOLVE_ERR) {
    fputs(r.value.error_msg ? r.value.error_msg : "?", stderr);
  }
  assert(r.type == C_AOT_RESOLVE_OK);
  struct c_aot_compile_result c = c_aot_compile(&r.value.compiler, "int f(void){return 3;}", strlen("int f(void){return 3;}"));
  assert(c.type == C_AOT_COMPILE_OK && call_f(&c) == 3);
  c_aot_compile_result_destroy(&c);
  c_aot_resolve_result_destroy(&r);
  puts("tcc as a program works");
}
#endif

static void test_dying_compiler_does_not_hang(void) {
  // big input + compiler that dies immediately must not hang
  size_t n = 4 << 20;
  char* big = malloc(n);
  memset(big, 'x', n);
#ifdef _WIN32
  // a bad flag makes the compiler exit at once, without reading stdin
  const char* const bad_args[] = {"--no-such-flag-xyz", NULL};
  struct c_aot_compile_result dead = c_aot_compile_exec(big, n, g_compiler->value.executable.path, bad_args, false);
#else
  // "false" via PATH: it's /bin/false on linux, /usr/bin/false on macos
  struct c_aot_compile_result dead = c_aot_compile_exec(big, n, "false", NULL, g_compiler->value.executable.memory_files);
#endif
  assert(dead.type == C_AOT_COMPILE_ERR);
  assert(dead.value.error_msg && strstr(dead.value.error_msg, "exited with code")); // it really ran
  c_aot_compile_result_destroy(&dead);
  free(big);
}

static void test_source_need_not_be_nul_terminated(void) {
  // only the first source_size bytes count: here the rest would be a syntax error
  const char* both = "C_AOT_EXPORT int f(void){return 5;}" "@@ not c @@";
  size_t size = strlen("C_AOT_EXPORT int f(void){return 5;}");
  struct c_aot_compile_result r = c_aot_compile(g_compiler, both, size);
  assert(r.type == C_AOT_COMPILE_OK);
  assert(call_f(&r) == 5);
  c_aot_compile_result_destroy(&r);
}

static void test_extra_args(void) {
  // spaces and quotes in an argument must survive the trip to the compiler
  const char* const args[] = {"-DVALUE=7", "-DMSG=\"a b \\\"c\\\" d\"", NULL};
  struct c_aot_candidate list[] = {c_aot_candidate_executable(g_compiler->value.executable.path, args)};
  struct c_aot_resolve_result resolved = c_aot_compiler_resolve(list, 1);
  assert(resolved.type == C_AOT_RESOLVE_OK);
  const char* src = "C_AOT_EXPORT int f(void){return VALUE;}\n" "C_AOT_EXPORT const char* g(void){return MSG;}";
  struct c_aot_compile_result r = c_aot_compile(&resolved.value.compiler, src, strlen(src));
  assert(r.type == C_AOT_COMPILE_OK);
  assert(call_f(&r) == 7);
  const char* (*g)(void);
  *(void**)&g = c_aot_compile_symbol(&r, "g");
  assert(g && strcmp(g(), "a b \"c\" d") == 0);
  assert(c_aot_compile_symbol(&r, "no_such_symbol") == NULL);
  c_aot_compile_result_destroy(&r);
  c_aot_resolve_result_destroy(&resolved);
}

static void test_large_and_empty_source(void) {
  // large source (more than a pipe buffer holds)
  size_t pad = 4 << 20;
  const char* body = "C_AOT_EXPORT int f(void){return 9;}\n";
  size_t body_len = strlen(body);
  char* src = malloc(body_len + pad + 1);
  memcpy(src, body, body_len);
  memset(src + body_len, ' ', pad);
  struct c_aot_compile_result r = c_aot_compile(g_compiler, src, body_len + pad);
  assert(r.type == C_AOT_COMPILE_OK);
  assert(call_f(&r) == 9);
  c_aot_compile_result_destroy(&r);
  free(src);

  // empty source is a valid (empty) library, given as "" or as no source at all
  struct c_aot_compile_result e = compile("");
  assert(e.type == C_AOT_COMPILE_OK);
  c_aot_compile_result_destroy(&e);
  struct c_aot_compile_result none = c_aot_compile(g_compiler, NULL, 0);
  assert(none.type == C_AOT_COMPILE_OK);
  c_aot_compile_result_destroy(&none);
}

#ifndef _WIN32
// the TMPDIR the compiler is started with: a private directory of its own, in
// the per-user base directory, removed with whatever the compiler left in it,
// even when the compiler was killed before it could clean up (as gcc's driver
// leaves its temp files). compilers that record their TMPDIR, litter it, then
// run the real one or die
static void test_compiler_gets_a_private_tmpdir(void) {
  char dir[] = "/tmp/c_aot_test_tmpdir_XXXXXX";
  assert(mkdtemp(dir));
  char works[256], killed[256], record[256];
  snprintf(works, sizeof(works), "%s/cc.sh", dir);
  snprintf(killed, sizeof(killed), "%s/killed.sh", dir);
  snprintf(record, sizeof(record), "%s/record", dir);
  const char* litter = "printf '%%s' \"$TMPDIR\" > %s\n"
                       "echo x > \"$TMPDIR/ccLEFT.o\"\nmkdir \"$TMPDIR/sub\"\necho x > \"$TMPDIR/sub/f\"\n";
  const char* scripts[] = {works, killed};
  const char* endings[] = {"exec cc \"$@\"\n", "kill -KILL $$\n"};
  for (int i = 0; i < 2; ++i) {
    FILE* f = fopen(scripts[i], "w");
    assert(f);
    fprintf(f, "#!/bin/sh\n");
    fprintf(f, litter, record);
    fputs(endings[i], f);
    fclose(f);
    assert(chmod(scripts[i], 0755) == 0);
  }

  char* saved = getenv("TMPDIR") ? strdup(getenv("TMPDIR")) : NULL;
  struct c_aot_candidate list[] = {c_aot_candidate_executable(works, NULL)};
  const char* src = "C_AOT_EXPORT int f(void){return 1;}";
  const char* no_args[] = {NULL};
  char seen[512];

  for (int caller_sets_it = 0; caller_sets_it <= 1; ++caller_sets_it) {
    if (caller_sets_it) {
      assert(setenv("TMPDIR", dir, 1) == 0);
    } else {
      unsetenv("TMPDIR");
    }
    // where the base directory goes: TMPDIR, or /tmp
    char base[PATH_MAX], expected[PATH_MAX + 2];
    library_base(base, sizeof(base));
    snprintf(expected, sizeof(expected), "%s/", base);

    for (int die = 0; die <= 1; ++die) {
      struct c_aot_compile_result r;
      struct c_aot_resolve_result resolved;
      if (die) {
        r = c_aot_compile_exec(src, strlen(src), killed, no_args, g_compiler->value.executable.memory_files);
        assert(r.type == C_AOT_COMPILE_ERR);
        assert(strstr(r.value.error_msg, "killed by signal 9"));
      } else {
        resolved = c_aot_compiler_resolve(list, 1);
        assert(resolved.type == C_AOT_RESOLVE_OK);
        r = c_aot_compile(&resolved.value.compiler, src, strlen(src));
        assert(r.type == C_AOT_COMPILE_OK);
      }

      FILE* in = fopen(record, "r");
      assert(in);
      size_t n = fread(seen, 1, sizeof(seen) - 1, in);
      fclose(in);
      seen[n] = '\0';
      assert(strncmp(seen, expected, strlen(expected)) == 0);
      // gone, litter and all, as soon as the compile returns (even while
      // the library is loaded)
      struct stat st;
      assert(stat(seen, &st) == -1 && errno == ENOENT);

      c_aot_compile_result_destroy(&r);
      if (!die) c_aot_resolve_result_destroy(&resolved);
    }
  }

  if (saved) {
    setenv("TMPDIR", saved, 1);
    free(saved);
  } else {
    unsetenv("TMPDIR");
  }
  unlink(works);
  unlink(killed);
  unlink(record);
  char base[512];
  snprintf(base, sizeof(base), "%s/" C_AOT_TEMP_NAME "-%lu", dir, (unsigned long)geteuid());
  rmdir(base); // the base directory was made in dir
  rmdir(dir);
}

// the base directory goes under TMPDIR, or the system's temp directory
// (never /dev/shm)
static void test_temp_root(void) {
  char* saved = getenv("TMPDIR") ? strdup(getenv("TMPDIR")) : NULL;
  assert(setenv("TMPDIR", "/c_aot_test_tmpdir", 1) == 0);
  char* given = c_aot_temp_root();
  assert(given && strcmp(given, "/c_aot_test_tmpdir") == 0);
  free(given);
  unsetenv("TMPDIR");
  // unset: the system's temp directory, as rust's std::env::temp_dir() finds it
  char* fallback = c_aot_temp_root();
  assert(fallback);
#if defined(__APPLE__)
  assert(fallback[0] == '/'); // the per-user temp directory
#elif defined(__ANDROID__)
  assert(strcmp(fallback, "/data/local/tmp") == 0);
#else
  assert(strcmp(fallback, "/tmp") == 0);
#endif
  // an empty TMPDIR counts as unset
  assert(setenv("TMPDIR", "", 1) == 0);
  char* other = c_aot_temp_root();
  assert(other && strcmp(other, fallback) == 0);
  free(other);
  free(fallback);
  if (saved) {
    setenv("TMPDIR", saved, 1);
    free(saved);
  } else {
    unsetenv("TMPDIR");
  }
}

// c_aot_base_dir, which must make (or find) base, the expected path
static bool c_aot_base_dir_test(const char* root, const char* base, struct c_aot_compile_result* r) {
  char* made = NULL;
  bool ok = c_aot_base_dir(root, &made, r);
  assert(ok == (made != NULL));
  assert(!made || strcmp(made, base) == 0);
  free(made);
  return ok;
}

// the base directory must be a real directory, owned by this user and
// private to it: anything else fails compiling, rather than work elsewhere
static void test_base_dir_must_be_private(void) {
  char root[] = "/tmp/c_aot_test_base_XXXXXX";
  assert(mkdtemp(root));
  char base[512], other[512];
  snprintf(base, sizeof(base), "%s/" C_AOT_TEMP_NAME "-%lu", root, (unsigned long)geteuid());
  snprintf(other, sizeof(other), "%s/other", root);
  assert(mkdir(other, 0700) == 0);
  struct c_aot_compile_result r;
  c_aot_result_init(&r);

  // made when missing, 0700
  assert(c_aot_base_dir_test(root, base, &r));
  struct stat st;
  assert(lstat(base, &st) == 0 && S_ISDIR(st.st_mode) && (st.st_mode & 0777) == 0700);
  // and fine when it exists
  assert(c_aot_base_dir_test(root, base, &r));

  // open to others
  assert(chmod(base, 0755) == 0);
  assert(!c_aot_base_dir_test(root, base, &r));
  assert(r.type == C_AOT_COMPILE_ERR && strstr(r.value.error_msg, "private"));
  c_aot_compile_result_destroy(&r);
  assert(rmdir(base) == 0);

  // a link (to a private directory, even)
  assert(symlink(other, base) == 0);
  assert(!c_aot_base_dir_test(root, base, &r));
  assert(r.type == C_AOT_COMPILE_ERR && strstr(r.value.error_msg, "not a link"));
  c_aot_compile_result_destroy(&r);
  assert(unlink(base) == 0);

  // a file
  FILE* f = fopen(base, "w");
  assert(f);
  fclose(f);
  assert(!c_aot_base_dir_test(root, base, &r));
  c_aot_compile_result_destroy(&r);
  assert(unlink(base) == 0);

  rmdir(other);
  rmdir(root);
}
#endif

// the sweep removes the private directories older than the leftover age (14
// days by default), and nothing else: not a younger one (it may be in use),
// and not a file or a link
#ifdef _WIN32
// now, as c_aot_dir_time counts: seconds since 1601
static int64_t now_seconds(void) {
  FILETIME now;
  GetSystemTimeAsFileTime(&now);
  return (int64_t)((((uint64_t)now.dwHighDateTime << 32) | now.dwLowDateTime) / 10000000u);
}
// sets path's (a directory's) timestamp to age seconds ago
static void set_age(const char* path, int64_t age) {
  HANDLE h = CreateFileA(path, FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
  assert(h != INVALID_HANDLE_VALUE);
  uint64_t t = (uint64_t)(now_seconds() - age) * 10000000u;
  FILETIME when = {(DWORD)t, (DWORD)(t >> 32)};
  assert(SetFileTime(h, NULL, NULL, &when));
  CloseHandle(h);
}
static void make_dir(const char* path) { assert(CreateDirectoryA(path, NULL)); }
static bool exists(const char* path) { return GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES; }
#else
static int64_t now_seconds(void) { return (int64_t)time(NULL); }
static void set_age(const char* path, int64_t age) {
  struct timeval times[2];
  times[0].tv_sec = times[1].tv_sec = (time_t)(now_seconds() - age);
  times[0].tv_usec = times[1].tv_usec = 0;
  assert(utimes(path, times) == 0);
}
static void make_dir(const char* path) { assert(mkdir(path, 0700) == 0); }
static bool exists(const char* path) {
  struct stat st;
  return lstat(path, &st) == 0;
}
#endif

static void make_file(const char* path) {
  FILE* f = fopen(path, "w");
  assert(f);
  fclose(f);
}

#ifndef _WIN32
// a directory levels deep in root, each level a 250 character name: made, and
// its path returned (malloc'd)
static char* make_deep_dir(const char* root, int levels) {
  char name[251];
  memset(name, 'd', 250);
  name[250] = '\0';
  char* path = c_aot_copy(root);
  for (int i = 0; i < levels; ++i) {
    char* next = c_aot_cat(path, "/", name, C_AOT_END);
    free(path);
    path = next;
    assert(path && mkdir(path, 0700) == 0);
  }
  return path;
}

// paths have no length limit of their own: a compiler, and a TMPDIR, deeper
// than the 1024 bytes paths were once cut to, where the system allows that.
// the deep directory is at most 1500 bytes, and leaves 200 bytes of the
// system's own limit (PATH_MAX: 4096 on linux, 1024 on macos) for what goes in
// it: the base and private directories, and the compiler's files
static void test_long_paths(void) {
  char root[] = "/tmp/c_aot_test_long_XXXXXX";
  assert(mkdtemp(root));
  size_t target = PATH_MAX - 200 < 1500 ? PATH_MAX - 200 : 1500;
  int levels = (int)((target - strlen(root)) / 251); // "/" and 250 per level
  assert(levels >= 1);
  char* deep = make_deep_dir(root, levels);
  assert(strlen(deep) + 200 <= PATH_MAX);
  printf("long paths: a directory %u bytes deep\n", (unsigned)strlen(deep));

  // a compiler at a long path
  char* cc = c_aot_cat(deep, "/cc.sh", C_AOT_END);
  char* body = c_aot_cat("#!/bin/sh\nexec \"", g_compiler->value.executable.path, "\" \"$@\"\n", C_AOT_END);
  assert(cc && body);
  FILE* f = fopen(cc, "w");
  assert(f);
  fputs(body, f);
  fclose(f);
  assert(chmod(cc, 0755) == 0);
  struct c_aot_candidate list[] = {c_aot_candidate_executable(cc, NULL)};
  struct c_aot_resolve_result resolved = c_aot_compiler_resolve(list, 1);
  if (resolved.type == C_AOT_RESOLVE_ERR) fputs(resolved.value.error_msg ? resolved.value.error_msg : "?", stderr);
  assert(resolved.type == C_AOT_RESOLVE_OK && strcmp(resolved.value.compiler.value.executable.path, cc) == 0);
  const char* src = "C_AOT_EXPORT int f(void){return 3;}";
  struct c_aot_compile_result r = c_aot_compile(&resolved.value.compiler, src, strlen(src));
  assert(r.type == C_AOT_COMPILE_OK && call_f(&r) == 3);
  c_aot_compile_result_destroy(&r);
  c_aot_resolve_result_destroy(&resolved);

  // TMPDIR at a long path: the base and private directories go under it
  char* saved = getenv("TMPDIR") ? strdup(getenv("TMPDIR")) : NULL;
  assert(setenv("TMPDIR", deep, 1) == 0);
  r = compile(src);
  if (r.type != C_AOT_COMPILE_OK) fputs(r.value.error_msg ? r.value.error_msg : "?", stderr);
  assert(r.type == C_AOT_COMPILE_OK && call_f(&r) == 3);
  c_aot_compile_result_destroy(&r);
  char* base = c_aot_cat(deep, "/" C_AOT_TEMP_NAME "-", "", C_AOT_END);
  assert(base);
  char uid[24];
  snprintf(uid, sizeof(uid), "%lu", (unsigned long)geteuid());
  char* expected = c_aot_cat(base, uid, C_AOT_END);
  struct stat st;
  assert(expected && stat(expected, &st) == 0 && S_ISDIR(st.st_mode));
  if (saved) {
    setenv("TMPDIR", saved, 1);
    free(saved);
  } else {
    unsetenv("TMPDIR");
  }

  free(expected);
  free(base);
  free(body);
  free(cc);
  free(deep);
  c_aot_remove_dir(root);
  assert(!exists(root));
}
#else
// the library's own directory code takes a path of any length: a temp
// directory deeper than MAX_PATH (the \\?\ prefix). whether windows hands
// out a TMP that long (GetTempPath documents MAX_PATH + 1 as its most), and
// whether the compiler takes such paths, isn't the library's: those are
// reported, not tested
static void test_long_temp_path(void) {
  wchar_t* temp = c_aot_win_temp_dir();
  assert(temp);
  char pid[32];
  snprintf(pid, sizeof(pid), "c_aot_test_long_%lu", (unsigned long)GetCurrentProcessId());
  wchar_t wide_pid[sizeof(pid)];
  size_t i = 0;
  for (; pid[i]; ++i) wide_pid[i] = (wchar_t)pid[i];
  wide_pid[i] = L'\0';
  size_t temp_len = wcslen(temp);
  wchar_t* top = c_aot_win_cat(temp, temp_len && temp[temp_len - 1] == L'\\' ? L"" : L"\\", wide_pid, C_AOT_WEND);
  assert(top && c_aot_win_create_dir(top, NULL));
  wchar_t name[51];
  for (i = 0; i < 50; ++i) name[i] = L'd';
  name[50] = L'\0';
  wchar_t* deep = c_aot_win_cat(top, C_AOT_WEND);
  for (int level = 0; level < 6; ++level) {
    wchar_t* next = c_aot_win_cat(deep, L"\\", name, C_AOT_WEND);
    free(deep);
    deep = next;
    assert(deep && c_aot_win_create_dir(deep, NULL));
  }
  assert(wcslen(deep) > MAX_PATH);

  DWORD had = GetEnvironmentVariableW(L"TMP", NULL, 0); // the room it needs
  wchar_t* saved = had ? malloc(had * sizeof(wchar_t)) : NULL;
  if (saved) assert(GetEnvironmentVariableW(L"TMP", saved, had) == had - 1);
  assert(SetEnvironmentVariableW(L"TMP", deep));

  struct c_aot_compile_result r;
  c_aot_result_init(&r);
  wchar_t* base = NULL;
  wchar_t* found = c_aot_win_temp_dir();
  bool long_tmp = found && wcsncmp(found, deep, wcslen(deep)) == 0;
  free(found);
  if (long_tmp) {
    // the base directory there, as compiles make it
    if (!c_aot_base_dir(&base, &r)) fputs(r.value.error_msg ? r.value.error_msg : "?", stderr);
    assert(base && wcsncmp(base, deep, wcslen(deep)) == 0);
  } else {
    puts("windows doesn't hand out a TMP that long here: the base directory is made by hand");
    base = c_aot_win_cat(deep, L"\\base", C_AOT_WEND);
    assert(base && c_aot_win_create_dir(base, NULL));
  }
  wchar_t* private_dir = NULL;
  assert(c_aot_private_dir(base, &private_dir, &r));
  wchar_t* sub = c_aot_win_cat(private_dir, L"\\sub", C_AOT_WEND);
  wchar_t* file = sub ? c_aot_win_cat(sub, L"\\f", C_AOT_WEND) : NULL;
  assert(sub && file && c_aot_win_create_dir(sub, NULL));
  HANDLE h = c_aot_win_create_file(file, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL);
  assert(h != INVALID_HANDLE_VALUE);
  CloseHandle(h);
  int64_t made;
  assert(c_aot_dir_time(private_dir, &made));
  WIN32_FILE_ATTRIBUTE_DATA info;
  c_aot_sweep(base, made); // just made: kept
  assert(c_aot_win_attributes(file, &info));
  c_aot_remove_private_dir(private_dir); // with what's in it
  assert(!c_aot_win_attributes(private_dir, &info));

  if (long_tmp) {
    struct c_aot_compile_result c = compile("C_AOT_EXPORT int f(void){return 5;}");
    printf("a compile with a temp path of %u characters: %s", (unsigned)wcslen(deep), c.type == C_AOT_COMPILE_OK ? "works\n" : "the compiler can't (its own limit):\n");
    if (c.type == C_AOT_COMPILE_OK) {
      assert(call_f(&c) == 5);
    } else {
      fputs(c.value.error_msg ? c.value.error_msg : "?\n", stdout);
    }
    c_aot_compile_result_destroy(&c);
  }

  assert(SetEnvironmentVariableW(L"TMP", saved)); // NULL: unset, as it was
  free(saved);
  // the base directory, then each level, deepest first
  assert(c_aot_win_remove_dir(base));
  while (wcscmp(deep, top) != 0) {
    assert(c_aot_win_remove_dir(deep));
    *wcsrchr(deep, L'\\') = L'\0';
  }
  assert(c_aot_win_remove_dir(top));
  free(file);
  free(sub);
  free(private_dir);
  free(base);
  free(deep);
  free(top);
  free(temp);
}
#endif

static void test_sweep(void) {
#ifdef _WIN32
  char temp[MAX_PATH];
  DWORD n = GetTempPathA(sizeof(temp), temp);
  assert(n > 0 && n < sizeof(temp));
  char base[MAX_PATH + 64];
  snprintf(base, sizeof(base), "%sc_aot_test_sweep_%lu", temp, (unsigned long)GetCurrentProcessId());
  make_dir(base);
  const char sep = '\\';
#else
  char base[] = "/tmp/c_aot_test_sweep_XXXXXX";
  assert(mkdtemp(base));
  const char sep = '/';
#endif
  // ages around the leftover age (14 days by default)
  const int64_t max_age = c_aot_leftover_max_age;
  // each sized from what it's built on: gcc checks that nothing can be cut short
  enum { name_size = sizeof(base) + 8 };
  char old[name_size], future[name_size], fresh[name_size], young[name_size], file[name_size];
  char old_file[sizeof(old) + 4], old_sub[sizeof(old) + 4], old_sub_file[sizeof(old_sub) + 4];
  snprintf(old, sizeof(old), "%s%cold", base, sep);
  snprintf(old_file, sizeof(old_file), "%s%cf", old, sep);
  snprintf(old_sub, sizeof(old_sub), "%s%csub", old, sep);
  snprintf(old_sub_file, sizeof(old_sub_file), "%s%cf", old_sub, sep);
  snprintf(future, sizeof(future), "%s%cfuture", base, sep);
  snprintf(fresh, sizeof(fresh), "%s%cfresh", base, sep);
  snprintf(young, sizeof(young), "%s%cyoung", base, sep);
  snprintf(file, sizeof(file), "%s%cfile", base, sep);

  // a dead process's: past the leftover age, with a file and a directory in
  // it (aged last, since adding them touches it)
  make_dir(old);
  make_dir(old_sub);
  make_file(old_file);
  make_file(old_sub_file);
  set_age(old, max_age + 3600);
  // that far ahead (a clock that jumped back): gone too, so it can't stay forever
  make_dir(future);
  set_age(future, -(max_age + 3600));
  // just made, and not quite the leftover age: maybe in use, so kept
  make_dir(fresh);
  make_dir(young);
  set_age(young, max_age - 3600);
  // not a directory: kept
  make_file(file);
#ifndef _WIN32
  // a link to an old directory outside, with a file in it: neither may go
  char outside[] = "/tmp/c_aot_test_outside_XXXXXX";
  assert(mkdtemp(outside));
  char outside_file[512], link[512];
  snprintf(outside_file, sizeof(outside_file), "%s/keep", outside);
  snprintf(link, sizeof(link), "%s/link", base);
  make_file(outside_file);
  set_age(outside, max_age + 3600);
  assert(symlink(outside, link) == 0);
#endif

  sweep_now(base, now_seconds());
  assert(!exists(old));
  assert(!exists(future));
  assert(exists(fresh));
  assert(exists(young));
  assert(exists(file));
#ifndef _WIN32
  assert(exists(link) && exists(outside_file));
  unlink(link);
  unlink(outside_file);
  rmdir(outside);
#endif

  // a shorter leftover age takes the young one too
  c_aot_set_leftover_max_age(max_age - 7200);
  sweep_now(base, now_seconds());
  c_aot_set_leftover_max_age(max_age);
  assert(!exists(young));
  assert(exists(fresh));
#ifdef _WIN32
  DeleteFileA(file);
  RemoveDirectoryA(fresh);
  RemoveDirectoryA(base);
#else
  unlink(file);
  rmdir(fresh);
  rmdir(base);
#endif
}

static void test_temp_dir_cleanup(void) {
  // a private TMPDIR (TMP), so the entries can be counted
#ifdef _WIN32
  char temp[MAX_PATH];
  DWORD n = GetTempPathA(sizeof(temp), temp);
  assert(n > 0 && n < sizeof(temp));
  char dir[MAX_PATH + 64];
  snprintf(dir, sizeof(dir), "%sc_aot_test_%lu", temp, (unsigned long)GetCurrentProcessId());
  assert(CreateDirectoryA(dir, NULL));
  assert(SetEnvironmentVariableA("TMP", dir));
#else
  char dir[] = "/tmp/c_aot_test_XXXXXX";
  assert(mkdtemp(dir));
  assert(setenv("TMPDIR", dir, 1) == 0);
#endif
  char base[1024];
  library_base(base, sizeof(base));
  // the base directory is in TMPDIR (TMP): only it is there, which stays, and
  // holds nothing between compiles
  assert(strncmp(base, dir, strlen(dir)) == 0);
#define C_AOT_TEST_LEFT(dir_entries, base_entries) assert(count_entries(dir) == (dir_entries) && count_entries(base) == (base_entries))

  // a failed compile leaves nothing behind
  struct c_aot_compile_result bad = compile("int f(void){ syntax error }");
  assert(bad.type == C_AOT_COMPILE_ERR);
  c_aot_compile_result_destroy(&bad);
  C_AOT_TEST_LEFT(1, 0);

  // a successful one leaves nothing once destroyed. while it's loaded: on
  // unix nothing either; on windows its private directory, which holds the
  // library (a loaded dll can't be deleted)
  struct c_aot_compile_result ok = compile("C_AOT_EXPORT int f(void){return 1;}");
  assert(ok.type == C_AOT_COMPILE_OK);
#ifdef _WIN32
  C_AOT_TEST_LEFT(1, 1);
  {
    // and it holds only the library
    char pattern[sizeof(base) + 2]; // base + "\\*"
    snprintf(pattern, sizeof(pattern), "%s\\*", base);
    WIN32_FIND_DATAA entry;
    HANDLE find = FindFirstFileA(pattern, &entry);
    assert(find != INVALID_HANDLE_VALUE);
    char private_dir[sizeof(base) + MAX_PATH + 2] = "";
    do {
      if (strcmp(entry.cFileName, ".") != 0 && strcmp(entry.cFileName, "..") != 0) {
        snprintf(private_dir, sizeof(private_dir), "%s\\%s", base, entry.cFileName);
      }
    } while (FindNextFileA(find, &entry));
    FindClose(find);
    assert(private_dir[0]);
    char lib[sizeof(private_dir) + 16];
    snprintf(lib, sizeof(lib), "%s\\lib.dll", private_dir);
    assert(count_entries(private_dir) == 1 && exists(lib));
    // a library loaded for longer than the leftover age: a sweep would take
    // its directory for a leftover, but windows won't delete a loaded dll, so
    // that fails, and both stay, and the library still works
    set_age(private_dir, c_aot_leftover_max_age + 3600);
    sweep_now(base, now_seconds());
    assert(exists(private_dir) && exists(lib));
  }
#else
  C_AOT_TEST_LEFT(1, 0);
#endif
  assert(call_f(&ok) == 1);
  c_aot_compile_result_destroy(&ok);
  C_AOT_TEST_LEFT(1, 0);
#undef C_AOT_TEST_LEFT

  // the base directory was made in dir, for this test
#ifdef _WIN32
  RemoveDirectoryA(base);
  RemoveDirectoryA(dir);
#else
  rmdir(base);
  rmdir(dir);
#endif
}

// a leftover of a dead process in the real base directory, past the leftover
// age, for the first compile's sweep to remove (its path into path)
static void plant_leftover(char* path, size_t size) {
  char base[512];
  library_base(base, sizeof(base));
#ifdef _WIN32
  snprintf(path, size, "%s\\c_aot_test_leftover_%lu", base, (unsigned long)GetCurrentProcessId());
#else
  snprintf(path, size, "%s/c_aot_test_leftover_%lu", base, (unsigned long)getpid());
#endif
  make_dir(path);
  char file[640 + 16]; // path (the caller's 640 bytes) + "/ccLEFT.o"
  snprintf(file, sizeof(file), "%s%cccLEFT.o", path, path[0] == '/' ? '/' : '\\');
  make_file(file);
  set_age(path, c_aot_leftover_max_age + 3600); // past the leftover age
}

int main(void) {
  // C_AOT_TEST_COMPILER first (skipped when unset), then the preset's
  // programs: these tests are for one (libtcc has its own, and the system's
  // may be installed)
  struct c_aot_candidate preset[C_AOT_PRESET_CANDIDATES_MAX];
  size_t count = c_aot_memory_first_candidates(preset, NULL);
  struct c_aot_candidate list[C_AOT_PRESET_CANDIDATES_MAX + 1];
  size_t listed = 0;
  list[listed++] = c_aot_candidate_env("C_AOT_TEST_COMPILER", NULL);
  for (size_t i = 0; i < count; ++i) {
    if (preset[i].type != C_AOT_CANDIDATE_TCC_LIBRARY) list[listed++] = preset[i];
  }
  // the first compile by a compiler program (resolving's test compile) sweeps
  char leftover[640];
  plant_leftover(leftover, sizeof(leftover));
  g_resolved = c_aot_compiler_resolve(list, listed);
  if (g_resolved.type == C_AOT_RESOLVE_ERR) {
    fputs(g_resolved.value.error_msg ? g_resolved.value.error_msg : "?", stderr);
  }
  assert(g_resolved.type == C_AOT_RESOLVE_OK);
  g_compiler = &g_resolved.value.compiler;
  assert(!exists(leftover));
  assert(g_compiler->type == C_AOT_COMPILER_EXECUTABLE);
  printf("compiler: %s (%s files)\n", g_compiler->value.executable.path, g_compiler->value.executable.memory_files ? "memory" : "temp");

  test_no_alias();
  test_compile_error();
#ifdef C_AOT_MEMORY_FILES
  test_reused_fd_number_does_not_alias();
  test_memory_files_fall_back_to_temp_files();
#endif
  test_resolution_diagnostics();
  test_memory_first_candidates_order();
  test_fast_candidates();
#ifndef _WIN32
  test_candidate_args();
#endif
  test_resolution_falls_through();
  test_candidate_test_program();
  test_tcc();
#ifdef __linux__
  test_tcc_as_a_program();
#endif
  test_dying_compiler_does_not_hang();
  test_source_need_not_be_nul_terminated();
  test_extra_args();
  test_large_and_empty_source();
  test_compiles_both_ways();
#ifndef _WIN32
  test_compiler_gets_a_private_tmpdir();
  test_base_dir_must_be_private();
  test_temp_root();
#endif
#ifdef _WIN32
  test_base_dir_made_private_once();
  test_long_temp_path();
#else
  test_long_paths();
#endif
  test_sweep();
  test_temp_dir_cleanup(); // last: it changes the temp directory
  c_aot_resolve_result_destroy(&g_resolved);
  puts("ok");
  return 0;
}
