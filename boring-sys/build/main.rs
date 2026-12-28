use fslock::LockFile;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use crate::config::Config;

mod config;
mod windows;

fn should_use_cmake_cross_compilation(config: &Config) -> bool {
    if config.host == config.target {
        return false;
    }

    match config.target_os.as_str() {
        "emscripten" => false,
        "macos" | "ios" | "tvos" => {
            // Cross-compiling for Apple platforms on macOS is supported using the normal Xcode
            // tools, along with the settings from `cmake_params_apple`.
            !config.host.ends_with("-darwin")
        }
        _ => {
            // MSVC targets use the Visual Studio generator which handles architecture
            // selection via `-A`. Manually setting CMAKE_CROSSCOMPILING confuses it.
            #[allow(clippy::needless_bool)]
            if config.target.ends_with("-msvc") {
                false
            } else {
                true
            }
        }
    }
}

// Android NDK >= 19.
const CMAKE_PARAMS_ANDROID_NDK: &[(&str, &[(&str, &str)])] = &[
    ("aarch64", &[("ANDROID_ABI", "arm64-v8a")]),
    ("arm", &[("ANDROID_ABI", "armeabi-v7a")]),
    ("x86", &[("ANDROID_ABI", "x86")]),
    ("x86_64", &[("ANDROID_ABI", "x86_64")]),
];

fn cmake_params_android(config: &Config) -> &'static [(&'static str, &'static str)] {
    for (android_arch, params) in CMAKE_PARAMS_ANDROID_NDK {
        if *android_arch == config.target_arch {
            return params;
        }
    }
    &[]
}

fn cmake_params_apple(config: &Config) -> Vec<(&'static str, &'static str)> {
    let mut params = vec![
        ("CMAKE_OSX_ARCHITECTURES", get_apple_arch(config)),
        ("CMAKE_OSX_SYSROOT", get_apple_sdk_name(config)),
    ];
    if config.target_os != "macos" {
        params.push(("CMAKE_MACOSX_BUNDLE", "OFF"));
    }
    params
}

fn get_apple_arch(config: &Config) -> &'static str {
    // Rust reports `target_arch = "aarch64"` for arm64e targets, so use the
    // architecture from the target triple to preserve arm64e for CMake.
    match config.target.split('-').next().unwrap_or_default() {
        "aarch64" => "arm64",
        "arm64e" => "arm64e",
        "x86_64" => "x86_64",
        _ => panic!("unsupported Apple target architecture: {}", config.target),
    }
}

fn get_apple_sdk_name(config: &Config) -> &'static str {
    if config.target.ends_with("-macabi") {
        panic!("unsupported Mac Catalyst target: {}", config.target);
    }
    let simulator = config.target.ends_with("-sim") || config.target_arch == "x86_64";
    match (config.target_os.as_str(), simulator) {
        ("macos", _) => "macosx",
        ("ios", true) => "iphonesimulator",
        ("ios", false) => "iphoneos",
        ("tvos", true) => "appletvsimulator",
        ("tvos", false) => "appletvos",
        _ => panic!("cannot determine Apple SDK for {}", config.target),
    }
}

/// Returns an absolute path to the BoringSSL source.
fn get_boringssl_source_path(config: &Config) -> &PathBuf {
    if let Some(src_path) = &config.env.source_path {
        return src_path;
    }

    static SOURCE_PATH: OnceLock<PathBuf> = OnceLock::new();

    SOURCE_PATH.get_or_init(|| {
        let submodule_dir = "boringssl";

        let src_path = config.out_dir.join(submodule_dir);

        let submodule_path = config.manifest_dir.join("deps").join(submodule_dir);

        if !submodule_path.join("CMakeLists.txt").exists() {
            println!("cargo:warning=fetching boringssl git submodule");

            run_command(
                git_command()
                    .args(["submodule", "update", "--init", "--recursive"])
                    .arg(&submodule_path),
            )
            .unwrap();
        }

        let _ = fs::remove_dir_all(&src_path);
        fs_extra::dir::copy(submodule_path, &config.out_dir, &Default::default()).unwrap();

        // NOTE: .git can be both file and dir, depening on whether it was copied from a submodule
        // or created by the patches code.
        let src_git_path = src_path.join(".git");
        let _ = fs::remove_file(&src_git_path);
        let _ = fs::remove_dir_all(&src_git_path);

        src_path
    })
}

/// Returns the platform-specific output path for lib.
///
/// MSVC generator on Windows place static libs in a target sub-folder,
/// so adjust library location based on platform and build target.
/// See issue: <https://github.com/alexcrichton/cmake-rs/issues/18>
fn get_boringssl_platform_output_path(config: &Config) -> String {
    if config.target.ends_with("-msvc") {
        // Code under this branch should match the logic in cmake-rs
        let debug_env_var = config
            .env
            .debug
            .as_ref()
            .expect("DEBUG variable not defined in env");

        let deb_info = match debug_env_var.to_str() {
            Some("false") => false,
            Some("true") => true,
            _ => panic!("Unknown DEBUG={debug_env_var:?} env var."),
        };

        let opt_env_var = config
            .env
            .opt_level
            .as_ref()
            .expect("OPT_LEVEL variable not defined in env");

        let subdir = match opt_env_var.to_str() {
            Some("0") => "Debug",
            Some("1" | "2" | "3") => {
                if deb_info {
                    "RelWithDebInfo"
                } else {
                    "Release"
                }
            }
            Some("s" | "z") => "MinSizeRel",
            _ => panic!("Unknown OPT_LEVEL={opt_env_var:?} env var."),
        };

        subdir.to_string()
    } else {
        String::new()
    }
}

/// Returns the symbol prefix to apply via boringssl's BORINGSSL_PREFIX
/// mechanism, or `None` when prefixing should be skipped.
///
/// Prefixing rewrites every boringssl symbol (e.g. `SSL_new` ->
/// `rama_boring_<version>_SSL_new`). This makes it possible to use
/// this in combination with openssl without issues
fn build_prefix(config: &Config) -> Option<String> {
    if config.env.docs_rs {
        return None;
    }
    if config.env.no_link || config.env.path.is_some() {
        return None;
    }

    let version: String = env!("CARGO_PKG_VERSION")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    Some(format!("rama_boring_{version}"))
}

/// Returns a new `cmake::Config` for building BoringSSL.
///
/// It will add platform-specific parameters if needed.
fn get_boringssl_cmake_config(config: &Config) -> cmake::Config {
    let src_path = get_boringssl_source_path(config);
    let mut boringssl_cmake = cmake::Config::new(src_path);
    boringssl_cmake.define("BUILD_TESTING", "OFF");
    boringssl_cmake.define(
        "BORINGSSL_WARNINGS_AS_ERRORS",
        if config.env.warnings_as_errors {
            "ON"
        } else {
            "OFF"
        },
    );

    if let Some(prefix) = build_prefix(config) {
        boringssl_cmake.define("BORINGSSL_PREFIX", &prefix);
    }

    if config.env.cmake_toolchain_file.is_some() {
        return boringssl_cmake;
    }

    let target_is_musl = config.target.contains("unknown-linux-musl");
    let using_zig = config
        .env
        .cc
        .as_deref()
        .and_then(|s| s.to_str())
        .map(|s| s.contains("zig") || s.ends_with("zigcc") || s.ends_with("zigcxx"))
        .unwrap_or_default();

    if should_use_cmake_cross_compilation(config) {
        boringssl_cmake.define("CMAKE_CROSSCOMPILING", "true");

        // Do NOT set CMAKE_*_COMPILER_TARGET when using Zig.
        // CMake turns these into `--target=<rust-triple>` which Zig cannot parse.
        if !using_zig {
            boringssl_cmake
                .define("CMAKE_C_COMPILER_TARGET", &config.target)
                .define("CMAKE_CXX_COMPILER_TARGET", &config.target)
                .define("CMAKE_ASM_COMPILER_TARGET", &config.target);
        }
    }

    if let Some(cc) = &config.env.cc {
        boringssl_cmake.define("CMAKE_C_COMPILER", cc);
    }
    if let Some(cxx) = &config.env.cxx {
        boringssl_cmake.define("CMAKE_CXX_COMPILER", cxx);
    }

    if let Some(sysroot) = &config.env.sysroot {
        boringssl_cmake.define("CMAKE_SYSROOT", sysroot);
    }

    if let Some(toolchain) = &config.env.compiler_external_toolchain {
        boringssl_cmake
            .define("CMAKE_C_COMPILER_EXTERNAL_TOOLCHAIN", toolchain)
            .define("CMAKE_CXX_COMPILER_EXTERNAL_TOOLCHAIN", toolchain)
            .define("CMAKE_ASM_COMPILER_EXTERNAL_TOOLCHAIN", toolchain);
    }

    let mut c_flags = Vec::new();

    // Add platform-specific parameters for cross-compilation.
    match &*config.target_os {
        "android" => {
            // We need ANDROID_NDK_HOME to be set properly.
            let android_ndk_home = config
                .env
                .android_ndk_home
                .as_ref()
                .expect("Please set ANDROID_NDK_HOME for Android build");
            for (name, value) in cmake_params_android(config) {
                eprintln!("android arch={} add {}={}", config.target_arch, name, value);
                boringssl_cmake.define(name, value);
            }
            let toolchain_file = android_ndk_home.join("build/cmake/android.toolchain.cmake");
            eprintln!("android toolchain={}", toolchain_file.display());
            boringssl_cmake.define("CMAKE_TOOLCHAIN_FILE", toolchain_file);

            // 21 is the minimum level tested. You can give higher value.
            boringssl_cmake.define("CMAKE_SYSTEM_VERSION", "21");
            boringssl_cmake.define("CMAKE_ANDROID_STL_TYPE", "c++_shared");
        }

        "macos" | "ios" | "tvos" => {
            for (name, value) in cmake_params_apple(config) {
                boringssl_cmake.define(name, value);
            }
        }
        "emscripten" => {
            boringssl_cmake.define("OPENSSL_NO_ASM", "YES");
        }
        "windows" => {
            // Keep cmake-rs from appending its own processor spelling for
            // cross builds, and CMake from replacing it with the host CPU.
            boringssl_cmake.define("CMAKE_SYSTEM_NAME", "Windows");
            if config.host == config.target {
                boringssl_cmake.define("CMAKE_CROSSCOMPILING", "FALSE");
            }
            // BoringSSL's assembler selection is case-sensitive ("x86", not
            // cmake-rs's cross-compilation spelling "X86"). Use the target,
            // also when an x64 Rust toolchain runs under Windows ARM emulation.
            let processor = match config.target_arch.as_str() {
                "x86" => Some("x86"),
                "x86_64" => Some("AMD64"),
                "aarch64" => Some("ARM64"),
                _ => None,
            };
            if let Some(processor) = processor {
                boringssl_cmake.define("CMAKE_SYSTEM_PROCESSOR", processor);
            }

            if windows::needs_no_asm(&config.host, &config.target_arch) {
                println!(
                    "cargo:warning=BoringSSL assembly disabled for {}: the default Windows \
                     toolchain cannot assemble this target's GNU-style .S files. \
                     Crypto throughput will be reduced. For ARM64 acceleration, use \
                     CMAKE_TOOLCHAIN_FILE with Ninja and Clang's integrated assembler; \
                     NASM only supports x86/x64.",
                    config.target
                );
                boringssl_cmake.define("OPENSSL_NO_ASM", "TRUE");
            } else if config.host.contains("windows") {
                // Also clear TRUE in a CMake cache created by an older build
                // script. Merely omitting the define leaves assembly disabled.
                boringssl_cmake.define("OPENSSL_NO_ASM", "FALSE");
            }

            if config.target.contains("-pc-windows-gnu") {
                boringssl_cmake.define("CMAKE_CXX_STANDARD", "17");
            } else if config.target.ends_with("-pc-windows-msvc") {
                // Don't pin a Visual Studio generator: let cmake-rs auto detect the installed
                // version so the build keeps working across ci updates / env updates.
                // If newer Visual Studio's start to throw errors: updating `cmake` crate should fix it.
                // cmake-rs supplies -A for Visual Studio, and omits it for
                // Ninja/NMake. Defining CMAKE_GENERATOR_PLATFORM here breaks
                // those generators, including caller-selected Ninja builds.

                // Follow the Rust `crt-static` target feature so BoringSSL and the
                // final Rust binary agree on the CRT flavor: static (/MT) when built
                // with `-C target-feature=+crt-static`, dynamic (/MD) otherwise.
                // Kept config-agnostic (no Debug variant) as Rust always links the
                // release CRT, even for debug profiles.
                boringssl_cmake.define(
                    "CMAKE_MSVC_RUNTIME_LIBRARY",
                    if config.crt_static {
                        "MultiThreaded"
                    } else {
                        "MultiThreadedDLL"
                    },
                );

                const CMAKE_MSVC_DEBUG_FLAGS: &str = "/Zi /Ob0 /Od /RTC1";
                boringssl_cmake.define("CMAKE_C_FLAGS_DEBUG", CMAKE_MSVC_DEBUG_FLAGS);
                boringssl_cmake.define("CMAKE_CXX_FLAGS_DEBUG", CMAKE_MSVC_DEBUG_FLAGS);
                // cmake-rs replaces the selected Visual Studio profile's flags
                // when it auto-selects the generator, stripping /O* and debug
                // flags. Preserve CMake's optimized defaults explicitly, with
                // no CRT flags: CMAKE_MSVC_RUNTIME_LIBRARY owns /MD versus /MT.
                for (profile, flags) in [
                    ("RELEASE", "/O2 /Ob2 /DNDEBUG"),
                    ("RELWITHDEBINFO", "/Zi /O2 /Ob1 /DNDEBUG"),
                    ("MINSIZEREL", "/O1 /Ob1 /DNDEBUG"),
                ] {
                    for language in ["C", "CXX"] {
                        boringssl_cmake.define(format!("CMAKE_{language}_FLAGS_{profile}"), flags);
                    }
                }
            }
        }

        "linux" => {
            c_flags.push("-fPIC");

            match &*config.target_arch {
                "x86" => {
                    // force 32-bit codegen for BoringSSL
                    c_flags.push("-m32");
                    c_flags.push("-msse2 -mstackrealign -mfpmath=sse");

                    boringssl_cmake.define("CMAKE_SYSTEM_PROCESSOR", "i686"); // asume it's safe to use i686 as baseline
                    boringssl_cmake.define(
                        "CMAKE_TOOLCHAIN_FILE",
                        // `src_path` can be a path relative to the manifest dir, but
                        // cmake hates that.
                        config
                            .manifest_dir
                            .join(src_path)
                            .join("util/32-bit-toolchain.cmake")
                            .as_os_str(),
                    );
                }
                "aarch64" => {
                    if !(target_is_musl && using_zig) {
                        boringssl_cmake.define(
                            "CMAKE_TOOLCHAIN_FILE",
                            config
                                .manifest_dir
                                .join("cmake/aarch64-linux.cmake")
                                .as_os_str(),
                        );
                    }
                }
                "arm" => {
                    if !(target_is_musl && using_zig) {
                        boringssl_cmake.define(
                            "CMAKE_TOOLCHAIN_FILE",
                            config
                                .manifest_dir
                                .join("cmake/armv7-linux.cmake")
                                .as_os_str(),
                        );
                    }
                }
                _ => {
                    println!(
                        "cargo:warning=no toolchain file configured by boring-sys for {}",
                        config.target
                    );

                    c_flags.push("-D__STDC_FORMAT_MACROS");
                }
            }
        }

        _ => {}
    }

    boringssl_cmake.define("CMAKE_POSITION_INDEPENDENT_CODE", "ON");

    if !c_flags.is_empty() {
        let c_flags_str = c_flags.join(" ");

        if let Ok(og_flags) = std::env::var("CFLAGS") {
            boringssl_cmake.define("CMAKE_C_FLAGS", format!("{og_flags} {c_flags_str}"));
        } else {
            boringssl_cmake.define("CMAKE_C_FLAGS", &c_flags_str);
        }

        if let Ok(og_flags) = std::env::var("CXXFLAGS") {
            boringssl_cmake.define("CMAKE_CXX_FLAGS", format!("{og_flags} {c_flags_str}"));
        } else {
            boringssl_cmake.define("CMAKE_CXX_FLAGS", &c_flags_str);
        }
    }

    boringssl_cmake
}

fn pick_best_android_ndk_toolchain(toolchains_dir: &Path) -> std::io::Result<OsString> {
    let toolchains = std::fs::read_dir(toolchains_dir)?.collect::<Result<Vec<_>, _>>()?;
    // First look for one of the toolchains that Google has documented.
    // https://developer.android.com/ndk/guides/other_build_systems
    for known_toolchain in ["linux-x86_64", "darwin-x86_64", "windows-x86_64"] {
        if let Some(toolchain) = toolchains
            .iter()
            .find(|entry| entry.file_name() == known_toolchain)
        {
            return Ok(toolchain.file_name());
        }
    }
    // Then fall back to any subdirectory, in case Google has added support for a new host.
    // (Maybe there's a linux-aarch64 toolchain now.)
    if let Some(toolchain) = toolchains
        .into_iter()
        .find(|entry| entry.file_type().map(|ty| ty.is_dir()).unwrap_or(false))
    {
        return Ok(toolchain.file_name());
    }
    // Finally give up.
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "no subdirectories at given path",
    ))
}

fn get_extra_clang_args_for_bindgen(config: &Config) -> Vec<String> {
    let mut params = Vec::new();

    // Add platform-specific parameters.
    #[allow(clippy::single_match)]
    match &*config.target_os {
        "ios" | "macos" | "tvos" => {
            // When cross-compiling for Apple targets, tell bindgen to use SDK sysroot,
            // and *don't* use system headers of the host macOS.
            let sdk = get_apple_sdk_name(config);
            match run_command(Command::new("xcrun").args(["--show-sdk-path", "--sdk", sdk])) {
                Ok(output) => {
                    let sysroot = std::str::from_utf8(&output.stdout).expect("xcrun output");
                    params.push("-isysroot".to_string());
                    // There is typically a newline at the end which confuses clang.
                    params.push(sysroot.trim_end().to_string());
                }
                Err(e) => {
                    println!("cargo:warning={e}");
                    // Uh... let's try anyway, I guess?
                }
            }
        }
        "emscripten" => {
            // BoringSSL's OPENSSL_EXPORT is empty for static builds, while Emscripten's clang
            // defaults to hidden symbol visibility. Without -fvisibility=default, libclang
            // treats BoringSSL declarations as hidden and bindgen omits them.
            params.push("-fvisibility=default".to_string());
            println!("cargo:rerun-if-env-changed=EM_CACHE");
            println!("cargo:rerun-if-env-changed=EM_CONFIG");
            let em_config = if cfg!(windows) {
                "em-config.bat"
            } else {
                "em-config"
            };
            match run_command(Command::new(em_config).arg("CACHE")) {
                Ok(output) => {
                    let cache = std::str::from_utf8(&output.stdout)
                        .expect("em-config CACHE output")
                        .trim();
                    let sysroot = PathBuf::from(cache).join("sysroot");
                    if sysroot.is_dir() {
                        params.push(format!("--sysroot={}", sysroot.display()));
                        for subdir in ["include/wasm32-emscripten", "include"] {
                            let inc = sysroot.join(subdir);
                            if inc.is_dir() {
                                params.push("-isystem".to_string());
                                params.push(inc.display().to_string());
                            }
                        }
                    } else {
                        println!(
                            "cargo:warning=Emscripten sysroot not found at {}",
                            sysroot.display()
                        );
                    }
                }
                Err(e) => {
                    println!(
                        "cargo:warning=failed to query Emscripten cache via `{em_config} CACHE`: {e}"
                    );
                }
            }
        }
        "android" => {
            let mut android_sysroot = config
                .env
                .android_ndk_home
                .clone()
                .expect("Please set ANDROID_NDK_HOME for Android build");

            android_sysroot.extend(["toolchains", "llvm", "prebuilt"]);

            match pick_best_android_ndk_toolchain(&android_sysroot) {
                Ok(toolchain) => {
                    android_sysroot.push(toolchain);
                    android_sysroot.push("sysroot");
                    params.push("--sysroot".to_string());
                    params.push(android_sysroot.into_os_string().into_string().unwrap());
                }
                Err(e) => {
                    println!("cargo:warning=failed to find prebuilt Android NDK toolchain for bindgen: {e}");
                    // Uh... let's try anyway, I guess?
                }
            }
        }
        _ => {}
    }

    params
}

fn ensure_patches_applied(config: &Config) -> io::Result<()> {
    if config.env.assume_patched || config.env.path.is_some() || config.env.no_link {
        println!(
            "cargo:warning=skipping git patches application, provided\
            native BoringSSL is expected to have the patches included"
        );
        return Ok(());
    }

    let mut lock_file = LockFile::open(&config.out_dir.join(".patch_lock"))?;
    lock_file.lock()?;

    // We dont feature gate these changes as we rely on them in a lot of places.
    println!("cargo:info=applying rama tls patch");
    apply_patch(config, "rama_tls.patch")?;

    // Chromium ships now always with PQ, so we enable these always
    println!("cargo:info=applying post quantum crypto patch to boringssl");
    apply_patch(config, "rama_boring_pq.patch")?;

    // Legacy cipher suites and groups browsers still offer, off by default.
    apply_patch(config, "rama_legacy_tls.patch")?;

    apply_patch(config, "rama_symbols.patch")?;
    apply_patch(config, "rama_boringssl_cmake.patch")?;
    apply_patch(config, "rama_config_query.patch")?;
    apply_patch(config, "rama_api_compat.patch")?;
    apply_patch(config, "rama_server_groups.patch")?;
    // google/boringssl@2f4ec20ed, remove on the next pin that includes it.
    apply_patch(config, "rama_x509_pathlen.patch")?;

    Ok(())
}

fn apply_patch(config: &Config, patch_name: &str) -> io::Result<()> {
    let src_path = get_boringssl_source_path(config);
    #[cfg(not(target_os = "windows"))]
    let cmd_path = config
        .manifest_dir
        .join("patches")
        .join(patch_name)
        .canonicalize()?;

    #[cfg(target_os = "windows")]
    let cmd_path = config.manifest_dir.join("patches").join(patch_name);

    match apply_patch_with_git(src_path, &cmd_path, config.is_bazel) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            apply_patch_with_patch(src_path, &cmd_path, config.is_bazel)
        }
        res => res,
    }
}

fn apply_patch_with_git(src_path: &Path, patch_path: &Path, is_bazel: bool) -> io::Result<()> {
    if !src_path.join(".git").exists() {
        run_command(git_command().arg("init").current_dir(src_path))?;
    }

    let mut command = git_command();
    command.args(["apply", "-v", "--whitespace=fix"]);
    if is_bazel {
        command.arg("-p2");
    }
    command.arg(patch_path).current_dir(src_path);
    run_command(&mut command)?;
    Ok(())
}

fn apply_patch_with_patch(src_path: &Path, patch_path: &Path, is_bazel: bool) -> io::Result<()> {
    let mut command = Command::new("patch");
    command
        .args(["-f", "-F", "0"])
        .arg(if is_bazel { "-p2" } else { "-p1" });
    command.arg("-i").arg(patch_path).current_dir(src_path);
    run_command(&mut command)?;
    Ok(())
}

/// Repository-local variables, as listed by `git rev-parse --local-env-vars`.
///
/// Git sets these when it runs hooks, so a build started from a hook would
/// otherwise run `git` against the caller's repository instead of the BoringSSL sources.
const GIT_LOCAL_ENV_VARS: &[&str] = &[
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_OBJECT_DIRECTORY",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_IMPLICIT_WORK_TREE",
    "GIT_GRAFT_FILE",
    "GIT_INDEX_FILE",
    "GIT_NO_REPLACE_OBJECTS",
    "GIT_REPLACE_REF_BASE",
    "GIT_PREFIX",
    "GIT_SHALLOW_FILE",
    "GIT_COMMON_DIR",
];

fn git_command() -> Command {
    let mut command = Command::new("git");
    for var in GIT_LOCAL_ENV_VARS {
        command.env_remove(var);
    }
    command
}

fn run_command(command: &mut Command) -> io::Result<Output> {
    let out = command.output()?;

    println!("{}", std::str::from_utf8(&out.stdout).unwrap());
    eprintln!("{}", std::str::from_utf8(&out.stderr).unwrap());

    if !out.status.success() {
        let err = match out.status.code() {
            Some(code) => format!("{command:?} exited with status: {code}"),
            None => format!("{command:?} was terminated by signal"),
        };

        return Err(io::Error::other(err));
    }

    Ok(out)
}

fn built_boring_source_path(config: &Config) -> &PathBuf {
    if let Some(path) = &config.env.path {
        return path;
    }

    static BUILD_SOURCE_PATH: OnceLock<PathBuf> = OnceLock::new();

    BUILD_SOURCE_PATH.get_or_init(|| {
        let mut cfg = get_boringssl_cmake_config(config);

        let num_jobs = std::env::var("NUM_JOBS").ok().or_else(|| {
            std::thread::available_parallelism()
                .ok()
                .map(|t| t.to_string())
        });
        if let Some(num_jobs) = num_jobs {
            cfg.env("CMAKE_BUILD_PARALLEL_LEVEL", num_jobs);
        }

        cfg.build_target("ssl").build()
    })
}

fn env_contains_zig(key: &str) -> bool {
    std::env::var(key)
        .ok()
        .is_some_and(|v| v.contains("zig") || v.contains("zigbuild"))
}

fn using_zig_for_target(config: &Config) -> bool {
    let triple = config.target.replace('-', "_").to_ascii_uppercase();

    env_contains_zig("CC")
        || env_contains_zig("CXX")
        || env_contains_zig(&format!("CC_{triple}"))
        || env_contains_zig(&format!("CXX_{triple}"))
        || env_contains_zig("RUSTC_LINKER")
        || env_contains_zig(&format!("CARGO_TARGET_{triple}_LINKER"))
        || env_contains_zig("CARGO_ZIGBUILD")
}

fn get_cpp_runtime_libs(config: &Config) -> Vec<String> {
    if let Some(ref cpp_lib) = config.env.cpp_runtime_lib {
        if let Ok(cpp_lib_string) = cpp_lib.clone().into_string() {
            return vec![cpp_lib_string];
        }
    }

    // Decide by target triple
    let target = &config.target;

    if target.contains("unknown-linux-musl") {
        if using_zig_for_target(config) {
            return vec!["c++".to_owned(), "c++abi".to_owned()];
        }
        return vec!["stdc++".to_owned()];
    }

    if target.contains("-pc-windows-gnu") {
        // MinGW toolchain: link libstdc++
        return vec!["stdc++".to_owned()];
    }
    if target.contains("-pc-windows-msvc") {
        // MSVC: no libstdc++ needed
        return vec![];
    }

    match &*config.target_os {
        "macos" | "ios" | "tvos" | "emscripten" | "freebsd" | "openbsd" | "android" => {
            vec!["c++".to_owned()]
        }
        _ if env::var_os("CARGO_CFG_UNIX").is_some() || target.contains("-gnu") => {
            vec!["stdc++".to_owned()]
        }
        _ => vec![],
    }
}

fn main() {
    let config = Config::from_env();
    println!(
        "cargo:rerun-if-changed={}",
        config.manifest_dir.join("patches").display()
    );
    ensure_patches_applied(&config).unwrap();
    if !config.env.docs_rs && !config.env.no_link {
        emit_link_directives(&config);
    }
    generate_bindings(&config);
}

fn emit_link_directives(config: &Config) {
    let bssl_dir = built_boring_source_path(config);
    let build_path = get_boringssl_platform_output_path(config);

    if config.is_bazel {
        println!(
            "cargo:rustc-link-search=native={}/lib/{}",
            bssl_dir.display(),
            build_path
        );
    } else {
        // todo(rmehra): clean this up, I think these are pretty redundant
        println!(
            "cargo:rustc-link-search=native={}/build/crypto/{}",
            bssl_dir.display(),
            build_path
        );
        println!(
            "cargo:rustc-link-search=native={}/build/ssl/{}",
            bssl_dir.display(),
            build_path
        );
        println!(
            "cargo:rustc-link-search=native={}/build/{}",
            bssl_dir.display(),
            build_path
        );
        println!(
            "cargo:rustc-link-search=native={}/build",
            bssl_dir.display(),
        );
    }

    for cpp_lib in get_cpp_runtime_libs(config) {
        println!("cargo:rustc-link-lib={cpp_lib}");
    }
    println!("cargo:rustc-link-lib=static=crypto");
    println!("cargo:rustc-link-lib=static=ssl");

    if config.target_os == "windows" {
        // Rust 1.87.0 compat - https://github.com/rust-lang/rust/pull/138233
        println!("cargo:rustc-link-lib=advapi32");
    }
}

fn generate_bindings(config: &Config) {
    let include_path = config.env.include_path.clone().unwrap_or_else(|| {
        if let Some(bssl_path) = &config.env.path {
            return bssl_path.join("include");
        }

        let src_path = get_boringssl_source_path(config);
        let candidate = src_path.join("include");

        if candidate.exists() {
            candidate
        } else {
            src_path.join("src").join("include")
        }
    });

    let target_rust_version =
        bindgen::RustTarget::stable(82, 0).expect("bindgen does not recognize target rust version");

    let non_exhaustive_matched = Arc::new(AtomicBool::new(false));
    let mut builder = bindgen::Builder::default()
        .rust_target(target_rust_version) // bindgen MSRV is 1.70, so this is enough
        .derive_copy(true)
        .derive_debug(true)
        .derive_default(true)
        .derive_eq(true)
        .default_enum_style(bindgen::EnumVariation::NewType {
            is_bitfield: false,
            is_global: false,
        })
        .default_macro_constant_type(bindgen::MacroTypeVariation::Signed)
        .generate_comments(true)
        .fit_macro_constants(false)
        .size_t_is_usize(true)
        .layout_tests(config.env.debug.is_some())
        .merge_extern_blocks(true)
        .prepend_enum_name(true)
        .blocklist_type("max_align_t") // Not supported by bindgen on all targets, not used by BoringSSL
        // The C allocator is libc API, and its declarations clash with those the standard library uses.
        .blocklist_function("malloc|calloc|realloc|free|aligned_alloc|posix_memalign")
        .clang_args(get_extra_clang_args_for_bindgen(config))
        .clang_arg("-I")
        .clang_arg(include_path.display().to_string())
        .parse_callbacks(Box::new(NonExhaustiveOptions {
            matched: non_exhaustive_matched.clone(),
        }));

    if let Some(sysroot) = &config.env.sysroot {
        builder = builder
            .clang_arg("--sysroot")
            .clang_arg(sysroot.display().to_string());
    }

    let prefix = build_prefix(config);
    if let Some(prefix) = &prefix {
        builder = builder
            .clang_arg(format!("-DBORINGSSL_PREFIX={prefix}"))
            .parse_callbacks(Box::new(UnprefixedTypeNames {
                prefix: format!("{prefix}_"),
            }));
    }

    let headers = [
        "aes.h",
        "asn1_mac.h",
        "asn1t.h",
        "blake2.h",
        "blowfish.h",
        "cast.h",
        "chacha.h",
        "cmac.h",
        "cpu.h",
        "curve25519.h",
        "des.h",
        "dtls1.h",
        "hkdf.h",
        "hpke.h",
        "hmac.h",
        "hrss.h",
        "md4.h",
        "md5.h",
        "obj_mac.h",
        "objects.h",
        "opensslv.h",
        "ossl_typ.h",
        "pkcs12.h",
        "poly1305.h",
        "rand.h",
        "rc4.h",
        "ripemd.h",
        "siphash.h",
        "slhdsa.h",
        "srtp.h",
        "trust_token.h",
        "x509v3.h",
    ];
    for header in &headers {
        builder = builder.header(include_path.join("openssl").join(header).to_str().unwrap());
    }

    if config.target_os == "windows" {
        // BoringSSL only forward-declares `struct timeval` on Windows to avoid including the
        // macro-heavy Windows headers in its public headers. Include its definition after the
        // BoringSSL headers. A type allowlist alone suppresses all other declarations,
        // so explicitly retain the whole OpenSSL header tree while filtering unrelated
        // Windows SDK declarations. Use Winsock for MSVC and gnullvm.
        let header = if config.target.ends_with("-gnu") {
            // MinGW-w64 uses this shared definition from winsock.h, winsock2.h, and time.h.
            "#include <_timeval.h>"
        } else {
            "#include <winsock2.h>"
        };
        builder = builder
            .header_contents("boring_sys_windows.h", header)
            .allowlist_file(r".*[/\\]include[/\\]openssl[/\\].*")
            .allowlist_type("^timeval$");
    }

    let bindings = builder.generate().expect("Unable to generate bindings");
    // A silent miss would make the next shape field a breaking change again.
    assert!(
        non_exhaustive_matched.load(Ordering::Relaxed),
        "bindgen never saw `rama_ssl_client_hello_shape_st`: it is no longer #[non_exhaustive]"
    );
    let mut source_code = Vec::new();
    bindings
        .write(Box::new(&mut source_code))
        .expect("Couldn't serialize bindings!");
    ensure_err_lib_enum_is_named(&mut source_code);
    if prefix.is_some() {
        make_link_names_target_portable(&mut source_code);
    }
    fs::write(config.out_dir.join("bindings.rs"), source_code).expect("Couldn't write bindings!");
}

/// Keeps the symbol prefix out of Rust type names.
///
/// `rama_symbols.patch` isolates the global C++ `ssl_session_st` tag from
/// older BoringSSL session definitions. Bindgen would turn it into a public
/// Rust type named after the crate version, which changes on every release.
/// Types are only referenced by pointer from Rust, so their Rust names do not
/// affect linking; functions and statics keep their prefixed `link_name`.
#[derive(Debug)]
struct UnprefixedTypeNames {
    prefix: String,
}

impl bindgen::callbacks::ParseCallbacks for UnprefixedTypeNames {
    fn item_name(&self, item_info: bindgen::callbacks::ItemInfo<'_>) -> Option<String> {
        match item_info.kind {
            bindgen::callbacks::ItemKind::Type => item_info
                .name
                .strip_prefix(self.prefix.as_str())
                .map(str::to_owned),
            _ => None,
        }
    }
}

/// Marks option structs that gain fields over time `#[non_exhaustive]`, so a
/// new field is not a breaking change. Callers start from `Default`.
#[derive(Debug)]
struct NonExhaustiveOptions {
    matched: Arc<AtomicBool>,
}

impl bindgen::callbacks::ParseCallbacks for NonExhaustiveOptions {
    fn add_attributes(&self, info: &bindgen::callbacks::AttributeInfo<'_>) -> Vec<String> {
        match info.name {
            "rama_ssl_client_hello_shape_st" => {
                self.matched.store(true, Ordering::Relaxed);
                vec!["#[non_exhaustive]".to_owned()]
            }
            _ => Vec::new(),
        }
    }
}

/// Rewrite `#[link_name = "\u{1}<mangled>"]` attributes so the link name is
/// just the bare C symbol. This is needed so it is consistent everywhere and
/// not dependent on which host type we ran the build on.
fn make_link_names_target_portable(source_code: &mut Vec<u8>) {
    let link_name = "link_name = \"";
    let with_underscore = [link_name, "\\u{1}_"].concat();
    let bare = [link_name, "\\u{1}"].concat();
    let src = String::from_utf8(std::mem::take(source_code))
        .expect("bindgen output should be valid UTF-8");

    // Bare is subset of with_underscore, so if bare matches we also match with_underscore
    let matches = src.matches(bare.as_str()).count();
    assert!(
        matches > 0,
        "make_link_names_target_portable: expected to find at least one \
         `#[link_name = \"\\u{{1}}…\"]` attribute in bindgen output but found \
         none. Bindgen's serialisation format may have changed for this target; \
         re-evaluate this post-processor."
    );

    // Strip longest prefix first
    *source_code = src
        .replace(&with_underscore, link_name)
        .replace(&bare, link_name)
        .into_bytes();
}

/// The anonymous enum in err.h has a target-dependent bindgen number.
/// Read its type from the declaration, including when rustfmt is unavailable.
fn ensure_err_lib_enum_is_named(source_code: &mut Vec<u8>) {
    let src = std::str::from_utf8(source_code).expect("bindgen output should be valid UTF-8");
    let enum_type = src
        .match_indices("ERR_LIB_SSL")
        .find_map(|(offset, name)| {
            let mut prefix = src[..offset].split_ascii_whitespace().rev();
            if prefix.next()? != "const" || prefix.next()? != "pub" {
                return None;
            }
            let decl = src[offset + name.len()..].trim_start().strip_prefix(':')?;
            let (ty, _) = decl.split_once('=')?;
            Some(ty.trim())
        })
        .expect("bindgen did not emit a typed pub const ERR_LIB_SSL");

    source_code.extend_from_slice(
        format!("\n/// Newtype for [`ERR_LIB_SSL`] constants\npub use {enum_type} as ErrLib;\n")
            .as_bytes(),
    );
}
