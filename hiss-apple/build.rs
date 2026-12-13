//! Compiles the Swift shim (`swift/common.swift`, the status codes and helpers
//! every shim file shares; `swift/mlkem.swift`, the ML-KEM functions;
//! `swift/mldsa.swift`, the ML-DSA functions) into one static library on macOS
//! and iOS, and sets `cfg(hiss_apple_shim)`. Every other build is
//! software-only.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Every Swift source of the shim, compiled together in one `swiftc` call.
const SHIM: [&str; 3] = [
    "swift/common.swift",
    "swift/mlkem.swift",
    "swift/mldsa.swift",
];

/// One Apple platform this crate builds the shim for.
struct Platform {
    sdk: &'static str,
    os: &'static str,
    var: &'static str,
    suffix: &'static str,
}

fn main() {
    println!("cargo::rustc-check-cfg=cfg(hiss_apple_shim)");
    for file in SHIM {
        println!("cargo::rerun-if-changed={file}");
    }
    println!("cargo::rerun-if-changed=build.rs");
    for var in [
        "DOCS_RS",
        "MACOSX_DEPLOYMENT_TARGET",
        "IPHONEOS_DEPLOYMENT_TARGET",
        "DEVELOPER_DIR",
    ] {
        println!("cargo::rerun-if-env-changed={var}");
    }

    let os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target = env::var("TARGET").unwrap_or_default();
    let apple = os == "macos" || os == "ios";

    if env::var_os("DOCS_RS").is_some() {
        if apple {
            println!(
                "cargo::warning=DOCS_RS is set: building hiss-apple software-only (no Secure Enclave)"
            );
        }
        return;
    }
    if !apple {
        return;
    }
    if target.starts_with("arm64e") {
        println!(
            "cargo::warning=hiss-apple: {target} is not supported; building software-only (no Secure Enclave)"
        );
        return;
    }

    let target_env = match env::var("CARGO_CFG_TARGET_ENV") {
        Ok(v) if !v.is_empty() => v,
        _ => env::var("CARGO_CFG_TARGET_ABI").unwrap_or_default(),
    };
    let platform = match (os.as_str(), target_env.as_str()) {
        ("macos", "") => Platform {
            sdk: "macosx",
            os: "macos",
            var: "MACOSX_DEPLOYMENT_TARGET",
            suffix: "",
        },
        ("ios", "") => Platform {
            sdk: "iphoneos",
            os: "ios",
            var: "IPHONEOS_DEPLOYMENT_TARGET",
            suffix: "",
        },
        ("ios", "sim") => Platform {
            sdk: "iphonesimulator",
            os: "ios",
            var: "IPHONEOS_DEPLOYMENT_TARGET",
            suffix: "-simulator",
        },
        ("macos" | "ios", other) => {
            println!(
                "cargo::warning=hiss-apple: {target} ({other}) is not supported; building software-only (no Secure Enclave)"
            );
            return;
        }
        _ => return,
    };

    // The shim is compiled with Xcode's swiftc and SDKs, which exist only on a
    // Mac. Cross-compiling from another host fails here rather than at the
    // `xcrun` lookup below, whose advice (install Xcode) cannot apply.
    let host = env::var("HOST").unwrap_or_default();
    if !host.contains("-apple-darwin") {
        panic!(
            "hiss-apple: building the Secure Enclave shim for {target} needs a macOS host with Xcode; this host is {host:?}. To build software-only (no Secure Enclave) from this host, override this crate's build script with an empty `[target.{target}.hiss_apple_shim]` table in .cargo/config.toml"
        );
    }

    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let swift_arch = match arch.as_str() {
        "aarch64" => "arm64",
        "x86_64" => "x86_64",
        other => panic!("hiss-apple: unsupported Apple architecture {other:?} ({target})"),
    };

    // rustc reads the deployment-target variable itself and raises it to the
    // target's minimum; this is the value the final link uses.
    let effective = deployment_target(&target, platform.var);
    let floor = match (platform.os, swift_arch) {
        ("macos", "x86_64") => (10, 15),
        ("macos", _) => (11, 0),
        _ => (13, 0),
    };
    let Some(version) = parse_version(&effective) else {
        panic!(
            "hiss-apple: cannot read the deployment target {effective:?} for {target}; check {}",
            platform.var
        );
    };
    if version < floor {
        let remedy = if platform.os == "macos" {
            "MACOSX_DEPLOYMENT_TARGET=10.15 (or later)"
        } else {
            "IPHONEOS_DEPLOYMENT_TARGET=13.0 (or later)"
        };
        panic!(
            "hiss-apple: the deployment target for {target} is {effective}, below {}.{}; set {remedy}",
            floor.0, floor.1
        );
    }
    let triple = format!(
        "{swift_arch}-apple-{}{effective}{}",
        platform.os, platform.suffix
    );

    let out = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let tmp = out.join("swift-tmp");
    std::fs::create_dir_all(&tmp).expect("create the swift-tmp directory");

    let remedy = format!(
        "install Xcode 26 or later and select it (xcode-select or DEVELOPER_DIR){}",
        if platform.os == "ios" {
            "; iOS builds also need the iOS platform (Xcode Settings > Components, or `xcodebuild -downloadPlatform iOS`)"
        } else {
            ""
        }
    );
    let Some(swiftc) = xcrun(&tmp, platform.sdk, "--find", "swiftc") else {
        panic!(
            "hiss-apple: cannot find swiftc for the {} SDK: {remedy}",
            platform.sdk
        );
    };
    let Some(sdk_path) = xcrun(&tmp, platform.sdk, "--show-sdk-path", "") else {
        panic!("hiss-apple: cannot find the {} SDK: {remedy}", platform.sdk);
    };
    let sdk_version = xcrun(&tmp, platform.sdk, "--show-sdk-version", "").unwrap_or_default();
    match parse_version(&sdk_version) {
        Some((major, _)) if major >= 26 => {}
        _ => panic!(
            "hiss-apple: the {} SDK is {sdk_version:?}; SDK 26 or later is required ({remedy}; older Command Line Tools do not build this crate)",
            platform.sdk
        ),
    }

    let lib = out.join("libhiss_apple_shim.a");
    let status = Command::new(&swiftc)
        .env_remove("TOOLCHAINS")
        .env("TMPDIR", &tmp)
        .args(["-sdk", &sdk_path, "-target", &triple])
        .args(["-parse-as-library", "-emit-library", "-static", "-O"])
        .args(["-module-name", "HissAppleShim", "-swift-version", "6"])
        // No Swift compatibility libraries: lets a non-Swift final link (Xcode app without Swift sources, plain clang) succeed.
        .args(["-runtime-compatibility-version", "none"])
        .arg("-module-cache-path")
        .arg(out.join("swift-module-cache"))
        .arg("-o")
        .arg(&lib)
        .args(SHIM)
        .status()
        .unwrap_or_else(|e| panic!("hiss-apple: cannot run {swiftc}: {e}"));
    assert!(
        status.success(),
        "hiss-apple: swiftc failed for {triple} ({status})"
    );

    println!("cargo::rustc-link-search=native={}", out.display());
    println!("cargo::rustc-link-lib=static=hiss_apple_shim");
    for framework in ["CryptoKit", "Foundation", "Security", "LocalAuthentication"] {
        println!("cargo::rustc-link-lib=framework={framework}");
    }
    println!("cargo::rustc-cfg=hiss_apple_shim");
}

/// `$RUSTC --print deployment-target --target $TARGET`, the text after `=`
/// on the first line of its output.
fn deployment_target(target: &str, var: &str) -> String {
    let rustc = env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned());
    let output = Command::new(&rustc)
        .env_remove("TOOLCHAINS")
        .args(["--print", "deployment-target", "--target", target])
        .output()
        .unwrap_or_else(|e| panic!("hiss-apple: cannot run {rustc}: {e}"));
    if !output.status.success() {
        panic!(
            "hiss-apple: `{rustc} --print deployment-target --target {target}` failed ({}); check {var}",
            output.status
        );
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .lines()
        .next()
        .and_then(|line| line.split_once('='))
        .map(|(_, value)| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| {
            panic!("hiss-apple: rustc printed no deployment target for {target}; check {var}")
        })
}

/// `xcrun --sdk {sdk} {flag} [{arg}]`, trimmed stdout, `None` on failure.
fn xcrun(tmp: &Path, sdk: &str, flag: &str, arg: &str) -> Option<String> {
    let mut command = Command::new("xcrun");
    command
        .env_remove("TOOLCHAINS")
        .env("TMPDIR", tmp)
        .args(["--sdk", sdk, flag]);
    if !arg.is_empty() {
        command.arg(arg);
    }
    let output = command.output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    (!text.is_empty()).then_some(text)
}

/// `major.minor[.patch]` as numbers, for comparison as a tuple.
fn parse_version(v: &str) -> Option<(u32, u32)> {
    let mut parts = v.trim().split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = match parts.next() {
        Some(m) => m.parse().ok()?,
        None => 0,
    };
    Some((major, minor))
}
