#![forbid(unsafe_code)]

//! Pure-`std` build script that compiles and links the Windows PE application icon
//! (`assets/pony-vesper.ico`) into `pony-vesper-desktop.exe` and `pony-vesper.exe`
//! on MSVC Windows targets without adding any external build dependencies.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=windows/pony-vesper.rc");
    println!("cargo:rerun-if-changed=../../assets/pony-vesper.ico");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os != "windows" || target_env != "msvc" || env::var_os("CARGO_FEATURE_CLI").is_none()
    {
        return;
    }

    let Some(manifest_dir) = env::var_os("CARGO_MANIFEST_DIR").map(PathBuf::from) else {
        println!("cargo:warning=CARGO_MANIFEST_DIR missing; skipping Windows icon embedding");
        return;
    };
    let Some(out_dir) = env::var_os("OUT_DIR").map(PathBuf::from) else {
        println!("cargo:warning=OUT_DIR missing; skipping Windows icon embedding");
        return;
    };

    let rc_file = manifest_dir.join("windows").join("pony-vesper.rc");
    let assets_dir = manifest_dir.join("..").join("..").join("assets");
    let ico_file = assets_dir.join("pony-vesper.ico");
    if !rc_file.is_file() || !ico_file.is_file() {
        println!("cargo:warning=Windows icon resource files not found; skipping embedding");
        return;
    }

    let Some(rc_exe) = find_rc_exe(env::consts::ARCH) else {
        println!(
            "cargo:warning=rc.exe not found in PATH or Windows Kits; building without embedded icon"
        );
        return;
    };

    let res_file = out_dir.join("pony-vesper.res");
    let status = Command::new(&rc_exe)
        .arg("/nologo")
        .arg("/I")
        .arg(&assets_dir)
        .arg("/fo")
        .arg(&res_file)
        .arg(&rc_file)
        .status();

    match status {
        Ok(s) if s.success() => {
            let res_arg = res_file.display().to_string();
            if env::var_os("CARGO_FEATURE_CLI").is_some() {
                println!("cargo:rustc-link-arg-bin=pony-vesper={res_arg}");
                if env::var_os("CARGO_FEATURE_GPUI_NATIVE").is_some() {
                    println!("cargo:rustc-link-arg-bin=pony-vesper-desktop={res_arg}");
                }
            }
        }
        Ok(s) => {
            println!("cargo:warning=rc.exe exited with status {s}; building without embedded icon");
        }
        Err(e) => {
            println!("cargo:warning=failed to run rc.exe ({e}); building without embedded icon");
        }
    }
}

fn find_rc_exe(target_arch: &str) -> Option<PathBuf> {
    if Command::new("rc.exe")
        .arg("/?")
        .output()
        .map(|o| o.status.success() || !o.stdout.is_empty() || !o.stderr.is_empty())
        .unwrap_or(false)
    {
        return Some(PathBuf::from("rc.exe"));
    }

    let arch_dir = match target_arch {
        "aarch64" => "arm64",
        "x86" => "x86",
        _ => "x64",
    };

    for env_key in ["ProgramFiles(x86)", "ProgramFiles"] {
        let Some(root) = env::var_os(env_key).map(PathBuf::from) else {
            continue;
        };
        let kits_bin = root.join("Windows Kits").join("10").join("bin");
        if let Some(found) = find_latest_rc_in_kits(&kits_bin, arch_dir) {
            return Some(found);
        }
    }
    None
}

fn find_latest_rc_in_kits(kits_bin: &Path, arch_dir: &str) -> Option<PathBuf> {
    let entries = std::fs::read_dir(kits_bin).ok()?;
    let mut versions: Vec<(String, PathBuf)> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let name = e.file_name().to_str()?.to_string();
            let candidate = e.path().join(arch_dir).join("rc.exe");
            candidate.is_file().then_some((name, candidate))
        })
        .collect();
    versions.sort_by(|a, b| compare_dot_version(&a.0, &b.0));
    versions.pop().map(|(_, path)| path)
}

fn compare_dot_version(a: &str, b: &str) -> std::cmp::Ordering {
    let mut ia = a.split('.').map(|s| s.parse::<u64>().unwrap_or(0));
    let mut ib = b.split('.').map(|s| s.parse::<u64>().unwrap_or(0));
    for _ in 0..4 {
        match ia.next().unwrap_or(0).cmp(&ib.next().unwrap_or(0)) {
            std::cmp::Ordering::Equal => continue,
            ord => return ord,
        }
    }
    a.cmp(b)
}
