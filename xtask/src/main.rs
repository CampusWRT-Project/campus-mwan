use std::env;
use std::path::Path;
use std::process::{Command, ExitCode};

#[derive(PartialEq)]
enum Profile {
    Debug,
    Release,
}

fn build_ebpf(profile: Profile) -> Result<(), String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .ok_or("xtask manifest has no parent directory")?;
    let ebpf_dir = root.join("mwan-ebpf");
    let toolchain = env::var("EBPF_TOOLCHAIN").unwrap_or_else(|_| "nightly-2025-12-01".to_string());
    if toolchain != "nightly-2025-12-01" {
        return Err("unqualified eBPF toolchain".into());
    }
    let target = match env::var_os("CARGO_TARGET_DIR") {
        Some(path) if !path.is_empty() => std::path::absolute(path).map_err(|e| e.to_string())?,
        Some(_) => return Err("empty CARGO_TARGET_DIR".into()),
        None => ebpf_dir.join("target"),
    };
    let mut cmd = Command::new("cargo");
    cmd.current_dir(&ebpf_dir)
        .env("CARGO_TARGET_DIR", &target)
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env("RUSTFLAGS", "-C target-cpu=v3")
        .args([
            &format!("+{toolchain}"),
            "build",
            "--locked",
            "--target=bpfel-unknown-none",
            "-Z",
            "build-std=core",
        ]);
    if profile == Profile::Release {
        cmd.arg("--release");
    }
    let st = cmd.status().map_err(|e| format!("spawn failed: {e}"))?;
    if !st.success() {
        return Err(format!("mwan-ebpf build exited with {st}"));
    }
    if profile == Profile::Release {
        let built = target.join("bpfel-unknown-none/release/mwan-ebpf");
        let openwrt_dir = root.join("openwrt/campus-mwan/files");
        let dest = openwrt_dir.join("mwan-ebpf");
        std::fs::copy(&built, &dest)
            .map_err(|e| format!("copy {} to {} failed: {e}", built.display(), dest.display()))?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let profile = if args.iter().any(|a| a == "--release") {
        Profile::Release
    } else {
        Profile::Debug
    };
    let sub = args.first().map(String::as_str).unwrap_or("build-ebpf");
    let res = match sub {
        "build-ebpf" => build_ebpf(profile),
        other => Err(format!("unknown subcommand: {other}")),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xtask error: {e}");
            ExitCode::FAILURE
        }
    }
}
