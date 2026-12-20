mod signing;

use std::{
    env, fs, io,
    path::{Path, PathBuf},
    process::Command,
};

const TARGET: &str = "x86_64-pc-windows-msvc";
const KIT: &str = "10.0.26100.0";

fn run(command: &mut Command) -> io::Result<()> {
    let status = command.status()?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "{} returned {status}",
            command.get_program().to_string_lossy()
        )));
    }
    Ok(())
}

fn clang() -> io::Result<PathBuf> {
    if let Some(path) = env::var_os("LIBCLANG_PATH") {
        return Ok(path.into());
    }
    let output =
        Command::new(r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe")
            .args([
                "-latest",
                "-products",
                "*",
                "-find",
                r"VC\Tools\Llvm\x64\bin\libclang.dll",
                "-utf8",
            ])
            .output()?;
    let dll = PathBuf::from(String::from_utf8_lossy(&output.stdout).trim());
    if !dll.is_file() {
        return Err(io::Error::other(
            "set LIBCLANG_PATH to the LLVM x64 bin directory",
        ));
    }
    Ok(dll.parent().unwrap().to_owned())
}

fn cargo(action: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO"));
    cmd.args([action, "--locked", "--target", TARGET]);
    cmd
}

fn main() -> io::Result<()> {
    env::set_current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap())?;
    let action = env::args().nth(1).unwrap_or_default();
    let target = env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| "target".into());
    let kits = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10");
    let bin = kits.join("bin").join(KIT);
    let signed = action == "test-sign";
    let check = match action.as_str() {
        "verify" => return signing::verify(&bin, &target.join("test-signed")),
        "build" | "package" | "test-sign" => false,
        "check" => true,
        _ => {
            return Err(io::Error::other(
                "usage: cargo xtask build | check | package | test-sign | verify",
            ));
        }
    };
    let mut driver = cargo(if check { "clippy" } else { "build" });
    driver
        .args(["--release", "-p", "morvay"])
        .env("LIBCLANG_PATH", clang()?)
        .env("RUSTFLAGS", "-C target-feature=+crt-static");
    if check {
        driver.args(["--", "-D", "warnings"]);
    }
    run(&mut driver)?;
    let inf = Path::new("driver/morvay.inf");
    run(
        Command::new(kits.join("Tools").join(KIT).join("x64/InfVerif.exe"))
            .arg("/w")
            .arg(inf),
    )?;
    if check {
        run(&mut cargo("test"))?;
        run(cargo("clippy").args(["--all-targets", "--", "-D", "warnings"]))?;
        return run(Command::new(env!("CARGO")).args(["fmt", "--all", "--check"]));
    }
    run(cargo("build")
        .env("RUSTFLAGS", "-C target-feature=+crt-static")
        .args([
            "--release",
            "-p",
            "TryPullCookie",
            "-p",
            "TryPullCookieService",
        ]))?;
    let source = target.join(TARGET).join("release");
    let label = if signed { "test-signed" } else { "lab" };
    let out = target.join(label);
    fs::create_dir_all(&out)?;
    let cat = out.join("morvay.cat");
    if cat.exists() {
        fs::remove_file(&cat)?;
    }
    fs::copy(source.join("morvay.dll"), out.join("morvay.sys"))?;
    fs::copy(inf, out.join("morvay.inf"))?;
    for exe in ["TryPullCookie.exe", "TryPullCookieService.exe"] {
        fs::copy(source.join(exe), out.join(exe))?;
    }
    let apis = kits
        .join("build")
        .join(KIT)
        .join("universalDDIs/x64/UniversalDDIs.xml");
    run(Command::new(bin.join("x64/ApiValidator.exe"))
        .arg(format!("-BinaryPath:{}", out.join("morvay.sys").display()))
        .arg(format!("-SupportedApiXmlFiles:{}", apis.display())))?;
    run(Command::new(out.join("TryPullCookie.exe")).arg("selftest"))?;
    let key = if signed {
        let key = signing::TestKey::generate(&out)?;
        for file in [
            "morvay.sys",
            "TryPullCookie.exe",
            "TryPullCookieService.exe",
        ] {
            key.sign(&bin, &out.join(file))?;
        }
        Some(key)
    } else {
        None
    };
    run(Command::new(bin.join("x86/Inf2Cat.exe"))
        .arg(format!(
            "/driver:{}",
            out.canonicalize()?
                .display()
                .to_string()
                .trim_start_matches(r"\\?\")
        ))
        .arg("/os:10_GE_X64"))?;
    if !cat.is_file() {
        return Err(io::Error::other("missing catalog"));
    }
    if let Some(key) = key {
        key.sign(&bin, &cat)?;
        key.remove()?;
        println!("[  OK  ] Created a locally signed test package. Windows trust is unverified.");
    } else {
        println!(
            "[  OK  ] Created unsigned lab build in {} with a sample altitude.",
            out.display()
        );
    }
    if action == "package" || signed {
        let mut archive = Command::new("tar.exe");
        archive
            .arg("-a")
            .arg("-cf")
            .arg(target.join(format!("TryPullCookie-{label}.zip")))
            .arg("-C")
            .arg(&out)
            .args([
                "morvay.inf",
                "morvay.cat",
                "morvay.sys",
                "TryPullCookie.exe",
                "TryPullCookieService.exe",
            ]);
        if signed {
            archive.arg("test.cer");
        }
        run(&mut archive)?;
    }
    Ok(())
}
