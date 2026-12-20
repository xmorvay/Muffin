use std::{env, fs, io, path::PathBuf, process::Command};

fn main() -> io::Result<()> {
    let icon = "docs/muffin.ico";
    println!("cargo::rerun-if-changed={icon}");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let script = out.join("muffin.rc");
    let resource = out.join("muffin.res");
    fs::write(&script, format!("1 ICON \"{icon}\"\n"))?;
    let compiler = PathBuf::from(env::var_os("ProgramFiles(x86)").unwrap())
        .join(r"Windows Kits\10\bin\10.0.26100.0\x64\rc.exe");
    let status = Command::new(compiler)
        .args(["/nologo", "/fo"])
        .arg(&resource)
        .arg(script)
        .status()?;
    if !status.success() {
        return Err(io::Error::other("Failed to compile the Muffin icon"));
    }
    println!("cargo::rustc-link-arg-bin=muffin={}", resource.display());
    Ok(())
}
