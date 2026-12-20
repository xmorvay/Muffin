use crate::run;
use std::{
    env, fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub struct TestKey {
    path: PathBuf,
    password: String,
}

fn random_hex() -> io::Result<String> {
    let output = Command::new("openssl")
        .args(["rand", "-hex", "24"])
        .output()?;
    let value = String::from_utf8_lossy(&output.stdout);
    let value = value.trim();
    if !output.status.success()
        || value.len() != 48
        || !value.bytes().all(|c| c.is_ascii_hexdigit())
    {
        return Err(io::Error::other("OpenSSL random generation failed"));
    }
    Ok(value.to_owned())
}

impl TestKey {
    pub fn generate(out: &Path) -> io::Result<Self> {
        let cert = out.join("test.cer");
        let request = Command::new("openssl")
            .args([
                "req",
                "-config",
                "-",
                "-new",
                "-x509",
                "-newkey",
                "rsa:3072",
                "-noenc",
                "-sha256",
                "-days",
                "7",
                "-subj",
                "/CN=TryPullCookie Lab Only",
                "-addext",
                "basicConstraints=critical,CA:FALSE",
                "-addext",
                "keyUsage=critical,digitalSignature",
                "-addext",
                "extendedKeyUsage=codeSigning",
                "-keyout",
                "-",
                "-outform",
                "PEM",
                "-out",
            ])
            .arg(&cert)
            .output()?;
        if !request.status.success() {
            return Err(io::Error::other(
                String::from_utf8_lossy(&request.stderr).into_owned(),
            ));
        }
        let key = Self {
            path: env::temp_dir().join(format!("{}.pfx", random_hex()?)),
            password: random_hex()?,
        };
        let mut export = Command::new("openssl")
            .args(["pkcs12", "-export"])
            .args(["-passout", "env:LAB_PASSWORD", "-out"])
            .arg(&key.path)
            .env("LAB_PASSWORD", &key.password)
            .stdin(Stdio::piped())
            .spawn()?;
        let mut stdin = export.stdin.take().unwrap();
        let result = stdin
            .write_all(&request.stdout)
            .and_then(|_| stdin.write_all(&fs::read(cert)?));
        drop(stdin);
        let status = export.wait()?;
        result?;
        if !status.success() {
            return Err(io::Error::other("OpenSSL test key export failed"));
        }
        Ok(key)
    }

    pub fn sign(&self, bin: &Path, file: &Path) -> io::Result<()> {
        let mut tool = Command::new(bin.join("x64/signtool.exe"));
        tool.args(["sign", "/fd", "SHA256", "/f"])
            .arg(&self.path)
            .arg("/p")
            .arg(&self.password);
        if file.extension().is_some_and(|ext| ext == "sys") {
            tool.arg("/ph");
        }
        run(tool.arg(file))
    }

    pub fn remove(mut self) -> io::Result<()> {
        fs::remove_file(&self.path)?;
        self.path.clear();
        Ok(())
    }
}

impl Drop for TestKey {
    fn drop(&mut self) {
        if !self.path.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub fn verify(bin: &Path, out: &Path) -> io::Result<()> {
    let mut failures = 0;
    for (policy, file, catalog) in [
        ("/pa", "TryPullCookie.exe", false),
        ("/pa", "TryPullCookieService.exe", false),
        ("/kp", "morvay.sys", false),
        ("/kp", "morvay.cat", false),
        ("/kp", "morvay.sys", true),
        ("/kp", "morvay.inf", true),
    ] {
        let mut tool = Command::new(bin.join("x64/signtool.exe"));
        tool.args(["verify", "/v", "/debug", policy]);
        if catalog {
            tool.arg("/c").arg(out.join("morvay.cat"));
        }
        if !tool.arg(out.join(file)).status()?.success() {
            failures += 1;
        }
    }
    if failures > 0 {
        return Err(io::Error::other(format!(
            "{failures} SignTool policy checks failed or returned warnings"
        )));
    }
    Ok(())
}
