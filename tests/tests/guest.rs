mod support;

use shared::windows::{INSTALL, PROBE};
use std::{env, fs, io::ErrorKind, path::Path, process::Command, thread, time::Duration};

fn guest() {
    assert_eq!(
        env::var("TRYPULLCOOKIE_GUEST").as_deref(),
        Ok("isolated-hyper-v")
    );
    let output = Command::new("reg.exe")
        .args([
            "query",
            r"HKLM\HARDWARE\DESCRIPTION\System\BIOS",
            "/v",
            "SystemProductName",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success()
            && String::from_utf8_lossy(&output.stdout).contains("Virtual Machine")
    );
}

fn cli(args: &[&str]) {
    assert!(
        Command::new(Path::new(INSTALL).join("TryPullCookie.exe"))
            .args(args)
            .status()
            .unwrap()
            .success()
    );
}

fn denied() {
    let error = fs::File::open(PROBE).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::PermissionDenied);
    assert_eq!(error.raw_os_error(), Some(5));
}

#[test]
#[ignore = "requires an isolated guest and the installed signed package"]
fn elevated_lifecycle() {
    guest();
    let root = Path::new(r"C:\TryPullCookieLab");
    fs::create_dir(root).unwrap();
    support::create(Path::new(PROBE));
    let control = root.join("control.sqlite");
    support::create(&control);
    let alias = root.join("alias.sqlite");
    fs::hard_link(PROBE, &alias).unwrap();
    fs::File::open(PROBE).unwrap();
    cli(&["start", "--probe"]);
    cli(&["status"]);
    fs::File::open(&control).unwrap();
    assert_eq!(fs::File::open(alias).unwrap_err().raw_os_error(), Some(5));
    thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..50 {
                    denied();
                }
            });
        }
    });
    assert!(
        Command::new("sc.exe")
            .args(["stop", "TryPullCookie"])
            .status()
            .unwrap()
            .success()
    );
    for _ in 0..30 {
        if Command::new("sc.exe")
            .args(["start", "TryPullCookie"])
            .status()
            .unwrap()
            .success()
        {
            break;
        }
        thread::sleep(Duration::from_millis(250));
    }
    thread::sleep(Duration::from_secs(3));
    cli(&["status"]);
    denied();
    cli(&["stop"]);
    fs::File::open(PROBE).unwrap();
    cli(&["start"]);
    denied();
}

#[test]
#[ignore = "run from a standard account after the elevated guest test"]
fn standard_account() {
    guest();
    fs::File::open(r"C:\TryPullCookieLab\control.sqlite").unwrap();
    denied();
}
