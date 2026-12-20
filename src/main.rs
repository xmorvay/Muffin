mod integrity;
mod log;
mod scm;

use log::Level::{Fail, Ok as Pass};
use shared::{
    profiles::{Browser, ROOTS, protected},
    windows::signed,
};
use std::{env, io, process::ExitCode, thread, time::Duration};

fn selftest() -> io::Result<()> {
    let classify = |path: &str| protected(&path.encode_utf16().collect::<Vec<_>>());
    let mut databases = Vec::new();
    for &(browser, root) in ROOTS {
        let file = match browser {
            Browser::Firefox => r"fixture\cookies.sqlite",
            Browser::Opera | Browser::OperaGx => r"Network\Cookies",
            _ => r"Default\Network\Cookies",
        };
        let path = format!(r"\MuffinLab\{root}\{file}");
        if classify(&path) != Some(browser) {
            return Err(io::Error::other("Browser profile rule failed"));
        }
        databases.push((browser, path));
    }
    Pass.log(format!(
        "Matched {} browser profile layouts",
        databases.len()
    ));
    for (browser, path) in databases {
        for suffix in ["-journal", "-wal", "-shm"] {
            if classify(&format!("{path}{suffix}")) != Some(browser) {
                return Err(io::Error::other("SQLite sidecar rule failed"));
            }
        }
    }
    Pass.log("Matched SQLite journals, WAL and SHM files");
    for folder in ["Local Storage", "Session Storage"] {
        let file = format!(r"\MuffinLab\Google\Chrome\User Data\Default\{folder}\CURRENT");
        if classify(&file) != Some(Browser::Chrome) {
            return Err(io::Error::other("Storage path rule failed"));
        }
    }
    Pass.log("Verified local and session storage paths");
    for root in [r"\Users\Test", r"\MuffinLab2"] {
        if classify(&format!(
            r"{root}\Google\Chrome\User Data\Default\Network\Cookies"
        ))
        .is_some()
        {
            return Err(io::Error::other("Profile directory boundary check failed"));
        }
    }
    Pass.log("Checked profile directory boundaries");
    if shared::restrict_handle(0x7a) != 0x10 {
        return Err(io::Error::other("Unexpected process access mask"));
    }
    Pass.log("Verified the process handle access mask");
    if shared::valid_reply(1, shared::VERSION) || !shared::valid_reply(8, shared::VERSION) {
        return Err(io::Error::other("Invalid reply handling"));
    }
    Pass.log("Validated policy reply lengths");
    Ok(())
}

fn run() -> io::Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let command = args.first().map(String::as_str).unwrap_or("status");
    let probe = command == "start" && args.get(1).is_some_and(|v| v == "--probe");
    let live = command == "start" && args.get(1).is_some_and(|v| v == "--browsers");
    if args.len() > 1 + usize::from(probe || live) {
        return Err(io::Error::other("Unexpected arguments"));
    }
    match command {
        "install" | "uninstall" => {
            let reboot = if command == "install" {
                scm::install()?
            } else {
                scm::uninstall()?
            };
            if reboot {
                Pass.log("Applied package changes pending restart");
            } else if command == "install" {
                Pass.log("Installed the driver package and service");
            } else {
                Pass.log("Removed the driver package and service");
            }
        }
        "start" => {
            scm::change(true, args.get(1).map(String::as_str))?;
            for _ in 0..120 {
                if let Ok(data) = integrity::inspect(false)
                    && (!probe || data.trusted == 1 && data.allowed > 0)
                    && (!live || shared::profiles::valid_policy(data.policy))
                {
                    integrity::inspect(true)?;
                    return Ok(());
                }
                thread::sleep(Duration::from_millis(200));
            }
            if live {
                return Err(io::Error::other(
                    "No active browser policy. Stop Muffin, close browsers and check installed publishers",
                ));
            }
            return Err(io::Error::other("Startup verification failed"));
        }
        "stop" => {
            scm::change(false, None)?;
            Pass.log("Confirmed the driver and service are inactive");
        }
        "status" => {
            integrity::inspect(true)?;
        }
        "diagnostics" => {
            let root = env::current_exe()?.parent().unwrap().to_owned();
            for item in [
                "muffin.sys",
                "muffin.cat",
                "muffin.exe",
                "muffin-service.exe",
            ] {
                let path = root.join(item);
                if !path.is_file() {
                    Fail.log(format!("Missing package file {item}"));
                } else if signed(&path) {
                    Pass.log(format!("Verified Authenticode signature for {item}"));
                } else {
                    Fail.log(format!("Authenticode verification failed for {item}"));
                }
            }
            selftest()?;
            let data = integrity::inspect(true)?;
            Pass.log(format!(
                "Recorded {} denied opens, {} authorized opens, {} restricted handles and {} image loads",
                data.denied, data.allowed, data.restricted, data.images
            ));
            for &(browser, _) in shared::profiles::ROOTS {
                if data.browsers & (1 << browser as u8) != 0 {
                    Pass.log(format!("Observed a {browser:?} profile match"));
                }
            }
        }
        "monitor" => integrity::monitor()?,
        "selftest" => selftest()?,
        "help" | "--help" => println!(
            "muffin install | uninstall | start [--probe | --browsers] | stop | status | monitor | diagnostics | selftest"
        ),
        _ => return Err(io::Error::other("Unknown command")),
    }
    Ok(())
}

fn main() -> ExitCode {
    let _console = log::Console::open();
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if let Some(code) = error.raw_os_error() {
                match code {
                    577 => Fail.log("Windows rejected the image signature (error 577)"),
                    1060 => Fail.log("The requested service is not installed"),
                    5 => Fail.log("Access denied by Windows"),
                    _ => Fail.log(format!("Windows operation failed (0x{code:08x})")),
                }
            } else {
                Fail.log(error);
            }
            ExitCode::FAILURE
        }
    }
}
