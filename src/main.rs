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
    for &(browser, root) in ROOTS {
        let file = match browser {
            Browser::Firefox => r"fixture\cookies.sqlite-shm",
            Browser::Opera | Browser::OperaGx => r"Network\Cookies",
            _ => r"Default\Network\Cookies-wal",
        };
        if classify(&format!(r"\TryPullCookieLab\{root}\{file}")) != Some(browser) {
            return Err(io::Error::other("Profile policy mismatch"));
        }
    }
    Pass.log(format!(
        "Matched {} synthetic browser profiles",
        ROOTS.len()
    ));
    if classify(r"\Users\Test\Google\Chrome\User Data\Default\Network\Cookies").is_some() {
        return Err(io::Error::other("Profile outside the lab matched"));
    }
    Pass.log("Excluded the profile outside the lab");
    if shared::restrict_handle(0x7a) != 0x10 {
        return Err(io::Error::other("Unexpected process access mask"));
    }
    Pass.log("Verified the process access mask");
    if shared::valid_reply(1, shared::VERSION) || !shared::valid_reply(8, shared::VERSION) {
        return Err(io::Error::other("Invalid reply handling"));
    }
    Pass.log("Rejected a malformed policy reply");
    Ok(())
}

fn run() -> io::Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    let command = args.first().map(String::as_str).unwrap_or("status");
    let probe = command == "start" && args.get(1).is_some_and(|v| v == "--probe");
    if args.len() > 1 + usize::from(probe) {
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
                Pass.log("Package change accepted, restart required");
            } else {
                Pass.log(format!("Package {command} completed"));
            }
        }
        "start" => {
            scm::change(true, probe)?;
            for _ in 0..50 {
                if let Ok(data) = integrity::inspect(false)
                    && (!probe || data.trusted == 1 && data.allowed > 0)
                {
                    integrity::inspect(true)?;
                    return Ok(());
                }
                thread::sleep(Duration::from_millis(200));
            }
            return Err(io::Error::other("Startup verification failed"));
        }
        "stop" => {
            scm::change(false, false)?;
            Pass.log("Verified that lab protection is inactive");
        }
        "status" => {
            integrity::inspect(true)?;
        }
        "diagnostics" => {
            let root = env::current_exe()?.parent().unwrap().to_owned();
            for item in [
                "morvay.sys",
                "morvay.cat",
                "TryPullCookie.exe",
                "TryPullCookieService.exe",
            ] {
                let path = root.join(item);
                if !path.is_file() {
                    Fail.log(format!("{item} missing"));
                } else if signed(&path) {
                    Pass.log(format!("{item} signature verified"));
                } else {
                    Fail.log(format!("{item} signature unverified"));
                }
            }
            selftest()?;
            let data = integrity::inspect(true)?;
            Pass.log(format!(
                "Received counters for {} denials, {} allowed opens, {} handle reductions and {} images",
                data.denied, data.allowed, data.restricted, data.images
            ));
            for &(browser, _) in shared::profiles::ROOTS {
                if data.browsers & (1 << browser as u8) != 0 {
                    Pass.log(format!("Observed a {browser:?} fixture"));
                }
            }
        }
        "monitor" => integrity::monitor()?,
        "selftest" => selftest()?,
        "help" | "--help" => println!(
            "TryPullCookie install | uninstall | start [--probe] | stop | status | monitor | diagnostics | selftest"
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
                Fail.log(format!("Windows operation failed (0x{code:08x})"));
            } else {
                Fail.log(error);
            }
            ExitCode::FAILURE
        }
    }
}
