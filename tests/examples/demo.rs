//! Interactive, read-only proof for the disposable browser QA guest.
#[path = "../../src/log.rs"]
mod log;

use log::Level::{Fail, Ok as Pass};
use shared::{
    profiles::{self, Browser},
    windows::Report,
};
use std::{
    fs,
    path::Path,
    process::{Command, ExitCode},
    thread,
    time::{Duration, Instant},
};

fn check() -> Result<(), String> {
    let guest = Command::new("powershell.exe").args(["-NoProfile","-NonInteractive","-Command",r#"
        $ErrorActionPreference='Stop'
        $system=Get-CimInstance Win32_ComputerSystem
        if($env:COMPUTERNAME -ne 'MUFFIN-W11' -or $system.Manufacturer -ne 'Microsoft Corporation' -or
           $system.Model -ne 'Virtual Machine' -or (Get-CimInstance Win32_NetworkAdapter -Filter 'PhysicalAdapter=True')) {exit 1}
        (Get-Process -Name muffin-service).Id
    "#]).output().map_err(|e|e.to_string())?;
    if !guest.status.success() {
        return Err("Expected the isolated Windows 11 test guest and a running service".into());
    }
    let pid = String::from_utf8_lossy(&guest.stdout)
        .trim()
        .parse::<u32>()
        .map_err(|_| "Service unavailable")?;
    let report = || {
        Report::read(pid)
            .map(|r| r.snapshot)
            .map_err(|e| e.to_string())
    };
    let initial = report()?;
    let groups = Command::new("whoami.exe")
        .arg("/groups")
        .output()
        .map_err(|e| e.to_string())?;
    let ids = String::from_utf8_lossy(&groups.stdout);
    let role = if ids.contains("S-1-16-12288") {
        "Elevated administrator"
    } else if ids.contains("S-1-16-8192") && !ids.contains("S-1-5-32-544") {
        "Standard user"
    } else {
        "Unelevated account"
    };
    Pass.log(format!("Windows 11  ~  {role}"));
    Pass.log("Received a current driver report");
    let control = Path::new(r"C:\MuffinLab\control.sqlite");
    drop(fs::File::open(control).map_err(|e| format!("Control file unavailable ({e})"))?);
    Pass.log("Opened the unprotected control file");
    let root = Path::new(r"C:\Users\MuffinQA\AppData");
    for &(browser, folder) in profiles::ROOTS {
        let area = match browser {
            Browser::Opera | Browser::OperaGx | Browser::Firefox => "Roaming",
            _ => "Local",
        };
        let file = if browser == Browser::Firefox {
            r"muffin.default\cookies.sqlite"
        } else {
            r"Default\Network\Cookies"
        };
        let path = root.join(area).join(folder).join(file);
        let label = match browser {
            Browser::OperaGx => "Opera GX".to_string(),
            _ => format!("{browser:?}"),
        };
        if !profiles::enabled(initial.policy, browser) {
            return Err(format!("{label} rules are inactive"));
        }
        let exists = fs::read_dir(path.parent().unwrap())
            .map_err(|e| format!("{label} test directory unavailable ({e})"))?
            .filter_map(Result::ok)
            .any(|item| Some(item.file_name().as_os_str()) == path.file_name());
        if !exists {
            return Err(format!("Missing {label} test database"));
        }
        match fs::File::open(&path) {
            Err(e) if e.raw_os_error() == Some(5) => {
                Pass.log(format!("{label:<10}  Access denied"))
            }
            Err(e) => return Err(format!("Unexpected {label} open error ({e})")),
            Ok(_) => return Err(format!("{label} database was accessible")),
        }
        thread::sleep(Duration::from_millis(390));
    }
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        let current = report()?;
        if current.policy != initial.policy || current.overflow > 0 {
            return Err("Browser policy changed".into());
        }
        if current.denied >= initial.denied + profiles::ROOTS.len() as u64 {
            Pass.log("Confirmed seven denied opens and a matching counter increase");
            if current.name_misses != 0 || current.context_errors != 0 {
                return Err(format!(
                    "Volume diagnostics ~ unresolved opens {} / context errors {}",
                    current.name_misses, current.context_errors
                ));
            }
            return Ok(());
        }
        if Instant::now() >= until {
            return Err("Driver counter did not confirm the denied opens".into());
        }
        thread::sleep(Duration::from_millis(200));
    }
}
fn main() -> ExitCode {
    let _console = log::Console::open();
    match check() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            Fail.log(e);
            ExitCode::FAILURE
        }
    }
}
