mod support;

use shared::{
    Snapshot,
    windows::{INSTALL, PROBE, Report, SERVICE},
};
use std::{
    env, fs,
    io::ErrorKind,
    path::Path,
    process::Command,
    ptr::{addr_of_mut, null},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::System::Services::*;

fn guest(elevated: bool) {
    assert_eq!(env::var("MUFFIN_GUEST").as_deref(), Ok("isolated-hyper-v"));
    // Generation 1 guests can lack the BIOS SystemProductName registry value.
    let output = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            r#"
            $ErrorActionPreference = 'Stop'
            $system = Get-CimInstance Win32_ComputerSystem
            $guest = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters'
            if ($system.Manufacturer -ne 'Microsoft Corporation' -or
                $system.Model -ne 'Virtual Machine' -or
                [guid]$guest.VirtualMachineId -eq [guid]::Empty -or
                (Get-CimInstance Win32_NetworkAdapter -Filter 'PhysicalAdapter=True')) {
                throw 'Expected an isolated Hyper-V guest'
            }
            "#,
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "Hyper-V isolation check failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let groups = Command::new("whoami.exe")
        .args(["/groups", "/fo", "csv", "/nh"])
        .output()
        .unwrap();
    assert!(groups.status.success());
    let groups = String::from_utf8_lossy(&groups.stdout);
    assert_eq!(
        groups.contains("\"S-1-5-32-544\""),
        elevated,
        "unexpected administrator membership"
    );
    let integrity = if elevated {
        "\"S-1-16-12288\""
    } else {
        "\"S-1-16-8192\""
    };
    assert!(groups.contains(integrity), "unexpected integrity level");
}

fn service() -> SERVICE_STATUS_PROCESS {
    let mut info = SERVICE_STATUS_PROCESS::default();
    let mut bytes = 0;
    unsafe {
        let manager = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        assert!(!manager.is_null());
        let service = OpenServiceW(manager, SERVICE, SERVICE_QUERY_STATUS);
        CloseServiceHandle(manager);
        assert!(!service.is_null());
        let result = QueryServiceStatusEx(
            service,
            SC_STATUS_PROCESS_INFO,
            addr_of_mut!(info).cast(),
            size_of_val(&info) as u32,
            &mut bytes,
        );
        CloseServiceHandle(service);
        assert_ne!(result, 0);
    }
    info
}

fn wait_for(mut condition: impl FnMut() -> bool, failure: &str) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !condition() {
        assert!(Instant::now() < deadline, "{failure}");
        thread::sleep(Duration::from_millis(200));
    }
}

fn snapshot() -> Option<Snapshot> {
    let status = service();
    if status.dwCurrentState != SERVICE_RUNNING || status.dwProcessId == 0 {
        return None;
    }
    Report::read(status.dwProcessId).ok().map(|r| r.snapshot)
}

fn expect_denials(minimum: u64) {
    wait_for(
        || snapshot().is_some_and(|data| data.denied >= minimum),
        "kernel denial count did not reach the expected value",
    );
}

fn cli(args: &[&str]) {
    assert!(
        Command::new(Path::new(INSTALL).join("muffin.exe"))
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
    guest(true);
    assert_eq!(service().dwCurrentState, SERVICE_STOPPED);
    let root = Path::new(r"C:\MuffinLab");
    fs::create_dir(root).unwrap();
    support::create(Path::new(PROBE));
    let control = root.join("control.sqlite");
    support::create(&control);
    let alias = root.join("alias.sqlite");
    fs::hard_link(PROBE, &alias).unwrap();
    fs::File::open(PROBE).unwrap();
    fs::File::open(&alias).unwrap();
    cli(&["start", "--probe"]);
    cli(&["status"]);
    let initial = snapshot().unwrap();
    assert_eq!(initial.trusted, 1);
    assert!(initial.allowed > 0);
    assert_eq!(initial.context_errors, 0);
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
    expect_denials(initial.denied + 401);
    assert!(
        Command::new("sc.exe")
            .args(["stop", "MuffinService"])
            .status()
            .unwrap()
            .success()
    );
    wait_for(
        || service().dwCurrentState == SERVICE_STOPPED,
        "service did not stop",
    );
    denied();
    assert!(
        Command::new("sc.exe")
            .args(["start", "MuffinService"])
            .status()
            .unwrap()
            .success()
    );
    wait_for(
        || snapshot().is_some_and(|data| data.trusted == 0 && data.denied >= initial.denied + 402),
        "service restart did not restore reporting without probe access",
    );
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
    guest(false);
    fs::File::open(r"C:\MuffinLab\control.sqlite").unwrap();
    let initial = snapshot().unwrap();
    denied();
    expect_denials(initial.denied + 1);
}

#[test]
#[ignore = "run in an isolated guest before and after activating the minifilter"]
fn open_latency() {
    guest(true);
    let path = env::temp_dir().join(format!("muffin-perf-{}.tmp", std::process::id()));
    fs::File::create_new(&path).unwrap();
    let mut nanos = Vec::with_capacity(20_000);
    for i in 0..21_000 {
        let start = Instant::now();
        drop(fs::File::open(&path).unwrap());
        if i >= 1_000 {
            nanos.push(start.elapsed().as_nanos())
        }
    }
    fs::remove_file(&path).unwrap();
    nanos.sort_unstable();
    println!(
        "Open/close, n=20000, median={} ns, p95={} ns, p99={} ns",
        nanos[9999], nanos[18999], nanos[19799]
    );
}
