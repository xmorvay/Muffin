use crate::{
    log::Level::{Fail, Ok as Pass},
    scm,
};
use shared::{Snapshot, windows::*};
use std::{io, ptr::null_mut, thread, time::Duration};
use windows_sys::Win32::{Storage::InstallableFileSystems::*, System::Services::SERVICE_RUNNING};

fn attached() -> Result<(), u32> {
    let mut buffer = [0u64; 512];
    let mut bytes = 0;
    let mut handle = null_mut();
    let hr = unsafe {
        FilterInstanceFindFirst(
            DRIVER,
            InstanceBasicInformation,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &mut bytes,
            &mut handle,
        )
    };
    if hr < 0 {
        return Err(hr as u32);
    }
    unsafe {
        FilterInstanceFindClose(handle);
    }
    Ok(())
}

pub fn inspect(verbose: bool) -> io::Result<Snapshot> {
    let mut pid = 0;
    let mut ready = true;
    for (name, label, service) in [
        (DRIVER, "muffin.sys minifilter", false),
        (SERVICE, "Muffin service", true),
    ] {
        match scm::status(name)? {
            Some(info) if info.dwCurrentState == SERVICE_RUNNING => {
                if verbose {
                    Pass.log(format!("{label} is running"));
                }
                if service {
                    pid = info.dwProcessId;
                }
            }
            value => {
                let reason = match value {
                    None => "not installed",
                    Some(info) if info.dwWin32ExitCode == 577 => {
                        "blocked by Windows signature policy (error 577)"
                    }
                    _ => "not running",
                };
                if verbose {
                    Fail.log(format!("{label} is {reason}"));
                }
                ready = false;
            }
        }
    }
    if !ready {
        return Err(io::Error::other("Cannot confirm session protection"));
    }
    attached()
        .map_err(|hr| io::Error::other(format!("Cannot confirm a filter instance (0x{hr:08x})")))?;
    let data = Report::read(pid)
        .map_err(|_| io::Error::other("No current driver report"))?
        .snapshot;
    if verbose {
        Pass.log("Located an attached minifilter instance");
        Pass.log("Received a current driver report");

        for &(browser, _) in shared::profiles::ROOTS {
            if shared::profiles::enabled(data.policy, browser) {
                Pass.log(format!("Enabled {browser:?} profile rules"));
            }
        }
        if data.overflow != 0 {
            Fail.log("Browser tracking capacity exceeded");
        }
        if data.trusted != 0 {
            Pass.log("Lab probe authorized");
        }
        if data.name_misses > 0 || data.context_errors > 0 {
            Fail.log(format!(
                "Recorded {} opens with unresolved paths and {} stream context errors",
                data.name_misses, data.context_errors
            ));
        }
    }
    Ok(data)
}

pub fn monitor() -> io::Result<()> {
    let mut previous = inspect(true)?;
    loop {
        thread::sleep(Duration::from_secs(1));
        let current = inspect(false)?;
        for (now, old, level, text) in [
            (
                current.denied,
                previous.denied,
                Fail,
                "File access denied (0xc0000022)",
            ),
            (
                current.restricted,
                previous.restricted,
                Fail,
                "Process handle rights reduced",
            ),
            (
                current.low_signing_level,
                previous.low_signing_level,
                Fail,
                "Low or unknown image signing level",
            ),
            (
                current.context_errors,
                previous.context_errors,
                Fail,
                "Stream context error",
            ),
            (
                current.name_misses,
                previous.name_misses,
                Fail,
                "File opened without a resolved path",
            ),
            (
                current.allowed,
                previous.allowed,
                Pass,
                "Authorized fixture open",
            ),
        ] {
            if now > old {
                level.log(format!("{text} x{}", now - old));
            }
        }
        previous = current;
    }
}
