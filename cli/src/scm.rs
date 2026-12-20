use shared::windows::*;
use std::{
    env, io,
    path::{Path, PathBuf},
    ptr::{addr_of, addr_of_mut, null, null_mut},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Devices::DeviceAndDriverInstallation::{DiInstallDriverW, DiUninstallDriverW},
    Foundation::ERROR_SERVICE_DOES_NOT_EXIST,
    System::Services::*,
};

struct Handle(SC_HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

fn check(value: i32) -> io::Result<()> {
    if value == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

impl Handle {
    fn new(handle: SC_HANDLE) -> io::Result<Self> {
        check(i32::from(!handle.is_null()))?;
        Ok(Self(handle))
    }

    fn manager(access: u32) -> io::Result<Self> {
        Self::new(unsafe { OpenSCManagerW(null(), null(), access) })
    }

    fn open(name: *const u16, access: u32) -> io::Result<Self> {
        let manager = Self::manager(SC_MANAGER_CONNECT)?;
        Self::new(unsafe { OpenServiceW(manager.0, name, access | SERVICE_QUERY_STATUS) })
    }

    fn state(&self) -> io::Result<SERVICE_STATUS_PROCESS> {
        let mut info = SERVICE_STATUS_PROCESS::default();
        let mut bytes = 0;
        check(unsafe {
            QueryServiceStatusEx(
                self.0,
                SC_STATUS_PROCESS_INFO,
                addr_of_mut!(info).cast(),
                size_of_val(&info) as u32,
                &mut bytes,
            )
        })?;
        Ok(info)
    }

    fn change(&self, start: bool, probe: bool) -> io::Result<()> {
        let final_state = if start {
            SERVICE_RUNNING
        } else {
            SERVICE_STOPPED
        };
        if self.state()?.dwCurrentState == final_state {
            return Ok(());
        }
        if start {
            let arg = wide("--probe");
            check(unsafe {
                StartServiceW(
                    self.0,
                    u32::from(probe),
                    if probe { &arg.as_ptr() } else { null() },
                )
            })?;
        } else {
            check(unsafe {
                ControlService(self.0, SERVICE_CONTROL_STOP, &mut SERVICE_STATUS::default())
            })?;
        }
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            let info = self.state()?;
            if info.dwCurrentState == final_state {
                return Ok(());
            }
            if start && info.dwCurrentState == SERVICE_STOPPED {
                return Err(io::Error::other(format!(
                    "Service stopped with error {}",
                    info.dwWin32ExitCode
                )));
            }
            thread::sleep(Duration::from_millis(150));
        }
        Err(io::Error::other("Service transition timed out"))
    }
}

pub fn status(name: *const u16) -> io::Result<Option<SERVICE_STATUS_PROCESS>> {
    match Handle::open(name, 0) {
        Ok(handle) => handle.state().map(Some),
        Err(e) if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => Ok(None),
        Err(e) => Err(e),
    }
}

pub fn change(start: bool, probe: bool) -> io::Result<()> {
    let access = if start { SERVICE_START } else { SERVICE_STOP };
    let names = if start {
        [(DRIVER, false), (SERVICE, probe)]
    } else {
        [(SERVICE, false), (DRIVER, false)]
    };
    for (name, argument) in names {
        if !start && status(name)?.is_none() {
            continue;
        }
        Handle::open(name, access)?.change(start, argument)?;
    }
    Ok(())
}

fn package() -> io::Result<PathBuf> {
    let root = Path::new(INSTALL);
    if env::current_exe()?.parent() != Some(root)
        || root.canonicalize()? != Path::new(r"\\?\C:\Program Files\TryPullCookie")
    {
        return Err(io::Error::other(
            "Run the lab package from C:\\Program Files\\TryPullCookie",
        ));
    }
    Ok(root.join("morvay.inf"))
}

pub fn install() -> io::Result<bool> {
    let inf = wide(package()?);
    let exe = Path::new(INSTALL).join("TryPullCookieService.exe");
    if !signed(&exe) || exe.symlink_metadata()?.is_symlink() {
        return Err(io::Error::other("Service signature verification failed"));
    }
    if status(SERVICE)?.is_some() || status(DRIVER)?.is_some() {
        return Err(io::Error::other("A service is already installed"));
    }
    let manager = Handle::manager(SC_MANAGER_CREATE_SERVICE)?;
    let path = wide(format!("\"{}\"", exe.display()));
    let dependencies = wide("morvay\0");
    let service = Handle::new(unsafe {
        CreateServiceW(
            manager.0,
            SERVICE,
            SERVICE,
            SERVICE_CHANGE_CONFIG | 0x10000,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL,
            path.as_ptr(),
            null(),
            null_mut(),
            dependencies.as_ptr(),
            null(),
            null(),
        )
    })?;
    let sid = SERVICE_SID_INFO {
        dwServiceSidType: SERVICE_SID_TYPE_UNRESTRICTED,
    };
    let mut reboot = 0;
    let result = check(unsafe {
        ChangeServiceConfig2W(
            service.0,
            SERVICE_CONFIG_SERVICE_SID_INFO,
            addr_of!(sid).cast(),
        )
    })
    .and_then(|_| check(unsafe { DiInstallDriverW(null_mut(), inf.as_ptr(), 0, &mut reboot) }));
    if result.is_err() {
        check(unsafe { DeleteService(service.0) })?;
    }
    result.map(|_| reboot != 0)
}

pub fn uninstall() -> io::Result<bool> {
    let inf = wide(package()?);
    change(false, false)?;
    let mut reboot = 0;
    if status(DRIVER)?.is_some() {
        check(unsafe { DiUninstallDriverW(null_mut(), inf.as_ptr(), 0, &mut reboot) })?;
    }
    if status(SERVICE)?.is_some() {
        let service = Handle::open(SERVICE, 0x10000)?;
        check(unsafe { DeleteService(service.0) })?;
    }
    Ok(reboot != 0)
}
