use shared::windows::*;
use std::{
    env, fs, io,
    path::{Path, PathBuf},
    ptr::{addr_of, addr_of_mut, null, null_mut},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Devices::DeviceAndDriverInstallation::{DiInstallDriverW, DiUninstallDriverW},
    Foundation::ERROR_SERVICE_DOES_NOT_EXIST,
    System::{Registry::*, Services::*},
};
use windows_sys::core::w;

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

    fn change(&self, start: bool, argument: Option<&str>) -> io::Result<()> {
        let final_state = if start {
            SERVICE_RUNNING
        } else {
            SERVICE_STOPPED
        };
        if self.state()?.dwCurrentState == final_state {
            return Ok(());
        }
        if start {
            let arg = wide(argument.unwrap_or_default());
            let argv = [arg.as_ptr()];
            check(unsafe {
                StartServiceW(
                    self.0,
                    u32::from(argument.is_some()),
                    if argument.is_some() {
                        argv.as_ptr()
                    } else {
                        null()
                    },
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

pub fn change(start: bool, argument: Option<&str>) -> io::Result<()> {
    let access = if start { SERVICE_START } else { SERVICE_STOP };
    let names = if start {
        [(DRIVER, None), (SERVICE, argument)]
    } else {
        [(SERVICE, None), (DRIVER, None)]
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
        || root.canonicalize()? != Path::new(r"\\?\C:\Program Files\Muffin")
    {
        return Err(io::Error::other(
            "Run the lab package from C:\\Program Files\\Muffin",
        ));
    }
    Ok(root.join("muffin.inf"))
}

pub fn install() -> io::Result<bool> {
    let inf = wide(package()?);
    let exe = Path::new(INSTALL).join("muffin-service.exe");
    if !signed(&exe) || exe.symlink_metadata()?.is_symlink() {
        return Err(io::Error::other("Service signature verification failed"));
    }
    if status(SERVICE)?.is_some() || status(DRIVER)?.is_some() {
        return Err(io::Error::other("A service is already installed"));
    }
    let manager = Handle::manager(SC_MANAGER_CREATE_SERVICE)?;
    let path = wide(format!("\"{}\"", exe.display()));
    let dependencies = wide("muffin\0");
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

fn driver_store_path(image: &str) -> Option<PathBuf> {
    let image = image.to_ascii_lowercase();
    let relative = image.strip_prefix(r"\systemroot\system32\driverstore\filerepository\")?;
    let hash = relative
        .strip_prefix("muffin.inf_amd64_")?
        .strip_suffix(r"\muffin.sys")?;
    if hash.len() != 16 || !hash.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(Path::new(r"C:\Windows\System32\DriverStore\FileRepository").join(relative))
}

fn installed_image() -> io::Result<PathBuf> {
    let mut buffer = [0u16; 512];
    let mut length = size_of_val(&buffer) as u32;
    let error = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!(r"SYSTEM\CurrentControlSet\Services\muffin"),
            w!("ImagePath"),
            RRF_RT_REG_EXPAND_SZ | RRF_RT_REG_SZ | RRF_NOEXPAND,
            null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut length,
        )
    };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    driver_store_path(&String::from_utf16_lossy(&buffer[..end]))
        .ok_or_else(|| io::Error::other("Unexpected Muffin driver path"))
}

pub fn uninstall() -> io::Result<bool> {
    let inf = wide(package()?);
    let image = if let Some(info) = status(DRIVER)? {
        let image = installed_image()?;
        if info.dwServiceType != SERVICE_FILE_SYSTEM_DRIVER
            || fs::read(&image)? != fs::read(Path::new(INSTALL).join("muffin.sys"))?
        {
            return Err(io::Error::other(
                "Installed driver does not match this package",
            ));
        }
        Some(image)
    } else {
        None
    };
    change(false, None)?;
    let mut reboot = 0;
    if let Some(image) = image {
        check(unsafe { DiUninstallDriverW(null_mut(), inf.as_ptr(), 0, &mut reboot) })?;
        // Server 2022 can remove the INF and binary but leave the stopped service.
        if reboot == 0 && status(DRIVER)?.is_some() {
            let driver = Handle::open(DRIVER, 0x10000)?;
            let state = driver.state()?;
            if state.dwServiceType != SERVICE_FILE_SYSTEM_DRIVER
                || state.dwCurrentState != SERVICE_STOPPED
                || installed_image()? != image
                || image.try_exists()?
            {
                return Err(io::Error::other("Driver registration still in use"));
            }
            check(unsafe { DeleteService(driver.0) })?;
        }
    }
    if status(SERVICE)?.is_some() {
        let service = Handle::open(SERVICE, 0x10000)?;
        check(unsafe { DeleteService(service.0) })?;
    }
    Ok(reboot != 0)
}

#[test]
fn only_muffin_driver_store_images_match() {
    let base = r"\SystemRoot\System32\DriverStore\FileRepository\muffin.inf_amd64_";
    assert!(driver_store_path(&format!(r"{base}ff95389f76ec74cf\muffin.sys")).is_some());
    for tail in [
        r"ff95389f76ec74cf\other.sys",
        r"ff95389f76ec74cf\..\muffin.sys",
        r"ff95389f76ec74cg\muffin.sys",
        r"ff95389f\muffin.sys",
    ] {
        assert!(driver_store_path(&format!("{base}{tail}")).is_none());
    }
}
