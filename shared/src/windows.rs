use crate::Snapshot;
use std::string::String;
use std::{
    ffi::OsStr,
    fs::File,
    io,
    os::windows::{ffi::OsStrExt, io::AsRawHandle},
    path::Path,
    ptr::{addr_of, addr_of_mut, null, null_mut},
    vec::Vec,
};
use windows_sys::{
    Win32::{
        Security::WinTrust::*,
        System::{Registry::*, SystemInformation::GetTickCount64},
    },
    core::w,
};

pub const SERVICE: *const u16 = w!("MuffinService");
pub const DRIVER: *const u16 = w!("muffin");
pub const REGISTRY: *const u16 = w!("SOFTWARE\\Muffin");
pub const INSTALL: &str = r"C:\Program Files\Muffin";
pub const PROBE: &str = r"C:\MuffinLab\Google\Chrome\User Data\Default\Network\Cookies";

pub fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain([0]).collect()
}

pub fn signed(path: &Path) -> bool {
    verify(path, None)
}
pub fn publisher(path: &Path, name: &str) -> bool {
    verify(path, Some(name))
}
fn verify(path: &Path, expected: Option<&str>) -> bool {
    let Ok(file) = File::open(path) else {
        return false;
    };
    let name = wide(path);
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: name.as_ptr(),
        hFile: file.as_raw_handle(),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        dwStateAction: WTD_STATEACTION_VERIFY,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut info },
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    if expected.is_some() {
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
    }
    unsafe {
        let ok = WinVerifyTrust(null_mut(), &mut action, addr_of_mut!(data).cast()) == 0
            && expected.is_none_or(|name| signer(&data).as_deref() == Some(name));
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(null_mut(), &mut action, addr_of_mut!(data).cast());
        ok
    }
}
fn signer(data: &WINTRUST_DATA) -> Option<String> {
    use windows_sys::Win32::Security::Cryptography::*;
    unsafe {
        let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
        provider.as_ref()?;
        let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
        signer.as_ref()?;
        let cert = WTHelperGetProvCertFromChain(signer, 0).as_ref()?.pCert;
        cert.as_ref()?;
        let mut buf = [0u16; 256];
        let len = CertGetNameStringW(
            cert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            null(),
            buf.as_mut_ptr(),
            buf.len() as u32,
        );
        (len > 1).then(|| String::from_utf16_lossy(&buf[..len as usize - 1]))
    }
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct Report {
    pub snapshot: Snapshot,
    pub tick: u64,
    pub pid: u64,
}

impl Report {
    pub fn publish(snapshot: Snapshot) -> io::Result<()> {
        let report = Report {
            snapshot,
            tick: unsafe { GetTickCount64() },
            pid: std::process::id().into(),
        };
        let mut key = null_mut();
        unsafe {
            result(RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                REGISTRY,
                0,
                null(),
                REG_OPTION_VOLATILE,
                KEY_SET_VALUE,
                null(),
                &mut key,
                null_mut(),
            ))?;
            let status = RegSetValueExW(
                key,
                w!("Status"),
                0,
                REG_BINARY,
                addr_of!(report).cast(),
                size_of::<Self>() as u32,
            );
            RegCloseKey(key);
            result(status)
        }
    }

    pub fn read(pid: u32) -> io::Result<Self> {
        let mut report = Self::default();
        let mut bytes = size_of::<Self>() as u32;
        unsafe {
            result(RegGetValueW(
                HKEY_LOCAL_MACHINE,
                REGISTRY,
                w!("Status"),
                RRF_RT_REG_BINARY,
                null_mut(),
                addr_of_mut!(report).cast(),
                &mut bytes,
            ))?;
        }
        if bytes as usize != size_of::<Self>()
            || report.snapshot.version != crate::VERSION
            || report.pid != u64::from(pid)
            || unsafe { GetTickCount64() }.wrapping_sub(report.tick) > 4000
        {
            return Err(io::Error::other("Stale or incompatible service report"));
        }
        Ok(report)
    }
}

fn result(status: u32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}
