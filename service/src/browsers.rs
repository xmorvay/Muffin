use shared::{profiles::*, windows::*};
use std::path::Path;
use windows_sys::Win32::{
    Foundation::*, Storage::FileSystem::QueryDosDeviceW, System::Diagnostics::ToolHelp::*,
};

fn running() -> Option<Vec<String>> {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut names = Vec::new();
        let mut more = Process32FirstW(snapshot, &mut entry);
        while more != 0 {
            let end = entry
                .szExeFile
                .iter()
                .position(|v| *v == 0)
                .unwrap_or(entry.szExeFile.len());
            names.push(String::from_utf16_lossy(&entry.szExeFile[..end]));
            more = Process32NextW(snapshot, &mut entry);
        }
        let done = GetLastError() == ERROR_NO_MORE_FILES;
        CloseHandle(snapshot);
        (done && !names.is_empty()).then_some(names)
    }
}

pub fn discover() -> u64 {
    let mut device = [0u16; 256];
    let len = unsafe { QueryDosDeviceW(wide("C:").as_ptr(), device.as_mut_ptr(), 256) };
    if len == 0 {
        return 0;
    }
    let end = device.iter().position(|v| *v == 0).unwrap_or(256);
    let Some((volume, _)) = volume(&device[..end]) else {
        return 0;
    };
    let Some(active) = running() else { return 0 };
    let mut slots = 0;
    for (dir_index, dir) in DIRECTORIES.iter().enumerate() {
        for (index, &(_, relative, company)) in IMAGES.iter().enumerate() {
            let path = Path::new(r"C:\").join(dir).join(relative);
            if active.iter().any(|n| {
                path.file_name()
                    .is_some_and(|v| v.eq_ignore_ascii_case(n.as_str()))
            }) {
                continue;
            }
            let expected = Path::new(r"\\?\C:\").join(dir).join(relative);
            if path
                .canonicalize()
                .is_ok_and(|real| real.as_os_str().eq_ignore_ascii_case(expected.as_os_str()))
                && publisher(&path, company)
            {
                slots |= 1 << (dir_index * IMAGES.len() + index);
            }
        }
    }
    policy(volume, slots)
}
