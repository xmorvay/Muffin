#![no_std]

extern crate wdk_panic;

#[allow(warnings)]
mod sys {
    include!(concat!(env!("OUT_DIR"), "/filter.rs"));
}

mod files;
mod port;
mod process;

fn unicode(value: &str, buffer: &mut [u16]) -> UNICODE_STRING {
    let mut length = 0;
    for (slot, c) in buffer.iter_mut().zip(value.encode_utf16()) {
        *slot = c;
        length += 2;
    }
    UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: buffer.as_mut_ptr(),
    }
}

fn check(status: NTSTATUS) -> Result<(), NTSTATUS> {
    if status < 0 { Err(status) } else { Ok(()) }
}

use core::{
    ptr::null_mut,
    sync::atomic::{AtomicPtr, Ordering},
};
use sys::*;

static FILTER: AtomicPtr<_FLT_FILTER> = AtomicPtr::new(null_mut());

unsafe extern "C" fn attach(
    _: PCFLT_RELATED_OBJECTS,
    _: u32,
    device: u32,
    fs: FLT_FILESYSTEM_TYPE,
) -> NTSTATUS {
    if device == FILE_DEVICE_DISK_FILE_SYSTEM && fs == _FLT_FILESYSTEM_TYPE::FLT_FSTYPE_NTFS {
        0
    } else {
        wdk_sys::STATUS_FLT_DO_NOT_ATTACH
    }
}

unsafe extern "C" fn unload(_: u32) -> NTSTATUS {
    let filter = FILTER.load(Ordering::Acquire);
    if !filter.is_null() {
        unsafe {
            port::close();
            process::unregister();
            FltUnregisterFilter(filter);
            process::disconnect();
        }
        FILTER.store(null_mut(), Ordering::Release);
    }
    0
}

#[unsafe(no_mangle)]
unsafe extern "system" fn DriverEntry(driver: PDRIVER_OBJECT, _: PUNICODE_STRING) -> NTSTATUS {
    let operations = [
        FLT_OPERATION_REGISTRATION {
            MajorFunction: IRP_MJ_CREATE as u8,
            PreOperation: Some(files::before),
            PostOperation: Some(files::after),
            ..Default::default()
        },
        FLT_OPERATION_REGISTRATION {
            MajorFunction: 0x80,
            ..Default::default()
        },
    ];
    let contexts = [
        FLT_CONTEXT_REGISTRATION {
            ContextType: FLT_STREAM_CONTEXT as u16,
            Size: 1,
            PoolTag: u32::from_le_bytes(*b"nffM"),
            ..Default::default()
        },
        FLT_CONTEXT_REGISTRATION {
            ContextType: FLT_CONTEXT_END as u16,
            ..Default::default()
        },
    ];
    let registration = FLT_REGISTRATION {
        Size: size_of::<FLT_REGISTRATION>() as u16,
        Version: FLT_REGISTRATION_VERSION as u16,
        OperationRegistration: operations.as_ptr(),
        ContextRegistration: contexts.as_ptr(),
        FilterUnloadCallback: Some(unload),
        InstanceSetupCallback: Some(attach),
        ..Default::default()
    };
    let mut filter = null_mut();
    let status = unsafe { FltRegisterFilter(driver, &registration, &mut filter) };
    if status < 0 {
        return status;
    }
    FILTER.store(filter, Ordering::Release);
    let status = unsafe {
        process::register()
            .and_then(|_| port::open(filter))
            .and_then(|_| check(FltStartFiltering(filter)))
            .err()
            .unwrap_or(0)
    };
    if status < 0 {
        unsafe { unload(0) };
    }
    status
}
