use crate::{check, files, process, sys::*, unicode};
use core::{
    ptr::{addr_of_mut, null_mut},
    sync::atomic::{AtomicPtr, Ordering::*},
};
use shared::Snapshot;

static SERVER: AtomicPtr<_FLT_PORT> = AtomicPtr::new(null_mut());
static THREAD: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(null_mut());
static mut STOP: KEVENT = unsafe { core::mem::zeroed() };
static mut CLIENT: PFLT_PORT = null_mut();

unsafe extern "C" fn connect(
    client: PFLT_PORT,
    _: PVOID,
    _: PVOID,
    length: u32,
    cookie: *mut PVOID,
) -> NTSTATUS {
    if length != 0 {
        return wdk_sys::STATUS_INVALID_PARAMETER;
    }
    let owner = match unsafe { process::validate_client() } {
        Ok(process) => process,
        Err(status) => return status,
    };
    unsafe {
        *cookie = null_mut();
        CLIENT = client;
        process::connect(owner);
    }
    0
}

unsafe extern "C" fn disconnect(_: PVOID) {
    unsafe {
        process::disconnect();
        FltCloseClientPort(crate::FILTER.load(Acquire), addr_of_mut!(CLIENT));
    }
}

fn snapshot() -> Snapshot {
    Snapshot {
        version: shared::VERSION,
        policy: process::policy(),
        overflow: process::OVERFLOW.load(Relaxed),
        denied: files::DENIED.load(Relaxed),
        restricted: process::RESTRICTED.load(Relaxed),
        images: process::IMAGES.load(Relaxed),
        low_signing_level: process::LOW.load(Relaxed),
        name_misses: files::MISSES.load(Relaxed),
        context_errors: files::ERRORS.load(Relaxed),
        trusted: u64::from(process::authorized()),
        allowed: files::ALLOWED.load(Relaxed),
        browsers: files::BROWSERS.load(Relaxed),
    }
}

unsafe extern "C" fn publish(filter: PVOID) {
    loop {
        let mut interval = LARGE_INTEGER {
            QuadPart: -10_000_000,
        };
        if unsafe {
            KeWaitForSingleObject(
                addr_of_mut!(STOP).cast(),
                _KWAIT_REASON::Executive,
                0,
                0,
                &mut interval,
            )
        } != wdk_sys::STATUS_TIMEOUT
        {
            break;
        }
        let id = process::session();
        if id == 0 {
            continue;
        }
        let mut data = snapshot();
        let mut reply = 0u64;
        let mut size = size_of::<u64>() as u32;
        let mut timeout = LARGE_INTEGER {
            QuadPart: -5_000_000,
        };
        let result = unsafe {
            FltSendMessage(
                filter.cast(),
                addr_of_mut!(CLIENT),
                addr_of_mut!(data).cast(),
                size_of::<Snapshot>() as u32,
                addr_of_mut!(reply).cast(),
                &mut size,
                &mut timeout,
            )
        };
        process::authorize(id, result == 0 && shared::valid_reply(size, reply));
        if result == 0 && size == 8 && shared::profiles::valid_policy(reply) {
            process::activate(id, reply);
        }
    }
    unsafe {
        let _ = PsTerminateSystemThread(0);
    }
}

pub unsafe fn open(filter: PFLT_FILTER) -> Result<(), NTSTATUS> {
    // service sid for muffinservice
    let mut sid = [
        0x601u32, 0x05000000, 80, 2579899819, 1667292628, 2556426445, 83418641, 1463199282,
    ];
    let mut acl = [0u64; 12];
    let mut descriptor = [0u64; 8];
    let security = descriptor.as_mut_ptr().cast();
    let mut name_buffer = [0u16; 32];
    let mut name = unicode(shared::PORT, &mut name_buffer);
    let mut attrs = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        ObjectName: &mut name,
        Attributes: OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: security,
        ..Default::default()
    };
    unsafe {
        let list = acl.as_mut_ptr().cast();
        check(RtlCreateSecurityDescriptor(security, 1))?;
        check(RtlCreateAcl(list, size_of_val(&acl) as u32, 2))?;
        check(RtlAddAccessAllowedAce(
            list,
            2,
            FLT_PORT_ALL_ACCESS,
            sid.as_mut_ptr().cast(),
        ))?;
        check(RtlSetDaclSecurityDescriptor(security, 1, list, 0))?;
        let mut server = null_mut();
        check(FltCreateCommunicationPort(
            filter,
            &mut server,
            &mut attrs,
            null_mut(),
            Some(connect),
            Some(disconnect),
            None,
            1,
        ))?;
        SERVER.store(server, Release);
        KeInitializeEvent(addr_of_mut!(STOP), _EVENT_TYPE::NotificationEvent, 0);
        let mut thread = null_mut();
        check(PsCreateSystemThread(
            &mut thread,
            THREAD_ALL_ACCESS,
            null_mut(),
            null_mut(),
            null_mut(),
            Some(publish),
            filter.cast(),
        ))?;
        THREAD.store(thread, Release);
    }
    Ok(())
}

pub unsafe fn close() {
    unsafe {
        let server = SERVER.swap(null_mut(), AcqRel);
        if !server.is_null() {
            FltCloseCommunicationPort(server);
        }
        let thread = THREAD.swap(null_mut(), AcqRel);
        if !thread.is_null() {
            KeSetEvent(addr_of_mut!(STOP), 0, 0);
            let _ = ZwWaitForSingleObject(thread, 0, null_mut());
            let _ = ZwClose(thread);
        }
    }
}
