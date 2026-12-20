mod browsers;
use shared::{Snapshot, VERSION, windows::*};
use std::{
    env,
    ffi::c_void,
    fs::OpenOptions,
    io,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr::{addr_of, addr_of_mut, null, null_mut},
    sync::atomic::{AtomicBool, Ordering},
};
use windows_sys::Win32::{
    Foundation::*,
    Storage::InstallableFileSystems::*,
    System::{IO::*, Services::*, Threading::CreateEventW},
};

static STOP: AtomicBool = AtomicBool::new(false);

#[repr(C)]
#[derive(Default)]
struct Message {
    header: FILTER_MESSAGE_HEADER,
    snapshot: Snapshot,
}

#[repr(C)]
struct Reply {
    header: FILTER_REPLY_HEADER,
    authorization: u64,
}

fn receive(port: HANDLE, event: HANDLE) -> io::Result<Message> {
    let mut message = Message::default();
    let mut io = OVERLAPPED {
        hEvent: event,
        ..Default::default()
    };
    let size = size_of::<Message>() as u32;
    unsafe {
        let request = addr_of_mut!(io);
        let status = FilterGetMessage(port, addr_of_mut!(message).cast(), size, request);
        if status != 0 && status != 0x800703e5u32 as i32 {
            return Err(io::Error::other("Port disconnected"));
        }
        let mut bytes = 0;
        if GetOverlappedResultEx(port, request, &mut bytes, 3000, 0) == 0 {
            let error = io::Error::last_os_error();
            CancelIoEx(port, request);
            GetOverlappedResult(port, request, &mut bytes, 1);
            return Err(error);
        }
        if bytes != size || message.snapshot.version != VERSION {
            return Err(io::Error::other("Invalid driver message"));
        }
    }
    Ok(message)
}

fn serve(probe: bool, live: bool) -> io::Result<()> {
    let exe = env::current_exe()?;
    let verified =
        (probe || live) && exe == Path::new(INSTALL).join("muffin-service.exe") && signed(&exe);
    let policy = if live && verified {
        browsers::discover()
    } else {
        0
    };
    let name = wide(shared::PORT);
    let mut port = null_mut();
    if unsafe { FilterConnectCommunicationPort(name.as_ptr(), 0, null(), 0, null(), &mut port) }
        != 0
    {
        return Err(io::Error::other("Port unavailable"));
    }
    let port = unsafe { OwnedHandle::from_raw_handle(port) };
    let event = unsafe { CreateEventW(null(), 1, 0, null()) };
    if event.is_null() {
        return Err(io::Error::last_os_error());
    }
    let event = unsafe { OwnedHandle::from_raw_handle(event) };
    let mut fixture = None;
    while !STOP.load(Ordering::Acquire) {
        let msg = receive(port.as_raw_handle(), event.as_raw_handle())?;
        let reply = Reply {
            header: FILTER_REPLY_HEADER {
                Status: 0,
                MessageId: msg.header.MessageId,
            },
            authorization: if probe && verified { VERSION } else { policy },
        };
        if unsafe {
            FilterReplyMessage(
                port.as_raw_handle(),
                addr_of!(reply).cast(),
                size_of::<Reply>() as u32,
            )
        } != 0
        {
            return Err(io::Error::other("Reply failed"));
        }
        Report::publish(msg.snapshot)?;
        if probe && verified && msg.snapshot.trusted == 1 && fixture.is_none() {
            // open only the lab fixture for attributes and keep its stream alive
            fixture = Some(
                OpenOptions::new()
                    .access_mode(0x80)
                    .custom_flags(0x00200000)
                    .open(PROBE)?,
            );
        }
    }
    Ok(())
}

unsafe extern "system" fn control(code: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    match code {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => STOP.store(true, Ordering::Release),
        SERVICE_CONTROL_INTERROGATE => (),
        _ => return ERROR_CALL_NOT_IMPLEMENTED,
    }
    0
}

unsafe extern "system" fn start(count: u32, args: *mut *mut u16) {
    let handle = unsafe { RegisterServiceCtrlHandlerExW(SERVICE, Some(control), null()) };
    if handle.is_null() {
        return;
    }
    let flag = |name: &str| {
        count == 2
            && unsafe {
                let arg = *args.add(1);
                !arg.is_null()
                    && wide(name)
                        .iter()
                        .enumerate()
                        .all(|(i, &c)| *arg.add(i) == c)
            }
    };
    let probe = flag("--probe");
    let live = flag("--browsers");
    let mut status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: SERVICE_RUNNING,
        dwControlsAccepted: SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
        ..Default::default()
    };
    if unsafe { SetServiceStatus(handle, &status) } == 0 {
        return;
    }
    let result = serve(probe, live);
    status.dwControlsAccepted = 0;
    status.dwCurrentState = SERVICE_STOPPED;
    if result.is_err() && !STOP.load(Ordering::Acquire) {
        status.dwWin32ExitCode = ERROR_SERVICE_NOT_ACTIVE;
    }
    unsafe {
        SetServiceStatus(handle, &status);
    }
}

fn main() -> io::Result<()> {
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: SERVICE.cast_mut(),
            lpServiceProc: Some(start),
        },
        Default::default(),
    ];
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
