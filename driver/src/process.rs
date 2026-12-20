use crate::{sys::*, unicode};
use core::{
    ptr::null_mut,
    sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering::*},
};

static OWNER: AtomicPtr<_KPROCESS> = AtomicPtr::new(null_mut());
static SESSION: AtomicU64 = AtomicU64::new(0);
static NEXT: AtomicU64 = AtomicU64::new(1);
static AUTHORIZED: AtomicU64 = AtomicU64::new(0);
static CALLBACK: AtomicPtr<core::ffi::c_void> = AtomicPtr::new(null_mut());
static PROCESS_NOTIFY: AtomicBool = AtomicBool::new(false);
static IMAGE_NOTIFY: AtomicBool = AtomicBool::new(false);
pub static RESTRICTED: AtomicU64 = AtomicU64::new(0);
pub static IMAGES: AtomicU64 = AtomicU64::new(0);
pub static LOW: AtomicU64 = AtomicU64::new(0);

static POLICY: AtomicU64 = AtomicU64::new(0);
static POLICY_SESSION: AtomicU64 = AtomicU64::new(0);
pub static OVERFLOW: AtomicU64 = AtomicU64::new(0);

// Records are compared as opaque identities, never dereferenced. The process
// exit callback clears each slot before Windows can recycle the object.
static CLIENTS: [AtomicUsize; 256] = [const { AtomicUsize::new(0) }; 256];

pub fn policy() -> u64 {
    let id = session();
    if id == 0 || POLICY_SESSION.load(Acquire) != id {
        return 0;
    }
    POLICY.load(Acquire)
}
pub fn activate(id: u64, word: u64) {
    if session() == id && OVERFLOW.load(Relaxed) == 0 {
        POLICY.store(word, Release);
        POLICY_SESSION.store(id, Release);
    }
}
const ARMED: usize = 8;
pub fn family(process: PEPROCESS) -> usize {
    identity(process) & 7
}

// Let Windows finish process creation before reducing access. The launcher
// needs its initial process and thread handles during initialization.
pub fn arm(process: PEPROCESS, tag: usize) {
    let initial = process.addr() | tag;
    for slot in &CLIENTS {
        let current = slot.load(Acquire);
        if current == initial {
            let _ = slot.compare_exchange(initial, initial | ARMED, AcqRel, Acquire);
            return;
        }
        if current == initial | ARMED {
            return;
        }
    }
}
fn identity(process: PEPROCESS) -> usize {
    let address = process.addr();
    if address == 0 || policy() == 0 {
        return 0;
    }
    for slot in &CLIENTS {
        let v = slot.load(Acquire);
        if v & !15 == address {
            return v & 15;
        }
    }
    0
}
unsafe fn remember(process: PEPROCESS, word: u64) {
    use wdk_sys::ntddk::{ExFreePool, SeLocateProcessImageName};
    let mut name = null_mut();
    if unsafe { SeLocateProcessImageName(process.cast(), &mut name) } < 0 || name.is_null() {
        return;
    }
    let result = unsafe {
        let image = &*name;
        let path = if image.Buffer.is_null() || image.Length % 2 != 0 {
            &[]
        } else {
            core::slice::from_raw_parts(image.Buffer, usize::from(image.Length / 2))
        };
        let result = shared::profiles::browser_image(path, word);
        ExFreePool(name.cast());
        result
    };
    if let Some(browser) = result {
        let tag = browser as usize + 1;
        if process.addr() & 15 == 0
            && CLIENTS.iter().any(|slot| {
                slot.compare_exchange(0, process.addr() | tag, AcqRel, Acquire)
                    .is_ok()
            })
        {
            return;
        }
        OVERFLOW.fetch_add(1, Relaxed);
        // Do not strand a browser process if the fixed-size table fills.
        POLICY_SESSION.store(0, Release);
    }
}

pub fn session() -> u64 {
    SESSION.load(Acquire)
}

pub fn authorized() -> bool {
    let id = session();
    id != 0 && AUTHORIZED.load(Acquire) == id
}

pub fn trusted(process: PEPROCESS) -> bool {
    let id = session();
    id != 0
        && !process.is_null()
        && process == OWNER.load(Acquire)
        && AUTHORIZED.load(Acquire) == id
        && session() == id
}

pub fn authorize(id: u64, verified: bool) {
    AUTHORIZED.store(if verified { id } else { 0 }, Release);
}

pub unsafe fn validate_client() -> Result<PEPROCESS, NTSTATUS> {
    use wdk_sys::ntddk::{ExFreePool, SeLocateProcessImageName};
    let process = unsafe { IoGetCurrentProcess() };
    let mut name = null_mut();
    crate::check(unsafe { SeLocateProcessImageName(process.cast(), &mut name) })?;
    if name.is_null() {
        return Err(wdk_sys::STATUS_ACCESS_DENIED);
    }
    let valid = unsafe {
        let image = &*name;
        !image.Buffer.is_null()
            && image.Length % 2 == 0
            && shared::profiles::service_image(core::slice::from_raw_parts(
                image.Buffer,
                usize::from(image.Length / 2),
            ))
    };
    unsafe { ExFreePool(name.cast()) };
    valid
        .then_some(process)
        .ok_or(wdk_sys::STATUS_ACCESS_DENIED)
}

pub unsafe fn connect(process: PEPROCESS) {
    unsafe { ObfReferenceObject(process.cast()) };
    OWNER.store(process, Release);
    SESSION.store(NEXT.fetch_add(1, Relaxed), Release);
}

pub unsafe fn disconnect() {
    SESSION.store(0, Release);
    let old = OWNER.swap(null_mut(), AcqRel);
    if !old.is_null() {
        unsafe { ObfDereferenceObject(old.cast()) };
    }
}

unsafe extern "C" fn notify(process: PEPROCESS, _: HANDLE, creation: PPS_CREATE_NOTIFY_INFO) {
    let id = session();
    if !creation.is_null() {
        let word = policy();
        if word != 0 {
            unsafe { remember(process, word) };
        }
        return;
    }
    for slot in &CLIENTS {
        let v = slot.load(Acquire);
        if v & !15 == process.addr() {
            let _ = slot.compare_exchange(v, 0, AcqRel, Acquire);
            break;
        }
    }
    if process == OWNER.load(Acquire) {
        let _ = SESSION.compare_exchange(id, 0, AcqRel, Acquire);
    }
}

unsafe extern "C" fn image(_: PUNICODE_STRING, pid: HANDLE, info: PIMAGE_INFO) {
    if pid.is_null() || info.is_null() || session() == 0 {
        return;
    }
    let mut process = null_mut();
    if unsafe { PsLookupProcessByProcessId(pid, &mut process) } >= 0 {
        if process == OWNER.load(Acquire) || family(process) != 0 {
            IMAGES.fetch_add(1, Relaxed);
            let level = unsafe {
                (*info)
                    .__bindgen_anon_1
                    .__bindgen_anon_1
                    .ImageSignatureLevel()
            };
            if level <= 1 {
                LOW.fetch_add(1, Relaxed);
            }
        }
        unsafe { ObfDereferenceObject(process.cast()) };
    }
}

unsafe extern "C" fn handle(
    _: PVOID,
    raw: POB_PRE_OPERATION_INFORMATION,
) -> OB_PREOP_CALLBACK_STATUS {
    let op = unsafe { &*raw };
    if unsafe { op.__bindgen_anon_1.__bindgen_anon_1.KernelHandle() } != 0 {
        return _OB_PREOP_CALLBACK_STATUS::OB_PREOP_SUCCESS;
    }
    let thread = unsafe { op.ObjectType == *PsThreadType };
    let target = if thread {
        unsafe { IoThreadToProcess(op.Object.cast()) }
    } else {
        op.Object.cast()
    };
    let identity = identity(target);
    let tag = identity & 7;
    if tag != 0 && identity & ARMED == 0 {
        return _OB_PREOP_CALLBACK_STATUS::OB_PREOP_SUCCESS;
    }
    if tag == 0 && !trusted(target) {
        return _OB_PREOP_CALLBACK_STATUS::OB_PREOP_SUCCESS;
    }
    let parameters = unsafe { &mut *op.Parameters };
    let desired = if op.Operation == OB_OPERATION_HANDLE_DUPLICATE {
        let duplicate = unsafe { &mut parameters.DuplicateHandleInformation };
        let recipient = duplicate.TargetProcess.cast();
        if recipient == target || (tag != 0 && family(recipient) == tag) {
            return _OB_PREOP_CALLBACK_STATUS::OB_PREOP_SUCCESS;
        }
        &mut duplicate.DesiredAccess
    } else if unsafe { IoGetCurrentProcess() } != target
        && (tag == 0 || family(unsafe { IoGetCurrentProcess() }) != tag)
    {
        unsafe { &mut parameters.CreateHandleInformation.DesiredAccess }
    } else {
        return _OB_PREOP_CALLBACK_STATUS::OB_PREOP_SUCCESS;
    };
    let reduced = if thread {
        shared::restrict_thread(*desired)
    } else {
        shared::restrict_handle(*desired)
    };
    if *desired != reduced {
        *desired = reduced;
        RESTRICTED.fetch_add(1, Relaxed);
    }
    _OB_PREOP_CALLBACK_STATUS::OB_PREOP_SUCCESS
}

pub unsafe fn register() -> Result<(), NTSTATUS> {
    unsafe {
        crate::check(PsSetCreateProcessNotifyRoutineEx(Some(notify), 0))?;
        PROCESS_NOTIFY.store(true, Release);
        crate::check(PsSetLoadImageNotifyRoutine(Some(image)))?;
        IMAGE_NOTIFY.store(true, Release);
        let operation = OB_OPERATION_REGISTRATION {
            ObjectType: PsProcessType,
            Operations: OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE,
            PreOperation: Some(handle),
            PostOperation: None,
        };
        let mut operations = [
            operation,
            OB_OPERATION_REGISTRATION {
                ObjectType: PsThreadType,
                ..operation
            },
        ];
        let mut altitude = [0u16; 16];
        let mut registration = _OB_CALLBACK_REGISTRATION {
            Version: OB_FLT_REGISTRATION_VERSION as u16,
            OperationRegistrationCount: 2,
            Altitude: unicode("370030.1", &mut altitude),
            RegistrationContext: null_mut(),
            OperationRegistration: operations.as_mut_ptr(),
        };
        let mut cookie = null_mut();
        crate::check(ObRegisterCallbacks(&mut registration, &mut cookie))?;
        CALLBACK.store(cookie, Release);
    }
    Ok(())
}

pub unsafe fn unregister() {
    unsafe {
        let cookie = CALLBACK.swap(null_mut(), AcqRel);
        if !cookie.is_null() {
            ObUnRegisterCallbacks(cookie);
        }
        if IMAGE_NOTIFY.swap(false, AcqRel) {
            let _ = PsRemoveLoadImageNotifyRoutine(Some(image));
        }
        if PROCESS_NOTIFY.swap(false, AcqRel) {
            let _ = PsSetCreateProcessNotifyRoutineEx(Some(notify), 1);
        }
    }
}
