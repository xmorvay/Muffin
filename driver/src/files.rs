use crate::sys::{_FLT_PREOP_CALLBACK_STATUS::*, *};
use core::{
    ptr::null_mut,
    slice,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};

pub static DENIED: AtomicU64 = AtomicU64::new(0);
pub static ALLOWED: AtomicU64 = AtomicU64::new(0);
pub static MISSES: AtomicU64 = AtomicU64::new(0);
pub static ERRORS: AtomicU64 = AtomicU64::new(0);
pub static BROWSERS: AtomicU64 = AtomicU64::new(0);

enum PathMatch {
    Protected,
    Other,
    Unresolved,
}

// The address is an opaque completion token. Filter Manager returns it unchanged.
static UNRESOLVED: u8 = 0;

unsafe fn classify(data: PFLT_CALLBACK_DATA) -> PathMatch {
    let mut info = null_mut();
    let flags = FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT;
    if unsafe { FltGetFileNameInformation(data, flags, &mut info) } < 0 {
        return PathMatch::Unresolved;
    }
    let matched = unsafe {
        let parsed = FltParseFileNameInformation(info);
        let name = &(*info).Name;
        let volume = (*info).Volume.Length;
        if parsed < 0 || volume == 0 || volume > name.Length || name.Buffer.is_null() {
            PathMatch::Unresolved
        } else if volume == name.Length {
            PathMatch::Other
        } else {
            let start = name.Buffer.add(usize::from(volume / 2));
            let path = slice::from_raw_parts(start, usize::from((name.Length - volume) / 2));
            if let Some(browser) = shared::profiles::protected(path) {
                BROWSERS.fetch_or(1 << browser as u8, Relaxed);
                PathMatch::Protected
            } else {
                PathMatch::Other
            }
        }
    };
    unsafe { FltReleaseFileNameInformation(info) };
    matched
}

unsafe fn deny(data: PFLT_CALLBACK_DATA) {
    unsafe {
        (*data).IoStatus.__bindgen_anon_1.Status = wdk_sys::STATUS_ACCESS_DENIED;
        (*data).IoStatus.Information = 0;
    }
    DENIED.fetch_add(1, Relaxed);
}

pub unsafe extern "C" fn before(
    data: PFLT_CALLBACK_DATA,
    _: PCFLT_RELATED_OBJECTS,
    context: *mut PVOID,
) -> FLT_PREOP_CALLBACK_STATUS {
    if unsafe { (*data).RequestorMode } == 0 {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    let token = match unsafe { classify(data) } {
        PathMatch::Protected => {
            if !crate::process::trusted(unsafe { FltGetRequestorProcess(data) }) {
                unsafe { deny(data) };
                return FLT_PREOP_COMPLETE;
            }
            data.cast()
        }
        PathMatch::Other => null_mut(),
        PathMatch::Unresolved => (&raw const UNRESOLVED).cast_mut().cast(),
    };
    unsafe { *context = token };
    FLT_PREOP_SUCCESS_WITH_CALLBACK
}

unsafe fn marked(objects: &_FLT_RELATED_OBJECTS) -> bool {
    let mut ctx = null_mut();
    let status = unsafe { FltGetStreamContext(objects.Instance, objects.FileObject, &mut ctx) };
    if status >= 0 {
        unsafe { FltReleaseContext(ctx) };
    }
    status >= 0
}

unsafe fn mark(objects: &_FLT_RELATED_OBJECTS) {
    let mut ctx = null_mut();
    unsafe {
        let kind = FLT_STREAM_CONTEXT as u16;
        let status = FltAllocateContext(
            objects.Filter,
            kind,
            1,
            _POOL_TYPE::NonPagedPoolNx,
            &mut ctx,
        );
        if status >= 0 {
            ctx.cast::<u8>().write(1);
            let result = FltSetStreamContext(
                objects.Instance,
                objects.FileObject,
                _FLT_SET_CONTEXT_OPERATION::FLT_SET_CONTEXT_KEEP_IF_EXISTS,
                ctx,
                null_mut(),
            );
            FltReleaseContext(ctx);
            if result >= 0 || result == wdk_sys::STATUS_FLT_CONTEXT_ALREADY_DEFINED {
                return;
            }
        }
    }
    ERRORS.fetch_add(1, Relaxed);
}

pub unsafe extern "C" fn after(
    data: PFLT_CALLBACK_DATA,
    objects: PCFLT_RELATED_OBJECTS,
    context: PVOID,
    flags: u32,
) -> FLT_POSTOP_CALLBACK_STATUS {
    let done = _FLT_POSTOP_CALLBACK_STATUS::FLT_POSTOP_FINISHED_PROCESSING;
    if flags & FLTFL_POST_OPERATION_DRAINING != 0 {
        return done;
    }
    let status = unsafe { (*data).IoStatus.__bindgen_anon_1.Status };
    if status < 0 || status == wdk_sys::STATUS_REPARSE {
        return done;
    }
    let objects = unsafe { &*objects };
    let unresolved = context == (&raw const UNRESOLVED).cast_mut().cast();
    if !context.is_null() && !unresolved {
        unsafe { mark(objects) };
        ALLOWED.fetch_add(1, Relaxed);
    } else if unsafe { marked(objects) } {
        unsafe {
            FltCancelFileOpen(objects.Instance, objects.FileObject);
            deny(data);
        }
    } else if unresolved {
        // Missing parent directories can fail both normalization and the open.
        // Only a successful open can leave an unchecked handle.
        MISSES.fetch_add(1, Relaxed);
    }
    done
}
