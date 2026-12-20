#![no_std]

pub mod profiles;

pub const PORT: &str = "\\Muffin";
pub const VERSION: u64 = 2;

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct Snapshot {
    pub version: u64,
    pub denied: u64,
    pub restricted: u64,
    pub images: u64,
    pub low_signing_level: u64,
    pub name_misses: u64,
    pub context_errors: u64,
    pub trusted: u64,
    pub allowed: u64,
    pub browsers: u64,
    pub policy: u64,
    pub overflow: u64,
}

pub fn restrict_handle(desired: u32) -> u32 {
    const CREATE_THREAD: u32 = 0x0002;
    const VM_OPERATION: u32 = 0x0008;
    const VM_WRITE: u32 = 0x0020;
    const DUP_HANDLE: u32 = 0x0040;
    desired & !(CREATE_THREAD | VM_OPERATION | VM_WRITE | DUP_HANDLE)
}

pub fn restrict_thread(desired: u32) -> u32 {
    const SET_CONTEXT: u32 = 0x10;
    const SET_INFORMATION: u32 = 0x20;
    desired & !(SET_CONTEXT | SET_INFORMATION)
}

pub fn valid_reply(size: u32, value: u64) -> bool {
    size == 8 && value == VERSION
}

#[cfg(feature = "windows-sys")]
extern crate std;
#[cfg(feature = "windows-sys")]
pub mod windows;
