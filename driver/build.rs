use std::{env, path::PathBuf};
use wdk_build::{BuilderExt, Config};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::from_env_auto()?;
    config.configure_binary_build()?;
    assert!(
        config
            .include_paths()?
            .any(|p| p.ends_with(r"10.0.26100.0\km")),
        "expected WDK 10.0.26100.0"
    );
    println!("cargo::rustc-link-lib=FltMgr");
    println!("cargo::rustc-cdylib-link-arg=/Brepro");
    println!("cargo::rustc-cdylib-link-arg=/PDBALTPATH:%_PDB%");
    bindgen::Builder::wdk_default(&config)?
        .header_contents("filter.h", "#include <fltKernel.h>\n")
        .allowlist_function("Flt(RegisterFilter|UnregisterFilter|StartFiltering|GetFileNameInformation|ReleaseFileNameInformation|GetRequestorProcess|AllocateContext|SetStreamContext|GetStreamContext|ReleaseContext|CreateCommunicationPort|CloseCommunicationPort|CloseClientPort|SendMessage|QueryInformationFile|CancelFileOpen|GetVolumeProperties|ParseFileNameInformation)")
        .allowlist_function("(Ps(SetCreateProcessNotifyRoutineEx|SetLoadImageNotifyRoutine|RemoveLoadImageNotifyRoutine|GetCurrentProcess|GetProcessId|LookupProcessByProcessId|CreateSystemThread|TerminateSystemThread)|Io(GetCurrentProcess|ThreadToProcess)|Ob(RegisterCallbacks|UnRegisterCallbacks|fDereferenceObject|fReferenceObject)|Ke(InitializeEvent|SetEvent|WaitForSingleObject|GetCurrentIrql)|Zw(Close|WaitForSingleObject)|Rtl(CreateSecurityDescriptor|CreateAcl|AddAccessAllowedAce|SetDaclSecurityDescriptor))")
        .allowlist_var("(FLT_REGISTRATION_VERSION|IRP_MJ_CREATE|IRP_MJ_OPERATION_END|FLT_PORT_ALL_ACCESS|FLT_FILE_NAME_.*|OBJ_KERNEL_HANDLE|OBJ_CASE_INSENSITIVE|OB_FLT_REGISTRATION_VERSION|OB_OPERATION_.*|PsProcessType|PsThreadType|PROCESS_.*|FLT_STREAM_CONTEXT|FLT_CONTEXT_END|FLTFL_POST_OPERATION_DRAINING|FILE_DEVICE_DISK_FILE_SYSTEM|THREAD_ALL_ACCESS)")
        .derive_debug(false)
        .generate()?
        .write_to_file(PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("filter.rs"))?;
    Ok(())
}
