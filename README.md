<h1 align="center">TryPullCookie</h1>

<p align="center">just another ring 0 cookie guard.</p>

<p align="center"><a href="#architecture">Architecture</a> &nbsp; &middot; &nbsp; <a href="#compile">Compile</a> &nbsp; &middot; &nbsp; <a href="#limitations">Limitations</a></p>

## Architecture

TryPullCookie is a Windows x64 minifilter experiment. The current build targets synthetic profiles under `\TryPullCookieLab\` on NTFS. Real browser profiles are outside its scope.

[DriverEntry](driver/src/lib.rs#L67) registers the file callbacks, process notifications and [service port](driver/src/port.rs#L102) before starting Filter Manager. A worker sends counters once a second. File opens never wait for a reply from user mode.

<br>

### How does the driver protect a file?

The [create callback](driver/src/files.rs#L51) checks the normalized volume relative name against the [profile rules](shared/src/profiles.rs#L81). A match covers the database, its SQLite sidecars and named streams.

An unauthorized open ends before the request reaches NTFS.

```rust
unsafe { deny(data) };
return FLT_PREOP_COMPLETE;
```

An authorized open [marks the NTFS stream](driver/src/files.rs#L80). The [post-create callback](driver/src/files.rs#L109) can then cancel an open through another hard link while that context exists.

<br>

### Why does an administrator still get access denied?

The [decision](driver/src/process.rs#L27) uses a referenced process object and a connection number. A user-mode request from an administrator or LocalSystem takes the same path as any other user-mode request.

```rust
pub fn trusted(process: PEPROCESS) -> bool {
    let id = session();
    id != 0
        && !process.is_null()
        && process == OWNER.load(Acquire)
        && AUTHORIZED.load(Acquire) == id
        && session() == id
}
```

A denied request returns [`STATUS_ACCESS_DENIED`](driver/src/files.rs#L43) (`0xc0000022`). Kernel-mode I/O is outside this policy.

<br>

### How does the driver identify a browser?

It recognizes the profile layout of Chrome, Edge, Brave, Vivaldi, Opera, Opera GX and Firefox. It does not authorize real browsers yet.

The only test client is [the service](service/src/main.rs#L63) started with `--probe`. The port requires the service SID. The kernel checks the [image path](driver/src/process.rs#L40) and retains the process object until disconnect. The service checks its own [Authenticode signature](shared/src/windows.rs#L29) before requesting access to the fixture. The kernel relies on that report. There is no publisher pinning.

The [handle callback](driver/src/process.rs#L106) reduces selected rights on new handles to the authorized probe. Microsoft lists the [modifiable rights](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_ob_pre_create_handle_information). `PROCESS_VM_READ` stays unchanged.

```rust
desired & !(CREATE_THREAD | VM_OPERATION | VM_WRITE | DUP_HANDLE)
```

The [image callback](driver/src/process.rs#L84) counts mappings and low or unknown signing levels. [Image notifications](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nc-ntddk-pload_image_notify_routine) arrive after mapping. They cannot veto a DLL load. The service leaves Exploit Protection and [binary signature mitigations](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-process_mitigation_binary_signature_policy) unchanged.

<br>

### What happens when protection is unavailable?

[Status](cli/src/integrity.rs#L32) checks both services, an attached filter instance and a report from the current service process no older than four seconds. A failed check returns a nonzero exit code.

Disconnecting the service revokes its access. Name rules remain in the loaded filter. Unloading the filter ends enforcement.

## Compile

Use Windows 11 x64 24H2, MSVC x64 build tools, LLVM with libclang and SDK and WDK `10.0.26100.0`. Rustup selects Rust `1.98.1`. The [build](xtask/src/main.rs) finds Visual Studio LLVM or uses `LIBCLANG_PATH`.

```text
cargo xtask check
cargo xtask build
cargo xtask package
```

The build uses [windows-drivers-rs](https://github.com/microsoft/windows-drivers-rs) and generates Filter Manager bindings from `fltKernel.h`. It writes `morvay.sys`, `morvay.inf`, `morvay.cat` and both executables to `target\lab`. Packaging creates `target\TryPullCookie-lab.zip`. Neither command installs anything.

`TryPullCookie.exe selftest` checks policy offline. `status`, `diagnostics` and `monitor` report live state. The [management commands](cli/src/scm.rs) are `install`, `start`, `stop` and `uninstall`.

## Limitations

The package is unsigned. The altitude comes from Microsoft's [PassThrough sample](https://github.com/microsoft/Windows-driver-samples/tree/main/filesys/miniFilter/passThrough). It is unassigned to this project and can collide with another filter. Use an isolated guest with an accepted [driver signature](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/kernel-mode-code-signing-policy--windows-vista-and-later-) and a signed service in `C:\Program Files\TryPullCookie`.

Name lookup failures can allow opens. Stream contexts are temporary. Unmarked aliases, reparses, existing handles, rename operations and changes made before post-create cancellation remain gaps.

Eight offline tests passed locally, including [concurrent reads of synthetic SQLite files](tests/tests/sqlite.rs). Windows Sandbox rejected the unsigned package with `0x800b0100` and blocked the executables. The two [guest tests](tests/tests/guest.rs) have not run. Loading, unloading, service restarts, Driver Verifier, WinDbg and compatibility with HVCI and Defender remain unverified.
