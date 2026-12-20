<h1 align="center">
  <img src="docs/logo.png" width="128" alt="">
  <br>
  Muffin
</h1>

<p align="center">A Windows x64 minifilter for browser session files</p>

<p align="center"><a href="#file-access">File access</a> &nbsp; &middot; &nbsp; <a href="#compile">Compile</a> &nbsp; &middot; &nbsp; <a href="docs/testing.md">Testing</a></p>

## File access

Muffin currently applies its rules only to test profiles under `\MuffinLab\` on NTFS.

When an application opens a file, [muffin.sys](driver/src/files.rs#L51) checks its normalized path against the [rules for seven browsers](shared/src/profiles.rs#L78). For Firefox, the same rule covers `cookies.sqlite` and its `-wal`, `-shm` and `-journal` files.

### Who can open a matching file?

Muffin compares the process opening the file with the [authorized service process](driver/src/process.rs#L27) for the current session. The same check applies to applications running as administrator.

If the check fails, the driver returns `STATUS_ACCESS_DENIED` before NTFS opens the file.

```rust
unsafe { deny(data) };
return FLT_PREOP_COMPLETE;
```

### Offline checks

Run [`muffin.exe selftest`](src/main.rs#L12) to check the rules without loading the driver or reading browser data.

<p align="center">
  <a href="src/main.rs#L12"><img src="docs/selftest.svg" width="560" alt="muffin.exe selftest — offline policy checks"></a>
</p>

## Compile

The build uses Rust 1.98.1, the x64 MSVC tools, LLVM and version 10.0.26100.0 of the Windows SDK and WDK.

```text
cargo xtask check
cargo xtask build
target\lab\muffin.exe selftest
```

The build writes the driver and executables to `target\lab`. [Kernel testing](docs/testing.md#hyper-v-guest) is still pending.
