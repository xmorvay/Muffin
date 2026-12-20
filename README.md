<h1 align="center">
  <img src="docs/logo.png" width="128" alt="">
  <br>
  Muffin
</h1>

<p align="center">A Windows x64 minifilter for browser session files</p>

<p align="center"><a href="#file-access">File access</a> &nbsp; &middot; &nbsp; <a href="#compile">Compile</a> &nbsp; &middot; &nbsp; <a href="docs/testing.md">Testing</a></p>

## File access

Muffin recognizes session files in [seven browser profile layouts](shared/src/profiles.rs#L78). The rules apply only to synthetic profiles on NTFS.

When a path matches, the [minifilter](driver/src/files.rs#L60) allows the [authorized service process](driver/src/process.rs#L27) to open the file. It denies access to other applications, including those running as administrator.

Run `muffin.exe selftest` to check the rules offline.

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

Build output goes to `target\lab`. Both [Hyper-V tests](docs/testing.md#hyper-v-guest) passed on Windows Server 2022. Windows 11 kernel testing is still pending.
