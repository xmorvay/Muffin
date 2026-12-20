<h1 align="center">
  <img src="docs/logo.png" width="128" alt="">
  <br>
  Muffin
</h1>

<p align="center">File access controls for browser sessions on Windows x64</p>

<p align="center"><a href="https://github.com/xmorvay/Muffin/releases">Releases</a> &nbsp; &middot; &nbsp; <a href="#compile">Compile</a> &nbsp; &middot; &nbsp; <a href="docs/testing.md">Test results</a></p>

**Experimental · Isolated VMs only.** Muffin uses a test signature and a sample filter altitude. Keep it off personal and production systems.

## File access

Muffin checks the publisher and installation path of Chrome, Edge, Brave, Vivaldi, Opera, Opera GX and Firefox. In browser mode, the [minifilter](driver/src/files.rs) restricts access to selected NTFS profile files to processes from the matching browser family.

<p align="center">
  <a href="docs/testing.md"><img src="docs/status.png" width="530" alt="Muffin status output from the Windows 11 test guest"></a>
</p>

## Compile

Use Rust 1.98.1, x64 MSVC, LLVM and Windows SDK and WDK 10.0.26100.0.

```text
cargo xtask check
cargo xtask build
target\lab\muffin.exe selftest
```

The offline check runs without loading the driver. See [guest setup and limitations](docs/testing.md) before testing a browser.
