<h1 align="center">
  <img src="docs/logo.png" width="106" alt="">
  <br>
  Muffin
</h1>

<p align="center"><em>Browser session protection</em> &nbsp; ~ &nbsp; Windows x64</p>

<p align="center"><a href="https://github.com/xmorvay/Muffin/releases">Releases</a> &nbsp; &middot; &nbsp; <a href="#compile">Compile</a> &nbsp; &middot; &nbsp; <a href="docs/testing.md">Test results</a></p>

## How it works

When Chrome opens its cookie database, Muffin checks which process made the request. A different application gets `Access denied` even if it runs as administrator.

The [service](service/src/browsers.rs) checks each browser’s publisher and installation path. The [minifilter](driver/src/files.rs) applies the matching rules to selected files in the browser’s default profile directories.

<p align="center">
  <a href="docs/testing.md#browser-sessions"><img src="docs/status.svg" width="620" alt="Muffin status on Windows 11 with rules enabled for Chrome, Edge, Brave, Vivaldi, Opera, Opera GX and Firefox"></a>
</p>

## Compile

Use Rust 1.98.1, x64 MSVC, LLVM and Windows SDK and WDK 10.0.26100.0.

```text
cargo xtask check
cargo xtask build
target\lab\muffin.exe selftest
```

**Experimental**
