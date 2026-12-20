<h1 align="center">
  <img src="docs/logo.png" width="106" alt="">
  <br>
  Muffin
</h1>

<p align="center"><em>Browser session protection</em> &nbsp; ~ &nbsp; Windows x64</p>

<p align="center"><a href="https://github.com/xmorvay/Muffin/releases">Releases</a> &nbsp; &middot; &nbsp; <a href="#how-it-works">How it works</a> &nbsp; &middot; &nbsp; <a href="#compile">Compile</a></p>

## How it works

Muffin protects selected session files for Chrome, Edge, Brave, Vivaldi, Opera, Opera GX and Firefox.

The [service](service/src/browsers.rs) checks each browser’s publisher and installation path. When an application opens a protected file, the [minifilter](driver/src/files.rs) checks that the process belongs to the matching browser family.

<p align="center">
  <img src="docs/selftest.png" width="560" alt="Muffin self-test output for browser profiles, SQLite files, storage paths and access rules">
</p>

## Compile

Use Rust 1.98.1, x64 MSVC, LLVM and Windows SDK and WDK 10.0.26100.0.

```text
cargo xtask check
cargo xtask build
target\lab\muffin.exe selftest
```

> **Experimental**
