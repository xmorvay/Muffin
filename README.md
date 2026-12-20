<h1 align="center">
  <img src="docs/logo.png" width="96" height="96" alt="">
  <br>
  TryPullCookie
</h1>

<p align="center">A Windows x64 minifilter for browser session files</p>

<p align="center"><a href="#file-access">File access</a> &nbsp; &middot; &nbsp; <a href="#compile">Compile</a> &nbsp; &middot; &nbsp; <a href="docs/testing.md">Testing</a></p>

## File access

When a process opens a file, [morvay.sys](driver/src/files.rs#L51) checks its NTFS path against [seven browser layouts](shared/src/profiles.rs#L81).

Only synthetic profiles under `\TryPullCookieLab\` are in scope. Real browser data stays untouched.

<br>

### Why can an administrator get access denied?

The [access check](driver/src/process.rs#L27) looks for the process that opened the authorized service connection. Administrator privileges grant no exception.

```rust
unsafe { deny(data) };
return FLT_PREOP_COMPLETE;
```

<br>

## Compile

Use Rust 1.98.1, MSVC x64, LLVM and Windows SDK and WDK 10.0.26100.0.

```text
cargo xtask check
cargo xtask build
target\lab\TryPullCookie.exe selftest
```

![TryPullCookie offline policy checks](docs/selftest.svg)

The [offline checks](src/main.rs#L12) run without loading the driver. [Windows Sandbox](docs/testing.md#windows-sandbox) installed the package but blocked the driver at startup with error 577.
