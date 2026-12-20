<h1 align="center">
  <img src="docs/logo.png" width="128" alt="">
  <br>
  Muffin
</h1>

<p align="center">A Windows x64 minifilter for browser session files</p>

<p align="center"><a href="#file-access">File access</a> &nbsp; &middot; &nbsp; <a href="#compile">Compile</a> &nbsp; &middot; &nbsp; <a href="docs/testing.md">Testing</a></p>

<p align="center">
  <a href="src/main.rs#L12"><img src="docs/selftest.svg" width="560" alt="muffin.exe selftest — offline policy checks"></a>
</p>

## File access

[muffin.sys](driver/src/files.rs#L51) checks each user-mode open against [seven browser layouts](shared/src/profiles.rs#L78). The rules cover synthetic profiles under `\MuffinLab\` on NTFS.

### Why can an administrator get access denied?

Only the [authorized service process](driver/src/process.rs#L27) can open a matching file. The filter rejects other requests before they reach NTFS.

```rust
unsafe { deny(data) };
return FLT_PREOP_COMPLETE;
```

## Compile

Use Rust 1.98.1, MSVC x64, LLVM and Windows SDK and WDK 10.0.26100.0.

```text
cargo xtask check
cargo xtask build
target\lab\muffin.exe selftest
```

The [offline checks](src/main.rs#L12) run without loading the driver. [Kernel testing](docs/testing.md#hyper-v-guest) is still pending.
