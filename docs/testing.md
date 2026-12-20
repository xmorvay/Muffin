# Testing

[TryPullCookie](../README.md) targets Windows 11 x64 24H2. Use an isolated guest for driver tests. The [INF](../driver/morvay.inf) uses Microsoft's [PassThrough sample](https://github.com/microsoft/Windows-driver-samples/tree/main/filesys/miniFilter/passThrough) altitude. It can collide with another filter.

## Test signing

Install OpenSSL 3 on PATH alongside the Windows SDK and WDK.

```text
cargo xtask test-sign
cargo xtask verify
```

The [signing task](../xtask/src/signing.rs) creates a seven-day RSA test certificate. SignTool signs the driver and both executables with SHA-256. Inf2Cat builds the catalog from the signed driver and the INF. SignTool then signs the catalog.

`target\TryPullCookie-test-signed.zip` contains the five package files and the public certificate. Each run creates a new key. The encrypted temporary PFX is removed after signing. No certificate is installed. `cargo xtask package` builds the separate unsigned archive.

`verify` checks both executables with `/pa`, the driver and catalog with `/kp` and both catalog members with `/kp /c`. It exits with an error if any [SignTool check](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/verifying-the-test-signature) fails.

## Windows Sandbox

| Check | Result |
| --- | --- |
| Offline Rust tests on the host | 8 passed |
| InfVerif and ApiValidator | Passed |
| Unsigned package | `0x800B0100` missing signature |
| Locally signed package | `0x800B0109` untrusted root |
| CLI in Sandbox | Blocked by Device Guard |
| [Kernel tests](../tests/tests/guest.rs) | 2 skipped |

The four signatures passed independent cryptographic checks. Windows rejected the certificate chain in all six SignTool checks. Sandbox added zero packages. Driver load, unload, service restart and kernel access decisions remain untested.

## Where can I test the driver?

[WDK validation](https://learn.microsoft.com/en-us/windows-hardware/drivers/develop/validating-windows-drivers) and the [SQLite tests](../tests/tests/sqlite.rs) run without changing Windows security settings.

Microsoft's [preproduction signing](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/preproduction-driver-signing-and-install) requires a provisioned test machine. [Attestation and WHCP submissions](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-reqs) require an EV certificate linked to the Hardware Dev Center account.

## Scope

[Status](../src/integrity.rs#L32) checks both services, a filter instance and a recent driver report. Loss of the service revokes the test client's access. The loaded filter retains its file rules.

The [probe](../service/src/main.rs#L63) checks its own signature. The kernel checks its image path and holds a process reference. No browser publisher is authorized. Name lookup failures, unmarked aliases, existing handles and reparse points can leave gaps.

[Handle callbacks](../driver/src/process.rs#L106) reduce selected rights to the authorized probe. They leave `PROCESS_VM_READ` unchanged. [Image notifications](../driver/src/process.rs#L84) count mappings without blocking DLL loads.
