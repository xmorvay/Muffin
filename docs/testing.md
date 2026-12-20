# Testing

[Muffin](../README.md) targets Windows 11 x64 24H2. Use an isolated guest for driver tests. The [INF](../driver/muffin.inf) uses Microsoft's [PassThrough sample](https://github.com/microsoft/Windows-driver-samples/tree/main/filesys/miniFilter/passThrough) altitude. It can collide with another filter.

## Test signing

Install OpenSSL 3 on PATH alongside the Windows SDK and WDK.

```text
cargo xtask test-sign
cargo xtask verify
```

The [signing task](../xtask/src/signing.rs) creates a seven-day RSA test certificate. SignTool signs the driver and both executables with SHA-256. Inf2Cat builds the catalog from the signed driver and the INF. SignTool then signs the catalog.

`target\Muffin-test-signed.zip` contains the five package files and the public certificate. Each run creates a new key. The encrypted temporary PFX is removed after signing. No certificate is installed. `cargo xtask package` builds the separate unsigned archive.

`verify` checks both executables with `/pa`, the driver and catalog with `/kp` and both catalog members with `/kp /c`. It exits with an error if any [SignTool check](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/verifying-the-test-signature) fails.

## Windows Sandbox

These results cover the build tested before the rename to Muffin. For the current driver, see [Hyper-V guest](#hyper-v-guest).

| Check | Result |
| --- | --- |
| Offline Rust tests on the host | 9 passed |
| InfVerif and ApiValidator | Passed |
| Unsigned package | `0x800B0100` missing signature |
| Local signature without certificate trust | `0x800B0109` untrusted root |
| Trusted Root only | `0xE0000242` publisher approval required |
| Trusted Root and Trusted Publishers | PnPUtil installed the package as `oem0.inf` |
| SignTool Authenticode verification | 4 files and 2 catalog members passed |
| SignTool kernel policy | No chain to a Microsoft root |
| Driver start | Windows error 577, filter absent from `fltmc` |
| CLI in Sandbox | Blocked by Device Guard |
| [Kernel tests](../tests/tests/guest.rs) | 2 skipped |

Two disposable Windows Sandbox sessions reproduced the startup failure on build 26100.10251. Only the guests received the public certificate. Adding it to [Trusted Publishers](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/trusted-publishers-certificate-store) allowed unattended installation. The [kernel signing policy](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/kernel-mode-code-signing-policy--windows-vista-and-later-) still rejected the driver.

PnPUtil reported successful package removal. The stopped service remained visible immediately afterward. Both Sandbox sessions were discarded.

## Where can I test the driver?

[WDK validation](https://learn.microsoft.com/en-us/windows-hardware/drivers/develop/validating-windows-drivers) and the [SQLite tests](../tests/tests/sqlite.rs) run without changing Windows security settings.

Microsoft's [preproduction signing](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/preproduction-driver-signing-and-install) requires a provisioned test machine. [Attestation and WHCP submissions](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-reqs) require an EV certificate linked to the Hardware Dev Center account.

## Hyper-V guest

Both guest tests passed on Windows Server 2022 Standard Evaluation x64 (build 20348) in a Generation 1 VM with no network adapter. Windows 11 24H2 still needs a live kernel test.

| Check | Result |
| --- | --- |
| SignTool `/pa` | Both executables, driver, catalog and both catalog members passed |
| SignTool `/kp` | Failed. The test certificate has no chain to a Microsoft root |
| Filter Manager | `fltmc` confirmed attachment to C: at altitude 370030 |
| Driver Verifier | Both tests passed with [standard checks](https://learn.microsoft.com/en-us/windows-hardware/drivers/devtest/verifier-command-line) enabled for `muffin.sys` |
| Removal and reinstall | Both service registrations disappeared. Both tests passed again after reinstall |
| Five additional stop/start cycles | The fixture opened after every unload and access was denied after every reload |

Verifier recorded 11 loads and 11 unloads across the two builds tested in one boot. No crash events or dumps were found. The command-line kernel debugger resolved `DriverEntry` from the signed image and its PDB offline. This was a short test, with no live debugger attached.

### Reproduce the run

Use a disposable, offline guest with [test signing](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option) enabled. Keep the certificate and boot changes inside that guest.

For Server 2022, run `cargo xtask test-sign-server` on the build machine. The task generates a separate [minifilter INF](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/creating-an-inf-file-for-a-minifilter-driver) with the instance keys under `Instances`, runs InfVerif with `/u` for build 20348 and targets `ServerFE_X64` in Inf2Cat. The Windows 11 package keeps `Parameters\Instances` and the `/w` check.

Copy the contents of `target\server-2022-test-signed` to `C:\Program Files\Muffin` in the guest. Trust the package's public certificate in the guest's local machine Trusted Root and Trusted Publishers stores. Run `muffin.exe install` from that folder as administrator.

Build the test executable with `cargo test --release -p tests --test guest --no-run` and copy it to the guest. The test run used a static CRT and PowerShell Direct.

The [guest tests](../tests/tests/guest.rs) require an installed, stopped package in `C:\Program Files\Muffin` and create their own fixture directory. Start with no existing `C:\MuffinLab` directory. Set `MUFFIN_GUEST` to `isolated-hyper-v` in each guest test session.

1. Run `elevated_lifecycle` as an elevated administrator. It checks the service probe, a hard link, 400 open attempts across eight threads, the driver denial counter, a service restart and filter unload and reload.
2. Run `standard_account` as a separate standard user. It checks access to the control database and confirms that the driver counted a denied open.

Pass `--ignored --exact` followed by the test name to the guest test executable. Each lifecycle run needs a new fixture directory.

## Scope

[Status](../src/integrity.rs#L32) checks both services, a filter instance and a recent driver report. Loss of the service revokes the test client's access. The loaded filter retains its file rules.

The [probe](../service/src/main.rs#L63) checks its own signature. The kernel checks its image path and holds a process reference. No browser publisher is authorized. Unresolved paths, unmarked aliases, existing handles and reparse points can leave gaps. The unresolved path counter covers successful opens across the volume. Failed opens and reparse responses do not increment it.

[Handle callbacks](../driver/src/process.rs#L106) reduce selected rights to the authorized probe. They leave `PROCESS_VM_READ` unchanged. [Image notifications](../driver/src/process.rs#L84) count mappings without blocking DLL loads.
