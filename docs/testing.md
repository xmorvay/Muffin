# Windows 11 test report

**Experimental release for disposable VMs only.** Windows 11 Enterprise LTSC Evaluation x64, build 26100. Hyper-V Generation 2, four vCPUs, 6 GiB startup RAM with dynamic memory, no network adapter. The guest used test signing with virtual Secure Boot off and no vTPM. Standard Driver Verifier checks targeted `muffin.sys` for one boot.

## Browser sessions

The tests used a fresh local Windows account and headless browsers with the standard profile paths on C:. A loopback HTTP server set a non-sensitive cookie, redirected the browser and checked only the test value. The next launch requested a page that did not set a cookie. No external login or personal account was used.

| Browser | Version | Cookie round trip | Return after relaunch |
| --- | --- | --- | --- |
| Chrome | 159.0.8154.113 | Passed | Passed |
| Edge | 122.0.2365.106 | Passed | Recovery only |
| Brave | 159.1.101.67 | Passed | Passed |
| Vivaldi | 8.3.4191.59 | Passed | Recovery only |
| Opera | 142.0.6098.45 | Passed | Recovery only |
| Opera GX | 142.0.6098.52 | Passed | Recovery only |
| Firefox | 162.0.1 | Passed | Passed |

Chrome, Brave and Firefox exited normally in the successful runs. Edge's older headless mode lost the cookie after a normal exit. In the other Edge run, Vivaldi and both Opera builds, the headless processes stayed open. The test runner terminated those test processes before relaunch. All four recovered the cookie. Normal shutdown, interactive browsing, sync, sign-in and updates still need testing.

### Repeat the browser test

Use the offline Hyper-V guest and the disposable standard account `MuffinQA`. Close every browser before the administrator starts browser mode. In the standard account, set `MUFFIN_GUEST` to `isolated-hyper-v` and run [browser-session.ps1](../tests/browser-session.ps1). Each run uses a unique marker per browser. A missing cookie or a browser that stays open fails the normal relaunch check. The script leaves timed-out processes for inspection.

The [access demo](../tests/examples/demo.rs) is a separate test executable for the `MUFFIN-W11` guest. It checks that the unprotected control and seven test databases exist, tries to open them without reading content and checks the aggregate driver counter. Run it after the synthetic and browser tests. The counter includes background activity. Run `muffin.exe status` as administrator to enumerate filter instances.

## Enforcement

- Both a standard user and an elevated administrator received Windows error 5 on each of seven cookie databases. All 14 opens succeeded with the filter stopped. The tests opened handles without reading database contents.
- The [guest suite](../tests/tests/guest.rs) passed its authorized probe, hard link, 400 parallel attempts, service restart, unload, reload and standard-user tests. Filter Manager reported an instance on C: at altitude 370030.
- On the four running recovery-test browsers, an external test process requested process access `0x106A` and received `0x1000`. For threads it requested `0x830` and received `0xC00`. These results show reductions in write, remote thread creation and context-setting rights. The test never wrote process memory or ran an injection payload.
- SignTool `/pa` passed for both executables, the driver, the catalog and its two members. All four `/kp` checks failed because the test certificate has no Microsoft root. Trusting a local certificate alone did not resolve error 577 in the earlier Windows Sandbox test.

## Measurements

Three runs of 20,000 cached NTFS opens and closes per configuration, after 1,000 warm-ups per run. The table reports the median of each set of three runs, in microseconds. The target was an unrelated temporary file. The two Verifier configurations ran in a separate boot. These measurements do not predict page load times.

| Configuration | Median | p95 | p99 |
| --- | ---: | ---: | ---: |
| Driver unloaded | 8.6 | 9.0 | 18.6 |
| Browser mode | 24.7 | 33.6 | 55.1 |
| Driver unloaded, Verifier boot | 20.0 | 25.3 | 43.8 |
| Browser mode with Verifier | 108.9 | 152.3 | 198.2 |

In a 300.76-second Verifier run, all 4,225 repeated database opens were denied. The service used 0.03125 CPU seconds (about 0.003% across four vCPUs) and peaked at 7.86 MiB sampled working set. These figures exclude kernel and browser costs. No crash event or dump was found. Verifier recorded seven loads and seven unloads across development builds. Long-term stability remains unverified.

A subsequent run without Verifier recorded one successful open with an unresolved path across the volume. Its target is unknown. This is a coverage gap. The cumulative counter can flag multiple status samples for the same open.

## Guest setup

Use a clean, offline Windows 11 24H2 x64 VM with [test signing](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option) enabled. The [sample altitude](../driver/muffin.inf) can collide with another filter. Never trust the test certificate on the host.

1. With OpenSSL 3 and the [build tools](../README.md#compile) on the build machine, run `cargo xtask test-sign`. Each run generates a fresh seven-day certificate, signs both executables and the driver, builds the catalog and signs it. The temporary PFX is removed.
2. Transfer `target\test-signed` to `C:\Program Files\Muffin` in the guest. Trust that build's public certificate in the guest's Trusted Root and Trusted Publishers stores. For a downloaded archive, verify both SHA-256 manifests and the embedded test signer before trusting anything. The ZIP omits standalone certificates.
3. From that folder, run `muffin.exe install` as administrator. Close browsers and background processes, then run `muffin.exe start --browsers`. Confirm each expected family with `muffin.exe status` before launching browsers. Use `muffin.exe stop` and `muffin.exe uninstall` to remove the package. Discard the guest after testing.
4. For synthetic testing, start with an installed, stopped package and no existing `C:\MuffinLab`. Build with `cargo test --release -p tests --test guest --no-run` and a static CRT. Copy the executable into the guest. Set `MUFFIN_GUEST=isolated-hyper-v`, then use `--ignored --exact elevated_lifecycle` as administrator and `--ignored --exact standard_account` as a standard user. Run `open_latency` separately.

## Limitations

The [service](../service/src/browsers.rs) checks the local Authenticode chain, signer display name and machine-wide installation path at startup. It skips running browsers and uses no online revocation check. The [kernel](../driver/src/process.rs) tracks subsequent process starts by image path. A file replacement after enrollment, a launch race or untrusted code running inside a browser can defeat these checks.

Rules cover [selected files](../shared/src/profiles.rs) in default Local and Roaming paths. Per-user installs, portable profiles, custom folders and other volumes are outside scope. Existing handles, unresolved names and unmarked aliases can leave gaps. Browser mode ends on service disconnection or process table exhaustion. Administrators can stop the service.

Handle restrictions start at the first matching open. Initial handles, same-family operations and memory reads remain outside this protection. Image notifications count mappings. They do not block DLLs. See Microsoft's [supported handle rights](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_ob_pre_create_handle_information).

## Packaging

Run `pwsh -File scripts/package.ps1` after guest validation. The ZIP contains five files and a SHA-256 manifest. The standalone `muffin.sys` matches the driver in the ZIP and shares its entry in the internal manifest. The external manifest covers the ZIP.

The [mirror workflow](../.github/workflows/mirror.yml) checks the release digests, compares the two driver copies and uploads the ZIP, standalone driver and external manifest to GHCR. It then downloads all three files and compares them byte for byte.
