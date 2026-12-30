# TrollStore Terminus

A fork of [`Skibidiboi2000/TrollStore-DarkSword`](https://github.com/Skibidiboi2000/TrollStore-DarkSword)
re-based onto the **Terminus** kernel exploit instead of DarkSword.

Terminus (`Revealer-team/Terminus`) is an Apple Neural Engine HWX `PlanarMap`
plane-ID out-of-bounds exploit that yields kernel read/write on **iOS 27.0 –
27.2.1** (fixed in 27.3). It is a kernel r/w primitive, **not** a jailbreak, and
it does **not** bypass SPTM / PPL / TXM.

This repo adds the **momentarius PPL bypass** from
[`EliasGabr/Dopamine-iPhone11`](https://github.com/EliasGabr/Dopamine-iPhone11)
to the post-exploit pipeline. On A12/A13 (PPL) devices — iPhone 11 included —
that turns Terminus' kernel r/w into a physical write primitive that can reach
the `pmap_cs` trust cache, so CDHash injection actually works and the installed
IPA launches as a permasigned app.

## Download (prebuilt unsigned IPA)

- Release: <https://github.com/emirex564-cyber/TrollStore-Terminus-PPL/releases/tag/ios27-ppl-momentarius>
- IPA: <https://github.com/emirex564-cyber/TrollStore-Terminus-PPL/releases/download/ios27-ppl-momentarius/TrollStoreTerminus.ipa>
- Size: 780,427 bytes · SHA-256: `705d4408b4d3718f4ce98fb831abef0ac08255877dbafcc7fc4da0d147e936b5` (v1.0.4, build 5)

Sign with LCSign / eSign, install, open the app, pick an IPA, and install it.

v1.0.3 rebuilds the app and `libxpf.dylib` as thin **arm64** (the arm64e
slice produced by the cross toolchain was old-ABI and iOS 27 killed it on
launch), links with dead-strip (no unused imports), and adds
`CFBundleSupportedPlatforms` to `Info.plist`.

v1.0.4 fixes the phone rebooting during the ANE exploit run:

- **Screen stays awake for the whole run.** `UIApplication.idleTimerDisabled` is set while the pipeline is in a processing state (cleared when it ends), plus a background-task assertion for the run. A first run downloads the kernelcache, waits for the KASLR disclosure and runs the momentarius PTE wait (minutes); the default auto-lock suspended the app with the ANE/GPU state armed. Dopamine does the same (`idleTimerDisabled = YES`).
- **Kernelcache downloaded BEFORE the exploit.** `MomentariusBypassPrepareKernelcache()` runs right after the IPA is unpacked (userland only: network + disk), so the slow download never happens while the kernel is modified. The old flow called `dlkcache()` inside the PPL bypass step, after Terminus was armed.
- **Single XPF parse.** The bypass no longer goes through `resolvekernoffsets()` (XPF start -> full dictionary -> stop) only to start XPF again: it starts XPF once with the cached kernelcache and resolves only the 7 boot items. Less memory and time in the armed window.
- **Boot-constant sanity gate.** Before momentarius runs, `cpu_ttep` must be a physical address inside `[gPhysBase, gPhysBase+gPhysSize)` and the KASLR slide page-aligned; otherwise the bypass is skipped (install continues as InstalledNotSigned) instead of walking a wrong page table.
- **Full trace in the log file.** stdout/stderr are dup2'ed into `Documents/TrollStoreLog_*.txt`, so XPF patchfinder printf, kaslr_slide and momentarius `debug_log` land in the same file as the `STEP:` milestones (exploit / PPL bypass / sandbox / P_PLATFORM / trust cache / install). After a panic the last line of that file shows exactly where it died.

The cloud-built IPA is packaged eSign-safe: explicit directory entries, no extra
fields, clean Unix modes (no setgid), 150 entries, binary `Info.plist`, app
icons and `PkgInfo`. Only the A13 offset profiles (iPhone 12,x / iPad 12,x,
iPhone 11 `iPhone12,1` included) are bundled to keep the archive small.

## What this fork changes

- `Core/Kernel/TerminusCompat.m` — a `ds_*` compatibility shim that implements
  the entire DarkSword kernel-r/w contract (`ds_run`, `ds_kread*`, `ds_kwrite*`,
  `ds_get_our_proc/task`, …) on top of Terminus `krw_kreadbuf` / `krw_kwritebuf`.
  This lets ~4000 lines of DarkSword post-exploit code (sandbox escape, TaskRop
  RemoteCall, ChOma helpers, offsets) compile unchanged.
- `Core/Exploit/TerminusExploit.m` — runs `ds_run()` (→ `krw_init`) and tears the
  socket carrier down cleanly on app terminate.
- `Core/Kernel/CodeSignMonitor.m` — detects PPL vs SPTM/TXM from the kernelcache
  (XPF `gXPF.sptm/txm/kernelPPLTextSection`), with a CPU-family fallback.
- `Core/Kernel/MomentariusBypass.{h,m}` — bootstraps the momentarius PPL
  bypass: resolves the kernelcache boot constants via XPF (`cpu_ttep`,
  `gPhysBase/gPhysSize/gVirtBase`, `ptov_table`, `pointer_mask`, `vm_map.pmap`),
  runs `momentarius_bypass_init()`, and exposes `MomentariusBypassWriteKernelVA()`
  (page-split VA→PA through the kernel TTEP tables).
- `Vendored/momentarius/` — the momentarius exploit sources from
  Dopamine-iPhone11 (`momentarius.c`, `momentarius_a12.c`, `momentarius_a13.c`,
  `utils.c`) behind `jb_compat.{h,m}` (libjailbreak `kread*`/`kwrite*`,
  `phystokv`/`kvtophys`/`vtophys_lvl`, `gPrimitives`) and `iosurface_map.m`
  (the `IOSurface_map_withCacheMode` primitive with iOS 26/27 offsets).
- `Core/Kernel/TrustCacheManager.m` — on PPL devices writes the CDHash entry and
  entry count through `MomentariusBypassWriteKernelVA()` (then reads back the
  count to verify); on SPTM/TXM it still refuses instead of writing into
  monitor-owned memory and panicking.
- `Coordinator/Coordinator.m` — version gate `>=27.0 && <27.3`; pipeline is
  exploit → **momentarius PPL bypass** → sandbox escape → `P_PLATFORM` → CDHash
  → trust cache → install → `uicache`. Adds an `InstalledNotSigned` state.
- `Vendored/darksword/offsets.m` — iOS 27 offset branch + `terminus_xpf_start`
  (3-arg XPF start with SPTM/TXM images), `grab_images` kernelcache download.
- `Vendored/xpf` — upstream XPF rebuilt as `libxpf.dylib` (bundles upstream
  ChOma + img4lib). `Vendored/terminus` — Terminus sources, `libgrabkernel2`,
  `partial`, and the `.hwx` ANE model plans.

## PPL bypass (momentarius) and the remaining limit

TrollStore's permasign trick is trust-cache CDHash injection. On PPL devices
(A12 – A14, e.g. iPhone 11 / SE 2) the trust cache lives in `pmap_cs` pages the
kernel cannot write directly, so Terminus' kernel r/w alone is not enough.

`Core/Kernel/MomentariusBypass.m` runs the momentarius exploit after Terminus
succeeds (step 1.5 of the Coordinator pipeline):

1. Ensures `Documents/kernelcache` exists (`dlkcache()` → `grab_images`) and
   that XPF is live on it. The same XPF session is what the ChOma trust-cache
   scan needs.
2. Resolves the boot constants from XPF and reads their values with the active
   Terminus KRW: `cpu_ttep`, `gPhysBase`, `gPhysSize`, `gVirtBase`,
   `ptov_table`, `pointer_mask`, `vm_map.pmap`.
3. `momentarius_bypass_init()` runs the ported A12/A13 GFX-TTBR bypass; its
   `momentarius_pplwrite_buf` becomes `gPrimitives.physwritebuf`.
4. `TrustCacheManager` writes the new CDHash entry + count with
   `MomentariusBypassWriteKernelVA()` (each 16K page translated through the
   kernel TTEP tables, then written via the momentarius window PTE). If the
   read-back count doesn't match, the install reports `InstalledNotSigned`.

Support matrix of the bypass itself (same as momentarius in Dopamine-iPhone11):

- A12 (`CPUFAMILY_ARM_VORTEX_TEMPEST`) and A13 (`CPUFAMILY_ARM_LIGHTNING_THUNDER`)
  only; iPhone12,3 / iPhone12,5 on **24B119** or iPhone12,1 / iPhone12,3 /
  iPhone12,5 on **24B156**.
- A14 is not covered by momentarius, and **SPTM/TXM devices (A15 / M2+)** still
  have no bypass: the trust-cache step remains refused there and the install
  finishes as `InstalledNotSigned`.

The first run needs network access (or a kernelcache already in Documents) so
XPF can resolve the boot constants.

## Supported range

- iOS **27.0 – 27.2.1** only (Terminus). Fixed in 27.3.
- arm64e devices validated by Terminus (A12–A14 PPL; A15+ SPTM/TXM).
- Build requires **Xcode 27 / iPhoneOS27 SDK**. Xcode 26 cannot compile the
  Terminus ANE sources.

## Build

Unsigned IPA, no signing identity needed:

```sh
./build_ipa.sh
# -> build/artifacts/TrollStoreTerminus.ipa
```

The script builds `libxpf.dylib`, runs `xcodegen generate`, then
`xcodebuild -sdk iphoneos CODE_SIGNING_ALLOWED=NO`, and packages `Payload/*.app`.
Deps: Xcode 27, `xcodegen`, `ldid` (the script installs missing ones via brew).

Manual equivalent:

```sh
make -C Vendored/xpf output/ios/libxpf.dylib
cp Vendored/xpf/output/ios/libxpf.dylib Vendored/lib/
xcodegen generate
xcodebuild -project TrollStoreTerminus.xcodeproj -scheme TrollStoreTerminus \
  -configuration Release -sdk iphoneos -destination 'generic/platform=iOS' \
  CODE_SIGNING_ALLOWED=NO clean build
```

## CI

`.github/workflows/build.yml` runs on a **self-hosted macOS runner labeled
`xcode-27`** with Xcode 27 installed. GitHub-hosted images only ship Xcode 26.x,
which cannot compile Terminus (`krw_bulk.m` pins the iOS 27 `HOST_VM_INFO64`
layout), so a hosted runner is not an option until GitHub ships Xcode 27.

Register your Mac once:

1. Install Xcode 27, then `sudo xcode-select -s /Applications/Xcode_27.app/Contents/Developer`.
2. Repo **Settings → Actions → Runners → New self-hosted runner → macOS**, copy
   the download/config commands, and add the label `xcode-27`:
   `./config.sh --url https://github.com/Ezvxxx/TrollStore-Terminus --token <RUNNER_TOKEN> --labels xcode-27`
3. `./run.sh` (or `./svc.sh install && ./svc.sh start` to keep it running).

Triggers: push to `main`, `workflow_dispatch`, and the scheduled crons. No
`pull_request` trigger, so untrusted fork PRs never run on your machine. The job
selects Xcode 27, installs `ldid`/`xcodegen`/GNU make via brew if missing, builds
the unsigned IPA, uploads the artifact, and publishes a `main-latest` release.

## Caveat: iOS 27 struct offsets

The iOS 27.0 branch in `offsets.m` carries the Terminus-verified constants
(`proc.p_pid`, `p_flag`, `proc_ro`, `pr_task`, `p_ucred`, `cr_label`,
`label_sandbox`, task `itk_space`/`map`, ipc table, `vm_map` header) plus a 26.x
baseline for the remaining thread / vnode / filedesc / ucred offsets. Those
carried offsets are **unverified for 27.x** and marked `// FILL:` — validate them
against the exact kernelcache with XPF before trusting the post-exploit path on a
given build.

## Upload to GitHub

```sh
cd TrollStore-Terminus
git init -b main
git add .
git commit -m "TrollStore ported to the Terminus kernel exploit (iOS 27.0-27.2.1)"
gh repo create TrollStore-Terminus --public --source=. --remote=origin --push
```

Or with an existing empty repo:

```sh
git remote add origin https://github.com/<you>/TrollStore-Terminus.git
git push -u origin main
```

## Lineage / licenses

Fork of TrollStore-DarkSword; exploit from Revealer-team/Terminus; patchfinder
from opa334/XPF; MachO parsing from ChOma; kernelcache download from
libgrabkernel2. Respect the upstream licenses in each vendored tree.