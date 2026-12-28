# TrollStore Terminus

A fork of [`Skibidiboi2000/TrollStore-DarkSword`](https://github.com/Skibidiboi2000/TrollStore-DarkSword)
re-based onto the **Terminus** kernel exploit instead of DarkSword.

Terminus (`Revealer-team/Terminus`) is an Apple Neural Engine HWX `PlanarMap`
plane-ID out-of-bounds exploit that yields kernel read/write on **iOS 27.0 –
27.2.1** (fixed in 27.3). It is a kernel r/w primitive, **not** a jailbreak, and
it does **not** bypass SPTM / PPL / TXM.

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
- `Core/Kernel/TrustCacheManager.m` — **refuses** trust-cache injection when a
  code-signing monitor is present (see the limit below) instead of writing into
  monitor-owned memory and panicking.
- `Coordinator/Coordinator.m` — version gate `>=27.0 && <27.3`; pipeline is
  exploit → sandbox escape → `P_PLATFORM` → CDHash → trust cache (non-fatal) →
  install → `uicache`. Adds an `InstalledNotSigned` state.
- `Vendored/darksword/offsets.m` — iOS 27 offset branch + `terminus_xpf_start`
  (3-arg XPF start with SPTM/TXM images), `grab_images` kernelcache download.
- `Vendored/xpf` — upstream XPF rebuilt as `libxpf.dylib` (bundles upstream
  ChOma + img4lib). `Vendored/terminus` — Terminus sources, `libgrabkernel2`,
  `partial`, and the `.hwx` ANE model plans.

## The hard limit: permasigning is impossible here

TrollStore's permasign trick is trust-cache CDHash injection. On every device
Terminus supports, the trust cache is **not** in kernel-writable memory:

- **SPTM devices (A15 / M2 and later, iOS 17+):** TXM owns the trust caches in
  memory the kernel can never map writable.
- **PPL devices (A12 – A14, e.g. iPhone 11 / SE 2):** the trust cache lives in
  `pmap_cs` pages the kernel cannot write.

Terminus gives kernel r/w only — no SPTM/PPL/TXM bypass — so it **cannot** inject
trust-cache entries on any supported device. This fork therefore:

- installs the IPA and runs `uicache` (the app appears on the home screen),
- grants `P_PLATFORM` / sandbox escape for the installing process,
- but reports **`InstalledNotSigned`**: the installed app is **not** permasigned
  and will not launch unsigned. The trust-cache write is deliberately refused to
  avoid a kernel panic.

This is a property of the hardware monitor, not a bug in the port. A true
TrollStore-style permasigner on these devices needs a monitor bypass that
Terminus does not provide.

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