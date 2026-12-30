#import "Coordinator.h"
#import "TerminusExploit.h"
#import "TerminusCompat.h"
#import "CodeSignMonitor.h"
#import "MomentariusBypass.h"
#import "darksword.h"
#import "sbx.h"
#import "../Vendored/darksword/utils.h"
#import "offsets.h"
#import "KRWEngine.h"
#import <UIKit/UIKit.h>
#import "choma_helpers.h"
#import "choma_trustcache.h"
#import "KernelPatcher.h"
#import "TrustCacheManager.h"
#import "IPAParser.h"
#import "IPAInstaller.h"
#import "SpringBoardExecutor.h"
#import "Logger.h"
#import "Localization.h"

// Offsets the post-exploit pipeline actually dereferences. The DarkSword
// exploit-internal offsets (icmp6filt, so_usecount, pr_input) are irrelevant
// here — Terminus finds its own carrier — so they are not validated.
static BOOL offsetsAreValid(void) {
    if (off_proc_p_pid == 0) return NO;
    if (off_proc_p_flag == 0) return NO;
    if (off_proc_p_proc_ro == 0) return NO;
    if (off_proc_ro_pr_task == 0) return NO;
    if (off_proc_ro_p_ucred == 0) return NO;
    if (off_ucred_cr_label == 0) return NO;
    if (off_label_l_perpolicy_sandbox == 0) return NO;
    if (off_task_itk_space == 0) return NO;
    return YES;
}

NSNotificationName const CoordinatorStateChangedNotification = @"CoordinatorStateChangedNotification";

@interface Coordinator ()
@property (nonatomic, strong) dispatch_queue_t pipelineQueue;
@property (nonatomic, strong) NSMutableArray<NSString *> *installedAppsInternal;
@property (nonatomic, assign) UIBackgroundTaskIdentifier bgTask;
@end

@implementation Coordinator

+ (instancetype)shared {
    static Coordinator *instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[self alloc] initPrivate];
    });
    return instance;
}

- (instancetype)initPrivate {
    self = [super init];
    if (self) {
        _state = AppStateIdle;
        _installedAppsInternal = [NSMutableArray array];
        _bgTask = UIBackgroundTaskInvalid;
        _pipelineQueue = dispatch_queue_create("com.trollstore.terminus.pipeline", DISPATCH_QUEUE_SERIAL);
    }
    return self;
}

- (instancetype)init { return nil; }

- (BOOL)isProcessing {
    switch (self.state) {
        case AppStateIdle:
        case AppStateKernelReady:
        case AppStateSuccess:
        case AppStateInstalledNotSigned:
        case AppStateError:
            return NO;
        default:
            return YES;
    }
}

- (BOOL)isError {
    return self.state == AppStateError;
}

- (NSString *)stateText {
    switch (self.state) {
        case AppStateIdle: return TSLoc(@"state.idle");
        case AppStateKernelReady: return TSLoc(@"state.kernelready");
        case AppStateExploiting: return TSLoc(@"state.exploiting");
        case AppStateExtractingCDHash: return TSLoc(@"state.extracting");
        case AppStateInjectingTrustCache: return TSLoc(@"state.trustcache");
        case AppStateInstalling: return TSLoc(@"state.installing");
        case AppStateRefreshingUI: return TSLoc(@"state.refreshing");
        case AppStateSuccess: return TSLoc(@"state.success");
        case AppStateInstalledNotSigned:
            return TSLoc(@"state.notsigned");
        case AppStateError: return [NSString stringWithFormat:TSLoc(@"state.error_format"), self.logMessage ?: @""];
    }
}

- (void)setState:(AppState)state {
    _state = state;
    dispatch_async(dispatch_get_main_queue(), ^{
        BOOL busy = [self isProcessing];
        // Keep the screen awake for the whole exploit window. A first run
        // downloads the kernelcache, waits for the KASLR disclosure and runs
        // the PPL PTE wait — minutes. If iOS locks the screen it suspends the
        // app mid-exploit (ANE/GPU armed) and the phone can panic.
        UIApplication.sharedApplication.idleTimerDisabled = busy;
        if (!busy) [self endBusyWindow];
        [[NSNotificationCenter defaultCenter] postNotificationName:CoordinatorStateChangedNotification object:self];
    });
}

// Hold a background assertion for the duration of a run so leaving the app
// briefly does not suspend the exploit mid-flight. Paired with
// idleTimerDisabled so the normal path never even gets there.
- (void)beginBusyWindow {
    void (^start)(void) = ^{
        UIApplication.sharedApplication.idleTimerDisabled = YES;
        if (self.bgTask != UIBackgroundTaskInvalid) return;
        __weak Coordinator *weakSelf = self;
        self.bgTask = [UIApplication.sharedApplication
            beginBackgroundTaskWithName:@"TrollStoreTerminus.run"
            expirationHandler:^{
                LOG_WARN("Background time expired mid-run — app may be suspended");
                UIApplication.sharedApplication.idleTimerDisabled = NO;
                if (weakSelf.bgTask != UIBackgroundTaskInvalid) {
                    [UIApplication.sharedApplication endBackgroundTask:weakSelf.bgTask];
                    weakSelf.bgTask = UIBackgroundTaskInvalid;
                }
            }];
    };
    if ([NSThread isMainThread]) start(); else dispatch_async(dispatch_get_main_queue(), start);
}

- (void)endBusyWindow {
    // Always called on the main thread (setState's main-queue block / expiry).
    UIApplication.sharedApplication.idleTimerDisabled = NO;
    if (self.bgTask != UIBackgroundTaskInvalid) {
        [UIApplication.sharedApplication endBackgroundTask:self.bgTask];
        self.bgTask = UIBackgroundTaskInvalid;
    }
}

- (void)activateKernel {
    if ([self isProcessing]) {
        LOG_WARN("Pipeline already running — ignoring activate request");
        return;
    }
    if (ds_is_ready()) {
        dispatch_async(dispatch_get_main_queue(), ^{ self.state = AppStateKernelReady; });
        return;
    }
    if (!SYSTEM_VERSION_GREATER_THAN_OR_EQUAL_TO(@"27.0") ||
        SYSTEM_VERSION_GREATER_THAN_OR_EQUAL_TO(@"27.3")) {
        dispatch_async(dispatch_get_main_queue(), ^{
            self.logMessage = TSLoc(@"error.unsupported_version");
            self.state = AppStateError;
        });
        return;
    }
    offsets_init();
    if (!offsetsAreValid()) {
        LOG_ERROR("Kernel offsets not resolved — aborting activate");
        dispatch_async(dispatch_get_main_queue(), ^{
            self.logMessage = TSLoc(@"error.offsets");
            self.state = AppStateError;
        });
        return;
    }
#ifndef __clang_analyzer__
    init_offsets();
#endif
    [self beginBusyWindow];
    dispatch_async(self.pipelineQueue, ^{
        dispatch_async(dispatch_get_main_queue(), ^{ self.state = AppStateExploiting; });
        LOG_INFO("STEP: pre-fetch kernelcache (activate)");
        MomentariusBypassPrepareKernelcache();
        LOG_INFO("STEP: Terminus exploit (activate)");
        NSError *err = nil;
        if (![TerminusExploit runWithError:&err]) {
            [self failWithMessage:err.localizedDescription ?: TSLoc(@"error.exploit")];
            return;
        }
        LOG_INFO("Kernel activated on demand — KRW ready");
        dispatch_async(dispatch_get_main_queue(), ^{ self.state = AppStateKernelReady; });
    });
}

- (void)startPipelineWithIPAPath:(NSURL *)ipaPath {
    if ([self isProcessing]) {
        LOG_WARN("Pipeline already running — ignoring duplicate request");
        return;
    }

    LOG_INFO("Starting pipeline — IPA: %s", ipaPath.lastPathComponent.UTF8String);

    // Terminus is susceptible on iOS 27.0 through 27.2.1 only; 27.3 fixes the
    // ANE parser bug and the LZFSE disclosure.
    if (!SYSTEM_VERSION_GREATER_THAN_OR_EQUAL_TO(@"27.0") ||
        SYSTEM_VERSION_GREATER_THAN_OR_EQUAL_TO(@"27.3")) {
        LOG_ERROR("Unsupported iOS version — Terminus requires 27.0–27.2.1");
        dispatch_async(dispatch_get_main_queue(), ^{
            self.logMessage = TSLoc(@"error.unsupported_version");
            self.state = AppStateError;
        });
        return;
    }

    offsets_init();
    if (!offsetsAreValid()) {
        LOG_ERROR("Kernel offsets not resolved — aborting to prevent kernel panic");
        dispatch_async(dispatch_get_main_queue(), ^{
            self.logMessage = TSLoc(@"error.offsets");
            self.state = AppStateError;
        });
        return;
    }
    LOG_INFO("Kernel offsets validated — p_pid=0x%x p_flag=0x%x proc_ro=0x%x ucred=0x%x cr_label=0x%x",
             off_proc_p_pid, off_proc_p_flag, off_proc_p_proc_ro,
             off_proc_ro_p_ucred, off_ucred_cr_label);

#ifndef __clang_analyzer__
    init_offsets();
#endif

    [self beginBusyWindow];
    dispatch_async(self.pipelineQueue, ^{
        // === Step 0: Extract IPA once ===
        NSURL *tmpDir = [NSURL fileURLWithPath:NSTemporaryDirectory()];
        tmpDir = [tmpDir URLByAppendingPathComponent:[[NSUUID UUID] UUIDString]];
        [[NSFileManager defaultManager] createDirectoryAtURL:tmpDir withIntermediateDirectories:YES attributes:nil error:nil];

        NSError *extractError = nil;
        if (![IPAParser unzipIPAAt:ipaPath to:tmpDir error:&extractError]) {
            LOG_ERROR("Unzip failed: %s", extractError.localizedDescription.UTF8String);
            [self failWithMessage:TSLoc(@"error.unzip")];
            [[NSFileManager defaultManager] removeItemAtURL:tmpDir error:nil];
            return;
        }

        NSURL *payloadDir = [tmpDir URLByAppendingPathComponent:@"Payload"];
        NSURL *appBundle = [IPAParser findAppBundleInPayload:payloadDir];
        if (!appBundle) {
            [self failWithMessage:TSLoc(@"error.noapp")];
            [[NSFileManager defaultManager] removeItemAtURL:tmpDir error:nil];
            return;
        }
        NSString *appName = appBundle.lastPathComponent;
        LOG_INFO("Found app bundle: %s", appName.UTF8String);

        // === Step 0.5: Kernelcache pre-fetch (userland, before the exploit) ===
        // Downloads kernelcache + SPTM/TXM while the kernel is untouched, so
        // the network phase cannot be interrupted mid-exploit.
        dispatch_async(dispatch_get_main_queue(), ^{ self.state = AppStateExploiting; });
        LOG_INFO("STEP: pre-fetch kernelcache");
        if (MomentariusBypassSupported() && !MomentariusBypassPrepareKernelcache()) {
            LOG_WARN("Kernelcache pre-fetch failed — PPL bypass will retry after the exploit");
        }

        // === Step 1: Terminus exploit ===
        LOG_INFO("STEP: Terminus exploit");
        NSError *exploitError = nil;
        if (![TerminusExploit runWithError:&exploitError]) {
            [[NSFileManager defaultManager] removeItemAtURL:tmpDir error:nil];
            [self failWithMessage:exploitError.localizedDescription ?: TSLoc(@"error.exploit")];
            return;
        }
        LOG_INFO("STEP: Terminus exploit done — KRW ready");

        // === Step 1.5: PPL bypass (momentarius) ===
        // Terminus stops at kernel r/w. On A12-A14 (PPL) the trust cache lives
        // in pmap_cs pages the kernel cannot write, so bring up momentarius'
        // physical write primitive now; TrustCacheManager needs it in step 5.
        NSError *pplError = nil;
        LOG_INFO("STEP: PPL bypass (momentarius)");
        if (MomentariusBypassEnsure(&pplError)) {
            LOG_INFO("PPL bypass active (momentarius) — trust cache is writable");
        } else {
            LOG_WARN("PPL bypass not active: %s", pplError.localizedDescription.UTF8String);
        }
        LOG_INFO("STEP: sandbox escape");
        // === Step 2: Sandbox escape ===
        uint64_t selfProc = proc_self();
        LOG_DEBUG("proc_self = 0x%llx", selfProc);
        if (!selfProc || sbx_escape(selfProc) != 0) {
            [TerminusExploit shutdown];
            [[NSFileManager defaultManager] removeItemAtURL:tmpDir error:nil];
            [self failWithMessage:TSLoc(@"error.sandbox")];
            return;
        }
        LOG_INFO("Sandbox escaped");

        // === Step 3: P_PLATFORM ===
        LOG_INFO("STEP: P_PLATFORM");
        NSError *ppError = nil;
        if (![KernelPatcher setPlatformBinaryWithError:&ppError]) {
            [TerminusExploit shutdown];
            [[NSFileManager defaultManager] removeItemAtURL:tmpDir error:nil];
            [self failWithMessage:ppError.localizedDescription ?: TSLoc(@"error.platform")];
            return;
        }

        // === Step 4: Extract CDHash ===
        dispatch_async(dispatch_get_main_queue(), ^{ self.state = AppStateExtractingCDHash; });
        NSError *parseError = nil;
        NSData *cdhash = [IPAParser extractCDHashFromAppBundle:appBundle error:&parseError];
        if (!cdhash) {
            [TerminusExploit shutdown];
            [[NSFileManager defaultManager] removeItemAtURL:tmpDir error:nil];
            [self failWithMessage:parseError.localizedDescription ?: TSLoc(@"error.cdhash")];
            return;
        }
        LOG_INFO("CDHash extracted (%d bytes)", (int)cdhash.length);

        // === Step 5: Trust cache (monitor-gated, non-fatal) ===
        LOG_INFO("STEP: trust cache inject");
        dispatch_async(dispatch_get_main_queue(), ^{ self.state = AppStateInjectingTrustCache; });
        NSError *tcError = nil;
        BOOL permasigned = [TrustCacheManager injectTrustCacheWithCdhash:cdhash error:&tcError];
        if (!permasigned) {
            // On every Terminus-supported device the monitor blocks this. The
            // bundle is still placed and registered so the install is visible;
            // the caveat is surfaced rather than hidden.
            LOG_WARN("Trust cache not injected: %s", tcError.localizedDescription.UTF8String);
        }

        // === Step 6: Install IPA ===
        LOG_INFO("STEP: install app bundle");
        dispatch_async(dispatch_get_main_queue(), ^{ self.state = AppStateInstalling; });
        NSString *installedPath = nil;
        NSError *installError = nil;
        if (![IPAInstaller installAppBundle:appBundle installedPath:&installedPath error:&installError]) {
            [TerminusExploit shutdown];
            [[NSFileManager defaultManager] removeItemAtURL:tmpDir error:nil];
            [self failWithMessage:installError.localizedDescription ?: TSLoc(@"error.install")];
            return;
        }
        LOG_INFO("App installed to: %s", installedPath.UTF8String);
        [[NSFileManager defaultManager] removeItemAtURL:tmpDir error:nil];
        if (appName) [self addInstalledApp:appName];

        // === Step 7: Refresh icons ===
        dispatch_async(dispatch_get_main_queue(), ^{ self.state = AppStateRefreshingUI; });
        NSError *sbError = nil;
        if (![SpringBoardExecutor refreshIconsForInstalledApp:installedPath error:&sbError]) {
            [TerminusExploit shutdown];
            [self failWithMessage:sbError.localizedDescription ?: TSLoc(@"error.springboard")];
            return;
        }

        // Keep the Terminus session alive for subsequent installs; it is torn
        // down on app termination (AppDelegate). The socket carrier is
        // persistent and cheap, so re-running the ANE exploit is unnecessary.
        dispatch_async(dispatch_get_main_queue(), ^{
            if (permasigned) {
                self.state = AppStateSuccess;
            } else {
                self.logMessage = tcError.localizedDescription;
                self.state = AppStateInstalledNotSigned;
            }
        });
    });
}

- (NSArray<NSString *> *)installedApps {
    return [self.installedAppsInternal copy];
}

- (void)addInstalledApp:(NSString *)appName {
    dispatch_async(dispatch_get_main_queue(), ^{
        [self.installedAppsInternal insertObject:appName atIndex:0];
    });
}

- (void)failWithMessage:(NSString *)msg {
    dispatch_async(dispatch_get_main_queue(), ^{
        self.logMessage = msg;
        self.state = AppStateError;
    });
}

@end