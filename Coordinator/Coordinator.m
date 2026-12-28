#import "Coordinator.h"
#import "TerminusExploit.h"
#import "TerminusCompat.h"
#import "CodeSignMonitor.h"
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
        _pipelineQueue = dispatch_queue_create("com.trollstore.terminus.pipeline", DISPATCH_QUEUE_SERIAL);
    }
    return self;
}

- (instancetype)init { return nil; }

- (BOOL)isProcessing {
    switch (self.state) {
        case AppStateIdle:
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
        case AppStateIdle: return @"Sẵn sàng";
        case AppStateExploiting: return @"Đang chạy Terminus (ANE kernel exploit)...";
        case AppStateExtractingCDHash: return @"Đang phân tích IPA...";
        case AppStateInjectingTrustCache: return @"Đang kiểm tra Trust Cache...";
        case AppStateInstalling: return @"Đang cài đặt IPA...";
        case AppStateRefreshingUI: return @"Đang làm mới SpringBoard...";
        case AppStateSuccess: return @"Cài đặt thành công!";
        case AppStateInstalledNotSigned:
            return @"Đã cài, nhưng chưa permasign — monitor chặn trust cache. App sẽ bị AMFI kill khi mở.";
        case AppStateError: return [NSString stringWithFormat:@"Lỗi: %@", self.logMessage ?: @""];
    }
}

- (void)setState:(AppState)state {
    _state = state;
    dispatch_async(dispatch_get_main_queue(), ^{
        [[NSNotificationCenter defaultCenter] postNotificationName:CoordinatorStateChangedNotification object:self];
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
            self.logMessage = @"iOS version not supported (Terminus requires 27.0–27.2.1)";
            self.state = AppStateError;
        });
        return;
    }

    offsets_init();
    if (!offsetsAreValid()) {
        LOG_ERROR("Kernel offsets not resolved — aborting to prevent kernel panic");
        dispatch_async(dispatch_get_main_queue(), ^{
            self.logMessage = @"Kernel offsets not resolved for this iOS 27 build — device not supported or XPF failed. Aborted safely.";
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

    dispatch_async(self.pipelineQueue, ^{
        // === Step 0: Extract IPA once ===
        NSURL *tmpDir = [NSURL fileURLWithPath:NSTemporaryDirectory()];
        tmpDir = [tmpDir URLByAppendingPathComponent:[[NSUUID UUID] UUIDString]];
        [[NSFileManager defaultManager] createDirectoryAtURL:tmpDir withIntermediateDirectories:YES attributes:nil error:nil];

        NSError *extractError = nil;
        if (![IPAParser unzipIPAAt:ipaPath to:tmpDir error:&extractError]) {
            LOG_ERROR("Unzip failed: %s", extractError.localizedDescription.UTF8String);
            [self failWithMessage:@"Giải nén IPA thất bại"];
            [[NSFileManager defaultManager] removeItemAtURL:tmpDir error:nil];
            return;
        }

        NSURL *payloadDir = [tmpDir URLByAppendingPathComponent:@"Payload"];
        NSURL *appBundle = [IPAParser findAppBundleInPayload:payloadDir];
        if (!appBundle) {
            [self failWithMessage:@"Không tìm thấy .app trong IPA"];
            [[NSFileManager defaultManager] removeItemAtURL:tmpDir error:nil];
            return;
        }
        NSString *appName = appBundle.lastPathComponent;
        LOG_INFO("Found app bundle: %s", appName.UTF8String);

        // === Step 1: Terminus exploit ===
        dispatch_async(dispatch_get_main_queue(), ^{ self.state = AppStateExploiting; });
        NSError *exploitError = nil;
        if (![TerminusExploit runWithError:&exploitError]) {
            [[NSFileManager defaultManager] removeItemAtURL:tmpDir error:nil];
            [self failWithMessage:exploitError.localizedDescription ?: @"Terminus kernel exploit thất bại"];
            return;
        }

        // === Step 2: Sandbox escape ===
        uint64_t selfProc = proc_self();
        LOG_DEBUG("proc_self = 0x%llx", selfProc);
        if (!selfProc || sbx_escape(selfProc) != 0) {
            [TerminusExploit shutdown];
            [[NSFileManager defaultManager] removeItemAtURL:tmpDir error:nil];
            [self failWithMessage:@"Sandbox escape thất bại"];
            return;
        }
        LOG_INFO("Sandbox escaped");

        // === Step 3: P_PLATFORM ===
        NSError *ppError = nil;
        if (![KernelPatcher setPlatformBinaryWithError:&ppError]) {
            [TerminusExploit shutdown];
            [[NSFileManager defaultManager] removeItemAtURL:tmpDir error:nil];
            [self failWithMessage:ppError.localizedDescription ?: @"P_PLATFORM thất bại"];
            return;
        }

        // === Step 4: Extract CDHash ===
        dispatch_async(dispatch_get_main_queue(), ^{ self.state = AppStateExtractingCDHash; });
        NSError *parseError = nil;
        NSData *cdhash = [IPAParser extractCDHashFromAppBundle:appBundle error:&parseError];
        if (!cdhash) {
            [TerminusExploit shutdown];
            [[NSFileManager defaultManager] removeItemAtURL:tmpDir error:nil];
            [self failWithMessage:parseError.localizedDescription ?: @"CDHash extraction thất bại"];
            return;
        }
        LOG_INFO("CDHash extracted (%d bytes)", (int)cdhash.length);

        // === Step 5: Trust cache (monitor-gated, non-fatal) ===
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
        dispatch_async(dispatch_get_main_queue(), ^{ self.state = AppStateInstalling; });
        NSString *installedPath = nil;
        NSError *installError = nil;
        if (![IPAInstaller installAppBundle:appBundle installedPath:&installedPath error:&installError]) {
            [TerminusExploit shutdown];
            [[NSFileManager defaultManager] removeItemAtURL:tmpDir error:nil];
            [self failWithMessage:installError.localizedDescription ?: @"Cài đặt thất bại"];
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
            [self failWithMessage:sbError.localizedDescription ?: @"Làm mới SpringBoard thất bại"];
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