#import <Foundation/Foundation.h>

typedef NS_ENUM(NSInteger, AppState) {
    AppStateIdle,
    // Terminus KRW established on demand (no IPA installed yet).
    AppStateKernelReady,
    AppStateExploiting,
    AppStateExtractingCDHash,
    AppStateInjectingTrustCache,
    AppStateInstalling,
    AppStateRefreshingUI,
    AppStateSuccess,
    // Bundle installed and icons refreshed, but the code-signing monitor
    // (PPL / SPTM+TXM) blocks trust-cache injection, so the app is not
    // permasigned and AMFI will kill it at launch.
    AppStateInstalledNotSigned,
    AppStateError
};

extern NSNotificationName const CoordinatorStateChangedNotification;

@interface Coordinator : NSObject
@property (nonatomic, assign) AppState state;
@property (nonatomic, strong) NSString *logMessage;

+ (instancetype)shared;
- (BOOL)isProcessing;
- (BOOL)isError;
- (NSString *)stateText;
- (NSArray<NSString *> *)installedApps;
- (void)addInstalledApp:(NSString *)appName;
- (void)activateKernel;
- (void)startPipelineWithIPAPath:(NSURL *)ipaPath;
@end