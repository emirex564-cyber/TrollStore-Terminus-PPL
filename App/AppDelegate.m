#import "AppDelegate.h"
#import "TerminusExploit.h"
#import "MomentariusBypass.h"
#import "Logger.h"

@implementation AppDelegate

- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    log_init();
    LOG_INFO("App launched");
    // Window + root view controller are built by SceneDelegate. iOS 27 traps
    // apps that do not adopt the UIScene lifecycle, so the UI lives there.
    return YES;
}

- (void)applicationWillTerminate:(UIApplication *)application {
    // Restore the kernel receive-queue words and release the Terminus socket
    // carrier before exit. Closing the socket first can panic the kernel.
    MomentariusBypassCleanup();
    [TerminusExploit shutdown];
}

@end
