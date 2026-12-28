#import "SceneDelegate.h"
#import "InstallViewController.h"
#import "AppsViewController.h"
#import "SettingsViewController.h"

@implementation SceneDelegate

- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)connectionOptions {
    if (![scene isKindOfClass:[UIWindowScene class]]) return;
    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];

    InstallViewController *installVC = [[InstallViewController alloc] init];
    installVC.tabBarItem = [[UITabBarItem alloc] initWithTitle:@"Install" image:[UIImage systemImageNamed:@"square.and.arrow.down.fill"] tag:0];

    AppsViewController *appsVC = [[AppsViewController alloc] init];
    appsVC.tabBarItem = [[UITabBarItem alloc] initWithTitle:@"Apps" image:[UIImage systemImageNamed:@"square.grid.2x2.fill"] tag:1];

    SettingsViewController *settingsVC = [[SettingsViewController alloc] init];
    settingsVC.tabBarItem = [[UITabBarItem alloc] initWithTitle:@"Settings" image:[UIImage systemImageNamed:@"gearshape.fill"] tag:2];

    UITabBarController *tabBar = [[UITabBarController alloc] init];
    tabBar.viewControllers = @[appsVC, installVC, settingsVC];

    self.window.rootViewController = tabBar;
    [self.window makeKeyAndVisible];
}

@end