#import "SceneDelegate.h"
#import "InstallViewController.h"
#import "AppsViewController.h"
#import "SettingsViewController.h"
#import "Localization.h"

@implementation SceneDelegate

- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)connectionOptions {
    if (![scene isKindOfClass:[UIWindowScene class]]) return;
    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];

    InstallViewController *installVC = [[InstallViewController alloc] init];
    installVC.tabBarItem = [[UITabBarItem alloc] initWithTitle:TSLoc(@"tab.install") image:[UIImage systemImageNamed:@"square.and.arrow.down.fill"] tag:0];

    AppsViewController *appsVC = [[AppsViewController alloc] init];
    appsVC.tabBarItem = [[UITabBarItem alloc] initWithTitle:TSLoc(@"tab.apps") image:[UIImage systemImageNamed:@"square.grid.2x2.fill"] tag:1];

    SettingsViewController *settingsVC = [[SettingsViewController alloc] init];
    settingsVC.tabBarItem = [[UITabBarItem alloc] initWithTitle:TSLoc(@"tab.settings") image:[UIImage systemImageNamed:@"gearshape.fill"] tag:2];

    UITabBarController *tabBar = [[UITabBarController alloc] init];
    tabBar.viewControllers = @[appsVC, installVC, settingsVC];

    self.window.rootViewController = tabBar;
    [self.window makeKeyAndVisible];

    [self installChannelBadge];
}

// Persistent channel badge pinned to the top-left corner across every tab.
// userInteractionEnabled = NO so touches pass straight through to the app —
// it is purely informational and never intercepts taps or blocks controls.
- (void)installChannelBadge {
    UIView *badge = [[UIView alloc] init];
    badge.backgroundColor = [[UIColor blackColor] colorWithAlphaComponent:0.55];
    badge.layer.cornerRadius = 10;
    badge.clipsToBounds = YES;
    badge.userInteractionEnabled = NO;
    badge.translatesAutoresizingMaskIntoConstraints = NO;
    [self.window addSubview:badge];

    UILabel *label = [[UILabel alloc] init];
    label.text = @"TGK: @EveliksPL (туда скоро завезу дофамин на 27 ось)";
    label.font = [UIFont systemFontOfSize:16 weight:UIFontWeightHeavy];
    label.textColor = [UIColor whiteColor];
    label.numberOfLines = 0;
    label.lineBreakMode = NSLineBreakByWordWrapping;
    label.userInteractionEnabled = NO;
    label.translatesAutoresizingMaskIntoConstraints = NO;
    [badge addSubview:label];

    UILayoutGuide *safe = self.window.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [badge.topAnchor constraintEqualToAnchor:safe.topAnchor constant:6],
        [badge.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:8],
        [badge.widthAnchor constraintLessThanOrEqualToAnchor:self.window.widthAnchor multiplier:0.72],

        [label.topAnchor constraintEqualToAnchor:badge.topAnchor constant:6],
        [label.bottomAnchor constraintEqualToAnchor:badge.bottomAnchor constant:-6],
        [label.leadingAnchor constraintEqualToAnchor:badge.leadingAnchor constant:10],
        [label.trailingAnchor constraintEqualToAnchor:badge.trailingAnchor constant:-10],
    ]];
}

@end