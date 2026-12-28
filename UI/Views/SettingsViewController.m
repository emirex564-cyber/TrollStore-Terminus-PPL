#import "SettingsViewController.h"
#import "Coordinator.h"
#import "Localization.h"

@interface SettingsViewController ()
@property (nonatomic, strong) UISwitch *persistenceSwitch;
@end

@implementation SettingsViewController

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

- (instancetype)init {
    self = [super initWithStyle:UITableViewStyleInsetGrouped];
    return self;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = TSLoc(@"settings.title");
    [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(reload)
        name:CoordinatorStateChangedNotification object:nil];

    self.persistenceSwitch = [[UISwitch alloc] init];
    self.persistenceSwitch.on = YES;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView {
    return 4;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    switch (section) {
        case 0: return 2; // iOS version, device
        case 1: return 1; // persistence toggle
        case 2: return 1; // kernel state
        case 3: return 1; // version
        default: return 0;
    }
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    switch (section) {
        case 0: return TSLoc(@"settings.section.system");
        case 1: return TSLoc(@"settings.section.options");
        case 2: return TSLoc(@"settings.section.exploit");
        case 3: return TSLoc(@"settings.section.about");
        default: return nil;
    }
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    if (section == 1) return TSLoc(@"settings.persistence.footer");
    return nil;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:@"cell"];
    if (!cell) {
        cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1 reuseIdentifier:@"cell"];
    }
    cell.selectionStyle = UITableViewCellSelectionStyleNone;

    if (indexPath.section == 0) {
        if (indexPath.row == 0) {
            cell.textLabel.text = TSLoc(@"settings.iosversion");
            cell.detailTextLabel.text = [[UIDevice currentDevice] systemVersion];
        } else {
            cell.textLabel.text = TSLoc(@"settings.device");
            cell.detailTextLabel.text = [[UIDevice currentDevice] model];
        }
    } else if (indexPath.section == 1) {
        cell.textLabel.text = TSLoc(@"settings.persistence");
        cell.accessoryView = self.persistenceSwitch;
    } else if (indexPath.section == 2) {
        cell.textLabel.text = TSLoc(@"settings.kernelstate");
        Coordinator *c = [Coordinator shared];
        if (c.state == AppStateError) {
            cell.detailTextLabel.text = TSLoc(@"settings.kernel.error");
            cell.detailTextLabel.textColor = [UIColor systemRedColor];
        } else if (c.state == AppStateIdle) {
            cell.detailTextLabel.text = TSLoc(@"settings.kernel.inactive");
            cell.detailTextLabel.textColor = [UIColor systemRedColor];
        } else {
            cell.detailTextLabel.text = TSLoc(@"settings.kernel.krw");
            cell.detailTextLabel.textColor = [UIColor systemGreenColor];
        }
    } else if (indexPath.section == 3) {
        cell.textLabel.text = TSLoc(@"settings.version");
        cell.detailTextLabel.text = @"1.0.0 (Terminus)";
    }

    return cell;
}

- (void)reload {
    [self.tableView reloadSections:[NSIndexSet indexSetWithIndex:2] withRowAnimation:UITableViewRowAnimationNone];
}

@end
