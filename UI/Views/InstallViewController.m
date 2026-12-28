#import "InstallViewController.h"
#import "Coordinator.h"
#import "Logger.h"
#import "Localization.h"

@interface InstallViewController () <UIDocumentPickerDelegate>
@property (nonatomic, strong) UIImageView *statusIcon;
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) UILabel *fileLabel;
@property (nonatomic, strong) UIActivityIndicatorView *spinner;
@property (nonatomic, strong) UIButton *selectButton;
@property (nonatomic, strong) UIButton *activateButton;
@end

@implementation InstallViewController

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor systemGroupedBackgroundColor];
    [self setupUI];
    [[NSNotificationCenter defaultCenter] addObserver:self selector:@selector(stateChanged)
        name:CoordinatorStateChangedNotification object:nil];
}

- (void)setupUI {
    // Status icon
    self.statusIcon = [[UIImageView alloc] init];
    self.statusIcon.contentMode = UIViewContentModeScaleAspectFit;
    self.statusIcon.tintColor = [UIColor secondaryLabelColor];
    self.statusIcon.image = [UIImage systemImageNamed:@"square.and.arrow.down.on.square"];
    self.statusIcon.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:self.statusIcon];

    // Status label
    self.statusLabel = [[UILabel alloc] init];
    self.statusLabel.text = [Coordinator shared].stateText;
    self.statusLabel.font = [UIFont systemFontOfSize:18 weight:UIFontWeightSemibold];
    self.statusLabel.textAlignment = NSTextAlignmentCenter;
    self.statusLabel.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:self.statusLabel];

    // File label
    self.fileLabel = [[UILabel alloc] init];
    self.fileLabel.text = TSLoc(@"install.nofile");
    self.fileLabel.textColor = [UIColor secondaryLabelColor];
    self.fileLabel.textAlignment = NSTextAlignmentCenter;
    self.fileLabel.font = [UIFont systemFontOfSize:15];
    self.fileLabel.lineBreakMode = NSLineBreakByTruncatingMiddle;
    self.fileLabel.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:self.fileLabel];

    // Spinner
    self.spinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleLarge];
    self.spinner.translatesAutoresizingMaskIntoConstraints = NO;
    self.spinner.hidesWhenStopped = YES;
    [self.view addSubview:self.spinner];

    // Button
    self.selectButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.selectButton setTitle:TSLoc(@"install.select") forState:UIControlStateNormal];
    self.selectButton.titleLabel.font = [UIFont systemFontOfSize:18 weight:UIFontWeightSemibold];
    self.selectButton.backgroundColor = [UIColor systemBlueColor];
    [self.selectButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    self.selectButton.layer.cornerRadius = 12;
    self.selectButton.clipsToBounds = YES;
    [self.selectButton addTarget:self action:@selector(buttonTapped) forControlEvents:UIControlEventTouchUpInside];
    self.selectButton.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:self.selectButton];

    // Activate-kernel button — runs Terminus on demand, no IPA required.
    self.activateButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.activateButton setTitle:TSLoc(@"install.activate") forState:UIControlStateNormal];
    self.activateButton.titleLabel.font = [UIFont systemFontOfSize:16 weight:UIFontWeightMedium];
    self.activateButton.backgroundColor = [UIColor secondarySystemFillColor];
    [self.activateButton setTitleColor:[UIColor labelColor] forState:UIControlStateNormal];
    self.activateButton.layer.cornerRadius = 12;
    self.activateButton.clipsToBounds = YES;
    [self.activateButton addTarget:self action:@selector(activateTapped) forControlEvents:UIControlEventTouchUpInside];
    self.activateButton.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:self.activateButton];

    // Auto Layout
    [NSLayoutConstraint activateConstraints:@[
        [self.statusIcon.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [self.statusIcon.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor constant:-80],
        [self.statusIcon.widthAnchor constraintEqualToConstant:80],
        [self.statusIcon.heightAnchor constraintEqualToConstant:80],

        [self.statusLabel.topAnchor constraintEqualToAnchor:self.statusIcon.bottomAnchor constant:16],
        [self.statusLabel.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:20],
        [self.statusLabel.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-20],

        [self.fileLabel.topAnchor constraintEqualToAnchor:self.statusLabel.bottomAnchor constant:8],
        [self.fileLabel.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:20],
        [self.fileLabel.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-20],

        [self.spinner.topAnchor constraintEqualToAnchor:self.fileLabel.bottomAnchor constant:16],
        [self.spinner.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],

        [self.selectButton.bottomAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.bottomAnchor constant:-100],
        [self.selectButton.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:20],
        [self.selectButton.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-20],
        [self.selectButton.heightAnchor constraintEqualToConstant:50],

        [self.activateButton.bottomAnchor constraintEqualToAnchor:self.selectButton.topAnchor constant:-12],
        [self.activateButton.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:20],
        [self.activateButton.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-20],
        [self.activateButton.heightAnchor constraintEqualToConstant:50],
    ]];
}

- (void)buttonTapped {
    LOG_INFO("User tapped 'Select IPA' — presenting document picker");
    UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc]
        initWithDocumentTypes:@[@"public.item"] inMode:UIDocumentPickerModeImport];
    picker.delegate = self;
    picker.allowsMultipleSelection = NO;
    [self presentViewController:picker animated:YES completion:nil];
}

- (void)activateTapped {
    LOG_INFO("User tapped 'Activate kernel'");
    [[Coordinator shared] activateKernel];
}

- (void)stateChanged {
    Coordinator *c = [Coordinator shared];
    self.statusLabel.text = c.stateText;
    self.activateButton.enabled = !c.isProcessing;
    self.activateButton.alpha = c.isProcessing ? 0.5 : 1.0;

    switch (c.state) {
        case AppStateIdle:
            self.statusIcon.image = [UIImage systemImageNamed:@"square.and.arrow.down.on.square"];
            self.statusIcon.tintColor = [UIColor secondaryLabelColor];
            self.statusLabel.textColor = [UIColor labelColor];
            self.fileLabel.text = TSLoc(@"install.nofile");
            [self.spinner stopAnimating];
            self.selectButton.enabled = YES;
            self.selectButton.backgroundColor = [UIColor systemBlueColor];
            break;
        case AppStateKernelReady:
            self.statusIcon.image = [UIImage systemImageNamed:@"bolt.shield.fill"];
            self.statusIcon.tintColor = [UIColor systemGreenColor];
            self.statusLabel.textColor = [UIColor labelColor];
            [self.spinner stopAnimating];
            self.selectButton.enabled = YES;
            self.selectButton.backgroundColor = [UIColor systemBlueColor];
            break;
        case AppStateSuccess:
            self.statusIcon.image = [UIImage systemImageNamed:@"checkmark.circle.fill"];
            self.statusIcon.tintColor = [UIColor systemGreenColor];
            self.statusLabel.textColor = [UIColor labelColor];
            [self.spinner stopAnimating];
            self.selectButton.enabled = YES;
            self.selectButton.backgroundColor = [UIColor systemBlueColor];
            break;
        case AppStateInstalledNotSigned:
            self.statusIcon.image = [UIImage systemImageNamed:@"exclamationmark.triangle.fill"];
            self.statusIcon.tintColor = [UIColor systemOrangeColor];
            self.statusLabel.textColor = [UIColor labelColor];
            [self.spinner stopAnimating];
            self.selectButton.enabled = YES;
            self.selectButton.backgroundColor = [UIColor systemBlueColor];
            break;
        case AppStateError:
            self.statusIcon.image = [UIImage systemImageNamed:@"xmark.octagon.fill"];
            self.statusIcon.tintColor = [UIColor systemRedColor];
            self.statusLabel.textColor = [UIColor systemRedColor];
            [self.spinner stopAnimating];
            self.selectButton.enabled = YES;
            self.selectButton.backgroundColor = [UIColor systemBlueColor];
            break;
        default:
            self.statusIcon.image = [UIImage systemImageNamed:@"gearshape.2.fill"];
            self.statusIcon.tintColor = [UIColor systemBlueColor];
            self.statusLabel.textColor = [UIColor labelColor];
            [self.spinner startAnimating];
            self.selectButton.enabled = NO;
            self.selectButton.backgroundColor = [UIColor grayColor];
            break;
    }
}

#pragma mark - UIDocumentPickerDelegate

- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    NSURL *fileURL = urls.firstObject;

    // Verify .ipa extension — picker is .item so we check ourselves
    if (![fileURL.pathExtension.lowercaseString isEqualToString:@"ipa"]) {
        self.statusLabel.text = TSLoc(@"install.pickipa");
        return;
    }

    LOG_INFO("User picked file: %s", fileURL.lastPathComponent.UTF8String);
    self.fileLabel.text = fileURL.lastPathComponent;
    self.statusLabel.text = TSLoc(@"install.processing");
    [self.spinner startAnimating];

    // Security-scoped resource handling
    BOOL didStart = [fileURL startAccessingSecurityScopedResource];
    NSURL *tmpDir = [NSURL fileURLWithPath:NSTemporaryDirectory()];
    NSURL *localURL = [tmpDir URLByAppendingPathComponent:fileURL.lastPathComponent];

    NSError *copyError = nil;
    if ([[NSFileManager defaultManager] fileExistsAtPath:localURL.path]) {
        [[NSFileManager defaultManager] removeItemAtURL:localURL error:nil];
    }
    BOOL copied = [[NSFileManager defaultManager] copyItemAtURL:fileURL toURL:localURL error:&copyError];
    if (didStart) {
        [fileURL stopAccessingSecurityScopedResource];
    }

    if (copied) {
        LOG_INFO("IPA copied to sandbox: %s", localURL.path.UTF8String);
        [[Coordinator shared] startPipelineWithIPAPath:localURL];
    } else {
        LOG_ERROR("Copy to sandbox failed: %s", copyError.localizedDescription.UTF8String);
        // Cannot use original URL after stopAccessing — fail instead of causing undefined behavior
        self.statusLabel.text = TSLoc(@"install.copyfail");
        [self.spinner stopAnimating];
        self.selectButton.enabled = YES;
        self.selectButton.backgroundColor = [UIColor systemBlueColor];
    }
}

- (void)documentPickerWasCancelled:(UIDocumentPickerViewController *)controller {
    LOG_INFO("User cancelled file picker");
    self.statusLabel.text = TSLoc(@"install.cancelled");
}

@end
