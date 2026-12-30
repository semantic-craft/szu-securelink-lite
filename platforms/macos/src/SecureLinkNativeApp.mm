#import <ServiceManagement/ServiceManagement.h>
#import "WorkbenchViewController.h"
#import "DiagnosticsViewController.h"
#import "SettingsViewController.h"
#import "WindowPresentation.h"
#include "securelink_client.h"

@implementation FlippedDocumentView
- (BOOL)isFlipped { return YES; }
@end

static NSDictionary *SLReadEnvelope(char *raw) {
    if (!raw) return nil;
    NSData *data = [NSData dataWithBytes:raw length:strlen(raw)];
    securelink_client_string_free(raw);
    id result = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    return [result isKindOfClass:NSDictionary.class] ? result : nil;
}

@interface SecureLinkNativeController : NSObject <NSApplicationDelegate, NSWindowDelegate, SLHostActions>
@property (nonatomic, strong) NSWindow *window;
@property (nonatomic, strong) NSView *bodyContainer;
@property (nonatomic, strong) NSTextField *titleLabel;
@property (nonatomic, strong) NSImageView *statusDot;
@property (nonatomic, strong) NSTextField *badge;
@property (nonatomic, strong) NSSegmentedControl *navigation;
@property (nonatomic, strong) NSButton *guide;
@property (nonatomic, strong) NSButton *version;
@property (nonatomic, strong) NSTextField *attribution;
@property (nonatomic, strong) WorkbenchViewController *workbenchVC;
@property (nonatomic, strong) DiagnosticsViewController *diagnosticsVC;
@property (nonatomic, strong) SettingsViewController *settingsVC;
@property (nonatomic, strong) NSViewController *activeVC;
@property (nonatomic, strong) NSTimer *pollTimer;
@property (nonatomic, strong) NSDictionary *snapshot;
@end

@implementation SecureLinkNativeController

- (NSDictionary *)dispatchOpSync:(NSDictionary *)payload {
    NSData *data = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];
    NSDictionary *env = SLReadEnvelope(securelink_client_dispatch((const uint8_t *)data.bytes, data.length));
    if ([env[@"ok"] boolValue] && [env[@"value"] isKindOfClass:NSDictionary.class]) {
        [self applySnapshot:env[@"value"]];
    }
    return env;
}

- (void)dispatchOp:(NSDictionary *)payload {
    [self dispatchOpSync:payload];
}

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    NSDictionary *initial = SLReadEnvelope(securelink_client_init_on_main_thread())[@"value"] ?: @{};
    SLApplyActivationPolicy([initial[@"shows_dock"] ?: @YES boolValue]);
    [self setupWindow];
    [self applySnapshot:initial];
    SLPresentWindow(self.window);

    [NSWorkspace.sharedWorkspace.notificationCenter addObserver:self selector:@selector(didWake:)
                                                           name:NSWorkspaceDidWakeNotification object:nil];
    __weak SecureLinkNativeController *weakSelf = self;
    self.pollTimer = [NSTimer scheduledTimerWithTimeInterval:0.06 repeats:YES block:^(NSTimer *) {
        [weakSelf pollEvents];
    }];
}

- (void)didWake:(NSNotification *)notification {
    [self dispatchOp:@{@"op": @"system_did_wake"}];
}

- (void)pollEvents {
    NSDictionary *env = SLReadEnvelope(securelink_client_poll_events());
    if (![env[@"ok"] boolValue]) return;
    if ([env[@"quit"] boolValue]) {
        [NSApp terminate:nil];
        return;
    }
    if ([env[@"value"] isKindOfClass:NSDictionary.class]) [self applySnapshot:env[@"value"]];
    if ([env[@"show_window"] boolValue]) SLPresentWindow(self.window);
}

- (void)application:(NSApplication *)application openURLs:(NSArray<NSURL *> *)urls {
    for (NSURL *url in urls) {
        if (url.absoluteString.length) {
            [self dispatchOp:@{@"op": @"handle_callback_url", @"url": url.absoluteString}];
        }
    }
}

- (BOOL)applicationShouldHandleReopen:(NSApplication *)sender hasVisibleWindows:(BOOL)flag {
    SLPresentWindow(self.window);
    return YES;
}

- (void)applicationWillTerminate:(NSNotification *)notification {
    [NSWorkspace.sharedWorkspace.notificationCenter removeObserver:self];
    [self.pollTimer invalidate];
    [self.diagnosticsVC cancelCopyFeedback];
    securelink_client_shutdown();
}

- (void)dealloc {
    [NSWorkspace.sharedWorkspace.notificationCenter removeObserver:self];
    [_pollTimer invalidate];
}

- (BOOL)windowShouldClose:(NSWindow *)sender {
    [sender orderOut:nil];
    return NO;
}

- (void)setupMainMenu:(BOOL)en {
    NSMenu *bar = [NSMenu new];
    NSMenu *app = [[NSMenu alloc] initWithTitle:@"荔连"];
    NSMenu *edit = [[NSMenu alloc] initWithTitle:en ? @"Edit" : @"编辑"];
    NSMenu *view = [[NSMenu alloc] initWithTitle:en ? @"View" : @"显示"];
    for (NSMenu *menu in @[app, edit, view]) {
        [bar addItemWithTitle:menu.title action:NULL keyEquivalent:@""].submenu = menu;
    }
    [app addItemWithTitle:en ? @"About SecureLink" : @"关于荔连" action:@selector(showVersion:) keyEquivalent:@""].target = self;
    [app addItem:NSMenuItem.separatorItem];
    [app addItemWithTitle:en ? @"Preferences…" : @"偏好设置…" action:@selector(preferences:) keyEquivalent:@","].target = self;
    [app addItemWithTitle:en ? @"Check for Updates…" : @"检查更新…" action:@selector(checkUpdates:) keyEquivalent:@"u"].target = self;
    [app addItem:NSMenuItem.separatorItem];
    [app addItemWithTitle:en ? @"Quit SecureLink" : @"退出荔连" action:@selector(terminate:) keyEquivalent:@"q"].target = NSApp;

    // Leave target nil so the active window's field editor receives these actions.
    [edit addItemWithTitle:en ? @"Cut" : @"剪切" action:@selector(cut:) keyEquivalent:@"x"];
    [edit addItemWithTitle:en ? @"Copy" : @"复制" action:@selector(copy:) keyEquivalent:@"c"];
    [edit addItemWithTitle:en ? @"Paste" : @"粘贴" action:@selector(paste:) keyEquivalent:@"v"];
    [edit addItemWithTitle:en ? @"Select All" : @"全选" action:@selector(selectAll:) keyEquivalent:@"a"];

    [view addItemWithTitle:en ? @"Workbench" : @"工作台" action:@selector(workbench:) keyEquivalent:@"1"].target = self;
    [view addItemWithTitle:en ? @"Network Diagnostics" : @"网络诊断" action:@selector(diagnostics:) keyEquivalent:@"2"].target = self;
    [view addItem:NSMenuItem.separatorItem];
    [view addItemWithTitle:en ? @"Find Service" : @"搜索服务" action:@selector(focusSearch:) keyEquivalent:@"f"].target = self;
    [view addItemWithTitle:en ? @"Focus Search" : @"聚焦搜索框" action:@selector(focusSearch:) keyEquivalent:@"k"].target = self;
    [view addItemWithTitle:en ? @"Add Custom Shortcut…" : @"添加自定义入口…" action:@selector(addShortcut:) keyEquivalent:@"n"].target = self;
    [view addItemWithTitle:en ? @"Run Diagnostics" : @"运行诊断" action:@selector(runDiagnostics:) keyEquivalent:@"r"].target = self;
    [view addItem:NSMenuItem.separatorItem];
    [view addItemWithTitle:en ? @"Close Window" : @"关闭窗口" action:@selector(performClose:) keyEquivalent:@"w"];
    NSApp.mainMenu = bar;
}

- (BOOL)validateMenuItem:(NSMenuItem *)item {
    if (self.window.attachedSheet) return NO;
    return item.action != @selector(runDiagnostics:) || ![self.snapshot[@"diagnostics_running"] boolValue];
}

- (void)setupWindow {
    using namespace szu::mac::layout;
    NSWindowStyleMask style = NSWindowStyleMaskTitled | NSWindowStyleMaskClosable |
                              NSWindowStyleMaskMiniaturizable | NSWindowStyleMaskResizable;
    NSRect rect = NSMakeRect(0, 0, kWindowWidth, kWindowHeight);
    self.window = [[NSWindow alloc] initWithContentRect:rect styleMask:style backing:NSBackingStoreBuffered defer:NO];
    self.window.contentMinSize = NSMakeSize(kWindowMinWidth, kWindowMinHeight);
    self.window.delegate = self;
    self.window.releasedWhenClosed = NO;
    self.window.autorecalculatesKeyViewLoop = YES;
    self.window.backgroundColor = SLSettingsSurfaceColor();
    NSViewController *root = [NSViewController new];
    root.view = [[NSView alloc] initWithFrame:rect];
    self.window.contentViewController = root;
    self.workbenchVC = [WorkbenchViewController new];
    self.diagnosticsVC = [DiagnosticsViewController new];
    self.settingsVC = [SettingsViewController new];
    self.workbenchVC.host = self;
    self.diagnosticsVC.host = self;
    self.settingsVC.host = self;
    [root addChildViewController:self.workbenchVC];
    [root addChildViewController:self.diagnosticsVC];
    [root addChildViewController:self.settingsVC];

    NSURL *url = [NSBundle.mainBundle URLForResource:@"AppIcon" withExtension:@"png"];
    NSImage *image = url ? [[NSImage alloc] initWithContentsOfURL:url] : nil;
    NSImageView *icon = [NSImageView imageViewWithImage:image ?: NSApp.applicationIconImage];
    [icon.widthAnchor constraintEqualToConstant:28].active = YES;
    [icon.heightAnchor constraintEqualToConstant:28].active = YES;
    self.titleLabel = SLMakeLabel(@"", 15, NSFontWeightBold, nil);
    self.statusDot = [NSImageView imageViewWithImage:[NSImage imageWithSystemSymbolName:@"circle.fill"
                                                               accessibilityDescription:nil]];
    [self.statusDot.widthAnchor constraintEqualToConstant:9].active = YES;
    self.badge = SLMakeLabel(@"", 12, NSFontWeightMedium, nil);
    self.navigation = [NSSegmentedControl segmentedControlWithLabels:@[@"工作台", @"网络诊断", @"偏好设置"]
        trackingMode:NSSegmentSwitchTrackingSelectOne target:self action:@selector(navigate:)];
    NSStackView *header = SLRow(@[icon, self.titleLabel, SLSpacer(), SLRow(@[self.statusDot, self.badge], 5),
                                 self.navigation], 10);
    [header setContentHuggingPriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationVertical];
    self.bodyContainer = [NSView new];
    [self.bodyContainer setContentHuggingPriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationVertical];
    self.guide = SLLink(self, @selector(openGuide:));
    self.version = SLLink(self, @selector(showVersion:));
    self.attribution = SLMakeLabel(@"", 11.5, NSFontWeightRegular, NSColor.secondaryLabelColor);
    NSStackView *footer = SLRow(@[self.guide, self.version, SLSpacer(), self.attribution], 12);
    [footer setContentHuggingPriority:NSLayoutPriorityRequired forOrientation:NSLayoutConstraintOrientationVertical];
    NSStackView *page = SLColumn(@[], 12);
    SLAppendRow(page, header);
    SLAppendRow(page, self.bodyContainer);
    SLAppendRow(page, footer);
    SLFill(root.view, page, kPageMargin, 12);
    SLApplySavedWindowFrameOrCenter(self.window);
}

- (void)applySnapshot:(NSDictionary *)snap {
    NSDictionary *previous = self.snapshot;
    self.snapshot = snap;
    SLApplyActivationPolicy([snap[@"shows_dock"] ?: @YES boolValue]);
    BOOL en = [snap[@"locale"] isEqual:@"en-US"];
    if (![previous[@"locale"] isEqual:snap[@"locale"]]) {
        [self setupMainMenu:en];
        self.window.title = en ? @"SZU SecureLink · 荔连" : @"荔连 · SZU SecureLink";
        self.titleLabel.stringValue = self.window.title;
        [self.navigation setLabel:en ? @"Workbench" : @"工作台" forSegment:0];
        [self.navigation setLabel:en ? @"Diagnostics" : @"网络诊断" forSegment:1];
        [self.navigation setLabel:en ? @"Preferences" : @"偏好设置" forSegment:2];
        self.guide.title = en ? @"Campus Guide" : @"学校使用指南";
    }
    if (![previous[@"app_version"] isEqual:snap[@"app_version"]]) {
        self.version.title = [@"v" stringByAppendingString:snap[@"app_version"] ?: @""];
    }
    if (![previous[@"attribution"] isEqual:snap[@"attribution"]]) {
        self.attribution.stringValue = snap[@"attribution"] ?: @"";
    }
    if (![previous[@"accent_hex"] isEqual:snap[@"accent_hex"]]) {
        uint32_t hex = snap[@"accent_hex"] ? [snap[@"accent_hex"] unsignedIntValue] : 0x8c2232;
        self.titleLabel.textColor = SLAccentColor(hex);
    }
    NSDictionary *status = snap[@"status"];
    if (![previous[@"status"][@"badge"] isEqual:status[@"badge"]] ||
        ![previous[@"status"][@"kind"] isEqual:status[@"kind"]]) {
        self.badge.stringValue = status[@"badge"] ?: @"";
        NSString *kind = status[@"kind"];
        self.statusDot.contentTintColor = [kind isEqual:@"connected"] ? NSColor.systemGreenColor :
            [kind isEqual:@"connecting"] ? NSColor.systemOrangeColor : NSColor.secondaryLabelColor;
    }

    if (![previous[@"route"] isEqual:snap[@"route"]]) {
        NSInteger index = [snap[@"route"] isEqual:@"settings"] ? 2 : [snap[@"route"] isEqual:@"diagnostics"] ? 1 : 0;
        self.navigation.selectedSegment = index;
        [self.activeVC.view removeFromSuperview];
        self.activeVC = @[self.workbenchVC, self.diagnosticsVC, self.settingsVC][index];
        SLFill(self.bodyContainer, self.activeVC.view);
    }
    if (self.activeVC == self.workbenchVC) [self.workbenchVC applySnapshot:snap];
    else if (self.activeVC == self.diagnosticsVC) [self.diagnosticsVC applySnapshot:snap];
    else [self.settingsVC applySnapshot:snap];
}

- (void)showRoute:(NSString *)route {
    [self dispatchOp:@{@"op": @"set_route", @"route": route}];
    SLPresentWindow(self.window);
}

- (void)navigate:(NSSegmentedControl *)sender {
    NSArray<NSString *> *routes = @[@"workbench", @"diagnostics", @"settings"];
    NSInteger idx = sender.selectedSegment;
    NSString *route = (idx >= 0 && idx < (NSInteger)routes.count) ? routes[idx] : @"workbench";
    [self dispatchOp:@{@"op": @"set_route", @"route": route}];
}

- (void)workbench:(id)sender { [self showRoute:@"workbench"]; }
- (void)diagnostics:(id)sender { [self showRoute:@"diagnostics"]; }
- (void)preferences:(id)sender { [self showRoute:@"settings"]; }
- (void)showVersion:(id)sender { [self showRoute:@"version"]; }
- (void)openGuide:(id)sender { [self dispatchOp:@{@"op": @"open_guide"}]; }

- (void)checkUpdates:(id)sender {
    [self dispatchOp:@{@"op": @"check_for_updates", @"open_version_tab": @YES}];
    SLPresentWindow(self.window);
}

- (void)focusSearch:(id)sender {
    [self showRoute:@"workbench"];
    [self.workbenchVC focusSearch];
}

- (void)addShortcut:(id)sender {
    [self showRoute:@"workbench"];
    [self.workbenchVC presentAddCustomShortcutSheet];
}

- (void)runDiagnostics:(id)sender {
    [self showRoute:@"diagnostics"];
    if (![self.snapshot[@"diagnostics_running"] boolValue]) {
        [self dispatchOp:@{@"op": @"run_diagnostics"}];
    }
}

@end

static BOOL SLIsRunningInsideAppBundle(void) {
    NSBundle *bundle = [NSBundle mainBundle];
    return bundle.bundleIdentifier.length > 0 && [bundle.bundlePath hasSuffix:@".app"];
}

extern "C" bool securelink_macos_is_launch_at_login_enabled(void) {
    @autoreleasepool {
        if (!SLIsRunningInsideAppBundle()) {
            return false;
        }
        if (@available(macOS 13.0, *)) {
            return [SMAppService mainAppService].status == SMAppServiceStatusEnabled;
        }
        return false;
    }
}

extern "C" bool securelink_macos_set_launch_at_login(bool enabled) {
    @autoreleasepool {
        if (!SLIsRunningInsideAppBundle()) {
            return false;
        }
        if (@available(macOS 13.0, *)) {
            SMAppService *service = [SMAppService mainAppService];
            SMAppServiceStatus status = service.status;
            if (enabled) {
                if (status == SMAppServiceStatusEnabled) {
                    return true;
                }
                NSError *error = nil;
                return [service registerAndReturnError:&error] ||
                       service.status == SMAppServiceStatusEnabled;
            } else {
                if (status == SMAppServiceStatusNotRegistered || status == SMAppServiceStatusNotFound) {
                    return true;
                }
                NSError *error = nil;
                return [service unregisterAndReturnError:&error] ||
                       service.status == SMAppServiceStatusNotRegistered;
            }
        }
        return false;
    }
}

extern "C" bool securelink_macos_activate_existing_instance(void) {
    @autoreleasepool {
        NSString *bundleId = [[NSBundle mainBundle] bundleIdentifier];
        if (bundleId.length == 0) {
            return false;
        }
        pid_t selfPid = [[NSProcessInfo processInfo] processIdentifier];
        NSArray<NSRunningApplication *> *apps =
            [NSRunningApplication runningApplicationsWithBundleIdentifier:bundleId];
        for (NSRunningApplication *app in apps) {
            if (app.processIdentifier != selfPid && !app.terminated) {
                [app activateWithOptions:NSApplicationActivateIgnoringOtherApps];
                return true;
            }
        }
        return false;
    }
}

extern "C" void securelink_macos_run_native_app(void) {
    @autoreleasepool {
        NSApplication *app = [NSApplication sharedApplication];
        SecureLinkNativeController *delegate = [[SecureLinkNativeController alloc] init];
        app.delegate = delegate;
        [app run];
    }
}
