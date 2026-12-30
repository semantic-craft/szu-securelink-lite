#import "SettingsViewController.h"
#import "VersionPageView.h"

@implementation SettingsInfoTipButton
- (void)setTipTitle:(NSString *)title {
    _tipTitle = [title copy];
    self.accessibilityLabel = title;
}

- (void)setTipBody:(NSString *)body {
    _tipBody = [body copy];
    self.toolTip = body;
    self.accessibilityHelp = body;
}

+ (instancetype)buttonWithTitle:(NSString *)title body:(NSString *)body {
    SettingsInfoTipButton *btn = [[SettingsInfoTipButton alloc] initWithFrame:NSMakeRect(0, 0, 16, 16)];
    btn.translatesAutoresizingMaskIntoConstraints = NO;
    btn.tipTitle = title ?: @"";
    btn.tipBody = body ?: @"";
    btn.bordered = NO;
    btn.bezelStyle = NSBezelStyleCircular;
    btn.buttonType = NSButtonTypeMomentaryPushIn;
    btn.enabled = YES;
    NSImage *icon = [NSImage imageWithSystemSymbolName:@"questionmark.circle"
                              accessibilityDescription:btn.tipTitle];
    if (icon) {
        NSImageSymbolConfiguration *cfg =
            [NSImageSymbolConfiguration configurationWithPointSize:12.0 weight:NSFontWeightRegular];
        btn.image = [icon imageWithSymbolConfiguration:cfg] ?: icon;
        btn.imagePosition = NSImageOnly;
        btn.contentTintColor = [NSColor secondaryLabelColor];
    } else {
        btn.title = @"?";
        btn.font = [NSFont systemFontOfSize:11.0 weight:NSFontWeightSemibold];
    }
    btn.target = btn;
    btn.action = @selector(toggleInfoPopover:);
    [NSLayoutConstraint activateConstraints:@[
        [btn.widthAnchor constraintEqualToConstant:16.0],
        [btn.heightAnchor constraintEqualToConstant:16.0],
    ]];
    return btn;
}

- (void)toggleInfoPopover:(id)sender {
    if (self.activePopover.isShown) {
        [self.activePopover performClose:sender];
        return;
    }
    NSPopover *popover = [[NSPopover alloc] init];
    popover.behavior = NSPopoverBehaviorTransient;
    popover.animates = YES;

    NSViewController *vc = [[NSViewController alloc] init];
    NSView *container = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, 280, 64)];
    NSTextField *titleField = SLMakeLabel(self.tipTitle, 12.0, NSFontWeightSemibold, [NSColor labelColor]);
    NSTextField *bodyField = [NSTextField wrappingLabelWithString:self.tipBody ?: @""];
    bodyField.translatesAutoresizingMaskIntoConstraints = NO;
    bodyField.font = [NSFont systemFontOfSize:11.5 weight:NSFontWeightRegular];
    bodyField.textColor = [NSColor secondaryLabelColor];
    bodyField.preferredMaxLayoutWidth = 256.0;

    [container addSubview:titleField];
    [container addSubview:bodyField];
    [NSLayoutConstraint activateConstraints:@[
        [titleField.topAnchor constraintEqualToAnchor:container.topAnchor constant:10.0],
        [titleField.leadingAnchor constraintEqualToAnchor:container.leadingAnchor constant:12.0],
        [titleField.trailingAnchor constraintEqualToAnchor:container.trailingAnchor constant:-12.0],
        [bodyField.topAnchor constraintEqualToAnchor:titleField.bottomAnchor constant:4.0],
        [bodyField.leadingAnchor constraintEqualToAnchor:container.leadingAnchor constant:12.0],
        [bodyField.trailingAnchor constraintEqualToAnchor:container.trailingAnchor constant:-12.0],
        [bodyField.bottomAnchor constraintEqualToAnchor:container.bottomAnchor constant:-10.0],
        [container.widthAnchor constraintEqualToConstant:280.0],
    ]];
    vc.view = container;
    popover.contentViewController = vc;
    self.activePopover = popover;
    popover.contentSize = container.fittingSize;
    [popover showRelativeToRect:self.bounds ofView:self preferredEdge:NSRectEdgeMaxY];
}
@end

@interface SLSettingRow : NSView
@property (nonatomic, strong) NSTextField *title;
@property (nonatomic, strong) SettingsInfoTipButton *tip;
@property (nonatomic, strong) NSTextField *detail;
@property (nonatomic, strong) NSControl *control;
@property (nonatomic, strong) NSLayoutConstraint *height;
@end

@implementation SLSettingRow
- (instancetype)initWithControl:(NSControl *)control {
    if ((self = [super initWithFrame:NSZeroRect])) {
        self.translatesAutoresizingMaskIntoConstraints = NO;
        _control = control;
        _title = SLMakeLabel(@"", 13, NSFontWeightMedium, nil);
        _tip = [SettingsInfoTipButton buttonWithTitle:@"" body:@""];
        _detail = SLMakeLabel(@"", 11, NSFontWeightRegular, NSColor.secondaryLabelColor);
        [_detail setContentCompressionResistancePriority:NSLayoutPriorityDefaultLow
                                         forOrientation:NSLayoutConstraintOrientationHorizontal];
        NSStackView *labels = SLColumn(@[SLRow(@[_title, _tip], 6), _detail], 2);
        [control setContentCompressionResistancePriority:NSLayoutPriorityRequired
                                         forOrientation:NSLayoutConstraintOrientationHorizontal];
        SLFill(self, SLRow(@[labels, SLSpacer(), control], 6));
        _height = [self.heightAnchor constraintEqualToConstant:szu::mac::layout::kRowHeight];
        _height.active = YES;
    }
    return self;
}

- (void)applyMetadata:(NSDictionary *)meta {
    self.title.stringValue = meta[@"title"];
    self.control.accessibilityLabel = self.title.stringValue;
    self.tip.tipTitle = self.title.stringValue;
    self.tip.tipBody = meta[@"info_tip"];
    self.detail.stringValue = SLString(meta[@"inline_detail"]);
    self.detail.hidden = !self.detail.stringValue.length;
    self.detail.toolTip = self.detail.stringValue;
    self.height.constant = self.detail.hidden ? szu::mac::layout::kRowHeight : szu::mac::layout::kDetailRowHeight;
}
@end

@interface SettingsViewController ()
@property (nonatomic, strong) NSSegmentedControl *tabs;
@property (nonatomic, strong) NSView *content;
@property (nonatomic, strong) NSView *general;
@property (nonatomic, strong) NSView *version;
@property (nonatomic, strong) NSArray *versionSignature;
@property (nonatomic, strong) NSDictionary<NSString *, SLSettingRow *> *rows;
@property (nonatomic, strong) SLSettingRow *versionAutoRow;
@property (nonatomic, strong) NSPopUpButton *presence;
@property (nonatomic, strong) NSPopUpButton *language;
@property (nonatomic, strong) NSPopUpButton *scheme;
@property (nonatomic, strong) NSSwitch *login;
@property (nonatomic, strong) NSSwitch *automatic;
@property (nonatomic, strong) NSSwitch *versionAutomatic;
@property (nonatomic, strong) NSButton *updates;
@property (nonatomic, strong) NSButton *repair;
@property (nonatomic, copy) NSString *locale;
@end

@implementation SettingsViewController

- (NSPopUpButton *)popup:(SEL)action {
    NSPopUpButton *popup = [[NSPopUpButton alloc] initWithFrame:NSZeroRect pullsDown:NO];
    popup.target = self;
    popup.action = action;
    return popup;
}

- (NSSwitch *)toggle:(SEL)action {
    NSSwitch *toggle = [NSSwitch new];
    toggle.controlSize = NSControlSizeSmall;
    toggle.target = self;
    toggle.action = action;
    return toggle;
}

- (void)loadView {
    self.view = [NSView new];
    self.tabs = [NSSegmentedControl segmentedControlWithLabels:@[@"常规设置", @"版本与更新"]
        trackingMode:NSSegmentSwitchTrackingSelectOne target:self action:@selector(selectTab:)];
    self.content = [NSView new];
    NSStackView *page = SLColumn(@[self.tabs, self.content], 12);
    page.alignment = NSLayoutAttributeCenterX;
    SLFill(self.view, page);
    [self.content.widthAnchor constraintEqualToAnchor:page.widthAnchor].active = YES;

    self.presence = [self popup:@selector(setPresenceMode:)];
    self.language = [self popup:@selector(changeLanguage:)];
    [self.language addItemsWithTitles:@[@"简体中文", @"English"]];
    self.scheme = [self popup:@selector(changeScheme:)];
    self.login = [self toggle:@selector(toggleLogin:)];
    self.automatic = [self toggle:@selector(toggleAutomatic:)];
    self.versionAutomatic = [self toggle:@selector(toggleAutomatic:)];
    self.versionAutoRow = [[SLSettingRow alloc] initWithControl:self.versionAutomatic];
    self.updates = [NSButton buttonWithTitle:@"" target:self action:@selector(showVersion:)];
    self.repair = [NSButton buttonWithTitle:@"" target:self action:@selector(repair:)];
    self.rows = @{
        @"shell_presence": [[SLSettingRow alloc] initWithControl:self.presence],
        @"launch_at_login": [[SLSettingRow alloc] initWithControl:self.login],
        @"locale": [[SLSettingRow alloc] initWithControl:self.language],
        @"scheme": [[SLSettingRow alloc] initWithControl:self.scheme],
        @"auto_check_updates": [[SLSettingRow alloc] initWithControl:self.automatic],
        @"update_status": [[SLSettingRow alloc] initWithControl:self.updates],
        @"tunnel_helper": [[SLSettingRow alloc] initWithControl:self.repair],
    };
    NSStackView *appearance = SLColumn(@[], 8);
    for (NSString *key in @[@"shell_presence", @"launch_at_login", @"locale", @"scheme"]) {
        SLAppendRow(appearance, self.rows[key]);
    }
    NSStackView *maintenance = SLColumn(@[], 8);
    for (NSString *key in @[@"update_status", @"auto_check_updates", @"tunnel_helper"]) {
        SLAppendRow(maintenance, self.rows[key]);
    }
    NSStackView *cards = SLColumn(@[], szu::mac::layout::kCardSpacing);
    SLAppendRow(cards, SLCard(appearance));
    SLAppendRow(cards, SLCard(maintenance));
    SLAppendRow(cards, [NSView new]);
    self.general = cards;
}

- (void)updateLanguage:(BOOL)en {
    [self.tabs setLabel:en ? @"General" : @"常规设置" forSegment:0];
    [self.tabs setLabel:en ? @"Version & Updates" : @"版本与更新" forSegment:1];
    self.updates.title = en ? @"Version & Updates…" : @"版本与更新…";
    self.repair.title = en ? @"Reset Routes & DNS" : @"重置路由与 DNS";
    [self.presence removeAllItems];
    [self.presence addItemsWithTitles:en ?
        @[@"Dock & Menu Bar (Recommended)", @"Menu Bar Only", @"Dock Only"] :
        @[@"程序坞与菜单栏（推荐）", @"仅菜单栏", @"仅程序坞"]];
    [self.scheme removeAllItems];
    [self.scheme addItemsWithTitles:en ?
        @[@"SZU Lychee Crimson", @"Bamboo Academy Green", @"Pine Indigo"] :
        @[@"深大荔枝红（默认）", @"竹院青", @"松烟靛"]];
}

- (void)applySnapshot:(NSDictionary *)snap {
    BOOL en = [snap[@"locale"] isEqual:@"en-US"];
    if (![self.locale isEqual:snap[@"locale"]]) {
        self.locale = snap[@"locale"];
        [self updateLanguage:en];
    }
    for (NSDictionary *meta in snap[@"settings_rows"]) {
        NSString *key = meta[@"key"];
        [self.rows[key] applyMetadata:meta];
        if ([key isEqual:@"auto_check_updates"]) [self.versionAutoRow applyMetadata:meta];
    }
    NSUInteger presenceIdx = [@[@"dock_and_menubar", @"menubar_only", @"dock_only"] indexOfObject:snap[@"shell_presence"] ?: @""];
    [self.presence selectItemAtIndex:(presenceIdx == NSNotFound) ? 0 : (NSInteger)presenceIdx];
    NSUInteger schemeIdx = [@[@"crimson", @"bamboo", @"indigo"] indexOfObject:snap[@"scheme"] ?: @""];
    [self.scheme selectItemAtIndex:(schemeIdx == NSNotFound) ? 0 : (NSInteger)schemeIdx];
    [self.language selectItemAtIndex:en ? 1 : 0];
    self.login.state = [snap[@"launch_at_login"] boolValue];
    self.automatic.state = self.versionAutomatic.state = [snap[@"auto_check_updates"] boolValue];

    BOOL version = [snap[@"settings_tab"] isEqual:@"version"];
    self.tabs.selectedSegment = version ? 1 : 0;
    if (version) {
        NSArray *signature = @[snap[@"version_page"], snap[@"locale"], snap[@"accent_hex"]];
        if (![self.versionSignature isEqual:signature]) {
            self.versionSignature = signature;
            [self.versionAutoRow removeFromSuperview];
            self.version = SLBuildVersionPageView(snap, en, SLAccentColor([snap[@"accent_hex"] unsignedIntValue]),
                self.versionAutoRow, self, @selector(checkUpdates:), @selector(download:), @selector(releases:));
        }
    }
    NSView *selected = version ? self.version : self.general;
    if (selected.superview != self.content) {
        [self.content.subviews.firstObject removeFromSuperview];
        SLFill(self.content, selected);
    }
}

- (void)selectTab:(NSSegmentedControl *)sender {
    [self.host dispatchOp:@{@"op": @"set_settings_tab", @"tab": sender.selectedSegment ? @"version" : @"general"}];
}

- (void)setPresenceMode:(NSPopUpButton *)sender {
    NSArray<NSString *> *modes = @[@"dock_and_menubar", @"menubar_only", @"dock_only"];
    NSInteger idx = sender.indexOfSelectedItem;
    NSString *mode = (idx >= 0 && idx < (NSInteger)modes.count) ? modes[idx] : modes[0];
    [self.host dispatchOp:@{@"op": @"set_shell_presence", @"mode": mode}];
}

- (void)changeLanguage:(NSPopUpButton *)sender {
    [self.host dispatchOp:@{@"op": @"set_locale", @"locale": sender.indexOfSelectedItem == 1 ? @"en-US" : @"zh-CN"}];
}

- (void)changeScheme:(NSPopUpButton *)sender {
    NSArray<NSString *> *schemes = @[@"crimson", @"bamboo", @"indigo"];
    NSInteger idx = sender.indexOfSelectedItem;
    NSString *scheme = (idx >= 0 && idx < (NSInteger)schemes.count) ? schemes[idx] : schemes[0];
    [self.host dispatchOp:@{@"op": @"set_scheme", @"scheme": scheme}];
}

- (void)toggleLogin:(NSSwitch *)sender {
    [self.host dispatchOp:@{@"op": @"set_launch_at_login", @"enabled": @(sender.state == NSControlStateValueOn)}];
}

- (void)toggleAutomatic:(NSSwitch *)sender {
    [self.host dispatchOp:@{@"op": @"set_auto_check_updates", @"enabled": @(sender.state == NSControlStateValueOn)}];
}

- (void)showVersion:(id)sender { [self.host dispatchOp:@{@"op": @"set_settings_tab", @"tab": @"version"}]; }
- (void)repair:(id)sender { [self.host dispatchOp:@{@"op": @"repair"}]; }
- (void)checkUpdates:(id)sender { [self.host dispatchOp:@{@"op": @"check_for_updates", @"open_version_tab": @YES}]; }
- (void)download:(id)sender { [self.host dispatchOp:@{@"op": @"open_update_download"}]; }
- (void)releases:(id)sender { [self.host dispatchOp:@{@"op": @"open_releases_page"}]; }
@end
