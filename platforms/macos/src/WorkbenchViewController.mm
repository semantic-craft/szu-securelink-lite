#import "WorkbenchViewController.h"

@interface WorkbenchViewController () <NSSearchFieldDelegate>
@property (nonatomic) BOOL english;
@property (nonatomic, strong) NSTextField *statusTitle;
@property (nonatomic, strong) SettingsInfoTipButton *statusTip;
@property (nonatomic, strong) NSTextField *inlineDetail;
@property (nonatomic, strong) NSProgressIndicator *spinner;
@property (nonatomic, strong) NSButton *diagnosticsLink;
@property (nonatomic, strong) NSButton *primaryBtn;
@property (nonatomic, strong) NSButton *detailsBtn;
@property (nonatomic, strong) NSButton *repairBtn;
@property (nonatomic, strong) NSTextField *pinsTitle;
@property (nonatomic, strong) SettingsInfoTipButton *pinsTip;
@property (nonatomic, strong) NSArray<NSButton *> *pinButtons;
@property (nonatomic, strong) NSTextField *directoryTitle;
@property (nonatomic, strong) NSSearchField *searchField;
@property (nonatomic, strong) NSButton *addButton;
@property (nonatomic, strong) NSScrollView *scrollView;
@property (nonatomic, strong) NSArray *heroSignature;
@property (nonatomic, strong) NSArray *pinsSignature;
@property (nonatomic, strong) NSArray *directorySignature;
@property (nonatomic, weak) NSTextField *customHint;
@property (nonatomic, copy) NSString *query;
@property (nonatomic, strong) NSAlert *sheet;
@property (nonatomic, strong) NSTextField *nameField;
@property (nonatomic, strong) NSTextField *subtitleField;
@property (nonatomic, strong) NSTextField *urlField;
@property (nonatomic, strong) NSTextField *validationError;
@end

@implementation WorkbenchViewController

- (NSBox *)makeHero {
    self.statusTitle = [NSTextField wrappingLabelWithString:@""];
    self.statusTitle.font = [NSFont boldSystemFontOfSize:13.5];
    self.statusTitle.preferredMaxLayoutWidth = 178;
    self.statusTip = [SettingsInfoTipButton buttonWithTitle:@"" body:@""];
    self.spinner = SLSpinner();
    self.inlineDetail = [NSTextField wrappingLabelWithString:@""];
    self.inlineDetail.font = [NSFont systemFontOfSize:11.5];
    self.inlineDetail.preferredMaxLayoutWidth = 212;
    self.diagnosticsLink = SLLink(self, @selector(diagnostics:));
    self.primaryBtn = [NSButton buttonWithTitle:@"" target:self action:@selector(toggleConnect:)];
    self.primaryBtn.controlSize = NSControlSizeLarge;
    self.detailsBtn = SLLink(self, @selector(toggleDetails:));
    self.repairBtn = SLSmallButton(@"", self, @selector(repair:));
    NSStackView *hero = SLColumn(@[SLRow(@[self.spinner, self.statusTitle, self.statusTip], 6),
                                  self.inlineDetail, self.diagnosticsLink], 8);
    SLAppendRow(hero, self.primaryBtn);
    SLAppendRow(hero, SLRow(@[self.detailsBtn, SLSpacer(), self.repairBtn], 4));
    return SLCard(hero);
}

- (NSBox *)makePins {
    self.pinsTitle = SLMakeLabel(@"", 12, NSFontWeightSemibold, nil);
    self.pinsTip = [SettingsInfoTipButton buttonWithTitle:@"" body:@""];
    NSStackView *pins = SLColumn(@[SLRow(@[self.pinsTitle, self.pinsTip], 6)], 7);
    NSMutableArray *buttons = [NSMutableArray array];
    for (NSInteger slot = 0; slot < 4; ++slot) {
        NSButton *button = [NSButton buttonWithTitle:@"" target:self action:@selector(openShortcut:)];
        button.alignment = NSTextAlignmentLeft;
        button.cell.lineBreakMode = NSLineBreakByTruncatingTail;
        [buttons addObject:button];
        SLAppendRow(pins, button);
    }
    self.pinButtons = buttons;
    return SLCard(pins);
}

- (void)loadView {
    NSScrollView *rail = SLScrollView();
    [rail.widthAnchor constraintEqualToConstant:szu::mac::layout::kLeftRailWidth].active = YES;
    NSStackView *cards = SLColumn(@[], szu::mac::layout::kCardSpacing);
    SLAppendRow(cards, [self makeHero]);
    SLAppendRow(cards, [self makePins]);
    SLFill(rail.documentView, cards);

    self.directoryTitle = SLMakeLabel(@"", 13, NSFontWeightSemibold, nil);
    self.searchField = [NSSearchField new];
    self.searchField.delegate = self;
    self.searchField.target = self;
    self.searchField.action = @selector(searchChanged:);
    self.searchField.sendsSearchStringImmediately = YES;
    [self.searchField setContentHuggingPriority:NSLayoutPriorityDefaultLow
                                forOrientation:NSLayoutConstraintOrientationHorizontal];
    [self.searchField.widthAnchor constraintGreaterThanOrEqualToConstant:135].active = YES;
    self.addButton = [NSButton buttonWithTitle:@"" target:self action:@selector(add:)];
    self.addButton.image = [NSImage imageWithSystemSymbolName:@"plus" accessibilityDescription:nil];
    self.addButton.imagePosition = NSImageLeading;
    self.scrollView = SLScrollView();
    NSStackView *directory = SLColumn(@[], 10);
    SLAppendRow(directory, SLRow(@[self.directoryTitle, self.searchField, self.addButton], 10));
    SLAppendRow(directory, self.scrollView);

    self.view = [NSView new];
    NSBox *right = SLCard(directory);
    NSStackView *body = SLRow(@[rail, right], szu::mac::layout::kCardSpacing);
    SLFill(self.view, body);
    [rail.heightAnchor constraintEqualToAnchor:body.heightAnchor].active = YES;
    [right.heightAnchor constraintEqualToAnchor:body.heightAnchor].active = YES;
}

- (void)updateHero:(NSDictionary *)status details:(BOOL)details accent:(NSColor *)accent {
    BOOL en = self.english;
    NSString *kind = status[@"kind"];
    BOOL connecting = [kind isEqual:@"connecting"];
    BOOL failed = [status[@"last_error"] isKindOfClass:NSDictionary.class];
    self.statusTitle.stringValue = status[@"title"] ?: @"";
    self.statusTip.tipTitle = self.statusTitle.stringValue;
    self.statusTip.tipBody = status[@"info_tip"] ?: @"";
    NSString *detail = status[@"inline_detail"] ?: @"";
    if (details) {
        NSString *interface = SLString(status[@"interface"]);
        NSString *address = SLString(status[@"virtual_ipv4"]);
        detail = [detail stringByAppendingFormat:@"\n%@ · %@\nDNS  %@",
            interface.length ? interface : (en ? @"No tunnel" : @"接口未激活"),
            address.length ? address : (en ? @"No IP" : @"未分配 IP"), status[@"dns_server"]];
    }
    self.inlineDetail.stringValue = detail;
    self.inlineDetail.textColor = failed && [kind isEqual:@"disconnected"] ?
        NSColor.systemRedColor : NSColor.secondaryLabelColor;
    self.diagnosticsLink.hidden = !failed;
    self.diagnosticsLink.title = en ? @"View Diagnostics…" : @"查看诊断…";
    SLSetSpinning(self.spinner, connecting);
    self.primaryBtn.title = status[@"primary_button"] ?: @"";
    self.primaryBtn.action = connecting ? @selector(disconnect:) : @selector(toggleConnect:);
    self.primaryBtn.bezelColor = [kind isEqual:@"connected"] ? NSColor.systemGreenColor : accent;
    self.detailsBtn.title = details ? (en ? @"Hide Details" : @"收起详情") : (en ? @"Network Details" : @"网络详情");
    self.repairBtn.title = en ? @"Auto Repair" : @"自动修复";
}

- (void)updatePins:(NSArray *)pins tip:(NSString *)tip {
    self.pinsTitle.stringValue = [NSString stringWithFormat:self.english ? @"Menu Bar (%lu/4)" : @"菜单栏快捷直达（%lu/4）",
                                 (unsigned long)pins.count];
    self.pinsTip.tipTitle = self.pinsTitle.stringValue;
    self.pinsTip.tipBody = tip;
    NSMutableDictionary *bySlot = [NSMutableDictionary dictionary];
    for (NSDictionary *pin in pins) bySlot[pin[@"slot"]] = pin;
    for (NSUInteger i = 0; i < self.pinButtons.count; i++) {
        NSButton *button = self.pinButtons[i];
        NSDictionary *pin = bySlot[@(i)];
        button.hidden = !pin;
        button.identifier = pin[@"id"];
        button.title = pin ? [NSString stringWithFormat:@"%lu. %@", (unsigned long)i + 1, pin[@"name"]] : @"";
        button.toolTip = pin[@"subtitle"];
    }
}

- (void)applySnapshot:(NSDictionary *)snap {
    BOOL en = [snap[@"locale"] isEqual:@"en-US"];
    self.english = en;
    NSNumber *hex = snap[@"accent_hex"] ?: @0x8c2232;
    BOOL details = [snap[@"show_network_details"] boolValue];
    NSArray *hero = @[snap[@"status"] ?: @{}, @(details), @(en), hex];
    if (![self.heroSignature isEqual:hero]) {
        self.heroSignature = hero;
        [self updateHero:snap[@"status"] details:details accent:SLAccentColor(hex.unsignedIntValue)];
    }
    NSArray *pins = @[snap[@"menu_bar_pins"] ?: @[], snap[@"pins_info_tip"] ?: @"", @(en)];
    if (![self.pinsSignature isEqual:pins]) {
        self.pinsSignature = pins;
        [self updatePins:pins[0] tip:pins[1]];
    }

    self.directoryTitle.stringValue = en ? @"Services" : @"校内服务";
    self.addButton.title = en ? @"Add" : @"添加";
    self.addButton.toolTip = en ? @"Add Custom Shortcut (⌘N)" : @"添加自定义入口（⌘N）";
    NSString *placeholder = en ? @"Search services…" : @"搜索服务或数据库…";
    if (![self.searchField.placeholderString isEqual:placeholder]) {
        self.searchField.placeholderString = placeholder;
        self.searchField.accessibilityLabel = placeholder;
    }
    NSString *query = snap[@"search_query"] ?: @"";
    // The field editor owns the insertion point and any marked IME text.
    if ([self.searchField currentEditor] == nil && ![self.searchField.stringValue isEqualToString:query]) {
        self.searchField.stringValue = query;
    }
    BOOL changedQuery = ![self.query isEqualToString:query];
    self.query = query;
    // JSON containers compare structurally, including item order, without encoding them again.
    NSArray *categories = snap[@"categories"] ?: @[];
    NSArray *signature = @[categories, @(en), hex];
    BOOL changedRows = ![self.directorySignature isEqual:signature];
    NSPoint origin = self.scrollView.contentView.bounds.origin;
    if (changedRows) {
        self.directorySignature = signature;
        [self rebuildRows:categories accent:SLAccentColor(hex.unsignedIntValue)];
    }
    self.customHint.hidden = query.length > 0;
    if (changedRows || changedQuery) SLRestoreScroll(self.scrollView, changedQuery ? NSZeroPoint : origin);
}

- (NSStackView *)serviceRow:(NSDictionary *)item accent:(NSColor *)accent {
    BOOL en = self.english;
    NSString *sid = item[@"id"];
    NSTextField *name = SLMakeLabel(item[@"name"], 13, NSFontWeightMedium, nil);
    NSTextField *subtitle = SLMakeLabel(item[@"subtitle"], 11, NSFontWeightRegular, NSColor.secondaryLabelColor);
    [subtitle setContentCompressionResistancePriority:NSLayoutPriorityDefaultLow
                                      forOrientation:NSLayoutConstraintOrientationHorizontal];
    [name setContentCompressionResistancePriority:500 forOrientation:NSLayoutConstraintOrientationHorizontal];
    name.toolTip = item[@"name"];
    subtitle.toolTip = item[@"subtitle"];
    NSStackView *row = SLRow(@[name, subtitle, SLSpacer()], 6);
    [row.heightAnchor constraintEqualToConstant:szu::mac::layout::kRowHeight].active = YES;
    if (![item[@"is_built_in"] boolValue]) {
        NSString *label = en ? @"Remove custom shortcut" : @"删除自定义入口";
        NSImage *trash = [NSImage imageWithSystemSymbolName:@"trash" accessibilityDescription:label];
        NSButton *remove = [NSButton buttonWithImage:trash target:self action:@selector(removeShortcut:)];
        remove.identifier = sid;
        remove.bordered = NO;
        remove.controlSize = NSControlSizeSmall;
        remove.accessibilityLabel = label;
        remove.toolTip = label;
        [row addArrangedSubview:remove];
    }
    BOOL pinned = [item[@"is_pinned"] boolValue];
    NSString *title = pinned ? (en ? @"Pinned" : @"已固定") : (en ? @"Pin" : @"固定");
    NSButton *pin = SLSmallButton(title, self, @selector(pin:));
    pin.identifier = sid;
    if (pinned) pin.bezelColor = accent;
    NSButton *open = SLSmallButton(en ? @"Open" : @"打开", self, @selector(openShortcut:));
    open.identifier = sid;
    open.toolTip = item[@"url"];
    [row addArrangedSubview:pin];
    [row addArrangedSubview:open];
    return row;
}

- (void)rebuildRows:(NSArray *)categories accent:(NSColor *)accent {
    NSView *document = self.scrollView.documentView;
    for (NSView *old in document.subviews.copy) [old removeFromSuperview];
    NSStackView *rows = SLColumn(@[], 4);
    SLFill(document, rows, 2, 4);
    NSUInteger total = 0;
    for (NSDictionary *category in categories) total += [category[@"items"] count];
    if (!total && self.query.length) {
        NSString *text = self.english ? @"No matching services · Press Esc to clear" : @"没有匹配的服务 · 按 Esc 清空搜索";
        NSTextField *empty = SLMakeLabel(text, 12, NSFontWeightRegular, NSColor.secondaryLabelColor);
        empty.alignment = NSTextAlignmentCenter;
        SLAppendRow(rows, empty);
        [empty.heightAnchor constraintEqualToAnchor:self.scrollView.contentView.heightAnchor constant:-8].active = YES;
        return;
    }
    BOOL searching = self.query.length > 0;
    for (NSDictionary *category in categories) {
        NSArray *items = category[@"items"];
        if (searching && !items.count) continue;
        BOOL collapsed = searching ? NO : [category[@"collapsed"] boolValue];
        NSString *title = [NSString stringWithFormat:@"%@ (%lu)", category[@"title"], (unsigned long)items.count];
        NSButton *toggle = SLSmallButton(title, self, @selector(toggleCategory:));
        toggle.bordered = NO;
        toggle.font = [NSFont systemFontOfSize:12 weight:NSFontWeightSemibold];
        toggle.tag = [category[@"index"] integerValue];
        toggle.image = [NSImage imageWithSystemSymbolName:collapsed ? @"chevron.right" : @"chevron.down"
                                 accessibilityDescription:nil];
        toggle.imagePosition = NSImageLeading;
        toggle.accessibilityExpanded = !collapsed;
        SettingsInfoTipButton *tip = [SettingsInfoTipButton buttonWithTitle:category[@"title"] body:category[@"info_tip"]];
        NSStackView *header = SLRow(@[toggle, tip], 6);
        [header.heightAnchor constraintEqualToConstant:26].active = YES;
        [rows addArrangedSubview:header];
        if (collapsed) continue;
        for (NSDictionary *item in items) SLAppendRow(rows, [self serviceRow:item accent:accent]);
        // ShortcutCategory::ALL places Custom at index 2, even when filtering.
        if (toggle.tag == 2 && !items.count) {
            NSString *hint = self.english ? @"No custom shortcuts · Click Add to create one" :
                @"暂无自定义入口 · 点击「+ 添加」新建校内网址";
            NSTextField *label = SLMakeLabel(hint, 11.5, NSFontWeightRegular, NSColor.secondaryLabelColor);
            [rows addArrangedSubview:label];
            self.customHint = label;
        }
    }
}

- (void)focusSearch {
    [self.view.window makeFirstResponder:self.searchField];
    [self.searchField selectText:nil];
}

- (void)controlTextDidChange:(NSNotification *)notification {
    if (notification.object != self.searchField) {
        [self validateShortcut];
        return;
    }
    [self searchChanged:self.searchField];
}

- (void)searchChanged:(NSSearchField *)field {
    NSTextView *editor = (NSTextView *)field.currentEditor;
    if (editor.hasMarkedText || [self.query isEqual:field.stringValue]) return;
    [self.host dispatchOp:@{@"op": @"set_search_query", @"query": field.stringValue}];
}

- (BOOL)control:(NSControl *)control textView:(NSTextView *)editor doCommandBySelector:(SEL)command {
    if (control != self.searchField || command != @selector(cancelOperation:) || editor.hasMarkedText) return NO;
    editor.string = @"";
    [self.host dispatchOp:@{@"op": @"set_search_query", @"query": @""}];
    return YES;
}

- (void)controlTextDidEndEditing:(NSNotification *)notification {
    if (notification.object == self.searchField && !self.searchField.currentEditor &&
        ![self.searchField.stringValue isEqualToString:self.query]) {
        self.searchField.stringValue = self.query;
    }
}

- (void)presentAddCustomShortcutSheet {
    NSWindow *window = self.view.window;
    if (!window || window.attachedSheet) return;
    [window makeFirstResponder:nil];
    BOOL en = self.english;
    NSAlert *alert = [NSAlert new];
    self.sheet = alert;
    alert.messageText = en ? @"Add Custom Shortcut" : @"添加自定义入口";
    [alert addButtonWithTitle:en ? @"Add" : @"添加"].enabled = NO;
    [alert addButtonWithTitle:en ? @"Cancel" : @"取消"].keyEquivalent = @"\033";
    self.nameField = [NSTextField textFieldWithString:@""];
    self.subtitleField = [NSTextField textFieldWithString:@""];
    self.urlField = [NSTextField textFieldWithString:@""];
    self.urlField.placeholderString = @"https://…";
    self.subtitleField.placeholderString = en ? @"Optional" : @"选填";
    NSArray *labels = en ? @[@"Name", @"Subtitle", @"URL"] : @[@"名称", @"副标题", @"网址"];
    NSArray<NSTextField *> *fields = @[self.nameField, self.subtitleField, self.urlField];
    NSMutableArray *rows = [NSMutableArray array];
    for (NSUInteger i = 0; i < fields.count; i++) {
        fields[i].delegate = self;
        fields[i].accessibilityLabel = labels[i];
        [rows addObject:@[[NSTextField labelWithString:labels[i]], fields[i]]];
    }
    NSGridView *form = [NSGridView gridViewWithViews:rows];
    form.rowSpacing = 10;
    [form columnAtIndex:0].xPlacement = NSGridCellPlacementTrailing;
    [form columnAtIndex:1].width = 268;
    self.validationError = [NSTextField wrappingLabelWithString:@""];
    self.validationError.textColor = NSColor.systemRedColor;
    self.validationError.font = [NSFont systemFontOfSize:12];
    self.validationError.preferredMaxLayoutWidth = 320;
    [self.validationError.heightAnchor constraintEqualToConstant:34].active = YES;
    NSStackView *accessory = SLColumn(@[form, self.validationError], 6);
    accessory.frame = NSMakeRect(0, 0, accessory.fittingSize.width, accessory.fittingSize.height);
    alert.accessoryView = accessory;
    alert.window.initialFirstResponder = self.nameField;
    [self beginShortcutSheet:window];
}

- (void)beginShortcutSheet:(NSWindow *)window {
    __weak WorkbenchViewController *weakSelf = self;
    __weak NSWindow *parent = window;
    [self.sheet beginSheetModalForWindow:window completionHandler:^(NSModalResponse response) {
        if (response == NSAlertFirstButtonReturn && ![weakSelf saveShortcut]) {
            // Reuse the original fields and error label after AppKit finishes dismissal.
            dispatch_async(dispatch_get_main_queue(), ^{
                if (parent) [weakSelf beginShortcutSheet:parent];
            });
        } else {
            weakSelf.sheet = nil;
        }
    }];
    [self.sheet.window makeFirstResponder:self.nameField];
}

- (void)validateShortcut {
    NSCharacterSet *space = NSCharacterSet.whitespaceAndNewlineCharacterSet;
    NSString *name = [self.nameField.stringValue stringByTrimmingCharactersInSet:space];
    NSString *url = [self.urlField.stringValue stringByTrimmingCharactersInSet:space];
    NSURLComponents *parts = [NSURLComponents componentsWithString:url];
    BOOL en = self.english;
    if (!name.length) {
        self.validationError.stringValue = en ? @"Enter a name." : @"请填写名称。";
    } else if (!parts.host.length || ![@[@"http", @"https"] containsObject:parts.scheme.lowercaseString]) {
        self.validationError.stringValue = en ? @"Enter an http:// or https:// URL." : @"请填写以 http:// 或 https:// 开头的完整网址。";
    } else {
        self.validationError.stringValue = @"";
    }
    self.sheet.buttons.firstObject.enabled = !self.validationError.stringValue.length;
}

- (BOOL)saveShortcut {
    NSCharacterSet *space = NSCharacterSet.whitespaceAndNewlineCharacterSet;
    NSDictionary *env = [self.host dispatchOpSync:@{
        @"op": @"add_custom_shortcut",
        @"name": [self.nameField.stringValue stringByTrimmingCharactersInSet:space],
        @"subtitle": self.subtitleField.stringValue,
        @"url": [self.urlField.stringValue stringByTrimmingCharactersInSet:space],
    }];
    if ([env[@"ok"] boolValue]) return YES;
    self.validationError.stringValue = env[@"error"] ?: (self.english ? @"Could not add shortcut." : @"无法添加入口。");
    NSAccessibilityPostNotification(self.validationError, NSAccessibilityValueChangedNotification);
    return NO;
}

- (void)add:(id)sender { [self presentAddCustomShortcutSheet]; }
- (void)toggleConnect:(id)sender { [self.host dispatchOp:@{@"op": @"toggle_connect"}]; }
- (void)disconnect:(id)sender { [self.host dispatchOp:@{@"op": @"disconnect"}]; }
- (void)toggleDetails:(id)sender { [self.host dispatchOp:@{@"op": @"toggle_network_details"}]; }
- (void)repair:(id)sender { [self.host dispatchOp:@{@"op": @"repair"}]; }
- (void)diagnostics:(id)sender { [self.host dispatchOp:@{@"op": @"set_route", @"route": @"diagnostics"}]; }
- (void)openShortcut:(NSButton *)button { [self.host dispatchOp:@{@"op": @"activate_shortcut", @"id": button.identifier}]; }
- (void)pin:(NSButton *)button { [self.host dispatchOp:@{@"op": @"toggle_pin", @"id": button.identifier}]; }
- (void)removeShortcut:(NSButton *)button { [self.host dispatchOp:@{@"op": @"remove_custom_shortcut", @"id": button.identifier}]; }
- (void)toggleCategory:(NSButton *)button { [self.host dispatchOp:@{@"op": @"toggle_category", @"index": @(button.tag)}]; }
@end
