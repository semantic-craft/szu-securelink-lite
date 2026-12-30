#import "DiagnosticsViewController.h"

static NSTextField *SLDataLabel(NSString *value, NSColor *color = nil) {
    NSTextField *field = SLMakeLabel(value, 11, NSFontWeightRegular, color);
    field.font = [NSFont monospacedSystemFontOfSize:11 weight:NSFontWeightRegular];
    return field;
}

static NSTextField *SLParagraph(NSColor *color) {
    NSTextField *field = [NSTextField wrappingLabelWithString:@""];
    field.textColor = color;
    field.font = [NSFont systemFontOfSize:12];
    field.preferredMaxLayoutWidth = 580;
    return field;
}

static NSString *SLYesNo(id value, BOOL en) {
    if (![value isKindOfClass:NSNumber.class]) return en ? @"Unknown" : @"未知";
    return [value boolValue] ? (en ? @"Yes" : @"是") : (en ? @"No" : @"否");
}

static NSString *SLProxySummary(NSDictionary *proxy, BOOL en) {
    if (!proxy) return en ? @"Unknown" : @"未知";
    NSMutableArray *names = [NSMutableArray array];
    if ([proxy[@"http_enabled"] boolValue]) [names addObject:@"HTTP"];
    if ([proxy[@"https_enabled"] boolValue]) [names addObject:@"HTTPS"];
    if ([proxy[@"socks_enabled"] boolValue]) [names addObject:@"SOCKS"];
    if ([proxy[@"pac_enabled"] boolValue]) [names addObject:@"PAC"];
    return names.count ? [names componentsJoinedByString:@" · "] : (en ? @"Off" : @"未启用");
}

@interface DiagnosticsViewController ()
@property (nonatomic) BOOL english;
@property (nonatomic, strong) NSImageView *icon;
@property (nonatomic, strong) NSProgressIndicator *spinner;
@property (nonatomic, strong) NSTextField *headline;
@property (nonatomic, strong) NSTextField *subtitle;
@property (nonatomic, strong) NSButton *runButton;
@property (nonatomic, strong) NSButton *repairButton;
@property (nonatomic, strong) NSButton *bypassButton;
@property (nonatomic, strong) NSTimer *feedbackTimer;
@property (nonatomic, strong) NSScrollView *scroll;
@property (nonatomic, strong) NSStackView *cards;
@property (nonatomic, strong) NSBox *failure;
@property (nonatomic, strong) NSTextField *failureTitle;
@property (nonatomic, strong) NSTextField *failureCode;
@property (nonatomic, strong) NSTextField *failureMessage;
@property (nonatomic, strong) NSStackView *results;
@property (nonatomic, strong) NSTextField *networkTitle;
@property (nonatomic, strong) NSArray<NSTextField *> *keys;
@property (nonatomic, strong) NSArray<NSTextField *> *values;
@property (nonatomic, strong) NSTextField *domainTitle;
@property (nonatomic, strong) NSStackView *routes;
@property (nonatomic, strong) NSTextField *adviceTitle;
@property (nonatomic, strong) NSTextField *warnings;
@property (nonatomic, strong) NSTextField *hints;
@property (nonatomic, strong) NSTextField *snippet;
@property (nonatomic, strong) NSDictionary *report;
@property (nonatomic, strong) NSDictionary *lastError;
@end

@implementation DiagnosticsViewController

- (NSBox *)makeSummary {
    self.icon = [NSImageView new];
    [self.icon.widthAnchor constraintEqualToConstant:20].active = YES;
    [self.icon.heightAnchor constraintEqualToConstant:20].active = YES;
    self.spinner = SLSpinner();
    self.headline = SLMakeLabel(@"", 15, NSFontWeightSemibold, nil);
    self.subtitle = SLMakeLabel(@"", 12, NSFontWeightRegular, NSColor.secondaryLabelColor);
    self.runButton = [NSButton buttonWithTitle:@"" target:self action:@selector(run:)];
    self.repairButton = [NSButton buttonWithTitle:@"" target:self action:@selector(repair:)];
    self.bypassButton = [NSButton buttonWithTitle:@"" target:self action:@selector(copySnippet:)];
    NSStackView *summary = SLColumn(@[], 6);
    SLAppendRow(summary, SLRow(@[self.icon, self.spinner, self.headline, SLSpacer(),
                                  self.bypassButton, self.repairButton, self.runButton], 8));
    SLAppendRow(summary, self.subtitle);
    return SLCard(summary);
}

- (NSBox *)makeNetwork {
    self.networkTitle = SLMakeLabel(@"", 13, NSFontWeightSemibold, nil);
    NSStackView *network = SLColumn(@[self.networkTitle], 6);
    NSMutableArray *keys = [NSMutableArray array];
    NSMutableArray *values = [NSMutableArray array];
    for (NSInteger i = 0; i < 6; i++) {
        NSTextField *key = SLMakeLabel(@"", 12, NSFontWeightRegular, NSColor.secondaryLabelColor);
        [key.widthAnchor constraintEqualToConstant:210].active = YES;
        NSTextField *value = SLMakeLabel(@"", 12, NSFontWeightMedium, nil);
        [keys addObject:key];
        [values addObject:value];
        SLAppendRow(network, SLRow(@[key, value, SLSpacer()], 12));
    }
    self.keys = keys;
    self.values = values;
    return SLCard(network);
}

- (NSBox *)makeAdvice {
    self.adviceTitle = SLMakeLabel(@"", 13, NSFontWeightSemibold, nil);
    self.warnings = SLParagraph(NSColor.labelColor);
    self.hints = SLParagraph(NSColor.secondaryLabelColor);
    self.snippet = SLParagraph(NSColor.labelColor);
    self.snippet.font = [NSFont monospacedSystemFontOfSize:11.5 weight:NSFontWeightRegular];
    self.snippet.selectable = YES;
    self.snippet.editable = NO;
    NSStackView *advice = SLColumn(@[self.adviceTitle, self.warnings, self.hints, self.snippet], 8);
    return SLCard(advice);
}

- (void)loadView {
    self.view = [NSView new];
    self.scroll = SLScrollView();
    NSStackView *page = SLColumn(@[], szu::mac::layout::kCardSpacing);
    SLAppendRow(page, [self makeSummary]);
    SLAppendRow(page, self.scroll);
    SLFill(self.view, page);

    self.failureTitle = SLMakeLabel(@"", 13, NSFontWeightSemibold, NSColor.systemRedColor);
    self.failureCode = SLDataLabel(@"", NSColor.systemRedColor);
    self.failureCode.selectable = YES;
    self.failureMessage = SLParagraph(NSColor.labelColor);
    self.failure = SLCard(SLColumn(@[SLRow(@[self.failureTitle, self.failureCode], 10), self.failureMessage], 6));

    self.domainTitle = SLMakeLabel(@"", 13, NSFontWeightSemibold, nil);
    self.routes = SLColumn(@[], 6);
    NSStackView *domains = SLColumn(@[self.domainTitle], 8);
    SLAppendRow(domains, self.routes);
    self.results = SLColumn(@[], szu::mac::layout::kCardSpacing);
    SLAppendRow(self.results, [self makeNetwork]);
    SLAppendRow(self.results, SLCard(domains));
    SLAppendRow(self.results, [self makeAdvice]);

    self.cards = SLColumn(@[], szu::mac::layout::kCardSpacing);
    SLFill(self.scroll.documentView, self.cards);
}

- (void)applySnapshot:(NSDictionary *)snap {
    BOOL en = [snap[@"locale"] isEqual:@"en-US"];
    BOOL running = [snap[@"diagnostics_running"] boolValue];
    NSDictionary *report = [snap[@"diagnostics"] isKindOfClass:NSDictionary.class] ? snap[@"diagnostics"] : nil;
    id lastError = snap[@"status"][@"last_error"];
    NSDictionary *failure = [lastError isKindOfClass:NSDictionary.class] ? lastError : nil;
    BOOL languageChanged = self.english != en;
    self.english = en;
    BOOL newReport = report != self.report && ![report isEqual:self.report];
    BOOL newFailure = failure != self.lastError && ![failure isEqual:self.lastError];
    self.runButton.bezelColor = SLAccentColor([snap[@"accent_hex"] unsignedIntValue]);
    [self updateSummary:report running:running];
    if (!newReport && !newFailure && !languageChanged) return;

    NSPoint origin = self.scroll.contentView.bounds.origin;
    self.lastError = failure;
    if (failure) {
        self.failureTitle.stringValue = en ? @"Last tunnel failure" : @"上次隧道连接失败";
        self.failureCode.stringValue = failure[@"code"];
        self.failureMessage.stringValue = failure[@"message"];
        if (!self.failure.superview) {
            [self.cards insertArrangedSubview:self.failure atIndex:0];
            [self.failure.widthAnchor constraintEqualToAnchor:self.cards.widthAnchor].active = YES;
        }
    } else {
        [self.failure removeFromSuperview];
    }
    if (newReport || languageChanged) {
        self.report = report;
        if (report) {
            if (!self.results.superview) SLAppendRow(self.cards, self.results);
            [self updateNetwork:report];
            [self updateDomains:report[@"domains"]];
            [self updateAdvice:report];
        } else {
            [self.results removeFromSuperview];
        }
    }
    SLRestoreScroll(self.scroll, newFailure && failure ? NSZeroPoint : origin);
}

- (void)updateSummary:(NSDictionary *)report running:(BOOL)running {
    BOOL en = self.english;
    BOOL ok = [report[@"network_ok"] boolValue];
    NSUInteger count = [report[@"warnings"] count];
    SLSetSpinning(self.spinner, running);
    self.icon.hidden = running;
    NSString *symbol = !report ? @"network" : ok ? @"checkmark.circle.fill" : @"exclamationmark.triangle.fill";
    self.icon.image = [NSImage imageWithSystemSymbolName:symbol accessibilityDescription:nil];
    self.icon.contentTintColor = !report ? NSColor.secondaryLabelColor :
        ok ? NSColor.systemGreenColor : NSColor.systemOrangeColor;
    if (running) {
        self.headline.stringValue = en ? @"Running diagnostics…" : @"正在诊断校园网…";
        self.subtitle.stringValue = en ? @"Checking campus routes, DNS and proxies…" : @"正在采集校园网路由、DNS 与代理状态…";
    } else if (!report) {
        self.headline.stringValue = en ? @"No results yet" : @"暂无诊断结果";
        self.subtitle.stringValue = en ? @"Run diagnostics to check campus access." : @"点击「重新诊断」检查校园网连接。";
    } else if (ok) {
        self.headline.stringValue = en ? @"Campus network healthy" : @"校园网链路健康";
        self.subtitle.stringValue = en ? @"No routing, DNS or proxy warnings." : @"未发现校内路由、DNS 或代理异常。";
    } else {
        self.headline.stringValue = [NSString stringWithFormat:en ? @"Network warnings (%lu)" : @"发现 %lu 项网络提醒",
                                     (unsigned long)count];
        self.subtitle.stringValue = en ? @"Review routes and suggestions below." : @"请核对下方出口路由和诊断建议。";
    }
    self.runButton.title = en ? @"Run Again" : @"重新诊断";
    self.runButton.enabled = !running;
    self.repairButton.title = en ? @"Auto Repair" : @"自动修复";
    self.bypassButton.enabled = SLString(report[@"proxy_bypass_snippet"]).length > 0;
    [self updateCopyTitle];
}

- (void)updateNetwork:(NSDictionary *)report {
    BOOL en = self.english;
    self.networkTitle.stringValue = en ? @"Interface, DNS & proxies" : @"接口、DNS 与代理状态";
    NSArray *keys = en ? @[@"Tunnel interface", @"Supplemental DNS · szu.edu.cn", @"System proxies",
                            @"*.szu.edu.cn excluded", @"Public IPv6 bypass risk", @"Proxy variables"] :
                          @[@"utun 接口", @"校内补充 DNS · szu.edu.cn", @"系统代理",
                            @"排除 *.szu.edu.cn", @"公网 IPv6 绕行风险", @"环境代理变量"];
    NSString *interface = SLString(report[@"active_utun"]);
    id rawProxy = report[@"system_proxy"];
    NSDictionary *proxy = [rawProxy isKindOfClass:NSDictionary.class] ? rawProxy : nil;
    NSArray *variables = report[@"env_proxy_variables"];
    id risk = report[@"public_ipv6_default_route"] == NSNull.null ? nil : report[@"ipv6_bypass_risk"];
    NSArray *values = @[
        interface.length ? interface : (en ? @"Inactive" : @"未激活"),
        SLYesNo(report[@"supplemental_dns"], en), SLProxySummary(proxy, en),
        SLYesNo(proxy[@"campus_excluded"], en), SLYesNo(risk, en),
        variables.count ? [variables componentsJoinedByString:@", "] : (en ? @"None" : @"无"),
    ];
    for (NSUInteger i = 0; i < keys.count; ++i) {
        self.keys[i].stringValue = keys[i];
        self.values[i].stringValue = values[i];
        self.values[i].toolTip = values[i];
    }
}

- (void)updateDomains:(NSArray *)domains {
    BOOL en = self.english;
    self.domainTitle.stringValue = en ? @"Campus DNS results & outbound routes" : @"校内核心域名解析与出口路由";
    for (NSView *row in self.routes.arrangedSubviews.copy) [row removeFromSuperview];
    [self addRoute:en ? @"Domain" : @"域名" address:@"IPv4" interface:en ? @"Interface" : @"出口" flags:nil];
    for (NSDictionary *domain in domains) {
        NSArray *addresses = domain[@"ipv4"];
        if (!addresses.count) {
            [self addRoute:domain[@"domain"] address:en ? @"Unresolved" : @"未解析" interface:@"—" flags:nil];
        }
        for (NSDictionary *entry in addresses) {
            NSString *interface = SLString(entry[@"route_interface"]);
            [self addRoute:domain[@"domain"] address:entry[@"address"]
                 interface:interface.length ? interface : @"—" flags:entry];
        }
    }
}

- (void)addRoute:(NSString *)name address:(NSString *)ip interface:(NSString *)interface flags:(NSDictionary *)entry {
    NSTextField *domain = SLDataLabel(name);
    NSTextField *address = SLDataLabel(ip);
    NSTextField *route = SLDataLabel(interface);
    [domain.widthAnchor constraintEqualToConstant:172].active = YES;
    [address.widthAnchor constraintEqualToConstant:122].active = YES;
    [route.widthAnchor constraintEqualToConstant:80].active = YES;
    NSStackView *row = SLRow(@[domain, address, route], 10);
    if ([entry[@"via_active_utun"] boolValue]) {
        [row addArrangedSubview:SLMakeLabel(@"via utun", 11, NSFontWeightSemibold, NSColor.systemGreenColor)];
    }
    if ([entry[@"fake_ip"] boolValue]) {
        [row addArrangedSubview:SLMakeLabel(@"Fake-IP", 11, NSFontWeightSemibold, NSColor.systemOrangeColor)];
    }
    [self.routes addArrangedSubview:row];
}

- (void)updateAdvice:(NSDictionary *)report {
    self.adviceTitle.stringValue = self.english ? @"Suggestions & Surge bypass" : @"诊断建议与 Surge 旁路片段";
    self.warnings.stringValue = [report[@"warnings"] componentsJoinedByString:@"\n"] ?: @"";
    self.warnings.hidden = !self.warnings.stringValue.length;
    self.hints.stringValue = [report[@"hints"] componentsJoinedByString:@"\n"] ?: @"";
    self.hints.hidden = !self.hints.stringValue.length;
    self.snippet.stringValue = SLString(report[@"proxy_bypass_snippet"]);
    self.snippet.hidden = [report[@"network_ok"] boolValue] || !self.snippet.stringValue.length;
}

- (void)updateCopyTitle {
    self.bypassButton.title = self.feedbackTimer ? (self.english ? @"Copied" : @"已复制") :
        (self.english ? @"Copy Surge Bypass" : @"复制 Surge 旁路");
}

- (void)copySnippet:(id)sender {
    NSString *snippet = SLString(self.report[@"proxy_bypass_snippet"]);
    if (!snippet.length) return;
    NSPasteboard *board = NSPasteboard.generalPasteboard;
    [board clearContents];
    if (![board setString:snippet forType:NSPasteboardTypeString]) return;
    [self.feedbackTimer invalidate];
    __weak DiagnosticsViewController *weakSelf = self;
    self.feedbackTimer = [NSTimer scheduledTimerWithTimeInterval:1.8 repeats:NO block:^(NSTimer *) {
        [weakSelf cancelCopyFeedback];
    }];
    [self updateCopyTitle];
}

- (void)cancelCopyFeedback {
    [self.feedbackTimer invalidate];
    self.feedbackTimer = nil;
    [self updateCopyTitle];
}

- (void)dealloc { [_feedbackTimer invalidate]; }
- (void)run:(id)sender { [self.host dispatchOp:@{@"op": @"run_diagnostics"}]; }
- (void)repair:(id)sender { [self.host dispatchOp:@{@"op": @"repair"}]; }
@end
