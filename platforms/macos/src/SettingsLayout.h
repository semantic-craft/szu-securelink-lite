#pragma once

#import <Cocoa/Cocoa.h>

namespace szu::mac::layout {
inline constexpr CGFloat kWindowWidth = 760.0;
inline constexpr CGFloat kWindowHeight = 540.0;
inline constexpr CGFloat kWindowMinWidth = 680.0;
inline constexpr CGFloat kWindowMinHeight = 480.0;
inline constexpr CGFloat kLeftRailWidth = 252.0;
inline constexpr CGFloat kRowHeight = 30.0;
inline constexpr CGFloat kDetailRowHeight = 38.0;
inline constexpr CGFloat kBodyFontSize = 13.0;
inline constexpr CGFloat kDetailFontSize = 11.0;
inline constexpr CGFloat kSectionFontSize = 12.0;
inline constexpr CGFloat kCardRadius = 10.0;
inline constexpr CGFloat kCardInsetX = 12.0;
inline constexpr CGFloat kCardInsetY = 8.0;
inline constexpr CGFloat kPageMargin = 18.0;
inline constexpr CGFloat kCardSpacing = 12.0;
} // namespace szu::mac::layout

static inline NSString *SLSettingsWindowFrameAutosaveName(void) {
    return @"SZUSecureLinkMainWindow";
}

static inline void SLApplySavedWindowFrameOrCenter(NSWindow *window) {
    NSString *autosaveName = SLSettingsWindowFrameAutosaveName();
    NSString *savedKey = [@"NSWindow Frame " stringByAppendingString:autosaveName];
    BOOL hadSavedFrame = [[NSUserDefaults standardUserDefaults] stringForKey:savedKey].length > 0;
    [window setFrameAutosaveName:autosaveName];
    if (!hadSavedFrame) {
        [window center];
    }
}

// Dynamic window surface color (`underPageBackgroundColor` in Aqua so white cards lift off the page;
// `windowBackgroundColor` in Dark Aqua).
static inline NSColor *SLSettingsSurfaceColor(void) {
    return [NSColor colorWithName:nil dynamicProvider:^NSColor *(NSAppearance *appearance) {
        NSAppearanceName match = [appearance bestMatchFromAppearancesWithNames:@[
            NSAppearanceNameAqua,
            NSAppearanceNameDarkAqua,
        ]];
        if ([match isEqualToString:NSAppearanceNameDarkAqua]) {
            return [NSColor windowBackgroundColor];
        }
        return [NSColor underPageBackgroundColor];
    }];
}

// Dynamic card fill color (`controlBackgroundColor` in Aqua; `windowBackgroundColor` blended 10%
// toward white in Dark Aqua so cards lift without a 1px border).
static inline NSColor *SLCardFillColor(void) {
    return [NSColor colorWithName:nil dynamicProvider:^NSColor *(NSAppearance *appearance) {
        NSAppearanceName match = [appearance bestMatchFromAppearancesWithNames:@[
            NSAppearanceNameAqua,
            NSAppearanceNameDarkAqua,
        ]];
        if ([match isEqualToString:NSAppearanceNameDarkAqua]) {
            NSColor *base = [[NSColor windowBackgroundColor] colorUsingColorSpace:[NSColorSpace sRGBColorSpace]];
            if (base) {
                return [base blendedColorWithFraction:0.10 ofColor:[NSColor whiteColor]] ?: [NSColor controlBackgroundColor];
            }
        }
        return [NSColor controlBackgroundColor];
    }];
}

static inline NSColor *SLAccentColor(uint32_t hex) {
    CGFloat r = ((hex >> 16) & 0xFF) / 255.0;
    CGFloat g = ((hex >> 8) & 0xFF) / 255.0;
    CGFloat b = (hex & 0xFF) / 255.0;
    return [NSColor colorWithSRGBRed:r green:g blue:b alpha:1.0];
}

static inline NSBox *SLMakeCardBox(void) {
    NSBox *box = [[NSBox alloc] initWithFrame:NSZeroRect];
    box.translatesAutoresizingMaskIntoConstraints = NO;
    box.boxType = NSBoxCustom;
    box.titlePosition = NSNoTitle;
    box.borderWidth = 0.0;
    box.cornerRadius = szu::mac::layout::kCardRadius;
    box.fillColor = SLCardFillColor();
    box.contentViewMargins = NSMakeSize(szu::mac::layout::kCardInsetX, szu::mac::layout::kCardInsetY);
    return box;
}

static inline NSTextField *SLMakeLabel(NSString *text, CGFloat size, NSFontWeight weight, NSColor *color) {
    NSTextField *label = [NSTextField labelWithString:text ?: @""];
    label.translatesAutoresizingMaskIntoConstraints = NO;
    label.font = [NSFont systemFontOfSize:size weight:weight];
    label.textColor = color ?: [NSColor labelColor];
    label.lineBreakMode = NSLineBreakByTruncatingTail;
    return label;
}

// Compact 16x16 `?` button that opens an `NSPopover` with static explanatory copy (`info_tip`)
// while keeping the settings/workbench rows free of multi-line paragraph clutter.
@interface SettingsInfoTipButton : NSButton
@property (nonatomic, copy) NSString *tipTitle;
@property (nonatomic, copy) NSString *tipBody;
@property (nonatomic, strong) NSPopover *activePopover;
+ (instancetype)buttonWithTitle:(NSString *)title body:(NSString *)body;
@end

@protocol SLHostActions <NSObject>
- (void)dispatchOp:(NSDictionary *)payload;
- (NSDictionary *)dispatchOpSync:(NSDictionary *)payload;
@end

@interface FlippedDocumentView : NSView
@end

static inline NSString *SLString(id value) {
    return [value isKindOfClass:NSString.class] ? value : @"";
}

static inline NSStackView *SLRow(NSArray<NSView *> *views, CGFloat spacing) {
    NSStackView *row = [NSStackView stackViewWithViews:views];
    row.translatesAutoresizingMaskIntoConstraints = NO;
    row.orientation = NSUserInterfaceLayoutOrientationHorizontal;
    row.distribution = NSStackViewDistributionFill;
    row.alignment = NSLayoutAttributeCenterY;
    row.spacing = spacing;
    return row;
}

static inline NSStackView *SLColumn(NSArray<NSView *> *views, CGFloat spacing) {
    NSStackView *column = [NSStackView stackViewWithViews:views];
    column.translatesAutoresizingMaskIntoConstraints = NO;
    column.orientation = NSUserInterfaceLayoutOrientationVertical;
    column.distribution = NSStackViewDistributionFill;
    column.alignment = NSLayoutAttributeLeading;
    column.spacing = spacing;
    return column;
}

static inline void SLAppendRow(NSStackView *column, NSView *row) {
    [column addArrangedSubview:row];
    [row.widthAnchor constraintEqualToAnchor:column.widthAnchor].active = YES;
}

static inline NSView *SLSpacer(void) {
    NSView *space = [NSView new];
    [space.widthAnchor constraintGreaterThanOrEqualToConstant:0].active = YES;
    return space;
}

static inline void SLFill(NSView *parent, NSView *child, CGFloat x = 0, CGFloat y = 0) {
    child.translatesAutoresizingMaskIntoConstraints = NO;
    [parent addSubview:child];
    [NSLayoutConstraint activateConstraints:@[
        [child.leadingAnchor constraintEqualToAnchor:parent.leadingAnchor constant:x],
        [child.trailingAnchor constraintEqualToAnchor:parent.trailingAnchor constant:-x],
        [child.topAnchor constraintEqualToAnchor:parent.topAnchor constant:y],
        [child.bottomAnchor constraintEqualToAnchor:parent.bottomAnchor constant:-y],
    ]];
}

static inline NSBox *SLCard(NSView *content) {
    NSBox *box = SLMakeCardBox();
    SLFill(box.contentView, content, 0, 2);
    return box;
}

static inline NSScrollView *SLScrollView(void) {
    NSScrollView *scroll = [NSScrollView new];
    scroll.translatesAutoresizingMaskIntoConstraints = NO;
    scroll.drawsBackground = NO;
    scroll.hasVerticalScroller = YES;
    FlippedDocumentView *doc = [FlippedDocumentView new];
    doc.translatesAutoresizingMaskIntoConstraints = NO;
    scroll.documentView = doc;
    NSClipView *clip = scroll.contentView;
    [NSLayoutConstraint activateConstraints:@[
        [doc.topAnchor constraintEqualToAnchor:clip.topAnchor],
        [doc.leadingAnchor constraintEqualToAnchor:clip.leadingAnchor],
        [doc.widthAnchor constraintEqualToAnchor:clip.widthAnchor],
    ]];
    return scroll;
}

static inline void SLRestoreScroll(NSScrollView *scroll, NSPoint origin) {
    [scroll layoutSubtreeIfNeeded];
    NSClipView *clip = scroll.contentView;
    NSRect bounds = clip.bounds;
    bounds.origin = origin;
    [clip scrollToPoint:[clip constrainBoundsRect:bounds].origin];
    [scroll reflectScrolledClipView:clip];
}

static inline NSProgressIndicator *SLSpinner(void) {
    NSProgressIndicator *spinner = [NSProgressIndicator new];
    spinner.style = NSProgressIndicatorStyleSpinning;
    spinner.controlSize = NSControlSizeSmall;
    spinner.indeterminate = YES;
    spinner.displayedWhenStopped = NO;
    spinner.hidden = YES;
    return spinner;
}

static inline void SLSetSpinning(NSProgressIndicator *spinner, BOOL running) {
    if (running) {
        spinner.hidden = NO;
        [spinner startAnimation:nil];
    } else {
        [spinner stopAnimation:nil];
        spinner.hidden = YES;
    }
}

static inline NSButton *SLSmallButton(NSString *title, id target, SEL action) {
    NSButton *button = [NSButton buttonWithTitle:title target:target action:action];
    button.controlSize = NSControlSizeSmall;
    return button;
}

static inline NSButton *SLLink(id target, SEL action) {
    NSButton *button = SLSmallButton(@"", target, action);
    button.bordered = NO;
    button.contentTintColor = NSColor.linkColor;
    return button;
}
