#pragma once

#import "SettingsLayout.h"

@interface WorkbenchViewController : NSViewController
@property (nonatomic, weak) id<SLHostActions> host;
- (void)applySnapshot:(NSDictionary *)snapshot;
- (void)focusSearch;
- (void)presentAddCustomShortcutSheet;
@end
