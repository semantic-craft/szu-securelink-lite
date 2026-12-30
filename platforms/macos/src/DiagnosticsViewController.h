#pragma once

#import "SettingsLayout.h"

@interface DiagnosticsViewController : NSViewController
@property (nonatomic, weak) id<SLHostActions> host;
- (void)applySnapshot:(NSDictionary *)snapshot;
- (void)cancelCopyFeedback;
@end
