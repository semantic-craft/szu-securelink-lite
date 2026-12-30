#pragma once

#import "SettingsLayout.h"

@interface SettingsViewController : NSViewController
@property (nonatomic, weak) id<SLHostActions> host;
- (void)applySnapshot:(NSDictionary *)snapshot;
@end
