#import "Probe.h"
#import "ProbeHook.h"
#import <UIKit/UIKit.h>
#import <objc/runtime.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static double ProbeRound2(double v) {
    return round(v * 100.0) / 100.0;
}

static NSDictionary *ProbeUIRect(CGRect r) {
    return @{
        @"x": @(ProbeRound2(r.origin.x)),
        @"y": @(ProbeRound2(r.origin.y)),
        @"w": @(ProbeRound2(r.size.width)),
        @"h": @(ProbeRound2(r.size.height)),
    };
}

static NSDictionary *ProbeUIPoint(CGPoint p) {
    return @{@"x": @(ProbeRound2(p.x)), @"y": @(ProbeRound2(p.y))};
}

static NSString *ProbeUICap(NSString *s, NSUInteger maxLen) {
    if (!s) return nil;
    if (s.length <= maxLen) return s;
    return [[s substringToIndex:maxLen] stringByAppendingString:@"…(truncated)"];
}

static NSMutableDictionary *ProbeDescribeView(UIView *v, NSInteger depth, NSInteger maxDepth,
                                              NSInteger *count, NSInteger maxNodes,
                                              BOOL includeHidden, BOOL *truncated) {
    if (!v) return nil;
    if (*count >= maxNodes) { *truncated = YES; return nil; }
    (*count)++;

    NSMutableDictionary *d = [NSMutableDictionary dictionary];
    d[@"class"] = NSStringFromClass(v.class) ?: @"UIView";
    d[@"ptr"] = ProbeHexU64((uint64_t)(uintptr_t)(__bridge void *)v);
    d[@"frame"] = ProbeUIRect(v.frame);
    if (v.window) d[@"window_frame"] = ProbeUIRect([v convertRect:v.bounds toView:nil]);
    d[@"tag"] = @(v.tag);
    d[@"alpha"] = @(ProbeRound2(v.alpha));
    d[@"hidden"] = @(v.isHidden);
    d[@"opaque"] = @(v.isOpaque);
    d[@"user_interaction"] = @(v.isUserInteractionEnabled);
    d[@"clips"] = @(v.clipsToBounds);
    if (v.accessibilityIdentifier.length) d[@"identifier"] = v.accessibilityIdentifier;
    if (v.accessibilityLabel.length) d[@"label"] = ProbeUICap(v.accessibilityLabel, 300) ?: @"";
    if (v.accessibilityValue.length) d[@"value"] = ProbeUICap(v.accessibilityValue, 300) ?: @"";

    if ([v isKindOfClass:[UILabel class]]) {
        UILabel *l = (UILabel *)v;
        if (l.text.length) d[@"text"] = ProbeUICap(l.text, 500) ?: @"";
    } else if ([v isKindOfClass:[UITextField class]]) {
        UITextField *t = (UITextField *)v;
        if (t.text.length) d[@"text"] = ProbeUICap(t.text, 500) ?: @"";
        if (t.placeholder.length) d[@"placeholder"] = ProbeUICap(t.placeholder, 200) ?: @"";
        d[@"secure"] = @(t.isSecureTextEntry);
    } else if ([v isKindOfClass:[UITextView class]]) {
        UITextView *t = (UITextView *)v;
        if (t.text.length) d[@"text"] = ProbeUICap(t.text, 800) ?: @"";
        d[@"editable"] = @(t.isEditable);
    } else if ([v isKindOfClass:[UIButton class]]) {
        UIButton *b = (UIButton *)v;
        NSString *title = [b titleForState:UIControlStateNormal];
        if (title.length) d[@"title"] = ProbeUICap(title, 200) ?: @"";
        d[@"selected"] = @(b.isSelected);
    }
    if ([v isKindOfClass:[UIControl class]]) d[@"enabled"] = @(((UIControl *)v).isEnabled);
    if ([v isKindOfClass:[UISwitch class]]) d[@"on"] = @(((UISwitch *)v).isOn);
    if ([v isKindOfClass:[UISlider class]]) d[@"slider_value"] = @(ProbeRound2(((UISlider *)v).value));
    if ([v isKindOfClass:[UISegmentedControl class]]) d[@"selected_segment"] = @(((UISegmentedControl *)v).selectedSegmentIndex);
    if ([v isKindOfClass:[UIScrollView class]]) {
        UIScrollView *s = (UIScrollView *)v;
        d[@"content_offset"] = ProbeUIPoint(s.contentOffset);
        d[@"content_size"] = @{@"w": @(ProbeRound2(s.contentSize.width)), @"h": @(ProbeRound2(s.contentSize.height))};
    }
    if (v.nextResponder && [v.nextResponder isKindOfClass:[UIViewController class]]) {
        d[@"view_controller"] = NSStringFromClass(((UIViewController *)v.nextResponder).class) ?: @"";
    }

    NSArray<UIView *> *subs = v.subviews;
    if (subs.count) d[@"subviews"] = @(subs.count);
    if (depth < maxDepth && subs.count) {
        NSMutableArray *children = [NSMutableArray array];
        for (UIView *sv in subs) {
            if (!includeHidden && sv.isHidden) continue;
            @autoreleasepool {
                NSMutableDictionary *c = ProbeDescribeView(sv, depth + 1, maxDepth, count, maxNodes, includeHidden, truncated);
                if (c) [children addObject:c];
            }
            if (*truncated) break;
        }
        if (children.count) d[@"children"] = children;
    }
    return d;
}

NSDictionary *ProbeUIHierarchy(NSDictionary *args) {
    NSInteger maxDepth = ProbeArgInt(args, @"max_depth", 24, 0, 200);
    NSInteger maxNodes = ProbeArgInt(args, @"max_nodes", 1500, 1, 20000);
    BOOL includeHidden = ProbeArgBool(args, @"include_hidden", YES);

    id result = ProbeMainThreadSync(^id{
        UIApplication *app = [UIApplication sharedApplication];
        if (!app) return (id)ProbeError(@"UIApplication not available");

        NSMutableArray<UIWindow *> *windows = [NSMutableArray array];
        NSMutableSet<NSValue *> *seen = [NSMutableSet set];
        void (^addWindow)(UIWindow *) = ^(UIWindow *w) {
            if (!w) return;
            NSValue *key = [NSValue valueWithPointer:(__bridge void *)w];
            if ([seen containsObject:key]) return;
            [seen addObject:key];
            [windows addObject:w];
        };
        if (@available(iOS 13.0, *)) {
            for (UIScene *scene in app.connectedScenes) {
                if (![scene isKindOfClass:[UIWindowScene class]]) continue;
                for (UIWindow *w in ((UIWindowScene *)scene).windows) addWindow(w);
            }
        }
        for (UIWindow *w in app.windows) addWindow(w);

        NSInteger count = 0;
        BOOL truncated = NO;
        NSMutableArray *winArray = [NSMutableArray array];
        for (UIWindow *w in windows) {
            if (count >= maxNodes) { truncated = YES; break; }
            NSMutableDictionary *wd = [NSMutableDictionary dictionary];
            wd[@"class"] = NSStringFromClass(w.class) ?: @"UIWindow";
            wd[@"ptr"] = ProbeHexU64((uint64_t)(uintptr_t)(__bridge void *)w);
            wd[@"bounds"] = ProbeUIRect(w.bounds);
            wd[@"level"] = @(w.windowLevel);
            wd[@"key"] = @(w.isKeyWindow);
            wd[@"hidden"] = @(w.isHidden);
            wd[@"root_view_controller"] = w.rootViewController
                ? (NSStringFromClass(w.rootViewController.class) ?: @"")
                : @"";
            wd[@"tree"] = ProbeDescribeView(w, 0, maxDepth, &count, maxNodes, includeHidden, &truncated) ?: @{};
            [winArray addObject:wd];
        }

        UIScreen *screen = [UIScreen mainScreen];
        return (id)@{
            @"screen": @{
                @"width": @(ProbeRound2(screen.bounds.size.width)),
                @"height": @(ProbeRound2(screen.bounds.size.height)),
                @"scale": @(screen.scale),
                @"maximum_frames_per_second": @(screen.maximumFramesPerSecond),
            },
            @"window_count": @(winArray.count),
            @"nodes": @(count),
            @"truncated": @(truncated),
            @"windows": winArray,
        };
    }, 8.0);
    if (!result) return ProbeError(@"main thread busy or timed out (8s)");
    if ([result isKindOfClass:[NSDictionary class]] && ((NSDictionary *)result)[@"error"] != nil) return result;
    return result;
}
