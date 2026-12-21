#import "Probe.h"
#import "ProbeHook.h"
#import <UIKit/UIKit.h>
#import <pthread.h>
#import <math.h>
#import <stdlib.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static pthread_mutex_t gAutoLock = PTHREAD_MUTEX_INITIALIZER;
static BOOL gAutoEnabled = NO;
static NSArray<NSString *> *gAutoTitles = nil;
static BOOL gAutoContains = NO;
static double gAutoInterval = 0.5;
static double gAutoLastScan = 0;
static NSString *gAutoLastTapped = nil;
static NSUInteger gAutoTapCount = 0;
static dispatch_source_t gAutoTimer = nil;

static BOOL ProbeAutoParseDouble(id v, double *out) {
    if ([v isKindOfClass:[NSNumber class]]) { *out = [v doubleValue]; return YES; }
    if ([v isKindOfClass:[NSString class]]) {
        const char *cs = [(NSString *)v UTF8String];
        if (!cs) return NO;
        char *end = NULL;
        double d = strtod(cs, &end);
        if (end && end != cs && *end == 0) { *out = d; return YES; }
    }
    return NO;
}

static NSDictionary *ProbeRectDict(CGRect r) {
    return @{
        @"x": @(round(r.origin.x * 100.0) / 100.0),
        @"y": @(round(r.origin.y * 100.0) / 100.0),
        @"w": @(round(r.size.width * 100.0) / 100.0),
        @"h": @(round(r.size.height * 100.0) / 100.0),
    };
}

static NSArray<UIWindow *> *ProbeAutoWindows(void) {
    UIApplication *app = [UIApplication sharedApplication];
    NSMutableArray<UIWindow *> *out = [NSMutableArray array];
    if (!app) return out;
    if (@available(iOS 13.0, *)) {
        for (UIScene *scene in app.connectedScenes) {
            if (![scene isKindOfClass:[UIWindowScene class]]) continue;
            for (UIWindow *w in ((UIWindowScene *)scene).windows) {
                if (![out containsObject:w]) [out addObject:w];
            }
        }
    }
    for (UIWindow *w in app.windows) {
        if (![out containsObject:w]) [out addObject:w];
    }
    return out;
}

static void ProbeCollectButtons(UIView *view, NSMutableArray<UIButton *> *out, NSUInteger limit) {
    if (!view || out.count >= limit) return;
    if ([view isKindOfClass:[UIButton class]]) [out addObject:(UIButton *)view];
    for (UIView *sub in view.subviews) {
        ProbeCollectButtons(sub, out, limit);
        if (out.count >= limit) return;
    }
}

static NSArray<UIButton *> *ProbeAllButtons(NSUInteger limit) {
    NSMutableArray<UIButton *> *out = [NSMutableArray array];
    for (UIWindow *w in ProbeAutoWindows()) {
        ProbeCollectButtons(w, out, limit);
        if (out.count >= limit) break;
    }
    return out;
}

static NSString *ProbeButtonTitle(UIButton *b) {
    NSString *t = [b titleForState:UIControlStateNormal];
    if (!t.length) t = [b titleForState:UIControlStateSelected];
    if (!t.length) t = b.titleLabel.text;
    return t ?: @"";
}

static BOOL ProbeViewVisible(UIView *v) {
    if (!v || !v.window || v.hidden || v.alpha <= 0.01) return NO;
    for (UIView *p = v.superview; p; p = p.superview) {
        if (p.hidden || p.alpha <= 0.01) return NO;
    }
    return YES;
}

static BOOL ProbeButtonHittable(UIButton *b) {
    if (!b.isEnabled || !b.userInteractionEnabled) return NO;
    if (!ProbeViewVisible(b)) return NO;
    UIWindow *w = b.window;
    if (!w) return NO;
    CGPoint center = [b convertPoint:CGPointMake(b.bounds.size.width / 2.0, b.bounds.size.height / 2.0) toView:w];
    UIView *hit = [w hitTest:center withEvent:nil];
    if (!hit) return NO;
    return (hit == b || [hit isDescendantOfView:b]);
}

static BOOL ProbeTitleMatches(NSString *title, NSArray<NSString *> *targets, BOOL contains) {
    if (!title.length) return NO;
    for (NSString *t in targets) {
        if (![t isKindOfClass:[NSString class]] || !t.length) continue;
        if (contains) {
            if ([title localizedCaseInsensitiveContainsString:t]) return YES;
        } else {
            if ([title isEqualToString:t]) return YES;
        }
    }
    return NO;
}

static UIButton *ProbeFindButton(NSArray<NSString *> *targets, BOOL contains, NSString *singleTitle, BOOL requireHittable) {
    NSArray<UIButton *> *buttons = ProbeAllButtons(800);
    for (UIButton *b in buttons) {
        NSString *title = ProbeButtonTitle(b);
        if (singleTitle.length) {
            if (!ProbeTitleMatches(title, @[singleTitle], contains)) continue;
        } else {
            if (!ProbeTitleMatches(title, targets, contains)) continue;
        }
        if (requireHittable && !ProbeButtonHittable(b)) continue;
        return b;
    }
    return nil;
}

static void ProbeAutoClickTick(void) {
    if (!gAutoEnabled) return;
    pthread_mutex_lock(&gAutoLock);
    BOOL enabled = gAutoEnabled;
    NSArray<NSString *> *titles = gAutoTitles;
    BOOL contains = gAutoContains;
    double interval = gAutoInterval;
    double last = gAutoLastScan;
    pthread_mutex_unlock(&gAutoLock);
    if (!enabled || !titles.count) return;

    double now = CFAbsoluteTimeGetCurrent();
    if (now - last < interval) return;
    pthread_mutex_lock(&gAutoLock);
    gAutoLastScan = now;
    pthread_mutex_unlock(&gAutoLock);

    UIButton *btn = ProbeFindButton(titles, contains, nil, YES);
    if (!btn) return;
    NSString *title = ProbeButtonTitle(btn);
    [btn sendActionsForControlEvents:UIControlEventTouchUpInside];
    pthread_mutex_lock(&gAutoLock);
    gAutoTapCount++;
    gAutoLastTapped = title ?: @"";
    pthread_mutex_unlock(&gAutoLock);
}

NSDictionary *ProbeAutoClickConfig(NSDictionary *args) {
    if (args.count > 0) {
        pthread_mutex_lock(&gAutoLock);
        if (ProbeArgBool(args, @"clear", NO)) {
            gAutoEnabled = NO;
            gAutoTitles = nil;
            gAutoContains = NO;
            gAutoTapCount = 0;
            gAutoLastTapped = nil;
        } else {
            if (args[@"enabled"] != nil) gAutoEnabled = ProbeArgBool(args, @"enabled", gAutoEnabled);
            if ([args[@"titles"] isKindOfClass:[NSArray class]]) {
                NSMutableArray *list = [NSMutableArray array];
                for (id t in (NSArray *)args[@"titles"]) {
                    if ([t isKindOfClass:[NSString class]] && [(NSString *)t length]) [list addObject:t];
                }
                gAutoTitles = [list copy];
            }
            if (args[@"contains"] != nil) gAutoContains = ProbeArgBool(args, @"contains", gAutoContains);
            if (args[@"interval_ms"] != nil) {
                double v = 0;
                if (ProbeAutoParseDouble(args[@"interval_ms"], &v)) {
                    if (v < 100) v = 100;
                    if (v > 60000) v = 60000;
                    gAutoInterval = v / 1000.0;
                }
            }
        }
        pthread_mutex_unlock(&gAutoLock);
    }

    pthread_mutex_lock(&gAutoLock);
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    out[@"enabled"] = @(gAutoEnabled);
    out[@"titles"] = gAutoTitles ?: @[];
    out[@"contains"] = @(gAutoContains);
    out[@"interval_ms"] = @((long long)(gAutoInterval * 1000.0));
    out[@"tap_count"] = @(gAutoTapCount);
    out[@"last_tapped"] = gAutoLastTapped ?: @"";
    out[@"persistence"] = @"memory-only";
    pthread_mutex_unlock(&gAutoLock);
    return out;
}

NSDictionary *ProbeUITap(NSDictionary *args) {
    NSString *title = ProbeArgString(args, @"title", nil);
    if (title.length) {
        BOOL exact = ProbeArgBool(args, @"exact", YES);
        BOOL requireVisible = ProbeArgBool(args, @"require_visible", YES);
        id res = ProbeMainThreadSync(^id{
            UIButton *btn = ProbeFindButton(nil, !exact, title, requireVisible);
            if (!btn) {
                return (id)@{@"found": @NO, @"error": [NSString stringWithFormat:@"button not found: %@", title]};
            }
            NSString *t = ProbeButtonTitle(btn);
            [btn sendActionsForControlEvents:UIControlEventTouchUpInside];
            return (id)@{
                @"found": @YES,
                @"tapped": @YES,
                @"title": t ?: @"",
                @"class": NSStringFromClass(btn.class) ?: @"",
                @"ptr": ProbeHexU64((uint64_t)(uintptr_t)(__bridge void *)btn),
                @"action": @"sendActionsForControlEvents:UIControlEventTouchUpInside",
            };
        }, 5.0);
        if (!res) return ProbeError(@"main thread busy or timed out");
        return res;
    }

    if (args[@"x"] == nil || args[@"y"] == nil) {
        return ProbeError(@"provide title, or x and y (points)");
    }
    double x = 0, y = 0;
    if (!ProbeAutoParseDouble(args[@"x"], &x) || !ProbeAutoParseDouble(args[@"y"], &y)) {
        return ProbeError(@"invalid x/y");
    }
    id res = ProbeMainThreadSync(^id{
        CGPoint pt = CGPointMake(x, y);
        UIView *hit = nil;
        UIWindow *hitWin = nil;
        for (UIWindow *w in ProbeAutoWindows()) {
            if (w.hidden || w.alpha <= 0.01) continue;
            UIView *h = [w hitTest:pt withEvent:nil];
            if (h) { hit = h; hitWin = w; break; }
        }
        if (!hit) return (id)@{@"found": @NO, @"error": @"no view at point"};
        UIControl *control = nil;
        for (UIView *v = hit; v; v = v.superview) {
            if ([v isKindOfClass:[UIControl class]]) { control = (UIControl *)v; break; }
        }
        NSMutableDictionary *out = [NSMutableDictionary dictionary];
        out[@"found"] = @YES;
        out[@"point"] = @{@"x": @(x), @"y": @(y)};
        out[@"hit_class"] = NSStringFromClass(hit.class) ?: @"";
        out[@"hit_ptr"] = ProbeHexU64((uint64_t)(uintptr_t)(__bridge void *)hit);
        if (hitWin) out[@"hit_frame"] = ProbeRectDict([hit convertRect:hit.bounds toView:hitWin]);
        if (control) {
            out[@"control_class"] = NSStringFromClass(control.class) ?: @"";
            out[@"action"] = @"sendActionsForControlEvents:UIControlEventTouchUpInside";
            [control sendActionsForControlEvents:UIControlEventTouchUpInside];
            out[@"tapped"] = @YES;
        } else if ([hit respondsToSelector:@selector(accessibilityActivate)] && [hit accessibilityActivate]) {
            out[@"action"] = @"accessibilityActivate";
            out[@"tapped"] = @YES;
        } else {
            out[@"action"] = @"none";
            out[@"tapped"] = @NO;
        }
        return (id)out;
    }, 5.0);
    if (!res) return ProbeError(@"main thread busy or timed out");
    return res;
}

NSDictionary *ProbeUIButtons(NSDictionary *args) {
    NSString *filter = ProbeArgString(args, @"filter", @"");
    NSInteger limit = ProbeArgInt(args, @"limit", 100, 1, 1000);
    BOOL visibleOnly = ProbeArgBool(args, @"visible_only", NO);
    id res = ProbeMainThreadSync(^id{
        NSMutableArray *items = [NSMutableArray array];
        NSArray<UIWindow *> *windows = ProbeAutoWindows();
        UIWindow *keyWin = nil;
        for (UIWindow *w in windows) {
            if (w.isKeyWindow) { keyWin = w; break; }
        }
        if (!keyWin && windows.count) keyWin = windows.firstObject;
        for (UIButton *b in ProbeAllButtons((NSUInteger)limit * 4 + 16)) {
            NSString *title = ProbeButtonTitle(b);
            if (filter.length && [title rangeOfString:filter options:NSCaseInsensitiveSearch].location == NSNotFound) continue;
            BOOL vis = ProbeViewVisible(b);
            if (visibleOnly && !vis) continue;
            NSMutableDictionary *d = [NSMutableDictionary dictionary];
            d[@"title"] = title;
            d[@"class"] = NSStringFromClass(b.class) ?: @"";
            d[@"ptr"] = ProbeHexU64((uint64_t)(uintptr_t)(__bridge void *)b);
            d[@"enabled"] = @(b.isEnabled);
            d[@"visible"] = @(vis);
            d[@"hittable"] = @(ProbeButtonHittable(b));
            if (keyWin && b.window) d[@"frame"] = ProbeRectDict([b convertRect:b.bounds toView:keyWin]);
            [items addObject:d];
            if ((NSInteger)items.count >= limit) break;
        }
        return (id)@{@"returned": @(items.count), @"buttons": items};
    }, 5.0);
    if (!res) return ProbeError(@"main thread busy or timed out");
    return res;
}

void ProbeAutoClickInit(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        gAutoTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
        if (gAutoTimer) {
            dispatch_source_set_timer(gAutoTimer, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(250 * NSEC_PER_MSEC)),
                                      (uint64_t)(250 * NSEC_PER_MSEC), (uint64_t)(50 * NSEC_PER_MSEC));
            dispatch_source_set_event_handler(gAutoTimer, ^{
                ProbeAutoClickTick();
            });
            dispatch_resume(gAutoTimer);
        }
    });
}
