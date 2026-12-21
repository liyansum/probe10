#import "Probe.h"
#import "ProbeHook.h"
#import <UIKit/UIKit.h>
#import <QuartzCore/QuartzCore.h>
#import <AVFoundation/AVFoundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <ifaddrs.h>
#import <pthread.h>
#import <string.h>
#import <dlfcn.h>

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

// Global feature flags (memory only; toggled through tweaks_config)
static BOOL gBypassProxy = NO;
static BOOL gBypassCapture = NO;
static BOOL gBlockShake = NO;
static BOOL gSwipeBack = NO;
static BOOL gHighRefresh = NO;
static BOOL gDarkKeyboard = NO;
static BOOL gKeepAlive = NO;
static BOOL gTouchTrace = NO;

extern CFDictionaryRef CFNetworkCopySystemProxySettings(void);
extern CFArrayRef CFNetworkCopyProxiesForURL(CFURLRef url, CFDictionaryRef proxySettings);

// ======================================================================
// Proxy / VPN detection bypass
// ======================================================================

static CFDictionaryRef (*orig_CFNetworkCopySystemProxySettings)(void) = NULL;
static CFDictionaryRef probe_CFNetworkCopySystemProxySettings(void) {
    if (gBypassProxy) return (CFDictionaryRef)CFBridgingRetain(@{});
    if (orig_CFNetworkCopySystemProxySettings) return orig_CFNetworkCopySystemProxySettings();
    return (CFDictionaryRef)CFBridgingRetain(@{});
}

static CFArrayRef (*orig_CFNetworkCopyProxiesForURL)(CFURLRef, CFDictionaryRef) = NULL;
static CFArrayRef probe_CFNetworkCopyProxiesForURL(CFURLRef url, CFDictionaryRef settings) {
    if (gBypassProxy) return (CFArrayRef)CFBridgingRetain(@[]);
    if (orig_CFNetworkCopyProxiesForURL) return orig_CFNetworkCopyProxiesForURL(url, settings);
    return (CFArrayRef)CFBridgingRetain(@[]);
}

static BOOL ProbeIsTunnelInterface(const char *name) {
    if (!name) return NO;
    return strncmp(name, "utun", 4) == 0 ||
           strncmp(name, "ppp", 3) == 0 ||
           strncmp(name, "ipsec", 5) == 0 ||
           strncmp(name, "tun", 3) == 0 ||
           strncmp(name, "tap", 3) == 0 ||
           strncmp(name, "wg", 2) == 0;
}

static int (*orig_getifaddrs)(struct ifaddrs **) = NULL;
static int probe_getifaddrs(struct ifaddrs **ifap) {
    if (!orig_getifaddrs) return -1;
    int r = orig_getifaddrs(ifap);
    if (r == 0 && ifap && *ifap && gBypassProxy) {
        struct ifaddrs **pp = ifap;
        while (*pp) {
            if (ProbeIsTunnelInterface((*pp)->ifa_name)) {
                *pp = (*pp)->ifa_next; // unlink (small leak by design)
            } else {
                pp = &(*pp)->ifa_next;
            }
        }
    }
    return r;
}

// ======================================================================
// Screen capture detection bypass
// ======================================================================

@interface UIScreen (ProbeTweaks)
@end

@implementation UIScreen (ProbeTweaks)
- (BOOL)probe_isCaptured {
    if (gBypassCapture) return NO;
    return [self probe_isCaptured];
}
- (UIScreen *)probe_mirroredScreen {
    if (gBypassCapture) return nil;
    return [self probe_mirroredScreen];
}
@end

// ======================================================================
// Shake blocking
// ======================================================================

@interface UIWindow (ProbeTouchTrace)
- (void)probe_updateTouchOverlay:(UIEvent *)event;
@end

@interface UIWindow (ProbeTweaks)
@end

@implementation UIWindow (ProbeTweaks)
- (void)probe_motionBegan:(UIEventSubtype)motion withEvent:(UIEvent *)event {
    if (gBlockShake && motion == UIEventSubtypeMotionShake) return;
    [self probe_motionBegan:motion withEvent:event];
}
- (void)probe_motionEnded:(UIEventSubtype)motion withEvent:(UIEvent *)event {
    if (gBlockShake && motion == UIEventSubtypeMotionShake) return;
    [self probe_motionEnded:motion withEvent:event];
}
- (void)probe_motionCancelled:(UIEventSubtype)motion withEvent:(UIEvent *)event {
    if (gBlockShake && motion == UIEventSubtypeMotionShake) return;
    [self probe_motionCancelled:motion withEvent:event];
}
- (void)probe_sendEvent:(UIEvent *)event {
    [self probe_sendEvent:event];
    if (!gTouchTrace || !event || event.type != UIEventTypeTouches) return;
    [self probe_updateTouchOverlay:event];
}
@end

// ======================================================================
// Touch trace overlay
// ======================================================================

static UIView *gTouchOverlay = nil;
static __weak UIView *gTouchOverlayHost = nil;
static const NSInteger kProbeTouchDotTag = 0x50524F42;

@interface UIWindow (ProbeTouchTraceImpl)
@end

@implementation UIWindow (ProbeTouchTrace)
- (void)probe_updateTouchOverlay:(UIEvent *)event {
    if (!gTouchOverlay) {
        UIView *ov = [[UIView alloc] initWithFrame:self.bounds];
        ov.userInteractionEnabled = NO;
        ov.backgroundColor = [UIColor clearColor];
        ov.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        gTouchOverlay = ov;
    }
    NSMutableArray<UITouch *> *active = [NSMutableArray array];
    for (UITouch *t in event.allTouches) {
        if (t.window != self) continue;
        if (t.phase == UITouchPhaseEnded || t.phase == UITouchPhaseCancelled) continue;
        [active addObject:t];
    }
    if (active.count == 0) {
        [gTouchOverlay removeFromSuperview];
        gTouchOverlayHost = nil;
        return;
    }
    if (gTouchOverlay.superview != self) {
        [gTouchOverlay removeFromSuperview];
        gTouchOverlay.frame = self.bounds;
        [self addSubview:gTouchOverlay];
        gTouchOverlayHost = self;
    }
    for (UIView *v in [gTouchOverlay.subviews copy]) {
        if (v.tag == kProbeTouchDotTag) [v removeFromSuperview];
    }
    for (UITouch *t in active) {
        CGPoint p = [t locationInView:self];
        UIView *dot = [[UIView alloc] initWithFrame:CGRectMake(p.x - 9.0, p.y - 9.0, 18.0, 18.0)];
        dot.tag = kProbeTouchDotTag;
        dot.userInteractionEnabled = NO;
        dot.backgroundColor = [UIColor colorWithRed:1.0 green:0.0 blue:0.0 alpha:0.5];
        dot.layer.cornerRadius = 9.0;
        [gTouchOverlay addSubview:dot];
    }
    [self bringSubviewToFront:gTouchOverlay];
}
@end

// ======================================================================
// Swipe back
// ======================================================================

static void ProbeApplySwipeBack(UINavigationController *nav) {
    if (!nav) return;
    UIGestureRecognizer *g = nav.interactivePopGestureRecognizer;
    if (g) {
        g.enabled = YES;
        g.delegate = nil;
    }
}

@interface UINavigationController (ProbeTweaks)
@end

@implementation UINavigationController (ProbeTweaks)
- (void)probe_viewDidLoad {
    [self probe_viewDidLoad];
    if (gSwipeBack) ProbeApplySwipeBack(self);
}
- (void)probe_pushViewController:(UIViewController *)viewController animated:(BOOL)animated {
    [self probe_pushViewController:viewController animated:animated];
    if (gSwipeBack) ProbeApplySwipeBack(self);
}
- (void)probe_setViewControllers:(NSArray<UIViewController *> *)viewControllers animated:(BOOL)animated {
    [self probe_setViewControllers:viewControllers animated:animated];
    if (gSwipeBack) ProbeApplySwipeBack(self);
}
@end

static void ProbeVisitViewControllers(UIViewController *vc, void (^visit)(UIViewController *)) {
    if (!vc || !visit) return;
    visit(vc);
    for (UIViewController *child in vc.childViewControllers) ProbeVisitViewControllers(child, visit);
    if (vc.presentedViewController) ProbeVisitViewControllers(vc.presentedViewController, visit);
    if ([vc isKindOfClass:[UINavigationController class]]) {
        for (UIViewController *child in ((UINavigationController *)vc).viewControllers) ProbeVisitViewControllers(child, visit);
    } else if ([vc isKindOfClass:[UITabBarController class]]) {
        UITabBarController *tab = (UITabBarController *)vc;
        if (tab.selectedViewController) ProbeVisitViewControllers(tab.selectedViewController, visit);
    }
}

static NSArray<UIWindow *> *ProbeAppWindows(void) {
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

static void ProbeApplySwipeBackAll(void) {
    ProbeMainThreadSync(^id{
        for (UIWindow *w in ProbeAppWindows()) {
            if (w.rootViewController) {
                ProbeVisitViewControllers(w.rootViewController, ^(UIViewController *vc) {
                    if ([vc isKindOfClass:[UINavigationController class]]) {
                        ProbeApplySwipeBack((UINavigationController *)vc);
                    }
                });
            }
        }
        return nil;
    }, 3.0);
}

// ======================================================================
// High refresh rate
// ======================================================================

static NSInteger ProbeMaxRefreshRate(void) {
    NSInteger maxFPS = 0;
    @try { maxFPS = [UIScreen mainScreen].maximumFramesPerSecond; } @catch (__unused NSException *e) { maxFPS = 0; }
    if (maxFPS <= 0) maxFPS = 120;
    return maxFPS;
}

@interface CADisplayLink (ProbeTweaks)
@end

@implementation CADisplayLink (ProbeTweaks)
- (void)probe_setPreferredFramesPerSecond:(NSInteger)preferredFramesPerSecond {
    if (gHighRefresh) {
        NSInteger maxFPS = ProbeMaxRefreshRate();
        if (preferredFramesPerSecond < maxFPS) preferredFramesPerSecond = maxFPS;
    }
    [self probe_setPreferredFramesPerSecond:preferredFramesPerSecond];
}
- (void)probe_setPreferredFrameRateRange:(CAFrameRateRange)preferredFrameRateRange {
    if (gHighRefresh) {
        float maxFPS = (float)ProbeMaxRefreshRate();
        if (preferredFrameRateRange.minimum < maxFPS) preferredFrameRateRange.minimum = maxFPS;
        if (preferredFrameRateRange.preferred < maxFPS) preferredFrameRateRange.preferred = maxFPS;
        if (preferredFrameRateRange.maximum < maxFPS) preferredFrameRateRange.maximum = maxFPS;
    }
    [self probe_setPreferredFrameRateRange:preferredFrameRateRange];
}
@end

// ======================================================================
// Dark keyboard
// ======================================================================

@interface UITextField (ProbeTweaks)
@end

@implementation UITextField (ProbeTweaks)
- (UIKeyboardAppearance)probe_keyboardAppearance {
    if (gDarkKeyboard) return UIKeyboardAppearanceDark;
    return [self probe_keyboardAppearance];
}
@end

@interface UITextView (ProbeTweaks)
@end

@implementation UITextView (ProbeTweaks)
- (UIKeyboardAppearance)probe_keyboardAppearance {
    if (gDarkKeyboard) return UIKeyboardAppearanceDark;
    return [self probe_keyboardAppearance];
}
@end

// ======================================================================
// Background keep-alive
// ======================================================================

static AVAudioPlayer *gKeepAlivePlayer = nil;
static UIBackgroundTaskIdentifier gKeepAliveTask = 0;
static BOOL gKeepAliveTaskValid = NO;
static dispatch_source_t gKeepAliveTimer = nil;

static NSData *ProbeSilentWAVData(void) {
    uint32_t sampleRate = 8000;
    uint16_t channels = 1;
    uint16_t bits = 16;
    uint32_t seconds = 1;
    uint16_t blockAlign = (uint16_t)(channels * (bits / 8));
    uint32_t byteRate = sampleRate * blockAlign;
    uint32_t dataSize = byteRate * seconds;
    uint32_t riffSize = 36 + dataSize;
    uint32_t fmtSize = 16;
    uint16_t audioFormat = 1;

    NSMutableData *d = [NSMutableData data];
    [d appendBytes:"RIFF" length:4];
    [d appendBytes:&riffSize length:4];
    [d appendBytes:"WAVE" length:4];
    [d appendBytes:"fmt " length:4];
    [d appendBytes:&fmtSize length:4];
    [d appendBytes:&audioFormat length:2];
    [d appendBytes:&channels length:2];
    [d appendBytes:&sampleRate length:4];
    [d appendBytes:&byteRate length:4];
    [d appendBytes:&blockAlign length:2];
    [d appendBytes:&bits length:2];
    [d appendBytes:"data" length:4];
    [d appendBytes:&dataSize length:4];
    [d increaseLengthBy:dataSize];
    return d;
}

static void ProbeKeepAliveAcquireTaskOnMain(void);

static void ProbeKeepAliveEndTaskOnMain(void) {
    if (!gKeepAliveTaskValid) return;
    UIApplication *app = [UIApplication sharedApplication];
    if (app && gKeepAliveTask != UIBackgroundTaskInvalid) {
        [app endBackgroundTask:gKeepAliveTask];
    }
    gKeepAliveTask = 0;
    gKeepAliveTaskValid = NO;
}

static void ProbeKeepAliveAcquireTaskOnMain(void) {
    if (!gKeepAlive) return;
    if (gKeepAliveTaskValid) return;
    UIApplication *app = [UIApplication sharedApplication];
    if (!app) return;
    UIBackgroundTaskIdentifier task = [app beginBackgroundTaskWithName:@"probe-keepalive" expirationHandler:^{
        dispatch_async(dispatch_get_main_queue(), ^{
            ProbeKeepAliveEndTaskOnMain();
            if (gKeepAlive) ProbeKeepAliveAcquireTaskOnMain();
        });
    }];
    if (task == UIBackgroundTaskInvalid) {
        gKeepAliveTaskValid = NO;
    } else {
        gKeepAliveTask = task;
        gKeepAliveTaskValid = YES;
    }
}

static void ProbeKeepAliveStartOnMain(void) {
    if (!gKeepAlive) return;
    NSError *err = nil;
    AVAudioSession *session = [AVAudioSession sharedInstance];
    [session setCategory:AVAudioSessionCategoryPlayback error:&err];
    [session setActive:YES error:&err];
    if (!gKeepAlivePlayer) {
        NSData *wav = ProbeSilentWAVData();
        gKeepAlivePlayer = [[AVAudioPlayer alloc] initWithData:wav error:&err];
        gKeepAlivePlayer.numberOfLoops = -1;
        gKeepAlivePlayer.volume = 0.001f;
    }
    if (gKeepAlivePlayer) {
        [gKeepAlivePlayer prepareToPlay];
        [gKeepAlivePlayer play];
    }
    ProbeKeepAliveAcquireTaskOnMain();
}

static void ProbeKeepAliveStopOnMain(void) {
    if (gKeepAlivePlayer) {
        [gKeepAlivePlayer stop];
        gKeepAlivePlayer = nil;
    }
    ProbeKeepAliveEndTaskOnMain();
    NSError *err = nil;
    [[AVAudioSession sharedInstance] setActive:NO withOptions:AVAudioSessionSetActiveOptionNotifyOthersOnDeactivation error:&err];
}

static void ProbeKeepAliveTickOnMain(void) {
    if (!gKeepAlive) return;
    UIApplication *app = [UIApplication sharedApplication];
    if (!app) return;
    if (app.applicationState != UIApplicationStateBackground) return;
    if (!gKeepAliveTaskValid) {
        ProbeKeepAliveAcquireTaskOnMain();
    } else {
        NSTimeInterval remain = app.backgroundTimeRemaining;
        if (remain < 5.0) {
            ProbeKeepAliveEndTaskOnMain();
            ProbeKeepAliveAcquireTaskOnMain();
        }
    }
    if (gKeepAlivePlayer && !gKeepAlivePlayer.isPlaying) {
        [gKeepAlivePlayer play];
    }
}

// ======================================================================
// tweaks_config tool
// ======================================================================

NSDictionary *ProbeTweaksConfig(NSDictionary *args) {
    if (args.count > 0) {
        if (args[@"bypass_proxy"] != nil) gBypassProxy = ProbeArgBool(args, @"bypass_proxy", gBypassProxy);
        if (args[@"bypass_capture"] != nil) gBypassCapture = ProbeArgBool(args, @"bypass_capture", gBypassCapture);
        if (args[@"block_shake"] != nil) gBlockShake = ProbeArgBool(args, @"block_shake", gBlockShake);
        if (args[@"swipe_back"] != nil) {
            gSwipeBack = ProbeArgBool(args, @"swipe_back", gSwipeBack);
            if (gSwipeBack) ProbeApplySwipeBackAll();
        }
        if (args[@"high_refresh"] != nil) gHighRefresh = ProbeArgBool(args, @"high_refresh", gHighRefresh);
        if (args[@"dark_keyboard"] != nil) gDarkKeyboard = ProbeArgBool(args, @"dark_keyboard", gDarkKeyboard);
        if (args[@"keepalive_background"] != nil) {
            BOOL v = ProbeArgBool(args, @"keepalive_background", gKeepAlive);
            gKeepAlive = v;
            ProbeMainThreadSync(^id{
                if (v) ProbeKeepAliveStartOnMain();
                else ProbeKeepAliveStopOnMain();
                return nil;
            }, 5.0);
        }
        if (args[@"touch_trace"] != nil) {
            gTouchTrace = ProbeArgBool(args, @"touch_trace", gTouchTrace);
            if (!gTouchTrace) {
                ProbeMainThreadSync(^id{
                    [gTouchOverlay removeFromSuperview];
                    gTouchOverlayHost = nil;
                    return nil;
                }, 3.0);
            }
        }
    }
    return @{
        @"bypass_proxy": @(gBypassProxy),
        @"bypass_capture": @(gBypassCapture),
        @"block_shake": @(gBlockShake),
        @"swipe_back": @(gSwipeBack),
        @"high_refresh": @(gHighRefresh),
        @"dark_keyboard": @(gDarkKeyboard),
        @"keepalive_background": @(gKeepAlive),
        @"touch_trace": @(gTouchTrace),
        @"persistence": @"memory-only",
    };
}

// ======================================================================
// Init
// ======================================================================

void ProbeTweaksInit(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        // --- proxy / VPN bypass hooks ---
        ProbeRebindSymbol("CFNetworkCopySystemProxySettings", (void *)probe_CFNetworkCopySystemProxySettings, (void **)&orig_CFNetworkCopySystemProxySettings);
        ProbeRebindSymbol("CFNetworkCopyProxiesForURL", (void *)probe_CFNetworkCopyProxiesForURL, (void **)&orig_CFNetworkCopyProxiesForURL);
        ProbeRebindSymbol("getifaddrs", (void *)probe_getifaddrs, (void **)&orig_getifaddrs);

        ProbePatchMethodInHierarchy([NSURLSessionConfiguration class],
                                    @selector(connectionProxyDictionary),
                                    NO,
                                    ^id(IMP orig) {
            return ^NSDictionary *(id self_) {
                if (gBypassProxy) return @{};
                NSDictionary *(*fn)(id, SEL) = (NSDictionary *(*)(id, SEL))orig;
                return fn(self_, @selector(connectionProxyDictionary));
            };
        });

        // --- capture detection ---
        ProbeSwizzleInstanceMethod([UIScreen class], @selector(isCaptured), @selector(probe_isCaptured));
        ProbeSwizzleInstanceMethod([UIScreen class], @selector(mirroredScreen), @selector(probe_mirroredScreen));

        // --- shake / touch trace on UIWindow ---
        ProbeSwizzleInstanceMethod([UIWindow class], @selector(motionBegan:withEvent:), @selector(probe_motionBegan:withEvent:));
        ProbeSwizzleInstanceMethod([UIWindow class], @selector(motionEnded:withEvent:), @selector(probe_motionEnded:withEvent:));
        ProbeSwizzleInstanceMethod([UIWindow class], @selector(motionCancelled:withEvent:), @selector(probe_motionCancelled:withEvent:));
        ProbeSwizzleInstanceMethod([UIWindow class], @selector(sendEvent:), @selector(probe_sendEvent:));

        // --- swipe back ---
        ProbeSwizzleInstanceMethod([UINavigationController class], @selector(viewDidLoad), @selector(probe_viewDidLoad));
        ProbeSwizzleInstanceMethod([UINavigationController class], @selector(pushViewController:animated:), @selector(probe_pushViewController:animated:));
        ProbeSwizzleInstanceMethod([UINavigationController class], @selector(setViewControllers:animated:), @selector(probe_setViewControllers:animated:));

        // --- high refresh ---
        ProbeSwizzleInstanceMethod([CADisplayLink class], @selector(setPreferredFramesPerSecond:), @selector(probe_setPreferredFramesPerSecond:));
        ProbeSwizzleInstanceMethod([CADisplayLink class], @selector(setPreferredFrameRateRange:), @selector(probe_setPreferredFrameRateRange:));

        // --- dark keyboard ---
        ProbeSwizzleInstanceMethod([UITextField class], @selector(keyboardAppearance), @selector(probe_keyboardAppearance));
        ProbeSwizzleInstanceMethod([UITextView class], @selector(keyboardAppearance), @selector(probe_keyboardAppearance));

        // --- keepalive timer (main queue) ---
        gKeepAliveTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
        if (gKeepAliveTimer) {
            dispatch_source_set_timer(gKeepAliveTimer, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1 * NSEC_PER_SEC)),
                                      (uint64_t)(1 * NSEC_PER_SEC), (uint64_t)(200 * NSEC_PER_MSEC));
            dispatch_source_set_event_handler(gKeepAliveTimer, ^{
                ProbeKeepAliveTickOnMain();
            });
            dispatch_resume(gKeepAliveTimer);
        }
    });
}
