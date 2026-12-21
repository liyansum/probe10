#import "Probe.h"
#import "ProbeHook.h"
#import <UIKit/UIKit.h>
#import <pthread.h>

static pthread_mutex_t gMapLock = PTHREAD_MUTEX_INITIALIZER;
static BOOL gMapEnabled = NO;
static NSDictionary<NSString *, NSString *> *gTextMap = nil;
static NSDictionary<NSString *, NSString *> *gUrlMap = nil;
static NSArray<NSDictionary *> *gHeaderRules = nil;

static void MappingCopy(NSDictionary **textOut, NSDictionary **urlOut, NSArray **headersOut) {
    pthread_mutex_lock(&gMapLock);
    NSDictionary *t = gTextMap;
    NSDictionary *u = gUrlMap;
    NSArray *h = gHeaderRules;
    pthread_mutex_unlock(&gMapLock);
    if (textOut) *textOut = t;
    if (urlOut) *urlOut = u;
    if (headersOut) *headersOut = h;
}

static BOOL MappingActive(void) {
    pthread_mutex_lock(&gMapLock);
    BOOL e = gMapEnabled;
    pthread_mutex_unlock(&gMapLock);
    return e;
}

static NSString *ProbeApplyTextMap(NSString *s) {
    if (!s.length || !MappingActive()) return s;
    NSDictionary<NSString *, NSString *> *map = nil;
    MappingCopy(&map, NULL, NULL);
    if (!map.count) return s;
    NSMutableString *m = [s mutableCopy];
    for (NSString *old in map) {
        if (!old.length) continue;
        NSString *new = map[old];
        if (![new isKindOfClass:[NSString class]]) continue;
        [m replaceOccurrencesOfString:old withString:new options:0 range:NSMakeRange(0, m.length)];
    }
    return [m copy];
}

static NSURL *ProbeApplyURLMapToURL(NSURL *url) {
    if (!url || !MappingActive()) return url;
    NSDictionary<NSString *, NSString *> *map = nil;
    MappingCopy(NULL, &map, NULL);
    if (!map.count) return url;
    NSString *s = url.absoluteString;
    if (!s.length) return url;
    NSMutableString *m = [s mutableCopy];
    BOOL changed = NO;
    for (NSString *old in map) {
        if (!old.length) continue;
        NSString *new = map[old];
        if (![new isKindOfClass:[NSString class]]) continue;
        NSRange r = [m rangeOfString:old];
        if (r.location != NSNotFound) {
            [m replaceOccurrencesOfString:old withString:new options:0 range:NSMakeRange(0, m.length)];
            changed = YES;
        }
    }
    if (!changed) return url;
    NSURL *n = [NSURL URLWithString:m];
    return n ?: url;
}

static NSURLRequest *ProbeRewriteRequest(NSURLRequest *req) {
    if (![req isKindOfClass:[NSURLRequest class]] || !MappingActive()) return req;
    NSDictionary *urlMap = nil;
    NSArray *rules = nil;
    MappingCopy(NULL, &urlMap, &rules);

    NSMutableURLRequest *m = nil;
    if (urlMap.count && req.URL) {
        NSURL *nu = ProbeApplyURLMapToURL(req.URL);
        if (nu && ![nu isEqual:req.URL]) {
            m = [req mutableCopy];
            m.URL = nu;
        }
    }
    if (rules.count) {
        NSString *urlStr = (m ? m.URL : req.URL).absoluteString ?: @"";
        for (NSDictionary *r in rules) {
            if (![r isKindOfClass:[NSDictionary class]]) continue;
            NSString *match = [r[@"url_contains"] isKindOfClass:[NSString class]] ? r[@"url_contains"] : @"";
            if (match.length && [urlStr rangeOfString:match].location == NSNotFound) continue;
            NSString *name = [r[@"name"] isKindOfClass:[NSString class]] ? r[@"name"] : nil;
            NSString *value = [r[@"value"] isKindOfClass:[NSString class]] ? r[@"value"] : nil;
            if (!name.length || !value) continue;
            if (!m) m = [req mutableCopy];
            [m setValue:value forHTTPHeaderField:name];
        }
    }
    return m ?: req;
}

// ---- UI text mapping swizzles ----------------------------------------

@interface UILabel (ProbeMapping)
@end
@implementation UILabel (ProbeMapping)
- (void)probe_setText:(NSString *)text {
    [self probe_setText:ProbeApplyTextMap(text)];
}
@end

@interface UIButton (ProbeMapping)
@end
@implementation UIButton (ProbeMapping)
- (void)probe_setTitle:(NSString *)title forState:(UIControlState)state {
    [self probe_setTitle:ProbeApplyTextMap(title) forState:state];
}
@end

@interface UITextField (ProbeMapping)
@end
@implementation UITextField (ProbeMapping)
- (void)probe_setText:(NSString *)text {
    [self probe_setText:ProbeApplyTextMap(text)];
}
@end

@interface UITextView (ProbeMapping)
@end
@implementation UITextView (ProbeMapping)
- (void)probe_setText:(NSString *)text {
    [self probe_setText:ProbeApplyTextMap(text)];
}
@end

@interface UINavigationItem (ProbeMapping)
@end
@implementation UINavigationItem (ProbeMapping)
- (void)probe_setTitle:(NSString *)title {
    [self probe_setTitle:ProbeApplyTextMap(title)];
}
@end

// ---- URL mapping swizzles --------------------------------------------

@interface UIApplication (ProbeMapping)
@end
@implementation UIApplication (ProbeMapping)
- (BOOL)probe_openURL:(NSURL *)url options:(NSDictionary<UIApplicationOpenExternalURLOptionsKey, id> *)options completionHandler:(void (^)(BOOL success))completion {
    NSURL *mapped = ProbeApplyURLMapToURL(url);
    return [self probe_openURL:(mapped ?: url) options:options completionHandler:completion];
}
- (BOOL)probe_openURL:(NSURL *)url {
    NSURL *mapped = ProbeApplyURLMapToURL(url);
    return [self probe_openURL:(mapped ?: url)];
}
- (BOOL)probe_canOpenURL:(NSURL *)url {
    NSURL *mapped = ProbeApplyURLMapToURL(url);
    return [self probe_canOpenURL:(mapped ?: url)];
}
@end

// ---- tool: mapping_config --------------------------------------------

NSDictionary *ProbeMappingConfig(NSDictionary *args) {
    if (args.count > 0) {
        pthread_mutex_lock(&gMapLock);
        if (ProbeArgBool(args, @"clear", NO)) {
            gMapEnabled = NO;
            gTextMap = nil;
            gUrlMap = nil;
            gHeaderRules = nil;
        } else {
            if (args[@"enabled"] != nil) gMapEnabled = ProbeArgBool(args, @"enabled", gMapEnabled);
            if ([args[@"text"] isKindOfClass:[NSDictionary class]]) {
                NSMutableDictionary *m = [NSMutableDictionary dictionary];
                NSDictionary *src = args[@"text"];
                for (id k in src) {
                    id v = src[k];
                    if ([k isKindOfClass:[NSString class]] && [v isKindOfClass:[NSString class]] && [(NSString *)k length]) {
                        m[k] = v;
                    }
                }
                gTextMap = [m copy];
            }
            if ([args[@"url"] isKindOfClass:[NSDictionary class]]) {
                NSMutableDictionary *m = [NSMutableDictionary dictionary];
                NSDictionary *src = args[@"url"];
                for (id k in src) {
                    id v = src[k];
                    if ([k isKindOfClass:[NSString class]] && [v isKindOfClass:[NSString class]] && [(NSString *)k length]) {
                        m[k] = v;
                    }
                }
                gUrlMap = [m copy];
            }
            if ([args[@"headers"] isKindOfClass:[NSArray class]]) {
                NSMutableArray *rules = [NSMutableArray array];
                for (id item in (NSArray *)args[@"headers"]) {
                    if (![item isKindOfClass:[NSDictionary class]]) continue;
                    NSDictionary *r = item;
                    NSString *name = [r[@"name"] isKindOfClass:[NSString class]] ? r[@"name"] : nil;
                    NSString *value = [r[@"value"] isKindOfClass:[NSString class]] ? r[@"value"] : nil;
                    if (!name.length || !value) continue;
                    NSString *match = [r[@"url_contains"] isKindOfClass:[NSString class]] ? r[@"url_contains"] : @"";
                    [rules addObject:@{@"url_contains": match, @"name": name, @"value": value}];
                }
                gHeaderRules = [rules copy];
            }
        }
        pthread_mutex_unlock(&gMapLock);
    }

    pthread_mutex_lock(&gMapLock);
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    out[@"enabled"] = @(gMapEnabled);
    out[@"text"] = gTextMap ?: @{};
    out[@"url"] = gUrlMap ?: @{};
    out[@"headers"] = gHeaderRules ?: @[];
    out[@"text_count"] = @(gTextMap.count);
    out[@"url_count"] = @(gUrlMap.count);
    out[@"header_count"] = @(gHeaderRules.count);
    out[@"persistence"] = @"memory-only";
    pthread_mutex_unlock(&gMapLock);
    return out;
}

// ---- init ------------------------------------------------------------

void ProbeMappingInit(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        ProbeSwizzleInstanceMethod([UILabel class], @selector(setText:), @selector(probe_setText:));
        ProbeSwizzleInstanceMethod([UIButton class], @selector(setTitle:forState:), @selector(probe_setTitle:forState:));
        ProbeSwizzleInstanceMethod([UITextField class], @selector(setText:), @selector(probe_setText:));
        ProbeSwizzleInstanceMethod([UITextView class], @selector(setText:), @selector(probe_setText:));
        ProbeSwizzleInstanceMethod([UINavigationItem class], @selector(setTitle:), @selector(probe_setTitle:));

        ProbeSwizzleInstanceMethod([UIApplication class], @selector(openURL:options:completionHandler:), @selector(probe_openURL:options:completionHandler:));
        ProbeSwizzleInstanceMethod([UIApplication class], @selector(openURL:), @selector(probe_openURL:));
        ProbeSwizzleInstanceMethod([UIApplication class], @selector(canOpenURL:), @selector(probe_canOpenURL:));

        ProbePatchMethodInHierarchy([NSURLSession class],
                                    @selector(dataTaskWithRequest:completionHandler:),
                                    NO,
                                    ^id(IMP orig) {
            return ^id(id self_, NSURLRequest *req, id handler) {
                NSURLRequest *rewritten = ProbeRewriteRequest(req);
                return ((id (*)(id, SEL, NSURLRequest *, id))orig)(self_, @selector(dataTaskWithRequest:completionHandler:), rewritten, handler);
            };
        });
        ProbePatchMethodInHierarchy([NSURLSession class],
                                    @selector(dataTaskWithRequest:),
                                    NO,
                                    ^id(IMP orig) {
            return ^id(id self_, NSURLRequest *req) {
                NSURLRequest *rewritten = ProbeRewriteRequest(req);
                return ((id (*)(id, SEL, NSURLRequest *))orig)(self_, @selector(dataTaskWithRequest:), rewritten);
            };
        });
    });
}
