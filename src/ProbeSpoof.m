#import "Probe.h"
#import "ProbeHook.h"
#import <UIKit/UIKit.h>
#import <CoreLocation/CoreLocation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <sys/utsname.h>
#import <sys/sysctl.h>
#import <sys/time.h>
#import <ifaddrs.h>
#import <pthread.h>
#import <math.h>
#import <string.h>
#import <stdlib.h>
#import <errno.h>

// ======================================================================
// Spoof config (in-memory only)
// ======================================================================

static pthread_mutex_t gSpoofLock = PTHREAD_MUTEX_INITIALIZER;
static BOOL gSpoofEnabled = NO;
static NSString *gSpoofAppVersion = nil;
static NSString *gSpoofBuildVersion = nil;
static NSString *gSpoofSystemVersion = nil;
static NSString *gSpoofDeviceModel = nil;
static NSString *gSpoofIDFV = nil;
static NSString *gSpoofIDFA = nil;

static NSString *SpoofEffectiveString(NSString * __strong *field) {
    NSString *result = nil;
    pthread_mutex_lock(&gSpoofLock);
    if (gSpoofEnabled && *field) result = [*field copy];
    pthread_mutex_unlock(&gSpoofLock);
    return result;
}

static BOOL SpoofIsEnabled(void) {
    pthread_mutex_lock(&gSpoofLock);
    BOOL v = gSpoofEnabled;
    pthread_mutex_unlock(&gSpoofLock);
    return v;
}

static NSString *SpoofAppVersion(void) { return SpoofEffectiveString(&gSpoofAppVersion); }
static NSString *SpoofBuildVersion(void) { return SpoofEffectiveString(&gSpoofBuildVersion); }
static NSString *SpoofSystemVersion(void) { return SpoofEffectiveString(&gSpoofSystemVersion); }
static NSString *SpoofDeviceModel(void) { return SpoofEffectiveString(&gSpoofDeviceModel); }
static NSString *SpoofIDFV(void) { return SpoofEffectiveString(&gSpoofIDFV); }
static NSString *SpoofIDFA(void) { return SpoofEffectiveString(&gSpoofIDFA); }

// ---- NSBundle ---------------------------------------------------------

@interface NSBundle (ProbeSpoof)
@end

@implementation NSBundle (ProbeSpoof)
- (id)probe_objectForInfoDictionaryKey:(NSString *)key {
    if (self == [NSBundle mainBundle] && key.length) {
        if ([key isEqualToString:@"CFBundleShortVersionString"]) {
            NSString *v = SpoofAppVersion();
            if (v.length) return v;
        } else if ([key isEqualToString:@"CFBundleVersion"]) {
            NSString *v = SpoofBuildVersion();
            if (v.length) return v;
        }
    }
    return [self probe_objectForInfoDictionaryKey:key];
}
- (NSDictionary *)probe_infoDictionary {
    NSDictionary *d = [self probe_infoDictionary];
    if (self == [NSBundle mainBundle] && d) {
        NSString *av = SpoofAppVersion();
        NSString *bv = SpoofBuildVersion();
        if (av.length || bv.length) {
            NSMutableDictionary *m = [d mutableCopy];
            if (av.length) m[@"CFBundleShortVersionString"] = av;
            if (bv.length) m[@"CFBundleVersion"] = bv;
            return m;
        }
    }
    return d;
}
@end

// ---- NSProcessInfo / UIDevice ----------------------------------------

@interface NSProcessInfo (ProbeSpoof)
@end

@implementation NSProcessInfo (ProbeSpoof)
- (NSOperatingSystemVersion)probe_operatingSystemVersion {
    NSString *sv = SpoofSystemVersion();
    if (sv.length) {
        NSArray<NSString *> *parts = [sv componentsSeparatedByString:@"."];
        NSOperatingSystemVersion v = {0, 0, 0};
        if (parts.count > 0) v.majorVersion = [parts[0] integerValue];
        if (parts.count > 1) v.minorVersion = [parts[1] integerValue];
        if (parts.count > 2) v.patchVersion = [parts[2] integerValue];
        return v;
    }
    return [self probe_operatingSystemVersion];
}
@end

@interface UIDevice (ProbeSpoof)
@end

@implementation UIDevice (ProbeSpoof)
- (NSString *)probe_systemVersion {
    NSString *sv = SpoofSystemVersion();
    if (sv.length) return sv;
    return [self probe_systemVersion];
}
- (NSUUID *)probe_identifierForVendor {
    NSString *s = SpoofIDFV();
    if (s.length) {
        NSUUID *n = [[NSUUID alloc] initWithUUIDString:s];
        if (n) return n;
    }
    return [self probe_identifierForVendor];
}
@end

// ---- ASIdentifierManager (runtime, not linked) -----------------------

static IMP gOrigAdvertisingIdentifier = NULL;
static IMP gOrigTrackingEnabled = NULL;
static BOOL gIDFASwizzled = NO;
static pthread_mutex_t gIDFALock = PTHREAD_MUTEX_INITIALIZER;

static void ProbeInstallIDFASwizzle(void) {
    pthread_mutex_lock(&gIDFALock);
    if (gIDFASwizzled) { pthread_mutex_unlock(&gIDFALock); return; }
    Class cls = NSClassFromString(@"ASIdentifierManager");
    if (!cls) { pthread_mutex_unlock(&gIDFALock); return; }
    SEL selA = NSSelectorFromString(@"advertisingIdentifier");
    Method mA = class_getInstanceMethod(cls, selA);
    if (mA) {
        id block = ^NSUUID *(id self_) {
            NSString *s = SpoofIDFA();
            if (s.length) {
                NSUUID *n = [[NSUUID alloc] initWithUUIDString:s];
                if (n) return n;
            }
            NSUUID *(*orig)(id, SEL) = (NSUUID *(*)(id, SEL))gOrigAdvertisingIdentifier;
            return orig ? orig(self_, selA) : nil;
        };
        gOrigAdvertisingIdentifier = method_setImplementation(mA, imp_implementationWithBlock(block));
    }
    SEL selE = NSSelectorFromString(@"isAdvertisingTrackingEnabled");
    Method mE = class_getInstanceMethod(cls, selE);
    if (mE) {
        id block = ^BOOL(id self_) {
            if (SpoofIDFA().length) return YES;
            BOOL (*orig)(id, SEL) = (BOOL (*)(id, SEL))gOrigTrackingEnabled;
            return orig ? orig(self_, selE) : NO;
        };
        gOrigTrackingEnabled = method_setImplementation(mE, imp_implementationWithBlock(block));
    }
    gIDFASwizzled = YES;
    pthread_mutex_unlock(&gIDFALock);
}

// ---- C-level hooks: sysctlbyname + uname -----------------------------

static int (*orig_sysctlbyname)(const char *, void *, size_t *, void *, size_t) = NULL;
static int probe_sysctlbyname(const char *name, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    if (gSpoofEnabled && name && oldp && oldlenp) {
        NSString *replacement = nil;
        if (strcmp(name, "hw.machine") == 0) replacement = SpoofDeviceModel();
        else if (strcmp(name, "kern.osproductversion") == 0) replacement = SpoofSystemVersion();
        if (replacement.length) {
            const char *m = replacement.UTF8String;
            size_t need = strlen(m) + 1;
            if (*oldlenp < need) { *oldlenp = need; errno = ENOMEM; return -1; }
            memcpy(oldp, m, need);
            *oldlenp = need;
            return 0;
        }
    }
    if (!orig_sysctlbyname) { errno = ENOSYS; return -1; }
    return orig_sysctlbyname(name, oldp, oldlenp, newp, newlen);
}

static int (*orig_uname)(struct utsname *) = NULL;
static int probe_uname(struct utsname *u) {
    if (!orig_uname) { errno = ENOSYS; return -1; }
    int r = orig_uname(u);
    if (r == 0 && u) {
        NSString *m = SpoofDeviceModel();
        if (m.length) strlcpy(u->machine, m.UTF8String, sizeof(u->machine));
    }
    return r;
}

// ---- tool: spoof_config ---------------------------------------------

NSDictionary *ProbeSpoofConfig(NSDictionary *args) {
    if (args.count > 0) {
        pthread_mutex_lock(&gSpoofLock);
        if (ProbeArgBool(args, @"clear", NO)) {
            gSpoofEnabled = NO;
            gSpoofAppVersion = nil;
            gSpoofBuildVersion = nil;
            gSpoofSystemVersion = nil;
            gSpoofDeviceModel = nil;
            gSpoofIDFV = nil;
            gSpoofIDFA = nil;
        } else {
            if (args[@"enabled"] != nil) gSpoofEnabled = ProbeArgBool(args, @"enabled", gSpoofEnabled);
            if ([args[@"app_version"] isKindOfClass:[NSString class]]) {
                NSString *s = args[@"app_version"];
                gSpoofAppVersion = s.length ? [s copy] : nil;
            }
            if ([args[@"build_version"] isKindOfClass:[NSString class]]) {
                NSString *s = args[@"build_version"];
                gSpoofBuildVersion = s.length ? [s copy] : nil;
            }
            if ([args[@"system_version"] isKindOfClass:[NSString class]]) {
                NSString *s = args[@"system_version"];
                gSpoofSystemVersion = s.length ? [s copy] : nil;
            }
            if ([args[@"device_model"] isKindOfClass:[NSString class]]) {
                NSString *s = args[@"device_model"];
                gSpoofDeviceModel = s.length ? [s copy] : nil;
            }
            if ([args[@"idfv"] isKindOfClass:[NSString class]]) {
                NSString *s = args[@"idfv"];
                gSpoofIDFV = s.length ? [s copy] : nil;
            }
            if ([args[@"idfa"] isKindOfClass:[NSString class]]) {
                NSString *s = args[@"idfa"];
                gSpoofIDFA = s.length ? [s copy] : nil;
            }
            if (ProbeArgBool(args, @"randomize_idfv", NO)) gSpoofIDFV = [[NSUUID UUID] UUIDString];
            if (ProbeArgBool(args, @"randomize_idfa", NO)) gSpoofIDFA = [[NSUUID UUID] UUIDString];
        }
        pthread_mutex_unlock(&gSpoofLock);
    }

    pthread_mutex_lock(&gSpoofLock);
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    out[@"enabled"] = @(gSpoofEnabled);
    out[@"app_version"] = gSpoofAppVersion ?: @"";
    out[@"build_version"] = gSpoofBuildVersion ?: @"";
    out[@"system_version"] = gSpoofSystemVersion ?: @"";
    out[@"device_model"] = gSpoofDeviceModel ?: @"";
    out[@"idfv"] = gSpoofIDFV ?: @"";
    out[@"idfa"] = gSpoofIDFA ?: @"";
    pthread_mutex_unlock(&gSpoofLock);
    out[@"persistence"] = @"memory-only";
    return out;
}

// ======================================================================
// Location spoof
// ======================================================================

static pthread_mutex_t gLocLock = PTHREAD_MUTEX_INITIALIZER;
static BOOL gLocEnabled = NO;
static double gLocLat = 0.0, gLocLon = 0.0, gLocAlt = 0.0;
static double gLocHAcc = 5.0, gLocVAcc = 5.0;
static NSHashTable<CLLocationManager *> *gLocManagers = nil;
static dispatch_source_t gLocTimer = nil;

static BOOL ProbeParseDoubleValue(id v, double *out) {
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

static CLLocation *ProbeMakeFakeLocation(void) {
    double lat, lon, alt, ha, va;
    pthread_mutex_lock(&gLocLock);
    lat = gLocLat; lon = gLocLon; alt = gLocAlt; ha = gLocHAcc; va = gLocVAcc;
    pthread_mutex_unlock(&gLocLock);
    CLLocationCoordinate2D coord = CLLocationCoordinate2DMake(lat, lon);
    CLLocation *loc = [[CLLocation alloc] initWithCoordinate:coord
                                                    altitude:alt
                                          horizontalAccuracy:ha
                                            verticalAccuracy:va
                                                      course:0
                                                       speed:0
                                                   timestamp:[NSDate date]];
    return loc;
}

static void ProbeDeliverFakeLocation(CLLocationManager *m) {
    if (!m || !gLocEnabled) return;
    id delegate = m.delegate;
    if (delegate && [delegate respondsToSelector:@selector(locationManager:didUpdateLocations:)]) {
        CLLocation *loc = ProbeMakeFakeLocation();
        if (loc) [delegate locationManager:m didUpdateLocations:@[loc]];
    }
}

@interface CLLocationManager (ProbeLocation)
@end

@implementation CLLocationManager (ProbeLocation)
- (CLLocation *)probe_location {
    if (gLocEnabled) return ProbeMakeFakeLocation();
    return [self probe_location];
}
- (void)probe_startUpdatingLocation {
    [self probe_startUpdatingLocation];
    if (gLocEnabled) {
        CLLocationManager *m = self;
        dispatch_async(dispatch_get_main_queue(), ^{
            @synchronized (gLocManagers) { [gLocManagers addObject:m]; }
            ProbeDeliverFakeLocation(m);
        });
    }
}
- (void)probe_stopUpdatingLocation {
    [self probe_stopUpdatingLocation];
    CLLocationManager *m = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        @synchronized (gLocManagers) { [gLocManagers removeObject:m]; }
    });
}
- (void)probe_requestLocation {
    if (gLocEnabled) {
        CLLocationManager *m = self;
        dispatch_async(dispatch_get_main_queue(), ^{ ProbeDeliverFakeLocation(m); });
        return;
    }
    [self probe_requestLocation];
}
- (void)probe_startMonitoringSignificantLocationChanges {
    [self probe_startMonitoringSignificantLocationChanges];
    if (gLocEnabled) {
        CLLocationManager *m = self;
        dispatch_async(dispatch_get_main_queue(), ^{
            @synchronized (gLocManagers) { [gLocManagers addObject:m]; }
            ProbeDeliverFakeLocation(m);
        });
    }
}
+ (BOOL)probe_locationServicesEnabled {
    if (gLocEnabled) return YES;
    return [self probe_locationServicesEnabled];
}
@end

NSDictionary *ProbeLocationSpoof(NSDictionary *args) {
    if (args.count > 0) {
        pthread_mutex_lock(&gLocLock);
        if (args[@"enabled"] != nil) gLocEnabled = ProbeArgBool(args, @"enabled", gLocEnabled);
        double v = 0;
        if (args[@"latitude"] != nil && ProbeParseDoubleValue(args[@"latitude"], &v)) {
            if (v >= -90.0 && v <= 90.0) gLocLat = v;
        }
        if (args[@"longitude"] != nil && ProbeParseDoubleValue(args[@"longitude"], &v)) {
            if (v >= -180.0 && v <= 180.0) gLocLon = v;
        }
        if (args[@"altitude"] != nil && ProbeParseDoubleValue(args[@"altitude"], &v)) gLocAlt = v;
        if (args[@"horizontal_accuracy"] != nil && ProbeParseDoubleValue(args[@"horizontal_accuracy"], &v)) {
            if (v > 0) gLocHAcc = v;
        }
        if (args[@"vertical_accuracy"] != nil && ProbeParseDoubleValue(args[@"vertical_accuracy"], &v)) {
            if (v > 0) gLocVAcc = v;
        }
        pthread_mutex_unlock(&gLocLock);
    }

    pthread_mutex_lock(&gLocLock);
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    out[@"enabled"] = @(gLocEnabled);
    out[@"latitude"] = @(gLocLat);
    out[@"longitude"] = @(gLocLon);
    out[@"altitude"] = @(gLocAlt);
    out[@"horizontal_accuracy"] = @(gLocHAcc);
    out[@"vertical_accuracy"] = @(gLocVAcc);
    pthread_mutex_unlock(&gLocLock);
    NSInteger active = 0;
    @synchronized (gLocManagers) { active = (NSInteger)gLocManagers.allObjects.count; }
    out[@"active_managers"] = @(active);
    return out;
}

// ======================================================================
// Wi-Fi spoof
// ======================================================================

static pthread_mutex_t gWifiLock = PTHREAD_MUTEX_INITIALIZER;
static BOOL gWifiEnabled = NO;
static NSString *gWifiSSID = nil;
static NSString *gWifiBSSID = nil;
static NSString *gWifiIfname = @"en0";

static CFDictionaryRef (*orig_CNCopyCurrentNetworkInfo)(CFStringRef) = NULL;
static CFDictionaryRef probe_CNCopyCurrentNetworkInfo(CFStringRef interfaceName) {
    pthread_mutex_lock(&gWifiLock);
    BOOL en = gWifiEnabled;
    NSString *ssid = [gWifiSSID copy];
    NSString *bssid = [gWifiBSSID copy];
    pthread_mutex_unlock(&gWifiLock);
    if (en && (ssid.length || bssid.length)) {
        NSMutableDictionary *d = [NSMutableDictionary dictionary];
        if (ssid.length) {
            d[@"SSID"] = ssid;
            d[@"SSIDDATA"] = [ssid dataUsingEncoding:NSUTF8StringEncoding] ?: [NSData data];
        }
        if (bssid.length) d[@"BSSID"] = bssid;
        return (CFDictionaryRef)CFBridgingRetain([d copy]);
    }
    if (orig_CNCopyCurrentNetworkInfo) return orig_CNCopyCurrentNetworkInfo(interfaceName);
    return NULL;
}

static BOOL gHotspotSwizzled = NO;
static pthread_mutex_t gHotspotLock = PTHREAD_MUTEX_INITIALIZER;
static IMP gOrigHotspotSSID = NULL;
static IMP gOrigHotspotBSSID = NULL;

static void ProbeInstallHotspotSwizzles(void) {
    pthread_mutex_lock(&gHotspotLock);
    if (gHotspotSwizzled) { pthread_mutex_unlock(&gHotspotLock); return; }
    Class cls = NSClassFromString(@"NEHotspotNetwork");
    if (!cls) { pthread_mutex_unlock(&gHotspotLock); return; }

    SEL selSSID = NSSelectorFromString(@"SSID");
    Method mSSID = class_getInstanceMethod(cls, selSSID);
    if (mSSID) {
        id block = ^NSString *(id self_) {
            pthread_mutex_lock(&gWifiLock);
            BOOL en = gWifiEnabled; NSString *s = [gWifiSSID copy];
            pthread_mutex_unlock(&gWifiLock);
            if (en && s.length) return s;
            NSString *(*orig)(id, SEL) = (NSString *(*)(id, SEL))gOrigHotspotSSID;
            return orig ? orig(self_, selSSID) : @"";
        };
        gOrigHotspotSSID = method_setImplementation(mSSID, imp_implementationWithBlock(block));
    }
    SEL selBSSID = NSSelectorFromString(@"BSSID");
    Method mBSSID = class_getInstanceMethod(cls, selBSSID);
    if (mBSSID) {
        id block = ^NSString *(id self_) {
            pthread_mutex_lock(&gWifiLock);
            BOOL en = gWifiEnabled; NSString *s = [gWifiBSSID copy];
            pthread_mutex_unlock(&gWifiLock);
            if (en && s.length) return s;
            NSString *(*orig)(id, SEL) = (NSString *(*)(id, SEL))gOrigHotspotBSSID;
            return orig ? orig(self_, selBSSID) : @"";
        };
        gOrigHotspotBSSID = method_setImplementation(mBSSID, imp_implementationWithBlock(block));
    }
    SEL selFetch = NSSelectorFromString(@"fetchCurrentWithCompletionHandler:");
    Method mFetch = class_getClassMethod(cls, selFetch);
    if (mFetch) {
        IMP origIMP = method_getImplementation(mFetch);
        id block = ^void(id self_, void (^completion)(id)) {
            pthread_mutex_lock(&gWifiLock);
            BOOL en = gWifiEnabled;
            pthread_mutex_unlock(&gWifiLock);
            if (en) {
                id fake = nil;
                @try { fake = [[cls alloc] init]; } @catch (__unused NSException *e) { fake = nil; }
                if (completion) completion(fake);
                return;
            }
            if (origIMP) {
                ((void (*)(id, SEL, id))origIMP)(self_, selFetch, completion);
            }
        };
        method_setImplementation(mFetch, imp_implementationWithBlock(block));
    }
    gHotspotSwizzled = YES;
    pthread_mutex_unlock(&gHotspotLock);
}

NSDictionary *ProbeWiFiSpoof(NSDictionary *args) {
    if (args.count > 0) {
        pthread_mutex_lock(&gWifiLock);
        if (args[@"enabled"] != nil) gWifiEnabled = ProbeArgBool(args, @"enabled", gWifiEnabled);
        if ([args[@"ssid"] isKindOfClass:[NSString class]]) {
            NSString *s = args[@"ssid"];
            gWifiSSID = s.length ? [s copy] : nil;
        }
        if ([args[@"bssid"] isKindOfClass:[NSString class]]) {
            NSString *s = args[@"bssid"];
            gWifiBSSID = s.length ? [s copy] : nil;
        }
        if ([args[@"ifname"] isKindOfClass:[NSString class]]) {
            NSString *s = args[@"ifname"];
            gWifiIfname = s.length ? [s copy] : @"en0";
        }
        pthread_mutex_unlock(&gWifiLock);
    }
    ProbeInstallHotspotSwizzles();

    pthread_mutex_lock(&gWifiLock);
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    out[@"enabled"] = @(gWifiEnabled);
    out[@"ssid"] = gWifiSSID ?: @"";
    out[@"bssid"] = gWifiBSSID ?: @"";
    out[@"ifname"] = gWifiIfname ?: @"en0";
    pthread_mutex_unlock(&gWifiLock);
    return out;
}

// ======================================================================
// Speed changer (time function hooks)
// ======================================================================

static pthread_mutex_t gSpeedLock = PTHREAD_MUTEX_INITIALIZER;
static BOOL gSpeedEnabled = NO;
static double gSpeedScale = 1.0;
static BOOL gSpeedUseGettimeofday = YES;
static BOOL gSpeedUseClockGettime = YES;
static BOOL gSpeedUseMachAbsolute = YES;
static BOOL gSpeedUseMachContinuous = YES;

static double gSpeedWallReal = 0, gSpeedWallScaled = 0;
static double gSpeedClockWallReal = 0, gSpeedClockWallScaled = 0;
static double gSpeedClockMonoReal = 0, gSpeedClockMonoScaled = 0;
static uint64_t gSpeedMonoReal = 0, gSpeedMonoScaled = 0;
static uint64_t gSpeedContReal = 0, gSpeedContScaled = 0;

typedef struct {
    BOOL enabled;
    double scale;
    BOOL useGt, useClock, useMach, useCont;
    double wallReal, wallScaled;
    double clockWallReal, clockWallScaled;
    double clockMonoReal, clockMonoScaled;
    uint64_t monoReal, monoScaled;
    uint64_t contReal, contScaled;
} ProbeSpeedSnapshot;

static void ProbeSpeedSnapshotGet(ProbeSpeedSnapshot *s) {
    pthread_mutex_lock(&gSpeedLock);
    s->enabled = gSpeedEnabled;
    s->scale = gSpeedScale;
    s->useGt = gSpeedUseGettimeofday;
    s->useClock = gSpeedUseClockGettime;
    s->useMach = gSpeedUseMachAbsolute;
    s->useCont = gSpeedUseMachContinuous;
    s->wallReal = gSpeedWallReal; s->wallScaled = gSpeedWallScaled;
    s->clockWallReal = gSpeedClockWallReal; s->clockWallScaled = gSpeedClockWallScaled;
    s->clockMonoReal = gSpeedClockMonoReal; s->clockMonoScaled = gSpeedClockMonoScaled;
    s->monoReal = gSpeedMonoReal; s->monoScaled = gSpeedMonoScaled;
    s->contReal = gSpeedContReal; s->contScaled = gSpeedContScaled;
    pthread_mutex_unlock(&gSpeedLock);
}

static int (*orig_gettimeofday)(struct timeval *, void *) = NULL;
static int (*orig_clock_gettime)(clockid_t, struct timespec *) = NULL;
static uint64_t (*orig_mach_absolute_time)(void) = NULL;
static uint64_t (*orig_mach_continuous_time)(void) = NULL;

static int probe_gettimeofday(struct timeval *tv, void *tz) {
    if (!orig_gettimeofday) return -1;
    int r = orig_gettimeofday(tv, tz);
    if (r != 0 || !tv) return r;
    ProbeSpeedSnapshot s;
    ProbeSpeedSnapshotGet(&s);
    if (!s.enabled || !s.useGt || s.scale == 1.0) return r;
    double cur = (double)tv->tv_sec + (double)tv->tv_usec / 1000000.0;
    double scaled = s.wallScaled + (cur - s.wallReal) * s.scale;
    if (scaled < 0) scaled = 0;
    time_t sec = (time_t)floor(scaled);
    tv->tv_sec = sec;
    tv->tv_usec = (suseconds_t)((scaled - (double)sec) * 1000000.0);
    return r;
}

static int probe_clock_gettime(clockid_t clk, struct timespec *ts) {
    if (!orig_clock_gettime) return -1;
    int r = orig_clock_gettime(clk, ts);
    if (r != 0 || !ts) return r;
    ProbeSpeedSnapshot s;
    ProbeSpeedSnapshotGet(&s);
    if (!s.enabled || !s.useClock || s.scale == 1.0) return r;
    BOOL wall = (clk == CLOCK_REALTIME);
    double baseReal = wall ? s.clockWallReal : s.clockMonoReal;
    double baseScaled = wall ? s.clockWallScaled : s.clockMonoScaled;
    double cur = (double)ts->tv_sec + (double)ts->tv_nsec / 1000000000.0;
    double scaled = baseScaled + (cur - baseReal) * s.scale;
    if (scaled < 0) scaled = 0;
    time_t sec = (time_t)floor(scaled);
    ts->tv_sec = sec;
    ts->tv_nsec = (long)((scaled - (double)sec) * 1000000000.0);
    return r;
}

static uint64_t probe_mach_absolute_time(void) {
    if (!orig_mach_absolute_time) return 0;
    uint64_t real = orig_mach_absolute_time();
    ProbeSpeedSnapshot s;
    ProbeSpeedSnapshotGet(&s);
    if (!s.enabled || !s.useMach || s.scale == 1.0) return real;
    double delta = (double)((int64_t)(real - s.monoReal));
    double val = (double)s.monoScaled + delta * s.scale;
    return (uint64_t)((int64_t)val);
}

static uint64_t probe_mach_continuous_time(void) {
    if (!orig_mach_continuous_time) {
        if (orig_mach_absolute_time) return probe_mach_absolute_time();
        return 0;
    }
    uint64_t real = orig_mach_continuous_time();
    ProbeSpeedSnapshot s;
    ProbeSpeedSnapshotGet(&s);
    if (!s.enabled || !s.useCont || s.scale == 1.0) return real;
    double delta = (double)((int64_t)(real - s.contReal));
    double val = (double)s.contScaled + delta * s.scale;
    return (uint64_t)((int64_t)val);
}

// called with gSpeedLock held
static void ProbeSpeedCaptureAnchorsLocked(void) {
    if (orig_gettimeofday) {
        struct timeval tv;
        if (orig_gettimeofday(&tv, NULL) == 0) {
            gSpeedWallReal = gSpeedWallScaled = (double)tv.tv_sec + (double)tv.tv_usec / 1000000.0;
        }
    }
    if (orig_clock_gettime) {
        struct timespec ts;
        if (orig_clock_gettime(CLOCK_REALTIME, &ts) == 0) {
            gSpeedClockWallReal = gSpeedClockWallScaled = (double)ts.tv_sec + (double)ts.tv_nsec / 1000000000.0;
        }
        if (orig_clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
            gSpeedClockMonoReal = gSpeedClockMonoScaled = (double)ts.tv_sec + (double)ts.tv_nsec / 1000000000.0;
        }
    }
    if (orig_mach_absolute_time) {
        uint64_t v = orig_mach_absolute_time();
        gSpeedMonoReal = gSpeedMonoScaled = v;
    }
    if (orig_mach_continuous_time) {
        uint64_t v = orig_mach_continuous_time();
        gSpeedContReal = gSpeedContScaled = v;
    }
}

NSDictionary *ProbeSpeedConfig(NSDictionary *args) {
    pthread_mutex_lock(&gSpeedLock);
    BOOL changed = NO;
    if (args[@"scale"] != nil) {
        double v = 0;
        if (ProbeParseDoubleValue(args[@"scale"], &v) && v >= 0.01 && v <= 100.0) {
            gSpeedScale = v;
            changed = YES;
        }
    }
    if (args[@"enabled"] != nil) {
        gSpeedEnabled = ProbeArgBool(args, @"enabled", gSpeedEnabled);
        changed = YES;
    }
    if ([args[@"hooks"] isKindOfClass:[NSArray class]]) {
        gSpeedUseGettimeofday = NO;
        gSpeedUseClockGettime = NO;
        gSpeedUseMachAbsolute = NO;
        gSpeedUseMachContinuous = NO;
        for (id item in (NSArray *)args[@"hooks"]) {
            if (![item isKindOfClass:[NSString class]]) continue;
            NSString *h = [(NSString *)item lowercaseString];
            if ([h isEqualToString:@"gettimeofday"]) gSpeedUseGettimeofday = YES;
            else if ([h isEqualToString:@"clock_gettime"]) gSpeedUseClockGettime = YES;
            else if ([h isEqualToString:@"mach_absolute_time"]) gSpeedUseMachAbsolute = YES;
            else if ([h isEqualToString:@"mach_continuous_time"]) gSpeedUseMachContinuous = YES;
        }
        changed = YES;
    }
    if (args[@"gettimeofday"] != nil) { gSpeedUseGettimeofday = ProbeArgBool(args, @"gettimeofday", gSpeedUseGettimeofday); changed = YES; }
    if (args[@"clock_gettime"] != nil) { gSpeedUseClockGettime = ProbeArgBool(args, @"clock_gettime", gSpeedUseClockGettime); changed = YES; }
    if (args[@"mach_absolute_time"] != nil) { gSpeedUseMachAbsolute = ProbeArgBool(args, @"mach_absolute_time", gSpeedUseMachAbsolute); changed = YES; }
    if (args[@"mach_continuous_time"] != nil) { gSpeedUseMachContinuous = ProbeArgBool(args, @"mach_continuous_time", gSpeedUseMachContinuous); changed = YES; }
    if (ProbeArgBool(args, @"reset", NO)) changed = YES;
    if (changed && args.count > 0) ProbeSpeedCaptureAnchorsLocked();

    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    out[@"enabled"] = @(gSpeedEnabled);
    out[@"scale"] = @(gSpeedScale);
    out[@"hooks"] = @{
        @"gettimeofday": @(gSpeedUseGettimeofday),
        @"clock_gettime": @(gSpeedUseClockGettime),
        @"mach_absolute_time": @(gSpeedUseMachAbsolute),
        @"mach_continuous_time": @(gSpeedUseMachContinuous),
    };
    out[@"available"] = @{
        @"gettimeofday": @(orig_gettimeofday != NULL),
        @"clock_gettime": @(orig_clock_gettime != NULL),
        @"mach_absolute_time": @(orig_mach_absolute_time != NULL),
        @"mach_continuous_time": @(orig_mach_continuous_time != NULL),
    };
    pthread_mutex_unlock(&gSpeedLock);
    return out;
}

// ======================================================================
// Init
// ======================================================================

void ProbeSpoofInit(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        // --- ObjC swizzles ---
        ProbeSwizzleInstanceMethod([NSBundle class], @selector(objectForInfoDictionaryKey:), @selector(probe_objectForInfoDictionaryKey:));
        ProbeSwizzleInstanceMethod([NSBundle class], @selector(infoDictionary), @selector(probe_infoDictionary));
        ProbeSwizzleInstanceMethod([NSProcessInfo class], @selector(operatingSystemVersion), @selector(probe_operatingSystemVersion));
        ProbeSwizzleInstanceMethod([UIDevice class], @selector(systemVersion), @selector(probe_systemVersion));
        ProbeSwizzleInstanceMethod([UIDevice class], @selector(identifierForVendor), @selector(probe_identifierForVendor));

        // --- ASIdentifierManager, now or when its image loads ---
        ProbeInstallIDFASwizzle();
        ProbeOnImageAdded(^(NSString *imageName) {
            (void)imageName;
            ProbeInstallIDFASwizzle();
        });

        // --- C hooks for device model / system version ---
        ProbeRebindSymbol("sysctlbyname", (void *)probe_sysctlbyname, (void **)&orig_sysctlbyname);
        ProbeRebindSymbol("uname", (void *)probe_uname, (void **)&orig_uname);

        // --- Location ---
        gLocManagers = [NSHashTable weakObjectsHashTable];
        ProbeSwizzleInstanceMethod([CLLocationManager class], @selector(location), @selector(probe_location));
        ProbeSwizzleInstanceMethod([CLLocationManager class], @selector(startUpdatingLocation), @selector(probe_startUpdatingLocation));
        ProbeSwizzleInstanceMethod([CLLocationManager class], @selector(stopUpdatingLocation), @selector(probe_stopUpdatingLocation));
        ProbeSwizzleInstanceMethod([CLLocationManager class], @selector(requestLocation), @selector(probe_requestLocation));
        ProbeSwizzleInstanceMethod([CLLocationManager class], @selector(startMonitoringSignificantLocationChanges), @selector(probe_startMonitoringSignificantLocationChanges));
        ProbeSwizzleClassMethod([CLLocationManager class], @selector(locationServicesEnabled), @selector(probe_locationServicesEnabled));

        gLocTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
        if (gLocTimer) {
            dispatch_source_set_timer(gLocTimer, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1 * NSEC_PER_SEC)),
                                      (uint64_t)(1 * NSEC_PER_SEC), (uint64_t)(200 * NSEC_PER_MSEC));
            dispatch_source_set_event_handler(gLocTimer, ^{
                if (!gLocEnabled) return;
                NSArray<CLLocationManager *> *managers = nil;
                @synchronized (gLocManagers) { managers = gLocManagers.allObjects; }
                for (CLLocationManager *m in managers) {
                    ProbeDeliverFakeLocation(m);
                }
            });
            dispatch_resume(gLocTimer);
        }

        // --- Wi-Fi ---
        ProbeRebindSymbol("CNCopyCurrentNetworkInfo", (void *)probe_CNCopyCurrentNetworkInfo, (void **)&orig_CNCopyCurrentNetworkInfo);
        ProbeInstallHotspotSwizzles();
        ProbeOnImageAdded(^(NSString *imageName) {
            (void)imageName;
            ProbeInstallHotspotSwizzles();
        });

        // --- Speed hooks ---
        ProbeRebindSymbol("gettimeofday", (void *)probe_gettimeofday, (void **)&orig_gettimeofday);
        ProbeRebindSymbol("clock_gettime", (void *)probe_clock_gettime, (void **)&orig_clock_gettime);
        ProbeRebindSymbol("mach_absolute_time", (void *)probe_mach_absolute_time, (void **)&orig_mach_absolute_time);
        ProbeRebindSymbol("mach_continuous_time", (void *)probe_mach_continuous_time, (void **)&orig_mach_continuous_time);
        pthread_mutex_lock(&gSpeedLock);
        ProbeSpeedCaptureAnchorsLocked();
        pthread_mutex_unlock(&gSpeedLock);
    });
}
