#import "Probe.h"
#import "ProbeHook.h"
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <CoreFoundation/CoreFoundation.h>
#import <unistd.h>
#import <errno.h>

static NSString *ProbeHexFromData(NSData *data) {
    if (!data.length) return @"";
    const uint8_t *b = data.bytes;
    NSMutableString *s = [NSMutableString stringWithCapacity:data.length * 2];
    for (NSUInteger i = 0; i < data.length; i++) [s appendFormat:@"%02x", b[i]];
    return s;
}

// ---- tool: security_info ---------------------------------------------

typedef CFTypeRef (*ProbeSecTaskCreateFromSelfFn)(CFAllocatorRef);
typedef CFDictionaryRef (*ProbeSecTaskCopyValuesForEntitlementsFn)(CFTypeRef, CFArrayRef, CFErrorRef *);

static NSDictionary *ProbeGetEntitlements(void) {
    static ProbeSecTaskCreateFromSelfFn createFn = NULL;
    static ProbeSecTaskCopyValuesForEntitlementsFn copyFn = NULL;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        createFn = (ProbeSecTaskCreateFromSelfFn)dlsym(RTLD_DEFAULT, "SecTaskCreateFromSelf");
        copyFn = (ProbeSecTaskCopyValuesForEntitlementsFn)dlsym(RTLD_DEFAULT, "SecTaskCopyValuesForEntitlements");
    });
    if (!createFn || !copyFn) return nil;
    CFTypeRef task = createFn(kCFAllocatorDefault);
    if (!task) return nil;
    CFDictionaryRef dict = copyFn(task, NULL, NULL);
    CFRelease(task);
    if (!dict) return nil;
    return [NSDictionary dictionaryWithDictionary:(__bridge_transfer NSDictionary *)dict];
}

static NSString *ProbeMainExecutableUUID(void) {
    const struct mach_header_64 *hdr = (const struct mach_header_64 *)_dyld_get_image_header(0);
    if (!hdr || hdr->magic != MH_MAGIC_64) return @"";
    const struct load_command *lc = (const struct load_command *)(hdr + 1);
    for (uint32_t i = 0; i < hdr->ncmds; i++) {
        if (lc->cmd == LC_UUID) {
            const struct uuid_command *uc = (const struct uuid_command *)lc;
            return [NSString stringWithFormat:@"%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                    uc->uuid[0], uc->uuid[1], uc->uuid[2], uc->uuid[3],
                    uc->uuid[4], uc->uuid[5], uc->uuid[6], uc->uuid[7],
                    uc->uuid[8], uc->uuid[9], uc->uuid[10], uc->uuid[11],
                    uc->uuid[12], uc->uuid[13], uc->uuid[14], uc->uuid[15]];
        }
        if (lc->cmdsize == 0) break;
        lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize);
    }
    return @"";
}

NSDictionary *ProbeSecurityInfo(NSDictionary *args) {
    (void)args;
    NSBundle *bundle = [NSBundle mainBundle];
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    out[@"bundle_id"] = bundle.bundleIdentifier ?: @"";
    out[@"bundle_path"] = bundle.bundlePath ?: @"";
    out[@"executable_path"] = bundle.executablePath ?: @"";
    NSString *uuid = ProbeMainExecutableUUID();
    if (uuid.length) out[@"executable_uuid"] = uuid;

    NSDictionary *entitlements = ProbeGetEntitlements();
    if (entitlements) {
        out[@"entitlements"] = ProbeJSONSafe(entitlements);
        id appId = entitlements[@"application-identifier"];
        if ([appId isKindOfClass:[NSString class]]) out[@"signing_identifier"] = appId;
        id team = entitlements[@"com.apple.developer.team-identifier"];
        if ([team isKindOfClass:[NSString class]]) out[@"team_identifier"] = team;
        id getTaskAllow = entitlements[@"get-task-allow"];
        if (getTaskAllow) out[@"get_task_allow"] = ProbeJSONSafe(getTaskAllow);
    } else {
        out[@"entitlements_error"] = @"SecTask API unavailable";
    }

    NSString *profilePath = [bundle.bundlePath stringByAppendingPathComponent:@"embedded.mobileprovision"];
    NSData *profile = [NSData dataWithContentsOfFile:profilePath];
    if (profile.length) {
        out[@"provisioning_profile_path"] = profilePath;
        NSRange start = [profile rangeOfData:[@"<?xml" dataUsingEncoding:NSUTF8StringEncoding]
                                     options:0 range:NSMakeRange(0, profile.length)];
        NSRange end = [profile rangeOfData:[@"</plist>" dataUsingEncoding:NSUTF8StringEncoding]
                                   options:NSDataSearchBackwards range:NSMakeRange(0, profile.length)];
        if (start.location != NSNotFound && end.location != NSNotFound && end.location > start.location) {
            NSRange xmlRange = NSMakeRange(start.location, end.location + end.length - start.location);
            NSData *xml = [profile subdataWithRange:xmlRange];
            id plist = [NSPropertyListSerialization propertyListWithData:xml options:NSPropertyListImmutable format:NULL error:NULL];
            if ([plist isKindOfClass:[NSDictionary class]]) {
                NSDictionary *pd = plist;
                NSMutableDictionary *pout = [NSMutableDictionary dictionary];
                for (NSString *k in @[@"Name", @"AppIDName", @"TeamName", @"TeamIdentifier", @"UUID", @"Platform"]) {
                    id v = pd[k];
                    if (v) pout[k] = ProbeJSONSafe(v);
                }
                if ([pd[@"CreationDate"] isKindOfClass:[NSDate class]]) pout[@"CreationDate"] = @([pd[@"CreationDate"] timeIntervalSince1970]);
                if ([pd[@"ExpirationDate"] isKindOfClass:[NSDate class]]) pout[@"ExpirationDate"] = @([pd[@"ExpirationDate"] timeIntervalSince1970]);
                if (pd[@"Entitlements"]) pout[@"Entitlements"] = ProbeJSONSafe(pd[@"Entitlements"]);
                if ([pd[@"ProvisionedDevices"] isKindOfClass:[NSArray class]]) {
                    pout[@"ProvisionedDevices_count"] = @([(NSArray *)pd[@"ProvisionedDevices"] count]);
                }
                if ([pd[@"DeveloperCertificates"] isKindOfClass:[NSArray class]]) {
                    pout[@"DeveloperCertificates_count"] = @([(NSArray *)pd[@"DeveloperCertificates"] count]);
                }
                if (!out[@"team_identifier"] && [pd[@"TeamIdentifier"] isKindOfClass:[NSArray class]]) {
                    NSArray *tids = pd[@"TeamIdentifier"];
                    if (tids.count && [tids[0] isKindOfClass:[NSString class]]) out[@"team_identifier"] = tids[0];
                }
                out[@"provisioning_profile"] = pout;
            }
        }
    } else {
        out[@"provisioning_profile"] = [NSNull null];
    }
    return out;
}

// ---- tool: keychain_dump ---------------------------------------------

static CFStringRef ProbeKCClassForName(NSString *name) {
    if ([name isEqualToString:@"genp"]) return kSecClassGenericPassword;
    if ([name isEqualToString:@"inet"]) return kSecClassInternetPassword;
    if ([name isEqualToString:@"cert"]) return kSecClassCertificate;
    if ([name isEqualToString:@"idnt"]) return kSecClassIdentity;
    if ([name isEqualToString:@"keys"]) return kSecClassKey;
    return NULL;
}

NSDictionary *ProbeKeychainDump(NSDictionary *args) {
    NSArray *names = [args[@"classes"] isKindOfClass:[NSArray class]]
        ? args[@"classes"]
        : @[@"genp", @"inet", @"cert", @"idnt"];
    NSInteger limit = ProbeArgInt(args, @"limit", 100, 1, 1000);
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    for (id nameObj in names) {
        if (![nameObj isKindOfClass:[NSString class]]) continue;
        NSString *name = [(NSString *)nameObj lowercaseString];
        CFStringRef kcClass = ProbeKCClassForName(name);
        if (!kcClass) {
            out[name] = @{@"error": @"unknown class"};
            continue;
        }
        NSDictionary *query = @{
            (__bridge id)kSecClass: (__bridge id)kcClass,
            (__bridge id)kSecReturnAttributes: @YES,
            (__bridge id)kSecReturnData: @YES,
            (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitAll,
        };
        CFTypeRef result = NULL;
        OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
        if (st == errSecItemNotFound || !result) {
            out[name] = @{@"status": @(st), @"count": @0, @"items": @[]};
            if (result) CFRelease(result);
            continue;
        }
        if (st != errSecSuccess) {
            out[name] = @{@"status": @(st),
                          @"error": [NSString stringWithFormat:@"SecItemCopyMatching failed: %d", (int)st],
                          @"count": @0, @"items": @[]};
            if (result) CFRelease(result);
            continue;
        }
        id obj = (__bridge_transfer id)result;
        NSArray *items = [obj isKindOfClass:[NSArray class]] ? (NSArray *)obj : (obj ? @[obj] : @[]);
        NSInteger total = (NSInteger)items.count;
        NSMutableArray *safe = [NSMutableArray array];
        for (NSUInteger i = 0; i < items.count && (NSInteger)i < limit; i++) {
            [safe addObject:ProbeJSONSafe(items[i])];
        }
        out[name] = @{
            @"status": @(st),
            @"count": @(total),
            @"returned": @(safe.count),
            @"truncated": @(total > (NSInteger)safe.count),
            @"items": safe,
        };
    }
    out[@"persistence"] = @"read-only";
    return out;
}

// ---- tool: pasteboard ------------------------------------------------

NSDictionary *ProbePasteboard(NSDictionary *args) {
    NSString *text = ProbeArgString(args, @"text", nil);
    if (text != nil) {
        id res = ProbeMainThreadSync(^id{
            [UIPasteboard generalPasteboard].string = text;
            return (id)@{@"set": @YES, @"length": @(text.length)};
        }, 3.0);
        if (!res) return ProbeError(@"main thread busy or timed out");
        return res;
    }
    id res = ProbeMainThreadSync(^id{
        UIPasteboard *pb = [UIPasteboard generalPasteboard];
        NSMutableDictionary *d = [NSMutableDictionary dictionary];
        d[@"string"] = pb.string ?: @"";
        NSArray<NSURL *> *urls = pb.URLs;
        NSMutableArray *urlStrings = [NSMutableArray array];
        for (NSURL *u in urls) {
            if (u.absoluteString) [urlStrings addObject:u.absoluteString];
        }
        d[@"urls"] = urlStrings;
        d[@"has_images"] = @(pb.hasImages);
        d[@"has_urls"] = @(pb.hasURLs);
        d[@"has_strings"] = @(pb.hasStrings);
        d[@"change_count"] = @(pb.changeCount);
        return (id)d;
    }, 3.0);
    if (!res) return ProbeError(@"main thread busy or timed out");
    return res;
}

// ---- tool: clear_cache -----------------------------------------------

static NSUInteger ProbeRemoveContents(NSString *dir, NSMutableArray *errors) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSError *e = nil;
    NSArray<NSString *> *items = [fm contentsOfDirectoryAtPath:dir error:&e];
    if (!items) {
        if (!e || e.code == NSFileNoSuchFileError) return 0;
        if (errors.count < 10) [errors addObject:[NSString stringWithFormat:@"%@: %@", dir, e.localizedDescription]];
        return 0;
    }
    NSUInteger count = 0;
    for (NSString *name in items) {
        NSString *p = [dir stringByAppendingPathComponent:name];
        NSError *re = nil;
        if ([fm removeItemAtPath:p error:&re]) count++;
        else if (errors.count < 10) [errors addObject:[NSString stringWithFormat:@"%@: %@", p, re.localizedDescription]];
    }
    return count;
}

static NSUInteger ProbeRemoveKeychainAll(NSMutableArray *errors) {
    CFStringRef classes[] = {
        kSecClassGenericPassword,
        kSecClassInternetPassword,
        kSecClassCertificate,
        kSecClassKey,
        kSecClassIdentity,
    };
    NSUInteger cleared = 0;
    for (size_t i = 0; i < sizeof(classes) / sizeof(classes[0]); i++) {
        NSDictionary *q = @{(__bridge id)kSecClass: (__bridge id)classes[i]};
        OSStatus st = SecItemDelete((__bridge CFDictionaryRef)q);
        if (st == errSecSuccess || st == errSecItemNotFound) cleared++;
        else if (errors.count < 10) [errors addObject:[NSString stringWithFormat:@"keychain delete status %d", (int)st]];
    }
    return cleared;
}

NSDictionary *ProbeClearCache(NSDictionary *args) {
    NSString *scope = [ProbeArgString(args, @"scope", @"caches") lowercaseString];
    BOOL confirm = ProbeArgBool(args, @"confirm", NO);
    NSSet<NSString *> *valid = [NSSet setWithArray:@[@"caches", @"tmp", @"documents", @"library", @"preferences", @"keychain", @"all"]];
    if (![valid containsObject:scope]) return ProbeError(@"unknown scope '%@'", scope);
    BOOL destructive = !([scope isEqualToString:@"caches"] || [scope isEqualToString:@"tmp"]);
    if (destructive && !confirm) return ProbeError(@"scope '%@' requires confirm=true", scope);

    NSString *home = NSHomeDirectory();
    NSString *caches = [home stringByAppendingPathComponent:@"Library/Caches"];
    NSString *tmp = NSTemporaryDirectory();
    NSString *docs = [home stringByAppendingPathComponent:@"Documents"];
    NSString *library = [home stringByAppendingPathComponent:@"Library"];
    NSString *prefs = [library stringByAppendingPathComponent:@"Preferences"];
    BOOL doAll = [scope isEqualToString:@"all"];

    NSMutableArray *errors = [NSMutableArray array];
    NSMutableDictionary *removed = [NSMutableDictionary dictionary];

    if (doAll || [scope isEqualToString:@"caches"]) {
        NSUInteger n = ProbeRemoveContents(caches, errors);
        @try { [[NSURLCache sharedURLCache] removeAllCachedResponses]; } @catch (__unused NSException *ex) {}
        removed[@"caches"] = @(n);
    }
    if (doAll || [scope isEqualToString:@"tmp"]) {
        removed[@"tmp"] = @(ProbeRemoveContents(tmp ?: @"/tmp", errors));
    }
    if (doAll || [scope isEqualToString:@"documents"]) {
        removed[@"documents"] = @(ProbeRemoveContents(docs, errors));
    }
    if (doAll || [scope isEqualToString:@"preferences"]) {
        NSString *bid = [[NSBundle mainBundle] bundleIdentifier];
        if (bid.length) [[NSUserDefaults standardUserDefaults] removePersistentDomainForName:bid];
        removed[@"preferences_files"] = @(ProbeRemoveContents(prefs, errors));
    }
    if (doAll || [scope isEqualToString:@"library"]) {
        removed[@"library"] = @(ProbeRemoveContents(library, errors));
    }
    if (doAll || [scope isEqualToString:@"keychain"]) {
        removed[@"keychain_classes_cleared"] = @(ProbeRemoveKeychainAll(errors));
    }
    return @{
        @"scope": scope,
        @"removed": removed,
        @"errors": errors,
        @"errors_truncated": @(errors.count >= 10),
    };
}
