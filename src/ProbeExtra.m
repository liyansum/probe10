#import "Probe.h"
#import "ProbeHook.h"
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <Security/SecCode.h>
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

NSDictionary *ProbeSecurityInfo(NSDictionary *args) {
    (void)args;
    NSBundle *bundle = [NSBundle mainBundle];
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    out[@"bundle_id"] = bundle.bundleIdentifier ?: @"";
    out[@"bundle_path"] = bundle.bundlePath ?: @"";
    out[@"executable_path"] = bundle.executablePath ?: @"";

    SecCodeRef code = NULL;
    OSStatus status = SecCodeCopySelf(kSecCSDefaultFlags, &code);
    if (status == errSecSuccess && code) {
        CFDictionaryRef info = NULL;
        OSStatus st2 = SecCodeCopySigningInformation(code, kSecCSSigningInformation | kSecCSRequirementInformation, &info);
        if (st2 == errSecSuccess && info) {
            NSDictionary *d = (__bridge NSDictionary *)info;
            id v = d[(__bridge NSString *)kSecCodeInfoIdentifier];
            if (v) out[@"signing_identifier"] = ProbeJSONSafe(v);
            v = d[(__bridge NSString *)kSecCodeInfoTeamIdentifier];
            if (v) out[@"team_identifier"] = ProbeJSONSafe(v);
            v = d[(__bridge NSString *)kSecCodeInfoEntitlementsDict];
            if (v) out[@"entitlements"] = ProbeJSONSafe(v);
            v = d[(__bridge NSString *)kSecCodeInfoFlags];
            if (v) out[@"cs_flags"] = ProbeJSONSafe(v);
            v = d[(__bridge NSString *)kSecCodeInfoDesignatedRequirement];
            if (v) out[@"designated_requirement"] = [v isKindOfClass:[NSString class]] ? v : [v description];
            v = d[(__bridge NSString *)kSecCodeInfoUnique];
            if ([v isKindOfClass:[NSData class]]) out[@"cdhash_hex"] = ProbeHexFromData(v);
            v = d[(__bridge NSString *)kSecCodeInfoCertificates];
            if ([v isKindOfClass:[NSArray class]]) {
                NSMutableArray *certs = [NSMutableArray array];
                for (id item in (NSArray *)v) {
                    if (CFGetTypeID((__bridge CFTypeRef)item) == SecCertificateGetTypeID()) {
                        CFStringRef summary = SecCertificateCopySubjectSummary((__bridge SecCertificateRef)item);
                        if (summary) {
                            [certs addObject:(__bridge_transfer NSString *)summary];
                        }
                    }
                }
                out[@"certificates"] = certs;
            }
            CFRelease(info);
        } else {
            out[@"signing_info_error"] = @((int)st2);
        }
        CFRelease(code);
    } else {
        out[@"signing_info_error"] = @((int)status);
    }

    NSString *profilePath = [bundle.bundlePath stringByAppendingPathComponent:@"embedded.mobileprovision"];
    NSData *profile = [NSData dataWithContentsOfFile:profilePath];
    if (profile.length) {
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
                out[@"provisioning_profile"] = pout;
            }
        }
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
