#import "Probe.h"
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach/mach.h>
#import <objc/runtime.h>
#import <malloc/malloc.h>
#import <string.h>
#import <strings.h>
#import <stdlib.h>
#import <limits.h>

// ======================================================================
// Mach-O images
// ======================================================================

static BOOL ProbeModuleRange(uint32_t i, uint64_t *outStart, uint64_t *outSize, const char **outPath) {
    const struct mach_header_64 *hdr = (const struct mach_header_64 *)_dyld_get_image_header(i);
    const char *path = _dyld_get_image_name(i);
    if (!hdr || !path) return NO;
    if (hdr->magic != MH_MAGIC_64) return NO;
    intptr_t slide = _dyld_get_image_vmaddr_slide(i);
    uint64_t base = (uint64_t)(uintptr_t)hdr;
    uint64_t minAddr = UINT64_MAX, maxEnd = 0;
    const struct load_command *lc = (const struct load_command *)(hdr + 1);
    for (uint32_t c = 0; c < hdr->ncmds; c++) {
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (seg->vmsize > 0) {
                uint64_t s = (uint64_t)seg->vmaddr + (uint64_t)slide;
                uint64_t e = s + (uint64_t)seg->vmsize;
                if (s < minAddr) minAddr = s;
                if (e > maxEnd) maxEnd = e;
            }
        }
        if (lc->cmdsize == 0) break;
        lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize);
    }
    uint64_t start = (minAddr != UINT64_MAX) ? minAddr : base;
    if (start > base) start = base;
    if (maxEnd < base) maxEnd = base;
    uint64_t size = (maxEnd > start) ? (maxEnd - start) : 0;
    if (outStart) *outStart = start;
    if (outSize) *outSize = size;
    if (outPath) *outPath = path;
    return YES;
}

NSDictionary *ProbeModuleForAddress(uint64_t addr) {
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        uint64_t start = 0, size = 0;
        const char *path = NULL;
        if (!ProbeModuleRange(i, &start, &size, &path)) continue;
        if (size > 0 && addr >= start && addr < start + size) {
            NSString *p = [NSString stringWithUTF8String:path] ?: @"";
            return @{
                @"name": p.lastPathComponent ?: @"",
                @"path": p,
                @"base": ProbeHexU64(start),
                @"offset": ProbeHexU64(addr - start),
            };
        }
    }
    return nil;
}

NSDictionary *ProbeModuleList(NSDictionary *args) {
    NSString *filter = ProbeArgString(args, @"filter", @"");
    NSInteger limit = ProbeArgInt(args, @"limit", 2000, 1, 10000);
    uint32_t count = _dyld_image_count();
    NSMutableArray *mods = [NSMutableArray array];
    NSInteger matched = 0;
    for (uint32_t i = 0; i < count; i++) {
        uint64_t start = 0, size = 0;
        const char *path = NULL;
        if (!ProbeModuleRange(i, &start, &size, &path)) continue;
        NSString *p = [NSString stringWithUTF8String:path] ?: @"";
        NSString *name = p.lastPathComponent ?: @"";
        if (filter.length) {
            BOOL hit = ([p rangeOfString:filter options:NSCaseInsensitiveSearch].location != NSNotFound) ||
                       ([name rangeOfString:filter options:NSCaseInsensitiveSearch].location != NSNotFound);
            if (!hit) continue;
        }
        matched++;
        if ((NSInteger)mods.count >= limit) continue;
        const struct mach_header_64 *hdr = (const struct mach_header_64 *)_dyld_get_image_header(i);
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        [mods addObject:@{
            @"index": @(i),
            @"name": name,
            @"path": p,
            @"base": ProbeHexU64(start),
            @"header": ProbeHexU64((uint64_t)(uintptr_t)hdr),
            @"slide": ProbeHexU64((uint64_t)slide),
            @"size": @(size),
        }];
    }
    return @{
        @"total_loaded": @(count),
        @"matched": @(matched),
        @"returned": @(mods.count),
        @"truncated": @(matched > (NSInteger)mods.count),
        @"modules": mods,
    };
}

NSDictionary *ProbeAddrInfo(NSDictionary *args) {
    uint64_t addr = 0;
    if (!ProbeParseU64(args[@"address"], &addr)) {
        return ProbeError(@"address is required (hex or integer)");
    }
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    out[@"address"] = ProbeHexU64(addr);
    NSDictionary *ri = ProbeRegionInfoAt(addr);
    if (ri) {
        uint64_t rs = [ri[@"start"] unsignedLongLongValue];
        uint64_t rsz = [ri[@"size"] unsignedLongLongValue];
        vm_prot_t p = (vm_prot_t)[ri[@"prot"] intValue];
        char c[4] = {
            (p & VM_PROT_READ) ? 'r' : '-',
            (p & VM_PROT_WRITE) ? 'w' : '-',
            (p & VM_PROT_EXECUTE) ? 'x' : '-',
            0
        };
        out[@"region"] = @{
            @"start": ProbeHexU64(rs),
            @"end": ProbeHexU64(rs + rsz),
            @"size": @(rsz),
            @"prot": [NSString stringWithUTF8String:c] ?: @"---",
        };
    }
    NSDictionary *mi = ProbeModuleForAddress(addr);
    if (mi) out[@"module"] = mi;
    uint8_t byte = 0;
    out[@"readable"] = @(ProbeReadMemory(addr, &byte, 1));
    return out;
}

// ======================================================================
// Objective-C runtime introspection
// ======================================================================

NSDictionary *ProbeObjcClasses(NSDictionary *args) {
    NSString *filter = ProbeArgString(args, @"filter", @"");
    BOOL useRegex = ProbeArgBool(args, @"regex", NO);
    NSInteger limit = ProbeArgInt(args, @"limit", 200, 1, 5000);

    NSRegularExpression *re = nil;
    if (useRegex && filter.length) {
        re = [NSRegularExpression regularExpressionWithPattern:filter
                                                       options:NSRegularExpressionCaseInsensitive
                                                         error:NULL];
        if (!re) return ProbeError(@"invalid regex: %@", filter);
    }

    int total = objc_getClassList(NULL, 0);
    if (total <= 0) return ProbeError(@"objc_getClassList failed");
    Class *classes = (Class *)malloc(sizeof(Class) * (size_t)total);
    if (!classes) return ProbeError(@"out of memory");
    total = objc_getClassList(classes, total);

    NSMutableArray *matched = [NSMutableArray array];
    NSInteger matchedTotal = 0;
    for (int i = 0; i < total; i++) {
        Class cls = classes[i];
        const char *cname = class_getName(cls);
        if (!cname) continue;
        NSString *name = [NSString stringWithUTF8String:cname];
        if (!name) continue;
        if (filter.length) {
            BOOL hit = YES;
            if (re) {
                hit = [re firstMatchInString:name options:0 range:NSMakeRange(0, name.length)] != nil;
            } else {
                hit = [name rangeOfString:filter options:NSCaseInsensitiveSearch].location != NSNotFound;
            }
            if (!hit) continue;
        }
        matchedTotal++;
        if ((NSInteger)matched.count >= limit) continue;
        Class sup = class_getSuperclass(cls);
        const char *supName = sup ? class_getName(sup) : NULL;
        const char *image = class_getImageName(cls);
        NSMutableDictionary *d = [NSMutableDictionary dictionary];
        d[@"name"] = name;
        d[@"superclass"] = supName ? ([NSString stringWithUTF8String:supName] ?: [NSNull null]) : [NSNull null];
        d[@"image"] = image ? ([NSString stringWithUTF8String:image] ?: @"") : @"";
        [matched addObject:d];
    }
    free(classes);
    return @{
        @"total_classes": @(total),
        @"matched": @(matchedTotal),
        @"returned": @(matched.count),
        @"truncated": @(matchedTotal > (NSInteger)matched.count),
        @"classes": matched,
    };
}

static NSArray *ProbeMethodListForClass(Class target, NSInteger limit, NSInteger *totalOut) {
    unsigned int n = 0;
    Method *list = class_copyMethodList(target, &n);
    if (totalOut) *totalOut = (NSInteger)n;
    NSMutableArray *arr = [NSMutableArray array];
    for (unsigned int i = 0; i < n && (NSInteger)arr.count < limit; i++) {
        SEL sel = method_getName(list[i]);
        const char *types = method_getTypeEncoding(list[i]);
        NSString *selName = sel ? NSStringFromSelector(sel) : @"";
        [arr addObject:@{
            @"selector": selName ?: @"",
            @"types": types ? ([NSString stringWithUTF8String:types] ?: @"") : @"",
            @"imp": ProbeHexU64((uint64_t)(uintptr_t)method_getImplementation(list[i])),
        }];
    }
    if (list) free(list);
    return arr;
}

NSDictionary *ProbeObjcClassInfo(NSDictionary *args) {
    NSString *name = ProbeArgString(args, @"class", nil);
    if (!name.length) return ProbeError(@"class is required");
    Class cls = objc_getClass(name.UTF8String);
    if (!cls) cls = NSClassFromString(name);
    if (!cls) return ProbeError(@"class not found: %@", name);

    BOOL includeClassMethods = ProbeArgBool(args, @"include_class_methods", YES);
    NSInteger methodLimit = ProbeArgInt(args, @"method_limit", 3000, 1, 20000);

    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    const char *cname = class_getName(cls);
    out[@"class"] = cname ? ([NSString stringWithUTF8String:cname] ?: name) : name;
    Class sup = class_getSuperclass(cls);
    const char *sname = sup ? class_getName(sup) : NULL;
    out[@"superclass"] = sname ? ([NSString stringWithUTF8String:sname] ?: [NSNull null]) : [NSNull null];
    NSMutableArray *chain = [NSMutableArray array];
    for (Class c = sup; c && chain.count < 64; c = class_getSuperclass(c)) {
        const char *n = class_getName(c);
        if (!n) break;
        NSString *s = [NSString stringWithUTF8String:n];
        if (!s) break;
        [chain addObject:s];
    }
    out[@"superclass_chain"] = chain;
    const char *image = class_getImageName(cls);
    out[@"image"] = image ? ([NSString stringWithUTF8String:image] ?: @"") : @"";
    out[@"instance_size"] = @(class_getInstanceSize(cls));
    out[@"is_meta"] = @(class_isMetaClass(cls));

    unsigned int pcount = 0;
    Protocol *__unsafe_unretained *protos = class_copyProtocolList(cls, &pcount);
    NSMutableArray *protoNames = [NSMutableArray array];
    for (unsigned int i = 0; i < pcount; i++) {
        const char *pn = protocol_getName(protos[i]);
        if (!pn) continue;
        NSString *s = [NSString stringWithUTF8String:pn];
        if (s) [protoNames addObject:s];
    }
    if (protos) free(protos);
    out[@"protocols"] = protoNames;

    unsigned int icount = 0;
    Ivar *ivars = class_copyIvarList(cls, &icount);
    NSMutableArray *ivarArr = [NSMutableArray array];
    for (unsigned int i = 0; i < icount; i++) {
        const char *in = ivar_getName(ivars[i]);
        const char *it = ivar_getTypeEncoding(ivars[i]);
        [ivarArr addObject:@{
            @"name": in ? ([NSString stringWithUTF8String:in] ?: @"") : @"",
            @"type": it ? ([NSString stringWithUTF8String:it] ?: @"") : @"",
            @"offset": @((long long)ivar_getOffset(ivars[i])),
        }];
    }
    if (ivars) free(ivars);
    out[@"ivars"] = ivarArr;

    unsigned int propCount = 0;
    objc_property_t *props = class_copyPropertyList(cls, &propCount);
    NSMutableArray *propArr = [NSMutableArray array];
    for (unsigned int i = 0; i < propCount; i++) {
        const char *pn = property_getName(props[i]);
        const char *pa = property_getAttributes(props[i]);
        [propArr addObject:@{
            @"name": pn ? ([NSString stringWithUTF8String:pn] ?: @"") : @"",
            @"attributes": pa ? ([NSString stringWithUTF8String:pa] ?: @"") : @"",
        }];
    }
    if (props) free(props);
    out[@"properties"] = propArr;

    NSInteger instTotal = 0;
    NSArray *inst = ProbeMethodListForClass(cls, methodLimit, &instTotal);
    out[@"instance_methods"] = inst;
    out[@"instance_methods_total"] = @(instTotal);

    NSInteger clsTotal = 0;
    NSArray *clsMethods = @[];
    if (includeClassMethods) {
        Class meta = object_getClass(cls);
        clsMethods = ProbeMethodListForClass(meta ?: cls, methodLimit, &clsTotal);
    }
    out[@"class_methods"] = clsMethods;
    out[@"class_methods_total"] = @(clsTotal);
    out[@"methods_truncated"] = @(instTotal > (NSInteger)inst.count || clsTotal > (NSInteger)clsMethods.count);
    return out;
}

static BOOL ProbeMethodNameMatches(const char *selName, const char *needle, NSRegularExpression *re) {
    if (!selName) return NO;
    if (re) {
        NSString *s = [NSString stringWithUTF8String:selName];
        if (!s) return NO;
        return [re firstMatchInString:s options:0 range:NSMakeRange(0, s.length)] != nil;
    }
    size_t n = needle ? strlen(needle) : 0;
    if (n == 0) return YES;
    for (const char *p = selName; *p; p++) {
        if (strncasecmp(p, needle, n) == 0) return YES;
    }
    return NO;
}

NSDictionary *ProbeObjcSearchMethods(NSDictionary *args) {
    NSString *pattern = ProbeArgString(args, @"pattern", @"");
    if (!pattern.length) return ProbeError(@"pattern is required");
    BOOL useRegex = ProbeArgBool(args, @"regex", NO);
    NSString *classFilter = ProbeArgString(args, @"class_filter", @"");
    BOOL includeClassMethods = ProbeArgBool(args, @"include_class_methods", YES);
    NSInteger limit = ProbeArgInt(args, @"limit", 200, 1, 2000);

    NSRegularExpression *re = nil;
    if (useRegex) {
        re = [NSRegularExpression regularExpressionWithPattern:pattern
                                                       options:NSRegularExpressionCaseInsensitive
                                                         error:NULL];
        if (!re) return ProbeError(@"invalid regex: %@", pattern);
    }
    const char *needle = pattern.UTF8String;

    int classCount = objc_getClassList(NULL, 0);
    if (classCount <= 0) return ProbeError(@"objc_getClassList failed");
    Class *classes = (Class *)malloc(sizeof(Class) * (size_t)classCount);
    if (!classes) return ProbeError(@"out of memory");
    classCount = objc_getClassList(classes, classCount);

    NSMutableArray *matches = [NSMutableArray array];
    BOOL truncated = NO;
    for (int i = 0; i < classCount && !truncated; i++) {
        Class cls = classes[i];
        const char *cname = class_getName(cls);
        if (!cname) continue;
        if (classFilter.length) {
            NSString *cn = [NSString stringWithUTF8String:cname];
            if (!cn || [cn rangeOfString:classFilter options:NSCaseInsensitiveSearch].location == NSNotFound) continue;
        }
        Class targets[2] = { cls, includeClassMethods ? object_getClass(cls) : Nil };
        int tcount = includeClassMethods ? 2 : 1;
        for (int t = 0; t < tcount && !truncated; t++) {
            if (!targets[t]) continue;
            unsigned int n = 0;
            Method *list = class_copyMethodList(targets[t], &n);
            for (unsigned int m = 0; m < n; m++) {
                const char *selName = sel_getName(method_getName(list[m]));
                if (!ProbeMethodNameMatches(selName, needle, re)) continue;
                if ((NSInteger)matches.count >= limit) { truncated = YES; break; }
                const char *types = method_getTypeEncoding(list[m]);
                [matches addObject:@{
                    @"class": [NSString stringWithUTF8String:cname] ?: @"",
                    @"meta": @(t == 1),
                    @"selector": selName ? ([NSString stringWithUTF8String:selName] ?: @"") : @"",
                    @"types": types ? ([NSString stringWithUTF8String:types] ?: @"") : @"",
                    @"imp": ProbeHexU64((uint64_t)(uintptr_t)method_getImplementation(list[m])),
                }];
            }
            if (list) free(list);
        }
    }
    free(classes);
    return @{@"returned": @(matches.count), @"truncated": @(truncated), @"matches": matches};
}

NSDictionary *ProbeObjcDump(NSDictionary *args) {
    NSString *filter = ProbeArgString(args, @"filter", @"");
    BOOL useRegex = ProbeArgBool(args, @"regex", NO);
    NSInteger limit = ProbeArgInt(args, @"limit", 30, 1, 500);
    NSInteger methodLimit = ProbeArgInt(args, @"method_limit", 200, 1, 5000);
    BOOL includeClassMethods = ProbeArgBool(args, @"include_class_methods", YES);

    NSDictionary *list = ProbeObjcClasses(@{
        @"filter": filter,
        @"regex": @(useRegex),
        @"limit": @(limit),
    });
    NSArray *classes = [list[@"classes"] isKindOfClass:[NSArray class]] ? list[@"classes"] : @[];
    NSMutableArray *out = [NSMutableArray array];
    for (NSDictionary *c in classes) {
        if (![c isKindOfClass:[NSDictionary class]]) continue;
        NSString *name = c[@"name"];
        if (![name isKindOfClass:[NSString class]]) continue;
        NSDictionary *info = ProbeObjcClassInfo(@{
            @"class": name,
            @"include_class_methods": @(includeClassMethods),
            @"method_limit": @(methodLimit),
        });
        if (info) [out addObject:info];
    }
    return @{
        @"total_classes": list[@"total_classes"] ?: @0,
        @"matched": list[@"matched"] ?: @0,
        @"returned": @(out.count),
        @"classes": out,
    };
}
