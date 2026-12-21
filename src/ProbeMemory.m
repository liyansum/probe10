#import "Probe.h"
#import <mach/mach.h>
#import <mach/mach_vm.h>
#import <mach/vm_region.h>
#import <mach-o/dyld.h>
#import <dlfcn.h>
#import <string.h>
#import <stdlib.h>
#import <errno.h>
#if __has_include(<libkern/OSCacheControl.h>)
#import <libkern/OSCacheControl.h>
#endif

typedef void (^ProbeRegionVisitor)(uint64_t start, uint64_t size, vm_prot_t prot, vm_prot_t maxprot);

static NSString *ProbeProtString(vm_prot_t p) {
    char c[4];
    c[0] = (p & VM_PROT_READ) ? 'r' : '-';
    c[1] = (p & VM_PROT_WRITE) ? 'w' : '-';
    c[2] = (p & VM_PROT_EXECUTE) ? 'x' : '-';
    c[3] = 0;
    return [NSString stringWithUTF8String:c];
}

// Walk the VM map, descending into submaps when the kernel reports one.
static void ProbeEnumerateRegions(ProbeRegionVisitor visitor) {
    mach_vm_address_t addr = 0;
    int guard = 0;
    while (guard++ < 500000) {
        mach_vm_address_t a = addr;
        mach_vm_size_t size = 0;
        natural_t depth = 0;
        vm_region_submap_info_data_64_t info;
        mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
        kern_return_t kr = KERN_FAILURE;
        for (int hop = 0; hop < 8; hop++) {
            a = addr;
            size = 0;
            count = VM_REGION_SUBMAP_INFO_COUNT_64;
            kr = mach_vm_region_recurse(mach_task_self(), &a, &size, &depth,
                                        (vm_region_recurse_info_t)&info, &count);
            if (kr != KERN_SUCCESS) break;
            if (!info.is_submap || size == 0) break;
            depth += 1;
        }
        if (kr != KERN_SUCCESS || size == 0) break;
        if (info.is_submap) {
            uint64_t next = (uint64_t)a + (uint64_t)size;
            if (next <= addr) break;
            addr = next;
            continue;
        }
        visitor((uint64_t)a, (uint64_t)size, info.protection, info.max_protection);
        uint64_t next = (uint64_t)a + (uint64_t)size;
        if (next <= addr) next = addr + 1;
        addr = next;
    }
}

NSDictionary *ProbeRegionInfoAt(uint64_t addr) {
    mach_vm_address_t a = addr;
    mach_vm_size_t size = 0;
    natural_t depth = 0;
    vm_region_submap_info_data_64_t info;
    kern_return_t kr = KERN_FAILURE;
    for (int hop = 0; hop < 8; hop++) {
        a = addr;
        size = 0;
        depth = 0;
        mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
        kr = mach_vm_region_recurse(mach_task_self(), &a, &size, &depth,
                                    (vm_region_recurse_info_t)&info, &count);
        if (kr != KERN_SUCCESS) return nil;
        if (!info.is_submap) break;
        depth += 1;
    }
    if (kr != KERN_SUCCESS || info.is_submap || size == 0) return nil;
    return @{
        @"start": @((uint64_t)a),
        @"size": @((uint64_t)size),
        @"prot": @(info.protection),
        @"maxprot": @(info.max_protection),
    };
}

BOOL ProbeReadMemory(uint64_t addr, void *buf, size_t len) {
    mach_vm_size_t out = 0;
    kern_return_t kr = mach_vm_read_overwrite(mach_task_self(),
                                              (mach_vm_address_t)addr,
                                              (mach_vm_size_t)len,
                                              (mach_vm_address_t)(uintptr_t)buf,
                                              &out);
    return kr == KERN_SUCCESS && out == len;
}

static BOOL ProbeWriteRange(uint64_t addr, const uint8_t *bytes, size_t len, NSString **errOut) {
    size_t done = 0;
    while (done < len) {
        uint64_t cur = addr + done;
        uint64_t page = cur & ~0xFFFULL;
        size_t pageOff = (size_t)(cur - page);
        size_t chunk = MIN((size_t)(4096 - pageOff), len - done);

        NSDictionary *ri = ProbeRegionInfoAt(cur);
        if (!ri) {
            if (errOut) *errOut = [NSString stringWithFormat:@"unmapped address 0x%llx", (unsigned long long)cur];
            return NO;
        }
        uint64_t rstart = [ri[@"start"] unsignedLongLongValue];
        uint64_t rsize = [ri[@"size"] unsignedLongLongValue];
        vm_prot_t prot = (vm_prot_t)[ri[@"prot"] intValue];
        BOOL changed = NO;
        uint64_t pstart = rstart;
        uint64_t psize = rsize;

        if (!(prot & VM_PROT_WRITE)) {
            kern_return_t kr = mach_vm_protect(mach_task_self(),
                                               (mach_vm_address_t)rstart,
                                               (mach_vm_size_t)rsize,
                                               FALSE,
                                               prot | VM_PROT_WRITE | VM_PROT_COPY);
            if (kr != KERN_SUCCESS) {
                pstart = page;
                psize = 4096;
                kr = mach_vm_protect(mach_task_self(),
                                     (mach_vm_address_t)pstart,
                                     (mach_vm_size_t)psize,
                                     FALSE,
                                     prot | VM_PROT_WRITE | VM_PROT_COPY);
                if (kr != KERN_SUCCESS) {
                    if (errOut) *errOut = [NSString stringWithFormat:@"vm_protect failed (kr=%d) at 0x%llx", kr, (unsigned long long)cur];
                    return NO;
                }
            }
            changed = YES;
        }

        memcpy((void *)(uintptr_t)cur, bytes + done, chunk);

        if (changed) {
            mach_vm_protect(mach_task_self(),
                            (mach_vm_address_t)pstart,
                            (mach_vm_size_t)psize,
                            FALSE,
                            prot);
        }
        if (prot & VM_PROT_EXECUTE) {
#if __has_include(<libkern/OSCacheControl.h>)
            sys_icache_invalidate((void *)(uintptr_t)cur, chunk);
#endif
        }
        done += chunk;
    }
    return YES;
}

// ---- tool: memory_regions ---------------------------------------------

NSDictionary *ProbeMemoryRegions(NSDictionary *args) {
    NSString *protReq = [ProbeArgString(args, @"prot", @"") lowercaseString];
    NSString *moduleFilter = ProbeArgString(args, @"module", @"");
    NSInteger limit = ProbeArgInt(args, @"limit", 1000, 1, 20000);
    BOOL includeModules = ProbeArgBool(args, @"include_modules", NO);
    uint64_t minSize = 0;
    if (args[@"min_size"] && !ProbeParseU64(args[@"min_size"], &minSize)) {
        return ProbeError(@"invalid min_size");
    }
    vm_prot_t need = 0;
    for (NSUInteger i = 0; i < protReq.length; i++) {
        unichar c = [protReq characterAtIndex:i];
        if (c == 'r') need |= VM_PROT_READ;
        else if (c == 'w') need |= VM_PROT_WRITE;
        else if (c == 'x') need |= VM_PROT_EXECUTE;
    }

    NSMutableArray *regions = [NSMutableArray array];
    __block NSInteger total = 0;
    __block BOOL truncated = NO;

    ProbeEnumerateRegions(^(uint64_t start, uint64_t size, vm_prot_t prot, vm_prot_t maxprot) {
        total++;
        if ((prot & need) != need) return;
        if (size < minSize) return;
        NSString *modName = nil;
        if (includeModules || moduleFilter.length) {
            NSDictionary *mi = ProbeModuleForAddress(start);
            modName = [mi[@"name"] isKindOfClass:[NSString class]] ? mi[@"name"] : nil;
            if (moduleFilter.length) {
                if (!modName || [modName rangeOfString:moduleFilter options:NSCaseInsensitiveSearch].location == NSNotFound) return;
            }
        }
        if ((NSInteger)regions.count >= limit) { truncated = YES; return; }
        NSMutableDictionary *d = [NSMutableDictionary dictionary];
        d[@"start"] = ProbeHexU64(start);
        d[@"end"] = ProbeHexU64(start + size);
        d[@"size"] = @(size);
        d[@"prot"] = ProbeProtString(prot);
        d[@"max_prot"] = ProbeProtString(maxprot);
        if (modName) d[@"module"] = modName;
        [regions addObject:d];
    });

    return @{
        @"total_regions": @(total),
        @"returned": @(regions.count),
        @"truncated": @(truncated),
        @"regions": regions,
    };
}

// ---- tool: memory_read ------------------------------------------------

NSDictionary *ProbeMemoryRead(NSDictionary *args) {
    uint64_t addr = 0;
    if (!ProbeParseU64(args[@"address"], &addr)) {
        return ProbeError(@"address is required (hex string like 0x104000000, or integer)");
    }
    NSInteger reqSize = ProbeArgInt(args, @"size", 64, 1, 1048576);
    BOOL truncated = NO;
    NSInteger size = reqSize;
    if (size > 65536) { size = 65536; truncated = YES; }

    NSMutableData *data = [NSMutableData dataWithLength:(NSUInteger)size];
    if (!data) return ProbeError(@"out of memory");
    if (!ProbeReadMemory(addr, data.mutableBytes, (size_t)size)) {
        return ProbeError(@"cannot read %ld bytes at 0x%llx (unmapped or unreadable)", (long)size, (unsigned long long)addr);
    }

    const uint8_t *b = data.bytes;
    NSMutableString *hex = [NSMutableString stringWithCapacity:(NSUInteger)size * 3];
    NSMutableString *ascii = [NSMutableString stringWithCapacity:(NSUInteger)size];
    for (NSInteger i = 0; i < size; i++) {
        if (i) [hex appendString:@" "];
        [hex appendFormat:@"%02x", b[i]];
        [ascii appendFormat:@"%c", (b[i] >= 0x20 && b[i] < 0x7f) ? (char)b[i] : '.'];
    }
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    out[@"address"] = ProbeHexU64(addr);
    out[@"size"] = @(size);
    out[@"hex"] = hex;
    out[@"ascii"] = ascii;
    if (truncated) {
        out[@"truncated"] = @YES;
        out[@"requested_size"] = @(reqSize);
    }
    return out;
}

// ---- tool: memory_write -----------------------------------------------

static NSData *ProbeParseHexBytes(NSString *input, NSString * _Nullable *errOut) {
    NSMutableString *s = [input mutableCopy];
    [s replaceOccurrencesOfString:@"0x" withString:@"" options:NSCaseInsensitiveSearch range:NSMakeRange(0, s.length)];
    NSCharacterSet *strip = [NSCharacterSet characterSetWithCharactersInString:@" \t\r\n,;:-"];
    s = [[s componentsSeparatedByCharactersInSet:strip] componentsJoinedByString:@""].mutableCopy;
    if (s.length == 0) { if (errOut) *errOut = @"hex string is empty"; return nil; }
    if ((s.length % 2) != 0) { if (errOut) *errOut = @"hex string has odd number of digits"; return nil; }
    NSMutableData *out = [NSMutableData dataWithLength:s.length / 2];
    uint8_t *p = out.mutableBytes;
    for (NSUInteger i = 0; i < s.length; i += 2) {
        NSString *pair = [s substringWithRange:NSMakeRange(i, 2)];
        unsigned int v = 0;
        NSScanner *sc = [NSScanner scannerWithString:pair];
        if (![sc scanHexInt:&v] || !sc.isAtEnd) {
            if (errOut) *errOut = [NSString stringWithFormat:@"invalid hex: %@", pair];
            return nil;
        }
        *p++ = (uint8_t)v;
    }
    return out;
}

NSDictionary *ProbeMemoryWrite(NSDictionary *args) {
    uint64_t addr = 0;
    if (!ProbeParseU64(args[@"address"], &addr)) {
        return ProbeError(@"address is required");
    }
    NSData *data = nil;
    NSString *hexStr = ProbeArgString(args, @"hex", nil);
    NSString *text = ProbeArgString(args, @"text", nil);
    if (hexStr != nil) {
        NSString *err = nil;
        data = ProbeParseHexBytes(hexStr, &err);
        if (!data) return ProbeError(@"hex: %@", err ?: @"bad input");
    } else if (text != nil) {
        data = [text dataUsingEncoding:NSUTF8StringEncoding];
        if (!data) return ProbeError(@"text encoding failed");
    } else {
        return ProbeError(@"hex or text is required");
    }
    if (data.length == 0) return ProbeError(@"nothing to write");
    if (data.length > 16 * 1024 * 1024) return ProbeError(@"payload too large");

    NSString *werr = nil;
    if (!ProbeWriteRange(addr, data.bytes, data.length, &werr)) {
        return ProbeError(@"write failed at 0x%llx: %@", (unsigned long long)addr, werr ?: @"unknown");
    }
    BOOL verify = ProbeArgBool(args, @"verify", YES);
    BOOL verified = NO;
    if (verify) {
        NSMutableData *rb = [NSMutableData dataWithLength:data.length];
        if (ProbeReadMemory(addr, rb.mutableBytes, data.length)) {
            verified = [rb isEqualToData:data];
        }
    }
    return @{
        @"address": ProbeHexU64(addr),
        @"bytes_written": @(data.length),
        @"verified": @(verify ? verified : NO),
        @"verify_skipped": @(!verify),
    };
}

// ---- tool: memory_search ----------------------------------------------

static BOOL ProbeMatchAt(const uint8_t *p, const uint8_t *pat, const uint8_t *mask, size_t n) {
    if (mask) {
        for (size_t i = 0; i < n; i++) {
            if ((p[i] & mask[i]) != pat[i]) return NO;
        }
        return YES;
    }
    if (n == 1) return p[0] == pat[0];
    if (n == 2) { uint16_t a, b; memcpy(&a, p, 2); memcpy(&b, pat, 2); return a == b; }
    if (n == 4) { uint32_t a, b; memcpy(&a, p, 4); memcpy(&b, pat, 4); return a == b; }
    if (n == 8) { uint64_t a, b; memcpy(&a, p, 8); memcpy(&b, pat, 8); return a == b; }
    return memcmp(p, pat, n) == 0;
}

static void ProbeScanChunk(const uint8_t *buf, size_t n, uint64_t base,
                           const uint8_t *pat, const uint8_t *mask, size_t plen,
                           size_t align, NSMutableArray *matches, NSUInteger limit,
                           BOOL *limitReached) {
    if (n < plen) return;
    size_t last = n - plen;
    size_t i = 0;
    if (align > 1) {
        uint64_t rem = (base % align);
        if (rem) i = (size_t)(align - rem);
    }
    for (; i <= last; i += align) {
        if (ProbeMatchAt(buf + i, pat, mask, plen)) {
            uint64_t addr = base + i;
            NSMutableDictionary *m = [NSMutableDictionary dictionary];
            m[@"address"] = ProbeHexU64(addr);
            NSDictionary *mi = ProbeModuleForAddress(addr);
            if (mi) {
                m[@"module"] = mi[@"name"] ?: @"";
                m[@"module_offset"] = mi[@"offset"] ?: @"";
            }
            [matches addObject:m];
            if (matches.count >= limit) { *limitReached = YES; return; }
        }
    }
}

static NSData *ProbeParsePatternHex(NSString *input, NSData * _Nullable *outMask) {
    NSMutableString *s = [input mutableCopy];
    [s replaceOccurrencesOfString:@"0x" withString:@"" options:NSCaseInsensitiveSearch range:NSMakeRange(0, s.length)];
    NSCharacterSet *strip = [NSCharacterSet characterSetWithCharactersInString:@" \t\r\n,;:-"];
    s = [[s componentsSeparatedByCharactersInSet:strip] componentsJoinedByString:@""].mutableCopy;
    if (s.length == 0 || (s.length % 2) != 0) return nil;

    NSMutableData *val = [NSMutableData dataWithLength:s.length / 2];
    NSMutableData *mask = [NSMutableData dataWithLength:s.length / 2];
    uint8_t *vp = val.mutableBytes;
    uint8_t *mp = mask.mutableBytes;
    for (NSUInteger i = 0; i < s.length; i += 2) {
        unichar c1 = [s characterAtIndex:i];
        unichar c2 = [s characterAtIndex:i + 1];
        if ((c1 == '?' || c1 == '*') && (c2 == '?' || c2 == '*')) {
            *vp++ = 0; *mp++ = 0; continue;
        }
        NSString *pair = [s substringWithRange:NSMakeRange(i, 2)];
        unsigned int v = 0;
        NSScanner *sc = [NSScanner scannerWithString:pair];
        if (![sc scanHexInt:&v] || !sc.isAtEnd) return nil;
        *vp++ = (uint8_t)v; *mp++ = 0xFF;
    }
    if (outMask) *outMask = mask;
    return val;
}

NSDictionary *ProbeMemorySearch(NSDictionary *args) {
    NSString *type = [ProbeArgString(args, @"type", @"bytes") lowercaseString];
    NSString *valueStr = nil;
    id rawValue = args[@"value"];
    if ([rawValue isKindOfClass:[NSString class]]) valueStr = rawValue;
    else if ([rawValue isKindOfClass:[NSNumber class]]) valueStr = [rawValue stringValue];
    if (valueStr == nil || valueStr.length == 0) {
        return ProbeError(@"value is required");
    }

    NSMutableData *patData = nil;
    NSMutableData *maskData = nil;
    size_t align = (size_t)ProbeArgInt(args, @"alignment", 1, 1, 4096);
    BOOL isNumeric = NO;

    if ([type isEqualToString:@"bytes"] || [type isEqualToString:@"hex"]) {
        NSData *mask = nil;
        patData = [ProbeParsePatternHex(valueStr, &mask) mutableCopy];
        if (!patData) return ProbeError(@"invalid hex pattern for type=bytes (use hex bytes, ?? for wildcard)");
        maskData = [mask mutableCopy];
    } else if ([type isEqualToString:@"ascii"] || [type isEqualToString:@"utf8"]) {
        NSData *d = [valueStr dataUsingEncoding:NSUTF8StringEncoding];
        if (!d.length) return ProbeError(@"cannot encode value as UTF-8");
        patData = [d mutableCopy];
    } else if ([type isEqualToString:@"utf16le"] || [type isEqualToString:@"utf16be"]) {
        NSStringEncoding enc = [type isEqualToString:@"utf16le"] ? NSUTF16LittleEndianStringEncoding : NSUTF16BigEndianStringEncoding;
        NSData *d = [valueStr dataUsingEncoding:enc];
        if (!d.length) return ProbeError(@"cannot encode value as UTF-16");
        patData = [d mutableCopy];
    } else if ([type isEqualToString:@"float"] || [type isEqualToString:@"double"] ||
               [type isEqualToString:@"int8"] || [type isEqualToString:@"int16"] ||
               [type isEqualToString:@"int32"] || [type isEqualToString:@"int64"] ||
               [type isEqualToString:@"uint8"] || [type isEqualToString:@"uint16"] ||
               [type isEqualToString:@"uint32"] || [type isEqualToString:@"uint64"]) {
        isNumeric = YES;
        size_t esize = 4;
        BOOL isFloat = NO, isSigned = YES;
        if ([type isEqualToString:@"float"]) { esize = 4; isFloat = YES; }
        else if ([type isEqualToString:@"double"]) { esize = 8; isFloat = YES; }
        else if ([type hasSuffix:@"8"]) { esize = 1; }
        else if ([type hasSuffix:@"16"]) { esize = 2; }
        else if ([type hasSuffix:@"32"]) { esize = 4; }
        else if ([type hasSuffix:@"64"]) { esize = 8; }
        isSigned = [type hasPrefix:@"int"];

        uint8_t tmp[8] = {0};
        NSString *err = nil;
        if (isFloat) {
            const char *cs = valueStr.UTF8String;
            char *endp = NULL;
            double dv = strtod(cs, &endp);
            if (!endp || *endp != 0) { err = @"invalid float value"; }
            else if (esize == 4) { float f = (float)dv; memcpy(tmp, &f, 4); }
            else { memcpy(tmp, &dv, 8); }
        } else {
            const char *cs = valueStr.UTF8String;
            char *endp = NULL;
            errno = 0;
            if (isSigned) {
                long long sv = strtoll(cs, &endp, 0);
                if (errno || !endp || *endp != 0) err = @"invalid integer value";
                else {
                    long long lo = -(1LL << (esize * 8 - 1));
                    long long hi = (esize == 8) ? INT64_MAX : ((1LL << (esize * 8 - 1)) - 1);
                    if (sv < lo || sv > hi) err = @"integer out of range for type";
                    else {
                        uint64_t uv = (uint64_t)sv;
                        memcpy(tmp, &uv, esize);
                    }
                }
            } else {
                unsigned long long uv = strtoull(cs, &endp, 0);
                if (errno || !endp || *endp != 0) err = @"invalid unsigned integer value";
                else {
                    unsigned long long hi = (esize == 8) ? UINT64_MAX : ((1ULL << (esize * 8)) - 1);
                    if (uv > hi) err = @"unsigned integer out of range for type";
                    else memcpy(tmp, &uv, esize);
                }
            }
        }
        if (err) return ProbeError(@"%@", err);
        NSString *endian = [ProbeArgString(args, @"endian", @"little") lowercaseString];
        if ([endian isEqualToString:@"big"] && esize > 1) {
            uint8_t rev[8];
            for (size_t i = 0; i < esize; i++) rev[i] = tmp[esize - 1 - i];
            memcpy(tmp, rev, esize);
        }
        patData = [[NSMutableData alloc] initWithBytes:tmp length:esize];
        if (align == 1) align = 1; // default stays 1; caller may pass alignment=4/8
    } else {
        return ProbeError(@"unknown type: %@", type);
    }

    NSString *maskStr = ProbeArgString(args, @"mask", nil);
    if (maskStr.length && !isNumeric) {
        NSData *m = ProbeParsePatternHex(maskStr, NULL);
        if (!m || m.length != patData.length) return ProbeError(@"mask must be hex and same length as pattern");
        maskData = [m mutableCopy];
    }
    if (maskData.length == patData.length) {
        const uint8_t *mp = maskData.bytes;
        uint8_t *vp = patData.mutableBytes;
        for (size_t i = 0; i < patData.length; i++) vp[i] &= mp[i];
    } else {
        maskData = nil;
    }

    const size_t plen = patData.length;
    if (plen == 0) return ProbeError(@"empty pattern");

    uint64_t reqStart = 0, reqEnd = UINT64_MAX;
    if (args[@"start"] && !ProbeParseU64(args[@"start"], &reqStart)) return ProbeError(@"invalid start");
    if (args[@"end"] && !ProbeParseU64(args[@"end"], &reqEnd)) return ProbeError(@"invalid end");
    BOOL writableOnly = ProbeArgBool(args, @"writable_only", NO);
    NSString *protReq = [ProbeArgString(args, @"prot", @"r") lowercaseString];
    vm_prot_t need = 0;
    for (NSUInteger i = 0; i < protReq.length; i++) {
        unichar c = [protReq characterAtIndex:i];
        if (c == 'r') need |= VM_PROT_READ;
        else if (c == 'w') need |= VM_PROT_WRITE;
        else if (c == 'x') need |= VM_PROT_EXECUTE;
    }
    if (writableOnly) need |= VM_PROT_WRITE;
    if (!(need & VM_PROT_READ)) need |= VM_PROT_READ;

    NSInteger limit = ProbeArgInt(args, @"limit", 100, 1, 5000);
    NSMutableArray *matches = [NSMutableArray array];
    __block BOOL limitReached = NO;
    __block uint64_t scanned = 0;
    NSDate *t0 = [NSDate date];

    const size_t chunkSize = 1 << 20;
    uint8_t *buf = malloc(chunkSize + 16);
    if (!buf) return ProbeError(@"out of memory");

    ProbeEnumerateRegions(^(uint64_t start, uint64_t size, vm_prot_t prot, vm_prot_t maxprot) {
        if (limitReached) return;
        if ((prot & need) != need) return;
        uint64_t rstart = MAX(start, reqStart);
        uint64_t rend = MIN(start + size, reqEnd);
        if (rend <= rstart) return;

        uint64_t pos = rstart;
        while (pos < rend && !limitReached) {
            if (rend - pos < plen) break;
            size_t n = (size_t)MIN((uint64_t)chunkSize, rend - pos);
            if (n < plen) break;
            if (ProbeReadMemory(pos, buf, n)) {
                ProbeScanChunk(buf, n, pos, patData.bytes, maskData.bytes, plen, align, matches, (NSUInteger)limit, &limitReached);
                scanned += n;
                uint64_t step = (uint64_t)n - plen + 1;
                if (step == 0) break;
                pos += step;
            } else {
                // unreadable hole: walk page by page
                uint64_t q = pos;
                uint64_t qend = pos + n;
                while (q < qend && !limitReached) {
                    if (qend - q < plen) break;
                    size_t pn = (size_t)MIN(4096ULL + plen - 1, qend - q);
                    if (ProbeReadMemory(q, buf, pn)) {
                        ProbeScanChunk(buf, pn, q, patData.bytes, maskData.bytes, plen, align, matches, (NSUInteger)limit, &limitReached);
                        scanned += pn;
                    }
                    q += 4096;
                }
                pos += n;
            }
        }
    });
    free(buf);

    NSTimeInterval elapsed = -[t0 timeIntervalSinceNow];
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    out[@"type"] = type;
    out[@"pattern_length"] = @(plen);
    out[@"returned"] = @(matches.count);
    out[@"limit_reached"] = @(limitReached);
    out[@"scanned_bytes"] = @(scanned);
    out[@"elapsed_ms"] = @((long long)(elapsed * 1000.0));
    out[@"matches"] = matches;
    return out;
}
