#import "Probe.h"
#import <UIKit/UIKit.h>
#import <unistd.h>
#import <stdlib.h>
#import <string.h>

// ======================================================================
// JSON sanitising
// ======================================================================

id ProbeJSONSafe(id obj) {
    if (!obj || obj == [NSNull null]) return [NSNull null];
    if ([obj isKindOfClass:[NSString class]] || [obj isKindOfClass:[NSNumber class]]) return obj;
    if ([obj isKindOfClass:[NSData class]]) {
        NSData *d = (NSData *)obj;
        return @{
            @"__data_base64__": [d base64EncodedStringWithOptions:0],
            @"length": @(d.length),
        };
    }
    if ([obj isKindOfClass:[NSDate class]]) {
        return @{@"__date__": @([(NSDate *)obj timeIntervalSince1970])};
    }
    if ([obj isKindOfClass:[NSURL class]]) {
        return [(NSURL *)obj absoluteString] ?: @"";
    }
    if ([obj isKindOfClass:[NSArray class]]) {
        NSArray *src = (NSArray *)obj;
        NSMutableArray *out = [NSMutableArray arrayWithCapacity:src.count];
        for (id v in src) [out addObject:ProbeJSONSafe(v)];
        return out;
    }
    if ([obj isKindOfClass:[NSSet class]]) {
        return ProbeJSONSafe([(NSSet *)obj allObjects]);
    }
    if ([obj isKindOfClass:[NSDictionary class]]) {
        NSDictionary *src = (NSDictionary *)obj;
        NSMutableDictionary *out = [NSMutableDictionary dictionaryWithCapacity:src.count];
        for (id k in src) {
            NSString *key = [k isKindOfClass:[NSString class]] ? (NSString *)k : [k description];
            if (!key) key = @"?";
            out[key] = ProbeJSONSafe(src[k]);
        }
        return out;
    }
    return [obj description] ?: @"";
}

// ======================================================================
// Path helpers
// ======================================================================

static NSString *ProbeResolvePath(NSString *p) {
    if (![p isKindOfClass:[NSString class]] || p.length == 0) return NSHomeDirectory();
    NSString *expanded = [p stringByExpandingTildeInPath];
    if (![expanded isAbsolutePath]) {
        expanded = [NSHomeDirectory() stringByAppendingPathComponent:expanded];
    }
    return [expanded stringByStandardizingPath];
}

static NSString *ProbeOctalMode(NSNumber *modeNum) {
    if (!modeNum) return @"";
    return [NSString stringWithFormat:@"%04o", [modeNum unsignedIntValue] & 07777];
}

// ======================================================================
// fs_list
// ======================================================================

static void ProbeListDir(NSString *dir, NSInteger depth, NSInteger maxDepth,
                         NSInteger *count, NSInteger limit, BOOL showHidden,
                         NSFileManager *fm, NSMutableArray *out, BOOL *truncated) {
    NSError *err = nil;
    NSArray<NSString *> *items = [fm contentsOfDirectoryAtPath:dir error:&err];
    if (!items) return;
    NSArray<NSString *> *sorted = [items sortedArrayUsingComparator:^NSComparisonResult(NSString *a, NSString *b) {
        return [a localizedCaseInsensitiveCompare:b];
    }];
    for (NSString *name in sorted) {
        if (!showHidden && [name hasPrefix:@"."]) continue;
        if (*count >= limit) { *truncated = YES; return; }
        NSString *full = [dir stringByAppendingPathComponent:name];
        NSDictionary *attrs = [fm attributesOfItemAtPath:full error:NULL];
        if (!attrs) continue;
        NSString *type = attrs[NSFileType] ?: @"";
        BOOL isDir = [type isEqualToString:NSFileTypeDirectory];
        BOOL isLink = [type isEqualToString:NSFileTypeSymbolicLink];
        NSMutableDictionary *d = [NSMutableDictionary dictionary];
        d[@"name"] = name;
        d[@"path"] = full;
        if (isLink) {
            NSString *dest = [fm destinationOfSymbolicLinkAtPath:full error:NULL];
            BOOL targetDir = NO;
            [fm fileExistsAtPath:[full stringByResolvingSymlinksInPath] isDirectory:&targetDir];
            d[@"type"] = targetDir ? @"dir" : @"file";
            d[@"symlink"] = @YES;
            d[@"target"] = dest ?: @"";
            d[@"size"] = @0;
        } else if (isDir) {
            d[@"type"] = @"dir";
            d[@"size"] = @0;
        } else {
            d[@"type"] = @"file";
            d[@"size"] = @(attrs[NSFileSize] ? [attrs[NSFileSize] unsignedLongLongValue] : 0);
            if (attrs[NSFileModificationDate]) d[@"modified"] = @([attrs[NSFileModificationDate] timeIntervalSince1970]);
        }
        [out addObject:d];
        (*count)++;
        if (isDir && !isLink && depth < maxDepth && *count < limit) {
            ProbeListDir(full, depth + 1, maxDepth, count, limit, showHidden, fm, out, truncated);
            if (*truncated) return;
        }
    }
}

NSDictionary *ProbeFSList(NSDictionary *args) {
    NSString *rawPath = ProbeArgString(args, @"path", nil);
    NSString *path = ProbeResolvePath(rawPath);
    NSInteger depth = ProbeArgInt(args, @"depth", 1, 1, 8);
    NSInteger limit = ProbeArgInt(args, @"limit", 200, 1, 5000);
    BOOL showHidden = ProbeArgBool(args, @"show_hidden", YES);
    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL isDir = NO;
    if (![fm fileExistsAtPath:path isDirectory:&isDir]) return ProbeError(@"path not found: %@", path);
    if (!isDir) return ProbeError(@"not a directory: %@", path);

    NSMutableArray *out = [NSMutableArray array];
    NSInteger count = 0;
    BOOL truncated = NO;
    ProbeListDir(path, 1, depth, &count, limit, showHidden, fm, out, &truncated);
    return @{
        @"path": path,
        @"returned": @(out.count),
        @"truncated": @(truncated),
        @"entries": out,
    };
}

// ======================================================================
// fs_stat
// ======================================================================

NSDictionary *ProbeFSStat(NSDictionary *args) {
    NSString *path = ProbeResolvePath(ProbeArgString(args, @"path", nil));
    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL isDir = NO;
    if (![fm fileExistsAtPath:path isDirectory:&isDir]) {
        return @{@"path": path, @"exists": @NO};
    }
    NSDictionary *attrs = [fm attributesOfItemAtPath:path error:NULL] ?: @{};
    NSMutableDictionary *d = [NSMutableDictionary dictionary];
    d[@"path"] = path;
    d[@"exists"] = @YES;
    d[@"is_dir"] = @(isDir);
    d[@"type"] = attrs[NSFileType] ?: @"";
    d[@"size"] = attrs[NSFileSize] ? attrs[NSFileSize] : @0;
    d[@"posix_mode"] = ProbeOctalMode(attrs[NSFilePosixPermissions]);
    if (attrs[NSFileOwnerAccountName]) d[@"owner"] = attrs[NSFileOwnerAccountName];
    if (attrs[NSFileGroupOwnerAccountName]) d[@"group"] = attrs[NSFileGroupOwnerAccountName];
    if (attrs[NSFileModificationDate]) d[@"modified"] = @([attrs[NSFileModificationDate] timeIntervalSince1970]);
    if (attrs[NSFileCreationDate]) d[@"created"] = @([attrs[NSFileCreationDate] timeIntervalSince1970]);
    if ([attrs[NSFileType] isEqualToString:NSFileTypeSymbolicLink]) {
        NSString *dest = [fm destinationOfSymbolicLinkAtPath:path error:NULL];
        d[@"link_target"] = dest ?: @"";
    }
    return d;
}

// ======================================================================
// fs_read
// ======================================================================

static BOOL ProbeLooksText(NSData *data) {
    const uint8_t *b = data.bytes;
    NSUInteger n = data.length;
    if (n == 0) return YES;
    NSUInteger bad = 0;
    for (NSUInteger i = 0; i < n; i++) {
        uint8_t c = b[i];
        if (c == 0) return NO;
        if (c < 0x20 && c != '\n' && c != '\r' && c != '\t') bad++;
    }
    return (bad * 50) <= n; // <= 2% control chars
}

static NSString *ProbeHexString(NSData *data) {
    const uint8_t *b = data.bytes;
    NSMutableString *s = [NSMutableString stringWithCapacity:data.length * 2];
    for (NSUInteger i = 0; i < data.length; i++) [s appendFormat:@"%02x", b[i]];
    return s;
}

NSDictionary *ProbeFSRead(NSDictionary *args) {
    NSString *rawPath = ProbeArgString(args, @"path", nil);
    if (!rawPath.length) return ProbeError(@"path is required");
    NSString *path = ProbeResolvePath(rawPath);
    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL isDir = NO;
    if (![fm fileExistsAtPath:path isDirectory:&isDir]) return ProbeError(@"not found: %@", path);
    if (isDir) return ProbeError(@"is a directory: %@", path);

    NSDictionary *attrs = [fm attributesOfItemAtPath:path error:NULL];
    unsigned long long fileSize = attrs[NSFileSize] ? [attrs[NSFileSize] unsignedLongLongValue] : 0;
    uint64_t offset = 0;
    if (args[@"offset"] != nil && !ProbeParseU64(args[@"offset"], &offset)) return ProbeError(@"invalid offset");
    if (offset > fileSize) offset = fileSize;
    unsigned long long remain = fileSize - offset;
    NSInteger want = ProbeArgInt(args, @"length", -1, -1, 4194304);
    unsigned long long toRead = (want < 0) ? MIN(remain, 1048576ULL) : MIN((unsigned long long)want, remain);
    if (toRead > 4194304ULL) toRead = 4194304ULL;

    NSFileHandle *fh = [NSFileHandle fileHandleForReadingAtPath:path];
    if (!fh) return ProbeError(@"cannot open: %@", path);
    @try { [fh seekToFileOffset:offset]; } @catch (NSException *e) {
        [fh closeFile];
        return ProbeError(@"seek failed: %@", e.reason ?: @"");
    }
    NSData *data = nil;
    @try { data = [fh readDataOfLength:(NSUInteger)toRead]; } @catch (__unused NSException *e) {}
    [fh closeFile];
    if (!data) return ProbeError(@"read failed: %@", path);

    NSString *enc = [ProbeArgString(args, @"encoding", @"auto") lowercaseString];
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    out[@"path"] = path;
    out[@"file_size"] = @(fileSize);
    out[@"offset"] = @(offset);
    out[@"length"] = @(data.length);
    out[@"truncated"] = @(offset + data.length < fileSize);

    if ([enc isEqualToString:@"base64"]) {
        out[@"encoding"] = @"base64";
        out[@"content"] = [data base64EncodedStringWithOptions:0];
    } else if ([enc isEqualToString:@"hex"]) {
        out[@"encoding"] = @"hex";
        out[@"content"] = ProbeHexString(data);
    } else if ([enc isEqualToString:@"utf8"]) {
        NSString *t = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        out[@"encoding"] = @"utf8";
        out[@"content"] = t ?: @"";
        if (!t) out[@"decode_error"] = @YES;
    } else {
        BOOL looksText = ProbeLooksText(data);
        NSString *t = looksText ? [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] : nil;
        if (looksText && t) {
            out[@"encoding"] = @"utf8";
            out[@"content"] = t;
        } else {
            out[@"encoding"] = @"base64";
            out[@"content"] = [data base64EncodedStringWithOptions:0];
        }
    }
    return out;
}

// ======================================================================
// fs_write / fs_delete
// ======================================================================

NSDictionary *ProbeFSWrite(NSDictionary *args) {
    NSString *rawPath = ProbeArgString(args, @"path", nil);
    if (!rawPath.length) return ProbeError(@"path is required");
    NSString *path = ProbeResolvePath(rawPath);
    NSString *b64 = ProbeArgString(args, @"content_base64", nil);
    NSString *text = ProbeArgString(args, @"content_text", nil);
    NSData *data = nil;
    if (b64 != nil) {
        if (b64.length) {
            data = [[NSData alloc] initWithBase64EncodedString:b64 options:NSDataBase64DecodingIgnoreUnknownCharacters];
        } else {
            data = [NSData data];
        }
        if (!data) return ProbeError(@"invalid content_base64");
    } else if (text != nil) {
        data = [text dataUsingEncoding:NSUTF8StringEncoding];
        if (!data) return ProbeError(@"text encoding failed");
    } else {
        return ProbeError(@"content_text or content_base64 is required");
    }

    BOOL append = ProbeArgBool(args, @"append", NO);
    BOOL mkdir = ProbeArgBool(args, @"mkdir", YES);
    NSFileManager *fm = [NSFileManager defaultManager];
    if (mkdir) {
        NSString *dir = [path stringByDeletingLastPathComponent];
        NSError *de = nil;
        if (![fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:&de]) {
            return ProbeError(@"cannot create directory %@: %@", dir, de.localizedDescription ?: @"");
        }
    }
    NSError *e = nil;
    BOOL ok = NO;
    if (append) {
        if (![fm fileExistsAtPath:path]) {
            ok = [data writeToFile:path options:NSDataWritingAtomic error:&e];
        } else {
            NSFileHandle *fh = [NSFileHandle fileHandleForWritingAtPath:path];
            if (!fh) return ProbeError(@"cannot open for append: %@", path);
            @try {
                [fh seekToEndOfFile];
                [fh writeData:data];
                ok = YES;
            } @catch (NSException *ex) {
                e = [NSError errorWithDomain:@"probe" code:1 userInfo:@{NSLocalizedDescriptionKey: ex.reason ?: @"append failed"}];
                ok = NO;
            }
            [fh closeFile];
        }
    } else {
        ok = [data writeToFile:path options:NSDataWritingAtomic error:&e];
    }
    if (!ok) return ProbeError(@"write failed: %@", e.localizedDescription ?: @"unknown error");
    return @{@"path": path, @"bytes_written": @(data.length), @"append": @(append)};
}

NSDictionary *ProbeFSDelete(NSDictionary *args) {
    NSString *rawPath = ProbeArgString(args, @"path", nil);
    if (!rawPath.length) return ProbeError(@"path is required");
    NSString *path = ProbeResolvePath(rawPath);
    BOOL recursive = ProbeArgBool(args, @"recursive", NO);
    NSString *home = [NSHomeDirectory() stringByStandardizingPath];
    NSString *bundlePath = [[NSBundle mainBundle].bundlePath stringByStandardizingPath];
    if ([path isEqualToString:@"/"] || [path isEqualToString:home] ||
        (bundlePath.length && [path isEqualToString:bundlePath])) {
        return ProbeError(@"refusing to delete protected path: %@", path);
    }
    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL isDir = NO;
    if (![fm fileExistsAtPath:path isDirectory:&isDir]) return ProbeError(@"not found: %@", path);
    if (isDir && !recursive && [[fm contentsOfDirectoryAtPath:path error:NULL] count] > 0) {
        return ProbeError(@"directory not empty; pass recursive=true to delete it: %@", path);
    }
    NSError *e = nil;
    if (![fm removeItemAtPath:path error:&e]) {
        return ProbeError(@"delete failed: %@", e.localizedDescription ?: @"");
    }
    return @{@"path": path, @"deleted": @YES, @"was_dir": @(isDir)};
}

// ======================================================================
// NSUserDefaults
// ======================================================================

NSDictionary *ProbePrefsGet(NSDictionary *args) {
    NSString *domain = ProbeArgString(args, @"domain", @"");
    NSString *key = ProbeArgString(args, @"key", @"");
    if (domain.length) {
        NSDictionary *dict = [[NSUserDefaults standardUserDefaults] persistentDomainForName:domain];
        if (key.length) {
            id v = dict[key];
            if (!v) return @{@"domain": domain, @"key": key, @"found": @NO};
            return @{@"domain": domain, @"key": key, @"found": @YES, @"value": ProbeJSONSafe(v)};
        }
        return @{@"domain": domain, @"found": @(dict != nil), @"values": ProbeJSONSafe(dict ?: @{})};
    }
    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    if (key.length) {
        id v = [ud objectForKey:key];
        if (!v) return @{@"domain": @"standard", @"key": key, @"found": @NO};
        return @{@"domain": @"standard", @"key": key, @"found": @YES, @"value": ProbeJSONSafe(v)};
    }
    return @{@"domain": @"standard", @"values": ProbeJSONSafe([ud dictionaryRepresentation])};
}

NSDictionary *ProbePrefsSet(NSDictionary *args) {
    NSString *key = ProbeArgString(args, @"key", nil);
    if (!key.length) return ProbeError(@"key is required");
    NSString *domain = ProbeArgString(args, @"domain", @"");
    BOOL remove = ProbeArgBool(args, @"remove", NO) || (args[@"value"] == nil) || (args[@"value"] == [NSNull null]);
    id value = remove ? nil : args[@"value"];
    if (!remove && ![NSPropertyListSerialization propertyList:value isValidForFormat:NSPropertyListBinaryFormat_v1_0]) {
        return ProbeError(@"value is not a valid plist type");
    }

    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    if (domain.length) {
        NSMutableDictionary *dict = [[ud persistentDomainForName:domain] mutableCopy] ?: [NSMutableDictionary dictionary];
        if (remove) [dict removeObjectForKey:key];
        else dict[key] = value;
        [ud setPersistentDomain:[dict copy] forName:domain];
        [ud synchronize];
    } else {
        if (remove) [ud removeObjectForKey:key];
        else [ud setObject:value forKey:key];
        [ud synchronize];
    }
    return @{
        @"ok": @YES,
        @"domain": domain.length ? domain : @"standard",
        @"key": key,
        @"action": remove ? @"remove" : @"set",
    };
}

// ======================================================================
// config_scan
// ======================================================================

static void ProbeScanConfigRoot(NSString *root, NSInteger maxDepth, NSInteger maxSize,
                                NSSet<NSString *> *extSet, NSString *filter,
                                NSInteger maxFiles, NSMutableArray *results,
                                NSMutableSet<NSString *> *visited) {
    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL isDir = NO;
    if (![fm fileExistsAtPath:root isDirectory:&isDir] || !isDir) return;
    NSDirectoryEnumerator<NSString *> *en = [fm enumeratorAtPath:root];
    for (NSString *rel in en) {
        if ((NSInteger)results.count >= maxFiles) break;
        NSArray<NSString *> *parts = [rel componentsSeparatedByString:@"/"];
        NSInteger depth = (NSInteger)parts.count;
        if (depth > maxDepth) {
            [en skipDescendants];
            continue;
        }
        NSString *full = [root stringByAppendingPathComponent:rel];
        NSString *real = [full stringByResolvingSymlinksInPath] ?: full;
        if ([visited containsObject:real]) continue;
        NSString *ext = full.pathExtension.lowercaseString;
        if (![extSet containsObject:ext]) continue;
        if (filter.length && [full rangeOfString:filter options:NSCaseInsensitiveSearch].location == NSNotFound) continue;
        NSDictionary *attrs = [fm attributesOfItemAtPath:full error:NULL];
        if (!attrs) continue;
        if (![attrs[NSFileType] isEqualToString:NSFileTypeRegular]) continue;
        unsigned long long size = attrs[NSFileSize] ? [attrs[NSFileSize] unsignedLongLongValue] : 0;
        if ((NSInteger)size > maxSize) continue;
        NSData *data = [NSData dataWithContentsOfFile:full];
        if (!data) continue;
        [visited addObject:real];

        NSMutableDictionary *item = [NSMutableDictionary dictionary];
        item[@"path"] = full;
        item[@"size"] = @(size);
        item[@"type"] = ext;
        if (attrs[NSFileModificationDate]) item[@"modified"] = @([attrs[NSFileModificationDate] timeIntervalSince1970]);

        BOOL parsed = NO;
        if ([ext isEqualToString:@"plist"]) {
            id plist = [NSPropertyListSerialization propertyListWithData:data options:NSPropertyListImmutable format:NULL error:NULL];
            if (plist) {
                item[@"parsed"] = ProbeJSONSafe(plist);
                parsed = YES;
            }
        } else if ([ext isEqualToString:@"json"]) {
            id json = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
            if (json) {
                item[@"parsed"] = ProbeJSONSafe(json);
                parsed = YES;
            }
        }
        if (!parsed) {
            if (size <= 65536) {
                NSString *text = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
                if (!text) text = [[NSString alloc] initWithData:data encoding:NSISOLatin1StringEncoding];
                if (text) {
                    if (text.length > 32768) {
                        item[@"text"] = [text substringToIndex:32768];
                        item[@"text_truncated"] = @YES;
                    } else {
                        item[@"text"] = text;
                    }
                } else {
                    item[@"base64"] = [data base64EncodedStringWithOptions:0];
                }
            } else {
                item[@"note"] = @"file too large for inline text";
            }
        }
        [results addObject:item];
    }
}

NSDictionary *ProbeConfigScan(NSDictionary *args) {
    NSString *home = NSHomeDirectory();
    NSMutableArray<NSString *> *roots = [NSMutableArray array];
    [roots addObject:home];
    [roots addObject:[home stringByAppendingPathComponent:@"Documents"]];
    [roots addObject:[home stringByAppendingPathComponent:@"Library"]];
    [roots addObject:[home stringByAppendingPathComponent:@"Library/Preferences"]];
    NSString *bundlePath = [NSBundle mainBundle].bundlePath;
    if (bundlePath.length) [roots addObject:bundlePath];
    if ([args[@"paths"] isKindOfClass:[NSArray class]]) {
        for (id p in (NSArray *)args[@"paths"]) {
            if ([p isKindOfClass:[NSString class]] && [(NSString *)p length]) [roots addObject:ProbeResolvePath(p)];
        }
    }

    NSArray *extsDefault = @[@"plist", @"json", @"xml", @"ini", @"conf", @"cfg", @"yaml", @"yml", @"txt"];
    NSArray *exts = [args[@"extensions"] isKindOfClass:[NSArray class]] ? args[@"extensions"] : extsDefault;
    NSMutableSet<NSString *> *extSet = [NSMutableSet set];
    for (id e in exts) {
        if ([e isKindOfClass:[NSString class]] && [(NSString *)e length]) [extSet addObject:[(NSString *)e lowercaseString]];
    }

    NSInteger maxFiles = ProbeArgInt(args, @"max_files", 100, 1, 1000);
    NSInteger maxSize = ProbeArgInt(args, @"max_size", 524288, 1024, 8388608);
    NSInteger maxDepth = ProbeArgInt(args, @"depth", 3, 0, 8);
    NSString *filter = ProbeArgString(args, @"filter", @"");

    NSMutableArray *results = [NSMutableArray array];
    NSMutableSet<NSString *> *visited = [NSMutableSet set];
    for (NSString *root in roots) {
        ProbeScanConfigRoot(root, maxDepth, maxSize, extSet, filter, maxFiles, results, visited);
        if ((NSInteger)results.count >= maxFiles) break;
    }
    return @{
        @"returned": @(results.count),
        @"truncated": @((NSInteger)results.count >= maxFiles),
        @"roots": roots,
        @"files": results,
    };
}
