#import "Probe.h"
#import <unistd.h>
#import <fcntl.h>
#import <stdio.h>
#import <string.h>
#import <errno.h>
#import <pthread.h>
#import <dispatch/dispatch.h>

static NSLock *gLogLock = nil;
static NSMutableArray<NSDictionary *> *gLogEntries = nil;
static uint64_t gLogNextId = 1;
static NSInteger gLogCapacity = 5000;
static int gLogOrigOut = -1;
static int gLogOrigErr = -1;
static BOOL gLogCapturing = NO;
static BOOL gLogInitialized = NO;

static void ProbeLogDrainData(NSMutableData *pending, NSString *stream) {
    for (;;) {
        const uint8_t *bytes = pending.bytes;
        size_t len = pending.length;
        if (len == 0) break;
        const uint8_t *nl = (const uint8_t *)memchr(bytes, '\n', len);
        if (!nl) {
            if (len < 65536) break;
            // gigantic line without newline: flush as one entry
            NSString *line = [[NSString alloc] initWithBytes:bytes length:len encoding:NSUTF8StringEncoding];
            if (!line) line = [[NSString alloc] initWithBytes:bytes length:len encoding:NSISOLatin1StringEncoding];
            ProbeLogAppend(stream, line ?: @"");
            [pending setLength:0];
            break;
        }
        size_t lineLen = (size_t)(nl - bytes);
        NSString *line = [[NSString alloc] initWithBytes:bytes length:lineLen encoding:NSUTF8StringEncoding];
        if (!line) line = [[NSString alloc] initWithBytes:bytes length:lineLen encoding:NSISOLatin1StringEncoding];
        line = line ?: @"";
        if ([line hasSuffix:@"\r"]) line = [line substringToIndex:line.length - 1];
        ProbeLogAppend(stream, line);
        [pending replaceBytesInRange:NSMakeRange(0, lineLen + 1) withBytes:NULL length:0];
    }
}

static void ProbeLogCaptureFd(int targetFd, int origFd, NSString *stream) {
    int p[2];
    if (pipe(p) != 0) return;
    if (dup2(p[1], targetFd) < 0) {
        close(p[0]);
        close(p[1]);
        return;
    }
    close(p[1]);
    int rfd = p[0];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        @autoreleasepool {
            char buf[4096];
            NSMutableData *pending = [NSMutableData data];
            for (;;) {
                ssize_t n = read(rfd, buf, sizeof(buf));
                if (n < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                if (n == 0) break;
                if (origFd >= 0) {
                    ssize_t ignored = write(origFd, buf, (size_t)n);
                    (void)ignored;
                }
                [pending appendBytes:buf length:(NSUInteger)n];
                ProbeLogDrainData(pending, stream);
            }
            close(rfd);
        }
    });
}

void ProbeLogInitialize(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        gLogLock = [[NSLock alloc] init];
        gLogEntries = [NSMutableArray array];
        gLogNextId = 1;
        gLogCapacity = 5000;
        gLogOrigOut = dup(STDOUT_FILENO);
        gLogOrigErr = dup(STDERR_FILENO);
        setvbuf(stdout, NULL, _IONBF, 0);
        setvbuf(stderr, NULL, _IONBF, 0);
        gLogInitialized = YES;
        gLogCapturing = YES;
        ProbeLogCaptureFd(STDOUT_FILENO, gLogOrigOut, @"out");
        ProbeLogCaptureFd(STDERR_FILENO, gLogOrigErr, @"err");
    });
}

void ProbeLogAppend(NSString *stream, NSString *line) {
    if (!gLogLock) return;
    [gLogLock lock];
    if (!gLogEntries) gLogEntries = [NSMutableArray array];
    NSDictionary *entry = @{
        @"id": @(gLogNextId++),
        @"ts": @([[NSDate date] timeIntervalSince1970]),
        @"stream": stream ?: @"out",
        @"text": line ?: @"",
    };
    [gLogEntries addObject:entry];
    if ((NSInteger)gLogEntries.count > gLogCapacity) {
        [gLogEntries removeObjectsInRange:NSMakeRange(0, gLogEntries.count - (NSUInteger)gLogCapacity)];
    }
    [gLogLock unlock];
}

static BOOL ProbeLogMatches(NSDictionary *entry, NSString *stream, NSString *grep, NSRegularExpression *re) {
    if (stream.length) {
        NSString *es = [entry[@"stream"] isKindOfClass:[NSString class]] ? entry[@"stream"] : @"";
        if (![es isEqualToString:stream]) return NO;
    }
    if (!grep.length) return YES;
    NSString *text = [entry[@"text"] isKindOfClass:[NSString class]] ? entry[@"text"] : @"";
    if (re) {
        return [re firstMatchInString:text options:0 range:NSMakeRange(0, text.length)] != nil;
    }
    return [text rangeOfString:grep options:NSCaseInsensitiveSearch].location != NSNotFound;
}

NSDictionary *ProbeLogRead(NSDictionary *args) {
    ProbeLogInitialize();
    NSInteger limit = ProbeArgInt(args, @"limit", 200, 1, 2000);
    NSString *grep = ProbeArgString(args, @"grep", @"");
    NSString *stream = [ProbeArgString(args, @"stream", @"") lowercaseString];
    BOOL useRegex = ProbeArgBool(args, @"regex", NO);
    uint64_t sinceId = 0;
    BOOL hasSince = (args[@"since_id"] != nil);
    if (hasSince) {
        if (!ProbeParseU64(args[@"since_id"], &sinceId)) return ProbeError(@"invalid since_id");
    }
    NSRegularExpression *re = nil;
    if (grep.length && useRegex) {
        re = [NSRegularExpression regularExpressionWithPattern:grep options:NSRegularExpressionCaseInsensitive error:NULL];
        if (!re) return ProbeError(@"invalid regex");
    }

    [gLogLock lock];
    NSArray<NSDictionary *> *snapshot = [gLogEntries copy];
    uint64_t lastId = gLogNextId > 0 ? gLogNextId - 1 : 0;
    [gLogLock unlock];

    NSMutableArray<NSDictionary *> *out = [NSMutableArray array];
    if (hasSince) {
        for (NSDictionary *e in snapshot) {
            if ([e[@"id"] unsignedLongLongValue] <= sinceId) continue;
            if (!ProbeLogMatches(e, stream, grep, re)) continue;
            [out addObject:e];
            if ((NSInteger)out.count >= limit) break;
        }
    } else {
        for (NSDictionary *e in snapshot.reverseObjectEnumerator) {
            if (!ProbeLogMatches(e, stream, grep, re)) continue;
            [out insertObject:e atIndex:0];
            if ((NSInteger)out.count >= limit) break;
        }
    }
    return @{
        @"entries": out,
        @"returned": @(out.count),
        @"stored": @(snapshot.count),
        @"last_id": @(lastId),
        @"capacity": @(gLogCapacity),
        @"capturing": @(gLogCapturing),
    };
}

NSDictionary *ProbeLogClear(NSDictionary *args) {
    (void)args;
    ProbeLogInitialize();
    [gLogLock lock];
    NSUInteger cleared = gLogEntries.count;
    [gLogEntries removeAllObjects];
    [gLogLock unlock];
    return @{@"cleared": @(cleared), @"stored": @0};
}

static void ProbeLogBeginCapture(void) {
    ProbeLogCaptureFd(STDOUT_FILENO, gLogOrigOut, @"out");
    ProbeLogCaptureFd(STDERR_FILENO, gLogOrigErr, @"err");
}

static void ProbeLogEndCapture(void) {
    if (gLogOrigOut >= 0) dup2(gLogOrigOut, STDOUT_FILENO);
    if (gLogOrigErr >= 0) dup2(gLogOrigErr, STDERR_FILENO);
}

NSDictionary *ProbeLogControl(NSDictionary *args) {
    ProbeLogInitialize();
    NSString *action = [ProbeArgString(args, @"action", @"status") lowercaseString];
    if ([action isEqualToString:@"start"]) {
        if (!gLogCapturing) {
            gLogCapturing = YES;
            ProbeLogBeginCapture();
        }
    } else if ([action isEqualToString:@"stop"]) {
        if (gLogCapturing) {
            gLogCapturing = NO;
            ProbeLogEndCapture();
        }
    } else if (![action isEqualToString:@"status"]) {
        return ProbeError(@"unknown action: %@ (use start|stop|status)", action);
    }
    [gLogLock lock];
    NSUInteger stored = gLogEntries.count;
    [gLogLock unlock];
    return @{
        @"capturing": @(gLogCapturing),
        @"capacity": @(gLogCapacity),
        @"stored": @(stored),
        @"persistence": @"memory-only",
    };
}
