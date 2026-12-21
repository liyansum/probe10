#import "Probe.h"
#import <UIKit/UIKit.h>
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <sys/sysctl.h>
#import <sys/utsname.h>
#import <unistd.h>
#import <errno.h>
#import <string.h>
#import <limits.h>
#if __has_include(<libproc.h>)
#import <libproc.h>
#endif

static NSString *ProbeSysctlString(const char *name) {
    size_t len = 0;
    if (sysctlbyname(name, NULL, &len, NULL, 0) != 0 || len == 0) return @"";
    char *buf = (char *)malloc(len + 1);
    if (!buf) return @"";
    NSString *result = @"";
    if (sysctlbyname(name, buf, &len, NULL, 0) == 0) {
        buf[len] = 0;
        NSString *s = [NSString stringWithUTF8String:buf];
        if (s) result = s;
    }
    free(buf);
    return result;
}

NSDictionary *ProbeAppInfo(NSDictionary *args) {
    (void)args;
    NSBundle *bundle = [NSBundle mainBundle];
    NSDictionary *info = bundle.infoDictionary ?: @{};
    NSProcessInfo *pi = [NSProcessInfo processInfo];

    NSMutableDictionary *b = [NSMutableDictionary dictionary];
    b[@"identifier"] = bundle.bundleIdentifier ?: @"";
    b[@"name"] = [info[@"CFBundleName"] isKindOfClass:[NSString class]] ? info[@"CFBundleName"] : @"";
    b[@"display_name"] = [info[@"CFBundleDisplayName"] isKindOfClass:[NSString class]] ? info[@"CFBundleDisplayName"] : b[@"name"];
    b[@"version"] = [info[@"CFBundleShortVersionString"] isKindOfClass:[NSString class]] ? info[@"CFBundleShortVersionString"] : @"";
    b[@"build"] = [info[@"CFBundleVersion"] isKindOfClass:[NSString class]] ? info[@"CFBundleVersion"] : @"";
    b[@"minimum_os"] = [info[@"MinimumOSVersion"] isKindOfClass:[NSString class]] ? info[@"MinimumOSVersion"] : @"";
    b[@"executable"] = [info[@"CFBundleExecutable"] isKindOfClass:[NSString class]] ? info[@"CFBundleExecutable"] : @"";
    b[@"bundle_path"] = bundle.bundlePath ?: @"";
    b[@"executable_path"] = bundle.executablePath ?: @"";

    char exePath[PATH_MAX];
    uint32_t exeSize = sizeof(exePath);
    NSString *mainExe = @"";
    if (_NSGetExecutablePath(exePath, &exeSize) == 0) {
        NSString *s = [NSString stringWithUTF8String:exePath];
        if (s) mainExe = s;
    }

    NSMutableDictionary *proc = [NSMutableDictionary dictionary];
    proc[@"pid"] = @(getpid());
    proc[@"ppid"] = @(getppid());
    proc[@"uid"] = @(getuid());
    proc[@"euid"] = @(geteuid());
    proc[@"gid"] = @(getgid());
    proc[@"process_name"] = pi.processName ?: @"";
    proc[@"executable"] = mainExe;
    proc[@"os_version"] = pi.operatingSystemVersionString ?: @"";
    proc[@"os_product_version"] = ProbeSysctlString("kern.osproductversion");
    proc[@"os_build"] = ProbeSysctlString("kern.osversion");
    proc[@"device_model"] = ProbeSysctlString("hw.machine");
    proc[@"cpu_brand"] = ProbeSysctlString("hw.model");
    proc[@"physical_memory"] = @(pi.physicalMemory);
    proc[@"processor_count"] = @(pi.processorCount);
    proc[@"active_processor_count"] = @(pi.activeProcessorCount);
    proc[@"thermal_state"] = @((NSInteger)pi.thermalState);
    proc[@"low_power_mode"] = @(pi.lowPowerModeEnabled);
    proc[@"system_uptime"] = @(pi.systemUptime);
    proc[@"sandbox_home"] = NSHomeDirectory() ?: @"";
    proc[@"tmp_dir"] = NSTemporaryDirectory() ?: @"";
    proc[@"environment"] = pi.environment ?: @{};

    struct mach_task_basic_info tinfo;
    mach_msg_type_number_t tcount = MACH_TASK_BASIC_INFO_COUNT;
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO, (task_info_t)&tinfo, &tcount) == KERN_SUCCESS) {
        proc[@"memory"] = @{
            @"virtual_size": @(tinfo.virtual_size),
            @"resident_size": @(tinfo.resident_size),
            @"resident_size_max": @(tinfo.resident_size_max),
        };
    }

    return @{@"bundle": b, @"process": proc};
}

NSDictionary *ProbeProcessList(NSDictionary *args) {
    NSString *filter = ProbeArgString(args, @"filter", @"");
    NSInteger limit = ProbeArgInt(args, @"limit", 500, 1, 5000);

    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0 };
    size_t len = 0;
    if (sysctl(mib, 4, NULL, &len, NULL, 0) != 0) {
        return ProbeError(@"sysctl(KERN_PROC_ALL) size failed: %s", strerror(errno));
    }
    NSMutableData *data = [NSMutableData dataWithLength:len];
    if (!data) return ProbeError(@"out of memory");
    if (sysctl(mib, 4, data.mutableBytes, &len, NULL, 0) != 0) {
        return ProbeError(@"sysctl(KERN_PROC_ALL) failed: %s", strerror(errno));
    }
    struct kinfo_proc *procs = (struct kinfo_proc *)data.mutableBytes;
    size_t count = len / sizeof(struct kinfo_proc);

    NSMutableArray *list = [NSMutableArray array];
    pid_t selfPid = getpid();
    NSInteger matched = 0;

    for (size_t i = 0; i < count; i++) {
        struct kinfo_proc *kp = &procs[i];
        pid_t pid = kp->kp_proc.p_pid;
        pid_t ppid = kp->kp_eproc.e_ppid;
        uid_t uid = kp->kp_eproc.e_ucred.cr_uid;
        NSString *comm = @"";
        char nameBuf[sizeof(kp->kp_proc.p_comm) + 1];
        memcpy(nameBuf, kp->kp_proc.p_comm, sizeof(kp->kp_proc.p_comm));
        nameBuf[sizeof(kp->kp_proc.p_comm)] = 0;
        NSString *tmp = [NSString stringWithUTF8String:nameBuf];
        if (tmp) comm = tmp;
        NSString *path = @"";
#if __has_include(<libproc.h>)
        char pbuf[PROC_PIDPATHINFO_MAXSIZE];
        pbuf[0] = 0;
        if (proc_pidpath(pid, pbuf, sizeof(pbuf)) > 0) {
            NSString *ps = [NSString stringWithUTF8String:pbuf];
            if (ps) path = ps;
        }
#endif
        if (filter.length) {
            BOOL hit = ([comm rangeOfString:filter options:NSCaseInsensitiveSearch].location != NSNotFound) ||
                       ([path rangeOfString:filter options:NSCaseInsensitiveSearch].location != NSNotFound);
            if (!hit) continue;
        }
        matched++;
        if ((NSInteger)list.count >= limit) continue;
        [list addObject:@{
            @"pid": @(pid),
            @"ppid": @(ppid),
            @"uid": @(uid),
            @"name": comm,
            @"path": path,
            @"is_self": @(pid == selfPid),
        }];
    }
    return @{
        @"total": @(count),
        @"matched": @(matched),
        @"returned": @(list.count),
        @"truncated": @(matched > (NSInteger)list.count),
        @"processes": list,
    };
}
