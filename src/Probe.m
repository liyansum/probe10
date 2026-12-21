#import "Probe.h"
#import <arpa/inet.h>
#import <netinet/in.h>
#import <sys/socket.h>
#import <sys/time.h>
#import <unistd.h>
#import <fcntl.h>
#import <errno.h>
#import <string.h>
#import <stdlib.h>
#import <stdarg.h>
#import <dispatch/dispatch.h>

#define PROBE_PORT 27381
#define PROBE_VERSION_STR @"1.1.0"

// ======================================================================
// Conversions / argument helpers
// ======================================================================

NSString *ProbeHexU64(uint64_t v) {
    return [NSString stringWithFormat:@"0x%llx", (unsigned long long)v];
}

NSDictionary *ProbeError(NSString *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    return @{@"error": msg ?: @"error"};
}

BOOL ProbeParseU64(id v, uint64_t *out) {
    if (!v || !out) return NO;
    if ([v isKindOfClass:[NSNumber class]]) {
        *out = [v unsignedLongLongValue];
        return YES;
    }
    if ([v isKindOfClass:[NSString class]]) {
        NSString *s = [(NSString *)v stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (!s.length) return NO;
        unsigned long long r = 0;
        if ([s hasPrefix:@"0x"] || [s hasPrefix:@"0X"]) {
            NSScanner *sc = [NSScanner scannerWithString:[s substringFromIndex:2]];
            if (![sc scanHexLongLong:&r] || !sc.isAtEnd) return NO;
            *out = (uint64_t)r;
            return YES;
        }
        NSScanner *sc = [NSScanner scannerWithString:s];
        if (![sc scanUnsignedLongLong:&r] || !sc.isAtEnd) return NO;
        *out = (uint64_t)r;
        return YES;
    }
    return NO;
}

NSString *ProbeArgString(NSDictionary *args, NSString *key, NSString *def) {
    id v = args[key];
    if ([v isKindOfClass:[NSString class]]) return v;
    if ([v isKindOfClass:[NSNumber class]]) return [v stringValue];
    return def;
}

BOOL ProbeArgBool(NSDictionary *args, NSString *key, BOOL def) {
    id v = args[key];
    if ([v isKindOfClass:[NSNumber class]]) return [v boolValue];
    if ([v isKindOfClass:[NSString class]]) {
        NSString *s = [(NSString *)v lowercaseString];
        if ([s isEqualToString:@"1"] || [s isEqualToString:@"true"] || [s isEqualToString:@"yes"]) return YES;
        if ([s isEqualToString:@"0"] || [s isEqualToString:@"false"] || [s isEqualToString:@"no"]) return NO;
    }
    return def;
}

NSInteger ProbeArgInt(NSDictionary *args, NSString *key, NSInteger def, NSInteger minV, NSInteger maxV) {
    id v = args[key];
    long long n = def;
    if ([v isKindOfClass:[NSNumber class]]) {
        n = [v longLongValue];
    } else if ([v isKindOfClass:[NSString class]]) {
        NSScanner *sc = [NSScanner scannerWithString:v];
        long long t = 0;
        if ([sc scanLongLong:&t]) n = t;
    }
    if (n < minV) n = minV;
    if (n > maxV) n = maxV;
    return (NSInteger)n;
}

double ProbeArgDouble(NSDictionary *args, NSString *key, double def) {
    id v = args[key];
    if ([v isKindOfClass:[NSNumber class]]) return [v doubleValue];
    if ([v isKindOfClass:[NSString class]]) {
        NSScanner *sc = [NSScanner scannerWithString:v];
        double d = 0;
        if ([sc scanDouble:&d]) return d;
    }
    return def;
}

// ======================================================================
// Tool schemas
// ======================================================================

static NSDictionary *ProbeP(NSString *type, NSString *desc) {
    return @{@"type": type, @"description": desc};
}
static NSDictionary *ProbePEnum(NSArray *values, NSString *desc) {
    return @{@"type": @"string", @"enum": values, @"description": desc};
}
static NSDictionary *ProbePAddr(NSString *desc) {
    return @{@"type": @[@"string", @"integer"], @"description": desc};
}
static NSDictionary *ProbePInt(NSString *desc, NSInteger minV, NSInteger maxV) {
    return @{@"type": @"integer", @"minimum": @(minV), @"maximum": @(maxV), @"description": desc};
}
static NSDictionary *ProbePBool(NSString *desc) {
    return @{@"type": @"boolean", @"description": desc};
}
static NSDictionary *ProbeTool(NSString *name, NSString *desc, NSDictionary *props, NSArray *required) {
    return @{
        @"name": name,
        @"description": desc,
        @"inputSchema": @{
            @"type": @"object",
            @"properties": props ?: @{},
            @"required": required ?: @[],
        },
    };
}

static NSArray<NSDictionary *> *ProbeToolDefinitions(void) {
    static NSArray<NSDictionary *> *defs;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        defs = @[
            ProbeTool(@"app_info",
                      @"获取当前进程与宿主应用信息：bundle 标识/名称/版本、可执行路径、PID/UID、系统版本、设备型号、内存占用、沙盒路径、环境变量。",
                      @{}, @[]),

            ProbeTool(@"process_list",
                      @"通过 sysctl KERN_PROC_ALL 列出系统进程（部分沙盒可能受限）。",
                      @{@"filter": ProbeP(@"string", @"按进程名或路径子串过滤，忽略大小写"),
                        @"limit": ProbePInt(@"最多返回条数", 1, 2000)}, @[]),

            ProbeTool(@"module_list",
                      @"列出所有已加载的 Mach-O 镜像（主程序、Framework、dylib、共享缓存条目），含基址/slide/大小。",
                      @{@"filter": ProbeP(@"string", @"按路径或文件名子串过滤"),
                        @"limit": ProbePInt(@"最多返回条数", 1, 10000)}, @[]),

            ProbeTool(@"addr_info",
                      @"查询地址信息：所属 VM 区域与权限、所属镜像与模块内偏移、是否可读。",
                      @{@"address": ProbePAddr(@"地址（0x 十六进制字符串或十进制整数）")},
                      @[@"address"]),

            ProbeTool(@"memory_regions",
                      @"枚举当前进程的 VM 区域（可用 prot/module/min_size 过滤）。",
                      @{@"prot": ProbeP(@"string", @"必须包含的权限字符，如 r、rw、rx、w"),
                        @"module": ProbeP(@"string", @"仅保留属于该模块（名称子串）的区域"),
                        @"include_modules": ProbePBool(@"为每个区域标注所属模块名"),
                        @"min_size": ProbePAddr(@"最小区域大小（字节）"),
                        @"limit": ProbePInt(@"最多返回条数", 1, 20000)}, @[]),

            ProbeTool(@"memory_search",
                      @"在可读内存中搜索字节/字符串/整数/浮点值，返回命中地址及所在模块。仅扫描可读区域。",
                      @{
                          @"type": ProbePEnum(@[@"bytes", @"ascii", @"utf8", @"utf16le", @"utf16be",
                                                @"int8", @"int16", @"int32", @"int64",
                                                @"uint8", @"uint16", @"uint32", @"uint64",
                                                @"float", @"double"],
                                              @"搜索类型，默认 bytes（hex，可用 ?? 通配）"),
                          @"value": ProbeP(@"string", @"搜索值：hex 串/文本/十进制或 0x 数值/浮点数"),
                          @"mask": ProbeP(@"string", @"可选，hex 掩码（与 bytes 模式等长）"),
                          @"start": ProbePAddr(@"可选，起始地址"),
                          @"end": ProbePAddr(@"可选，结束地址（不含）"),
                          @"limit": ProbePInt(@"最多命中条数", 1, 5000),
                          @"alignment": ProbePInt(@"对齐步长（默认 1，数值搜索可用 4/8 加速）", 1, 4096),
                          @"prot": ProbeP(@"string", @"区域权限要求，默认 r（可写 w、可执行 x）"),
                          @"writable_only": ProbePBool(@"只搜索可写区域"),
                          @"endian": ProbePEnum(@[@"little", @"big"], @"数值/浮点的字节序，默认 little"),
                      }, @[@"value"]),

            ProbeTool(@"memory_read",
                      @"读取指定地址的内存，返回 hex 与 ascii。size 上限 65536。",
                      @{@"address": ProbePAddr(@"起始地址"),
                        @"size": ProbePInt(@"读取字节数（默认 64）", 1, 1048576)},
                      @[@"address"]),

            ProbeTool(@"memory_write",
                      @"向指定地址写入字节（自动临时放宽页保护并在写入后恢复，可验证回读）。",
                      @{@"address": ProbePAddr(@"目标地址"),
                        @"hex": ProbeP(@"string", @"要写入的 hex 字节串，如 \"90 90 c3\" 或 \"9090c3\""),
                        @"text": ProbeP(@"string", @"要写入的 UTF-8 文本（与 hex 二选一）"),
                        @"verify": ProbePBool(@"写入后回读校验，默认 true")},
                      @[@"address"]),

            ProbeTool(@"objc_classes",
                      @"列出/搜索已加载的 Objective-C 类。",
                      @{@"filter": ProbeP(@"string", @"类名子串或正则"),
                        @"regex": ProbePBool(@"filter 按正则解释"),
                        @"limit": ProbePInt(@"最多返回类数（默认 200）", 1, 5000)}, @[]),

            ProbeTool(@"objc_class_info",
                      @"获取 ObjC 类详情：父类链、协议、ivar、property、实例方法与类方法（含 type encoding 与 IMP 地址）。",
                      @{@"class": ProbeP(@"string", @"类名"),
                        @"include_class_methods": ProbePBool(@"同时返回类方法，默认 true"),
                        @"method_limit": ProbePInt(@"每类方法列表上限（默认 3000）", 1, 20000)},
                      @[@"class"]),

            ProbeTool(@"objc_search_methods",
                      @"按名称搜索所有类（及元类）的方法，返回 class/selector/types/imp。",
                      @{@"pattern": ProbeP(@"string", @"方法名子串或正则"),
                        @"regex": ProbePBool(@"pattern 按正则解释"),
                        @"class_filter": ProbeP(@"string", @"只搜索类名包含该子串的类"),
                        @"include_class_methods": ProbePBool(@"包含类方法，默认 true"),
                        @"limit": ProbePInt(@"最多返回条数", 1, 2000)},
                      @[@"pattern"]),

            ProbeTool(@"objc_dump",
                      @"批量导出匹配类的完整 ObjC 描述（等价于 Class-Dump 导出，但只在内存返回，不落盘）。",
                      @{@"filter": ProbeP(@"string", @"类名过滤（子串或正则），空则全部（受 limit 限制）"),
                        @"regex": ProbePBool(@"filter 按正则解释"),
                        @"limit": ProbePInt(@"最多导出类数（默认 30）", 1, 500),
                        @"include_class_methods": ProbePBool(@"包含类方法，默认 true"),
                        @"method_limit": ProbePInt(@"每个方法列表上限（默认 200）", 1, 5000)}, @[]),

            ProbeTool(@"ui_hierarchy",
                      @"获取当前应用 UI 层级树（窗口、frame、文本、标识符、控件状态等）。在主线程执行。",
                      @{@"max_depth": ProbePInt(@"最大递归深度（默认 24）", 0, 200),
                        @"max_nodes": ProbePInt(@"最大节点数（默认 1500）", 1, 20000),
                        @"include_hidden": ProbePBool(@"包含隐藏视图，默认 true")}, @[]),

            ProbeTool(@"log_read",
                      @"读取内存环形缓冲区中的应用日志（stdout/stderr，含 NSLog/print/fprintf）。不落盘。",
                      @{@"limit": ProbePInt(@"最多返回条数（默认 200）", 1, 2000),
                        @"since_id": ProbePAddr(@"只返回 id 大于该值的日志（缺省时取最后 limit 条）"),
                        @"grep": ProbeP(@"string", @"文本过滤，忽略大小写"),
                        @"regex": ProbePBool(@"grep 按正则解释"),
                        @"stream": ProbeP(@"string", @"只保留某一路输出：out 或 err")}, @[]),

            ProbeTool(@"log_clear", @"清空内存日志缓冲区。", @{}, @[]),

            ProbeTool(@"log_control",
                      @"控制 stdout/stderr 日志捕获：start / stop / status。捕获默认开启。",
                      @{@"action": ProbePEnum(@[@"start", @"stop", @"status"], @"动作，默认 status")}, @[]),

            ProbeTool(@"fs_list",
                      @"列出沙盒目录内容（可递归限制深度）。",
                      @{@"path": ProbeP(@"string", @"目录路径，缺省为沙盒根目录；相对路径基于沙盒根目录"),
                        @"depth": ProbePInt(@"递归深度（默认 1）", 1, 8),
                        @"limit": ProbePInt(@"最多返回条目（默认 200）", 1, 5000),
                        @"show_hidden": ProbePBool(@"显示点文件，默认 true")}, @[]),

            ProbeTool(@"fs_read",
                      @"读取沙盒文件。encoding=auto 时自动判断 utf8 或 base64。读取本身不产生任何文件。",
                      @{@"path": ProbeP(@"string", @"文件路径（必填，可为沙盒相对路径）"),
                        @"offset": ProbePAddr(@"起始偏移（默认 0）"),
                        @"length": ProbePInt(@"读取长度（默认 -1 表示自动，最多 1MB）", -1, 4194304),
                        @"encoding": ProbePEnum(@[@"auto", @"utf8", @"base64", @"hex"], @"输出编码")},
                      @[@"path"]),

            ProbeTool(@"fs_write",
                      @"向沙盒写入/追加文件（显式调用才会落盘）。内容用 content_text 或 content_base64 提供。",
                      @{@"path": ProbeP(@"string", @"目标文件路径"),
                        @"content_text": ProbeP(@"string", @"UTF-8 文本内容"),
                        @"content_base64": ProbeP(@"string", @"Base64 二进制内容"),
                        @"append": ProbePBool(@"追加模式，默认 false"),
                        @"mkdir": ProbePBool(@"自动创建父目录，默认 true")},
                      @[@"path"]),

            ProbeTool(@"fs_delete",
                      @"删除沙盒内的文件/目录（拒绝删除沙盒根目录、/、应用包）。",
                      @{@"path": ProbeP(@"string", @"目标路径"),
                        @"recursive": ProbePBool(@"目录非空时必须为 true")},
                      @[@"path"]),

            ProbeTool(@"fs_stat",
                      @"查看路径属性：类型、大小、权限、时间、符号链接目标。",
                      @{@"path": ProbeP(@"string", @"目标路径")},
                      @[@"path"]),

            ProbeTool(@"prefs_get",
                      @"读取应用 NSUserDefaults（不指定 key 返回全部；可指定 domain）。",
                      @{@"domain": ProbeP(@"string", @"持久化域，如 bundle id；缺省为 standard"),
                        @"key": ProbeP(@"string", @"只取单个键")}, @[]),

            ProbeTool(@"prefs_set",
                      @"写入或删除 NSUserDefaults 键（显式调用才会落盘）。value 省略或 remove=true 即删除。",
                      @{@"key": ProbeP(@"string", @"键名"),
                        @"value": @{@"description": @"任意 plist 兼容值（字符串/数值/布尔/数组/字典）"},
                        @"domain": ProbeP(@"string", @"持久化域，缺省为 standard"),
                        @"remove": ProbePBool(@"删除该键")},
                      @[@"key"]),

            ProbeTool(@"config_scan",
                      @"扫描沙盒与主应用包内的配置文件（plist/json/xml/ini/conf/txt 等）并在内存解析返回，不落盘。",
                      @{@"paths": @{@"type": @"array", @"items": ProbeP(@"string", @"额外目录"), @"description": @"额外扫描目录"},
                        @"extensions": @{@"type": @"array", @"items": ProbeP(@"string", @"扩展名"), @"description": @"按扩展名过滤"},
                        @"max_files": ProbePInt(@"最多返回文件数（默认 100）", 1, 1000),
                        @"max_size": ProbePInt(@"单文件大小上限（默认 512KB）", 1024, 8388608),
                        @"depth": ProbePInt(@"最大目录深度（默认 3）", 0, 8),
                        @"filter": ProbeP(@"string", @"路径子串过滤")}, @[]),

            // ---- FakeTools-equivalent tools ----

            ProbeTool(@"spoof_config",
                      @"[FakeTools] 内存级设备/版本伪装：app 版本、系统版本、设备型号(hw.machine/uname)、IDFV、IDFA。无参数=查询状态；空字符串清除单项；clear=true 全部清除。不落盘。",
                      @{@"enabled": ProbePBool(@"总开关"),
                        @"clear": ProbePBool(@"清除全部伪装配置并关闭"),
                        @"app_version": ProbeP(@"string", @"伪装 CFBundleShortVersionString"),
                        @"build_version": ProbeP(@"string", @"伪装 CFBundleVersion"),
                        @"system_version": ProbeP(@"string", @"伪装系统版本，如 18.2"),
                        @"device_model": ProbeP(@"string", @"伪装设备型号，如 iPhone16,2"),
                        @"idfv": ProbeP(@"string", @"伪装 identifierForVendor（UUID 字符串）"),
                        @"idfa": ProbeP(@"string", @"伪装 advertisingIdentifier（UUID 字符串）"),
                        @"randomize_idfv": ProbePBool(@"随机生成 IDFV"),
                        @"randomize_idfa": ProbePBool(@"随机生成 IDFA")}, @[]),

            ProbeTool(@"location_spoof",
                      @"[FakeTools] 虚拟定位：拦截 CLLocationManager 的 location/startUpdatingLocation/requestLocation 并向 delegate 投递伪造坐标。无参数=查询状态。不落盘。",
                      @{@"enabled": ProbePBool(@"开关"),
                        @"latitude": ProbeP(@"number", @"纬度 -90..90"),
                        @"longitude": ProbeP(@"number", @"经度 -180..180"),
                        @"altitude": ProbeP(@"number", @"海拔（米）"),
                        @"horizontal_accuracy": ProbeP(@"number", @"水平精度（米）"),
                        @"vertical_accuracy": ProbeP(@"number", @"垂直精度（米）")}, @[]),

            ProbeTool(@"wifi_spoof",
                      @"[FakeTools] Wi-Fi 信息模拟：拦截 CNCopyCurrentNetworkInfo 与 NEHotspotNetwork 的 SSID/BSSID/fetchCurrentWithCompletionHandler。无参数=查询状态。不落盘。",
                      @{@"enabled": ProbePBool(@"开关"),
                        @"ssid": ProbeP(@"string", @"伪造 SSID"),
                        @"bssid": ProbeP(@"string", @"伪造 BSSID（MAC 格式）"),
                        @"ifname": ProbeP(@"string", @"接口名记录，默认 en0")}, @[]),

            ProbeTool(@"speed_config",
                      @"[FakeTools] 全局变速：通过 GOT 重绑定缩放 gettimeofday / clock_gettime / mach_absolute_time / mach_continuous_time。无参数=查询状态。scale 0.01..100。不落盘。",
                      @{@"enabled": ProbePBool(@"开关"),
                        @"scale": ProbeP(@"number", @"倍率，1.0 为原速，2.0 为两倍速"),
                        @"hooks": @{@"type": @"array", @"items": ProbeP(@"string", @"hook 名"),
                                    @"description": @"启用的函数集合：gettimeofday, clock_gettime, mach_absolute_time, mach_continuous_time"},
                        @"gettimeofday": ProbePBool(@"启用/禁用单个 hook"),
                        @"clock_gettime": ProbePBool(@"启用/禁用单个 hook"),
                        @"mach_absolute_time": ProbePBool(@"启用/禁用单个 hook"),
                        @"mach_continuous_time": ProbePBool(@"启用/禁用单个 hook"),
                        @"reset": ProbePBool(@"重新锚定当前时间，保持连续性")}, @[]),

            ProbeTool(@"tweaks_config",
                      @"[FakeTools] 杂项开关集合：bypass_proxy(屏蔽代理/VPN检测)、bypass_capture(屏蔽截录屏检测)、block_shake(屏蔽摇一摇)、swipe_back(左滑返回)、high_refresh(高刷新率)、dark_keyboard(强制深色键盘)、keepalive_background(后台保活)、touch_trace(触摸轨迹)。无参数=查询状态。不落盘。",
                      @{@"bypass_proxy": ProbePBool(@"屏蔽代理/VPN 检测"),
                        @"bypass_capture": ProbePBool(@"屏蔽 isCaptured/mirroredScreen"),
                        @"block_shake": ProbePBool(@"拦截摇一摇"),
                        @"swipe_back": ProbePBool(@"启用左滑返回"),
                        @"high_refresh": ProbePBool(@"强制高刷新率"),
                        @"dark_keyboard": ProbePBool(@"强制深色键盘"),
                        @"keepalive_background": ProbePBool(@"后台保活（静音音频+后台任务续期）"),
                        @"touch_trace": ProbePBool(@"显示触摸轨迹红点")}, @[]),

            ProbeTool(@"mapping_config",
                      @"[FakeTools] 内存级文本/URL/请求头映射：text 替换 UI 文本，url 重定向链接与请求 URL，headers 按 url_contains 改写 NSURLSession 请求头。无参数=查询状态。clear=true 清空。不落盘。",
                      @{@"enabled": ProbePBool(@"总开关"),
                        @"clear": ProbePBool(@"清空全部映射并关闭"),
                        @"text": @{@"type": @"object", @"additionalProperties": ProbeP(@"string", @"替换后的文本"),
                                   @"description": @"文本映射：{旧文本: 新文本}"},
                        @"url": @{@"type": @"object", @"additionalProperties": ProbeP(@"string", @"替换后的 URL 片段"),
                                  @"description": @"URL 映射：{旧片段: 新片段}"},
                        @"headers": @{@"type": @"array",
                                      @"items": @{@"type": @"object", @"properties": @{
                                          @"url_contains": ProbeP(@"string", @"URL 需包含的子串，可省略"),
                                          @"name": ProbeP(@"string", @"请求头名"),
                                          @"value": ProbeP(@"string", @"请求头值")}},
                                      @"description": @"请求头改写规则数组"}}, @[]),

            ProbeTool(@"autoclick_config",
                      @"[FakeTools] 自动点击：后台定时扫描可见且可点击的 UIButton，标题匹配时触发 UIControlEventTouchUpInside。无参数=查询状态。不落盘。",
                      @{@"enabled": ProbePBool(@"开关"),
                        @"clear": ProbePBool(@"清空标题并停止"),
                        @"titles": @{@"type": @"array", @"items": ProbeP(@"string", @"按钮标题"),
                                     @"description": @"要自动点击的按钮标题列表"},
                        @"contains": ProbePBool(@"标题按包含匹配（默认精确）"),
                        @"interval_ms": ProbeP(@"number", @"扫描间隔毫秒，100..60000")}, @[]),

            ProbeTool(@"ui_tap",
                      @"[FakeTools] 触发点击：按按钮标题查找并发送 touchUpInside，或在坐标(x,y)命中视图后向 UIControl 发送事件/调用 accessibilityActivate。",
                      @{@"title": ProbeP(@"string", @"按钮标题"),
                        @"exact": ProbePBool(@"标题精确匹配，默认 true"),
                        @"require_visible": ProbePBool(@"要求按钮可见且可命中，默认 true"),
                        @"x": ProbeP(@"number", @"屏幕坐标 x（point）"),
                        @"y": ProbeP(@"number", @"屏幕坐标 y（point）")}, @[]),

            ProbeTool(@"ui_buttons",
                      @"列出当前窗口层级中的 UIButton（标题、frame、可见/可点击状态），用于配合自动点击。",
                      @{@"filter": ProbeP(@"string", @"标题子串过滤"),
                        @"limit": ProbePInt(@"最多返回条数", 1, 1000),
                        @"visible_only": ProbePBool(@"只返回可见按钮")}, @[]),

            ProbeTool(@"security_info",
                      @"[FakeTools] 应用签名/证书/权限信息：签名标识、Team ID、CDHash、证书摘要、entitlements、embedded.mobileprovision 解析。",
                      @{}, @[]),

            ProbeTool(@"keychain_dump",
                      @"[FakeTools] 读取本应用 Keychain 条目（不修改）。classes 可选 genp/inet/cert/idnt/keys。",
                      @{@"classes": @{@"type": @"array", @"items": ProbePEnum(@[@"genp", @"inet", @"cert", @"idnt", @"keys"], @"Keychain 类别"),
                                      @"description": @"默认 genp, inet, cert, idnt"},
                        @"limit": ProbePInt(@"每类最多返回条数（默认 100）", 1, 1000)}, @[]),

            ProbeTool(@"pasteboard",
                      @"[FakeTools] 读取系统剪贴板（不传 text）或写入文本（传 text）。",
                      @{@"text": ProbeP(@"string", @"要写入剪贴板的文本；省略则读取")}, @[]),

            ProbeTool(@"clear_cache",
                      @"[FakeTools] 清理应用数据。scope: caches(缓存)/tmp/documents/library/preferences/keychain/all。除 caches/tmp 外必须 confirm=true。",
                      @{@"scope": ProbePEnum(@[@"caches", @"tmp", @"documents", @"library", @"preferences", @"keychain", @"all"], @"清理范围，默认 caches"),
                        @"confirm": ProbePBool(@"确认执行破坏性清理")}, @[]),
        ];
    });
    return defs;
}

// ======================================================================
// Tool dispatch
// ======================================================================

static id ProbeDispatchTool(NSString *name, NSDictionary *args) {
    static NSDictionary<NSString *, id (^)(NSDictionary *)> *map;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        map = @{
            @"app_info": ^id(NSDictionary *a) { return ProbeAppInfo(a); },
            @"process_list": ^id(NSDictionary *a) { return ProbeProcessList(a); },
            @"module_list": ^id(NSDictionary *a) { return ProbeModuleList(a); },
            @"addr_info": ^id(NSDictionary *a) { return ProbeAddrInfo(a); },
            @"memory_regions": ^id(NSDictionary *a) { return ProbeMemoryRegions(a); },
            @"memory_search": ^id(NSDictionary *a) { return ProbeMemorySearch(a); },
            @"memory_read": ^id(NSDictionary *a) { return ProbeMemoryRead(a); },
            @"memory_write": ^id(NSDictionary *a) { return ProbeMemoryWrite(a); },
            @"objc_classes": ^id(NSDictionary *a) { return ProbeObjcClasses(a); },
            @"objc_class_info": ^id(NSDictionary *a) { return ProbeObjcClassInfo(a); },
            @"objc_search_methods": ^id(NSDictionary *a) { return ProbeObjcSearchMethods(a); },
            @"objc_dump": ^id(NSDictionary *a) { return ProbeObjcDump(a); },
            @"ui_hierarchy": ^id(NSDictionary *a) { return ProbeUIHierarchy(a); },
            @"log_read": ^id(NSDictionary *a) { return ProbeLogRead(a); },
            @"log_clear": ^id(NSDictionary *a) { return ProbeLogClear(a); },
            @"log_control": ^id(NSDictionary *a) { return ProbeLogControl(a); },
            @"fs_list": ^id(NSDictionary *a) { return ProbeFSList(a); },
            @"fs_read": ^id(NSDictionary *a) { return ProbeFSRead(a); },
            @"fs_write": ^id(NSDictionary *a) { return ProbeFSWrite(a); },
            @"fs_delete": ^id(NSDictionary *a) { return ProbeFSDelete(a); },
            @"fs_stat": ^id(NSDictionary *a) { return ProbeFSStat(a); },
            @"prefs_get": ^id(NSDictionary *a) { return ProbePrefsGet(a); },
            @"prefs_set": ^id(NSDictionary *a) { return ProbePrefsSet(a); },
            @"config_scan": ^id(NSDictionary *a) { return ProbeConfigScan(a); },
            @"spoof_config": ^id(NSDictionary *a) { return ProbeSpoofConfig(a); },
            @"location_spoof": ^id(NSDictionary *a) { return ProbeLocationSpoof(a); },
            @"wifi_spoof": ^id(NSDictionary *a) { return ProbeWiFiSpoof(a); },
            @"speed_config": ^id(NSDictionary *a) { return ProbeSpeedConfig(a); },
            @"tweaks_config": ^id(NSDictionary *a) { return ProbeTweaksConfig(a); },
            @"mapping_config": ^id(NSDictionary *a) { return ProbeMappingConfig(a); },
            @"autoclick_config": ^id(NSDictionary *a) { return ProbeAutoClickConfig(a); },
            @"ui_tap": ^id(NSDictionary *a) { return ProbeUITap(a); },
            @"ui_buttons": ^id(NSDictionary *a) { return ProbeUIButtons(a); },
            @"security_info": ^id(NSDictionary *a) { return ProbeSecurityInfo(a); },
            @"keychain_dump": ^id(NSDictionary *a) { return ProbeKeychainDump(a); },
            @"pasteboard": ^id(NSDictionary *a) { return ProbePasteboard(a); },
            @"clear_cache": ^id(NSDictionary *a) { return ProbeClearCache(a); },
        };
    });
    id (^fn)(NSDictionary *) = map[name];
    if (!fn) return nil;
    @try {
        id r = fn(args ?: @{});
        return r ?: @{@"error": @"empty result"};
    } @catch (NSException *ex) {
        return @{@"error": [NSString stringWithFormat:@"exception: %@ (%@)", ex.reason ?: @"", ex.name ?: @""]};
    }
}

// ======================================================================
// JSON-RPC / MCP
// ======================================================================

static NSString *ProbeJSONString(id obj) {
    if ([obj isKindOfClass:[NSString class]]) return (NSString *)obj;
    if (!obj) return @"null";
    if ([NSJSONSerialization isValidJSONObject:obj]) {
        NSData *d = [NSJSONSerialization dataWithJSONObject:obj options:0 error:NULL];
        if (d) {
            NSString *s = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
            if (s) return s;
        }
    }
    return [obj description] ?: @"null";
}

static NSDictionary *ProbeRPCError(id reqId, NSInteger code, NSString *message) {
    return @{@"jsonrpc": @"2.0",
             @"id": reqId ?: [NSNull null],
             @"error": @{@"code": @(code), @"message": message ?: @""}};
}

static NSDictionary *ProbeHandleRPC(NSDictionary *req) {
    id reqId = req[@"id"];
    BOOL hasId = (reqId != nil);
    id methodObj = req[@"method"];
    if (![methodObj isKindOfClass:[NSString class]]) {
        return hasId ? ProbeRPCError(reqId, -32600, @"Invalid Request") : nil;
    }
    NSString *method = (NSString *)methodObj;
    NSDictionary *params = [req[@"params"] isKindOfClass:[NSDictionary class]] ? req[@"params"] : @{};

    if (!hasId) return nil; // notification
    if ([method hasPrefix:@"notifications/"]) return nil;

    if ([method isEqualToString:@"initialize"]) {
        NSString *clientPV = [params[@"protocolVersion"] isKindOfClass:[NSString class]] ? params[@"protocolVersion"] : @"";
        NSString *pv = clientPV.length ? clientPV : @"2025-03-26";
        return @{@"jsonrpc": @"2.0", @"id": reqId, @"result": @{
            @"protocolVersion": pv,
            @"capabilities": @{@"tools": @{@"listChanged": @NO}},
            @"serverInfo": @{@"name": @"liveprobe", @"version": PROBE_VERSION_STR},
            @"instructions": @"LiveContainer live probe, all state is in memory. Tools cover app/process info, loaded images, memory read/write/search, ObjC introspection, UI hierarchy, in-memory logs, sandbox fs/prefs, plus FakeTools-style spoof/location/wifi/speed/tweaks/mapping/autoclick/security/keychain/pasteboard/clear tools. Nothing is written to disk unless fs_write, prefs_set or clear_cache is called explicitly.",
        }};
    }
    if ([method isEqualToString:@"ping"]) {
        return @{@"jsonrpc": @"2.0", @"id": reqId, @"result": @{}};
    }
    if ([method isEqualToString:@"tools/list"]) {
        return @{@"jsonrpc": @"2.0", @"id": reqId, @"result": @{@"tools": ProbeToolDefinitions()}};
    }
    if ([method isEqualToString:@"tools/call"]) {
        id nameObj = params[@"name"];
        if (![nameObj isKindOfClass:[NSString class]] || ![(NSString *)nameObj length]) {
            return ProbeRPCError(reqId, -32602, @"tools/call requires params.name");
        }
        NSString *name = (NSString *)nameObj;
        NSDictionary *args = [params[@"arguments"] isKindOfClass:[NSDictionary class]] ? params[@"arguments"] : @{};
        id result = ProbeDispatchTool(name, args);
        if (!result) {
            return ProbeRPCError(reqId, -32602, [NSString stringWithFormat:@"unknown tool: %@", name]);
        }
        BOOL isErr = [result isKindOfClass:[NSDictionary class]] && ((NSDictionary *)result)[@"error"] != nil;
        return @{@"jsonrpc": @"2.0", @"id": reqId, @"result": @{
            @"content": @[@{@"type": @"text", @"text": ProbeJSONString(result)}],
            @"isError": @(isErr),
        }};
    }
    if ([method isEqualToString:@"resources/list"]) {
        return @{@"jsonrpc": @"2.0", @"id": reqId, @"result": @{@"resources": @[]}};
    }
    if ([method isEqualToString:@"resources/templates/list"]) {
        return @{@"jsonrpc": @"2.0", @"id": reqId, @"result": @{@"resourceTemplates": @[]}};
    }
    if ([method isEqualToString:@"prompts/list"]) {
        return @{@"jsonrpc": @"2.0", @"id": reqId, @"result": @{@"prompts": @[]}};
    }
    if ([method isEqualToString:@"logging/setLevel"]) {
        return @{@"jsonrpc": @"2.0", @"id": reqId, @"result": @{}};
    }
    return ProbeRPCError(reqId, -32601, [NSString stringWithFormat:@"Method not found: %@", method]);
}

static void ProbeHandleMCPPost(int fd, NSData *body);

// ======================================================================
// HTTP plumbing
// ======================================================================

static BOOL ProbeReadExact(int fd, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return NO;
        }
        if (n == 0) return NO;
        got += (size_t)n;
    }
    return YES;
}

static NSInteger ProbeFindHeaderEnd(NSData *data) {
    const uint8_t *b = data.bytes;
    size_t n = data.length;
    if (n < 4) return -1;
    for (size_t i = 0; i + 3 < n; i++) {
        if (b[i] == '\r' && b[i + 1] == '\n' && b[i + 2] == '\r' && b[i + 3] == '\n') {
            return (NSInteger)(i + 4);
        }
    }
    return -1;
}

static NSData *ProbeReadChunkedBody(int fd, NSMutableData *buf) {
    NSMutableData *out = [NSMutableData data];
    NSData *crlf = [@"\r\n" dataUsingEncoding:NSASCIIStringEncoding];
    for (;;) {
        NSRange r = [buf rangeOfData:crlf options:0 range:NSMakeRange(0, buf.length)];
        while (r.location == NSNotFound) {
            uint8_t tmp[4096];
            ssize_t n = recv(fd, tmp, sizeof(tmp), 0);
            if (n <= 0) return out;
            [buf appendBytes:tmp length:(NSUInteger)n];
            r = [buf rangeOfData:crlf options:0 range:NSMakeRange(0, buf.length)];
        }
        NSData *lineData = [buf subdataWithRange:NSMakeRange(0, r.location)];
        NSString *line = [[NSString alloc] initWithData:lineData encoding:NSASCIIStringEncoding] ?: @"";
        [buf replaceBytesInRange:NSMakeRange(0, r.location + 2) withBytes:NULL length:0];
        NSString *sizeStr = [[line componentsSeparatedByString:@";"] firstObject];
        NSScanner *sc = [NSScanner scannerWithString:sizeStr ?: @""];
        unsigned long long chunkSize = 0;
        if (![sc scanHexLongLong:&chunkSize]) return out;
        if (chunkSize == 0) break;
        while (buf.length < chunkSize + 2) {
            uint8_t tmp[8192];
            ssize_t n = recv(fd, tmp, sizeof(tmp), 0);
            if (n <= 0) break;
            [buf appendBytes:tmp length:(NSUInteger)n];
        }
        if (buf.length < chunkSize) break;
        [out appendBytes:buf.bytes length:(NSUInteger)chunkSize];
        NSUInteger consume = (NSUInteger)chunkSize + 2;
        if (consume > buf.length) consume = buf.length;
        [buf replaceBytesInRange:NSMakeRange(0, consume) withBytes:NULL length:0];
    }
    return out;
}

static const char *ProbeStatusText(int status) {
    switch (status) {
        case 200: return "OK";
        case 202: return "Accepted";
        case 204: return "No Content";
        case 400: return "Bad Request";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 411: return "Length Required";
        case 413: return "Payload Too Large";
        case 500: return "Internal Server Error";
        default: return "OK";
    }
}

static void ProbeSendAll(int fd, const void *bytes, size_t len) {
    const uint8_t *b = (const uint8_t *)bytes;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, b + sent, len - sent, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        sent += (size_t)n;
    }
}

static void ProbeSendEmpty(int fd, int status) {
    char head[256];
    snprintf(head, sizeof(head),
             "HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\n\r\n",
             status, ProbeStatusText(status));
    ProbeSendAll(fd, head, strlen(head));
}

static void ProbeSendResponse(int fd, int status, NSString *contentType, NSData *body, NSDictionary<NSString *, NSString *> *extraHeaders) {
    NSMutableString *h = [NSMutableString stringWithFormat:@"HTTP/1.1 %d %s\r\n", status, ProbeStatusText(status)];
    if (contentType.length) [h appendFormat:@"Content-Type: %@\r\n", contentType];
    [h appendFormat:@"Content-Length: %lu\r\n", (unsigned long)(body ? body.length : 0)];
    [h appendString:@"Connection: close\r\n"];
    [h appendString:@"Cache-Control: no-store\r\n"];
    [h appendString:@"Access-Control-Allow-Origin: *\r\n"];
    for (NSString *k in extraHeaders) [h appendFormat:@"%@: %@\r\n", k, extraHeaders[k]];
    [h appendString:@"\r\n"];
    NSMutableData *out = [[h dataUsingEncoding:NSUTF8StringEncoding] mutableCopy];
    if (body.length) [out appendData:body];
    ProbeSendAll(fd, out.bytes, out.length);
}

static void ProbeSendJSON(int fd, int status, id obj, NSDictionary<NSString *, NSString *> *extraHeaders) {
    NSData *data = nil;
    if (obj && [NSJSONSerialization isValidJSONObject:obj]) {
        data = [NSJSONSerialization dataWithJSONObject:obj options:0 error:NULL];
    }
    if (!data) data = [@"{\"error\":\"serialization failure\"}" dataUsingEncoding:NSUTF8StringEncoding];
    ProbeSendResponse(fd, status, @"application/json; charset=utf-8", data, extraHeaders);
}

static void ProbeHandleMCPPost(int fd, NSData *body) {
    if (body.length == 0) {
        ProbeSendJSON(fd, 400, ProbeRPCError([NSNull null], -32700, @"Parse error: empty body"), nil);
        return;
    }
    NSError *err = nil;
    id json = [NSJSONSerialization JSONObjectWithData:body options:0 error:&err];
    if (!json) {
        ProbeSendJSON(fd, 400, ProbeRPCError([NSNull null], -32700, @"Parse error"), nil);
        return;
    }
    if ([json isKindOfClass:[NSArray class]]) {
        NSMutableArray *responses = [NSMutableArray array];
        for (id item in (NSArray *)json) {
            if (![item isKindOfClass:[NSDictionary class]]) {
                [responses addObject:ProbeRPCError([NSNull null], -32600, @"Invalid Request")];
                continue;
            }
            NSDictionary *r = ProbeHandleRPC((NSDictionary *)item);
            if (r) [responses addObject:r];
        }
        if (responses.count == 0) ProbeSendEmpty(fd, 202);
        else ProbeSendJSON(fd, 200, responses, nil);
        return;
    }
    if (![json isKindOfClass:[NSDictionary class]]) {
        ProbeSendJSON(fd, 400, ProbeRPCError([NSNull null], -32600, @"Invalid Request"), nil);
        return;
    }
    NSDictionary *resp = ProbeHandleRPC((NSDictionary *)json);
    if (!resp) {
        ProbeSendEmpty(fd, 202);
        return;
    }
    ProbeSendJSON(fd, 200, resp, nil);
}

static void ProbeHandleConnection(int fd) {
    @autoreleasepool {
        struct timeval rtv = { 30, 0 };
        struct timeval stv = { 60, 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof(stv));
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));

        NSMutableData *buf = [NSMutableData data];
        NSInteger headEnd = -1;
        while (buf.length < 65536) {
            uint8_t tmp[4096];
            ssize_t n = recv(fd, tmp, sizeof(tmp), 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n == 0) break;
            [buf appendBytes:tmp length:(NSUInteger)n];
            headEnd = ProbeFindHeaderEnd(buf);
            if (headEnd >= 0) break;
        }
        if (headEnd < 0) {
            if (buf.length > 0) ProbeSendJSON(fd, 400, @{@"error": @"incomplete or oversized HTTP headers"}, nil);
            close(fd);
            return;
        }

        NSData *headerData = [buf subdataWithRange:NSMakeRange(0, (NSUInteger)headEnd - 4)];
        NSMutableData *bodyBuf = [[buf subdataWithRange:NSMakeRange((NSUInteger)headEnd, buf.length - (NSUInteger)headEnd)] mutableCopy];
        NSString *headerStr = [[NSString alloc] initWithData:headerData encoding:NSISOLatin1StringEncoding] ?: @"";
        NSArray<NSString *> *lines = [headerStr componentsSeparatedByString:@"\r\n"];
        if (lines.count == 0) {
            ProbeSendJSON(fd, 400, @{@"error": @"bad request"}, nil);
            close(fd);
            return;
        }
        NSArray<NSString *> *reqLine = [lines[0] componentsSeparatedByString:@" "];
        if (reqLine.count < 2) {
            ProbeSendJSON(fd, 400, @{@"error": @"bad request line"}, nil);
            close(fd);
            return;
        }
        NSString *method = reqLine[0].uppercaseString;
        NSString *target = reqLine[1];
        NSString *pathOnly = [[target componentsSeparatedByString:@"?"] firstObject];

        NSMutableDictionary<NSString *, NSString *> *headers = [NSMutableDictionary dictionary];
        for (NSUInteger i = 1; i < lines.count; i++) {
            NSRange colon = [lines[i] rangeOfString:@":"];
            if (colon.location == NSNotFound) continue;
            NSString *k = [[lines[i] substringToIndex:colon.location] lowercaseString];
            NSString *v = [[lines[i] substringFromIndex:colon.location + 1] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
            if (k.length) headers[k] = v;
        }

        NSString *expect = headers[@"expect"];
        if (expect && [[expect lowercaseString] hasPrefix:@"100-continue"]) {
            const char *cont = "HTTP/1.1 100 Continue\r\n\r\n";
            ProbeSendAll(fd, cont, strlen(cont));
        }

        NSData *body = [NSData data];
        if ([method isEqualToString:@"POST"]) {
            NSString *te = headers[@"transfer-encoding"] ?: @"";
            if ([te rangeOfString:@"chunked" options:NSCaseInsensitiveSearch].location != NSNotFound) {
                body = ProbeReadChunkedBody(fd, bodyBuf);
            } else {
                NSString *clStr = headers[@"content-length"];
                if (!clStr) {
                    ProbeSendJSON(fd, 411, ProbeRPCError([NSNull null], -32700, @"Content-Length required"), nil);
                    close(fd);
                    return;
                }
                long long contentLength = [clStr longLongValue];
                if (contentLength < 0 || contentLength > 64LL * 1024 * 1024) {
                    ProbeSendJSON(fd, 413, @{@"error": @"invalid or too large Content-Length"}, nil);
                    close(fd);
                    return;
                }
                NSUInteger have = bodyBuf.length;
                NSUInteger needTotal = (NSUInteger)contentLength;
                if (have < needTotal) {
                    NSUInteger need = needTotal - have;
                    [bodyBuf increaseLengthBy:need];
                    uint8_t *dst = (uint8_t *)bodyBuf.mutableBytes + have;
                    if (!ProbeReadExact(fd, dst, need)) {
                        close(fd);
                        return;
                    }
                }
                if (bodyBuf.length > needTotal) [bodyBuf setLength:needTotal];
                body = [bodyBuf copy];
            }
        }

        void (^sendNotFound)(void) = ^{
            ProbeSendJSON(fd, 404, @{@"error": @"not found", @"endpoints": @[@"/mcp", @"/health"]}, nil);
        };

        if ([method isEqualToString:@"OPTIONS"]) {
            ProbeSendResponse(fd, 204, nil, nil,
                              @{@"Access-Control-Allow-Methods": @"POST, GET, DELETE, OPTIONS",
                                @"Access-Control-Allow-Headers": @"Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id"});
        } else if ([pathOnly isEqualToString:@"/health"] && [method isEqualToString:@"GET"]) {
            ProbeSendJSON(fd, 200, @{
                @"ok": @YES,
                @"name": @"liveprobe",
                @"version": PROBE_VERSION_STR,
                @"pid": @(getpid()),
                @"port": @(PROBE_PORT),
                @"tools": @(ProbeToolDefinitions().count),
                @"persistence": @"memory-only",
            }, nil);
        } else if (([pathOnly isEqualToString:@"/"] || [pathOnly isEqualToString:@"/info"]) && [method isEqualToString:@"GET"]) {
            ProbeSendJSON(fd, 200, @{
                @"name": @"liveprobe",
                @"version": PROBE_VERSION_STR,
                @"transport": @"mcp-streamable-http",
                @"endpoint": @"/mcp",
                @"tools": @(ProbeToolDefinitions().count),
            }, nil);
        } else if ([pathOnly isEqualToString:@"/mcp"] && [method isEqualToString:@"POST"]) {
            ProbeHandleMCPPost(fd, body);
        } else if ([pathOnly isEqualToString:@"/mcp"] && [method isEqualToString:@"DELETE"]) {
            ProbeSendJSON(fd, 200, @{@"ok": @YES}, nil);
        } else if ([pathOnly isEqualToString:@"/mcp"] && [method isEqualToString:@"GET"]) {
            NSData *errBody = [@"{\"error\":\"SSE stream not supported; use POST /mcp\"}" dataUsingEncoding:NSUTF8StringEncoding];
            ProbeSendResponse(fd, 405, @"application/json; charset=utf-8", errBody, @{@"Allow": @"POST, DELETE, OPTIONS"});
        } else {
            sendNotFound();
        }
        close(fd);
    }
}

static void ProbeStartServer(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(PROBE_PORT);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return;
    }
    if (listen(fd, 128) != 0) {
        close(fd);
        return;
    }
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        for (;;) {
            int c = accept(fd, NULL, NULL);
            if (c < 0) {
                if (errno == EINTR) continue;
                break;
            }
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                ProbeHandleConnection(c);
            });
        }
        close(fd);
    });
}

__attribute__((constructor))
static void ProbeInit(void) {
    @autoreleasepool {
        ProbeLogInitialize();
        ProbeSpoofInit();
        ProbeTweaksInit();
        ProbeMappingInit();
        ProbeAutoClickInit();
        ProbeStartServer();
    }
}
