# liveprobe (probe10)

一个注入到 LiveContainer（含 LiveContainer 本身及其内部 App）的 arm64 dylib：在 `127.0.0.1:27381` 上提供 **MCP (Streamable HTTP / JSON-RPC 2.0)** 服务，无界面、无鉴权、**零持久化**。它同时重实现了一组 FakeTools 6.4 风格的运行时调试/伪装能力，全部改为 MCP 工具调用。

- 端点：`http://127.0.0.1:27381/mcp`（`POST`），健康检查 `GET /health`
- 协议：MCP `initialize` / `notifications/initialized` / `ping` / `tools/list` / `tools/call`
- 工具数：37
- 所有状态只在内存里：日志环形缓冲、伪装配置、映射表、hook 开关、自动点击规则等都不落盘
- 除显式调用 `fs_write` / `prefs_set` / `clear_cache` / `pasteboard(text=...)` 外，不写任何文件或偏好设置
- 不读取也不写入原 FakeTools 的 `com.xuuz.faketools.plist`、`tihuan.plist`、`Documents/classdump` 等任何文件

完整 MCP 调用文档见 [docs/MCP.md](docs/MCP.md)。

## 功能

基础调试：

| 能力 | 工具 |
|---|---|
| 应用 / 进程信息 | `app_info` `process_list` |
| 已加载镜像（Framework / dylib / 主程序） | `module_list` `addr_info` |
| 内存区域 / 搜索 / 读 / 写 | `memory_regions` `memory_search` `memory_read` `memory_write` |
| ObjC 类 / 方法 / ivar / property / Class-Dump | `objc_classes` `objc_class_info` `objc_search_methods` `objc_dump` |
| UI 控件层级 / 按钮 / 触发点击 | `ui_hierarchy` `ui_buttons` `ui_tap` |
| 应用日志（NSLog / print / stderr） | `log_read` `log_clear` `log_control` |
| 沙盒文件与配置 | `fs_list` `fs_read` `fs_write` `fs_delete` `fs_stat` |
| NSUserDefaults / 配置文件扫描 | `prefs_get` `prefs_set` `config_scan` |
| 签名 / 证书 / entitlements / provisioning | `security_info` `keychain_dump` `pasteboard` `clear_cache` |

FakeTools 6.4 等价能力（全部内存态，无 UI）：

| 原 FakeTools 功能 | MCP 工具 | 说明 |
|---|---|---|
| 伪装版本（应用/系统/机型） | `spoof_config` | 同时覆盖 `NSBundle` / `NSProcessInfo` / `UIDevice` / `sysctlbyname` / `uname` |
| 伪装 IDFV / IDFA | `spoof_config` | `UIDevice.identifierForVendor`、`ASIdentifierManager` |
| 虚拟定位 | `location_spoof` | `CLLocationManager` 属性与 delegate 回调注入 |
| Wi-Fi 模拟 | `wifi_spoof` | `CNCopyCurrentNetworkInfo`、`NEHotspotNetwork` |
| 全局变速 | `speed_config` | GOT 重绑定 `gettimeofday` / `clock_gettime` / `mach_absolute_time` / `mach_continuous_time` |
| 自动点击 | `autoclick_config` `ui_buttons` `ui_tap` | 按按钮标题定时触发 `touchUpInside`；不实现触摸录制回放 |
| 内存修改 | `memory_*` | 同基础工具 |
| 触摸轨迹 | `tweaks_config.touch_trace` | 红点叠加层 |
| 高帧率模式 | `tweaks_config.high_refresh` | 抬高 `CADisplayLink` 帧率 |
| 屏蔽代理 / VPN 检测 | `tweaks_config.bypass_proxy` | 代理 API 返回空、过滤隧道网卡 |
| 屏蔽截屏 / 录屏检测 | `tweaks_config.bypass_capture` | `UIScreen.isCaptured` → NO |
| 屏蔽摇一摇 | `tweaks_config.block_shake` | UIWindow 动作事件过滤 |
| 左滑返回 | `tweaks_config.swipe_back` | 开启 `interactivePopGestureRecognizer` |
| 常驻后台 | `tweaks_config.keepalive_background` | 静音 WAV 循环 + 后台任务续期 |
| 强制深色键盘 | `tweaks_config.dark_keyboard` | `keyboardAppearance` → Dark |
| 文本 / URL / 请求头映射 | `mapping_config` | 内存映射表，替换 UI 文本、`openURL`、`NSURLSession` 请求 URL/头 |
| 应用日志 | `log_*` | 内存 5000 条环形缓冲 |
| 文件管理 | `fs_*` `config_scan` | 不实现 zip 导出/解压 |
| FLEX / Class-Dump | `objc_dump` 等 | 仅结构化返回，不写 `Documents/classdump` |
| 清除数据 | `clear_cache` | caches/tmp/documents/library/preferences/keychain/all |
| 应用信息 / 证书 / 权限 | `security_info` `app_info` | |

未复刻：摄像头视频替换、应用锁/FaceID/伪装计算器、内置浏览器、数据备份与恢复、禁用联网、Unity `Time.timeScale` 专用变速、触摸录制回放、FLEX 堆对象浏览与网络历史。这些要么必须带界面，要么依赖私有框架/大量额外库，且部分会强制落盘（例如 classdump 导出目录），与本插件的零持久化目标冲突。

## 构建

GitHub Actions：推送到 `main` / `master` 自动构建并上传 `probe.dylib` 工件；推 `v*` 标签会创建 Release 并附带 `probe.dylib`。

本地（macOS + Xcode 命令行工具）：

```bash
make            # 生成 build/probe.dylib (arm64, iOS 14.0+)
ldid -S build/probe.dylib   # 或 codesign --force --sign - build/probe.dylib
```

依赖的公开框架：Foundation、UIKit、CoreGraphics、QuartzCore、CoreLocation、AVFoundation、Security。

## 注入 LiveContainer（SideStore + LiveContainer nightly）

1. 下载 Actions 工件或 Release 里的 `probe.dylib` 到手机（文件 App）。
2. 打开 LiveContainer：
   - 要调试某个 App：该 App 详情 → Tweaks → `+` → 选择 `probe.dylib`；
   - 要调试 LiveContainer 本身（文件选择器、设置等）：LiveContainer 自己的详情 → Tweaks → `+` → 选择 `probe.dylib`。
3. 启动（或重启）目标 App。tweak 注入成功后，dylib 构造函数会启动监听。
4. 验证：设备上（或转发后电脑上）`curl http://127.0.0.1:27381/health`，应返回 `"ok":true` 且 `"tools":37`。

同一时刻只有一个进程能监听 27381 端口：先启动的、注入了 probe 的进程占用端口；同一时间只调试一个目标 App 即可。每个加载了 probe 的进程各自拥有独立的内存、UI、日志与 hook 状态。

## 从电脑连接

dylib 只监听设备的 `127.0.0.1:27381`。用 usbmuxd 做端口转发（与 frida-server 走 USB 同一原理）：

```bash
iproxy 27381 27381
# 另一个终端
curl http://127.0.0.1:27381/health
```

仅支持 stdio 的 MCP 客户端（如 Claude Desktop）可用 `mcp-remote` 桥接；直接支持 Streamable HTTP 的客户端填 `http://127.0.0.1:27381/mcp`。

```json
{
  "mcpServers": {
    "liveprobe": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "http://127.0.0.1:27381/mcp"]
    }
  }
}
```

## 零持久化与卸载

- dylib 运行期间不创建、不写入任何文件；不写日志文件、缓存、plist、临时文件。
- 日志仅存在于内存环形缓冲，`log_clear` 或进程退出即消失。
- 伪装 / 定位 / Wi-Fi / 变速 / 映射 / 自动点击等配置仅保存在进程内存，重启即失效。
- 唯一会产生落盘或系统状态变化的调用：`fs_write`、`fs_delete`、`prefs_set`、`clear_cache`、`pasteboard(text=...)`，都由你显式发起。
- 完整卸载：在 LiveContainer 中逐个移除注入过的 tweak（目标 App 与 LiveContainer 本身）→ 杀掉并重启目标 App。之后进程里不再有 probe.dylib。由于 probe 自身没有产生任何文件，没有其他残留路径需要清理。

## 文档

- [docs/MCP.md](docs/MCP.md)：协议握手、连接配置、37 个工具的参数/返回/示例、FakeTools 对照与限制、错误排查。
