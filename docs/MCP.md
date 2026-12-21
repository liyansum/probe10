# liveprobe MCP 调用文档

适用版本：probe.dylib 1.1.0（37 个工具）。注入方式见 [README](../README.md)。

---

## 1. 端点与传输

| 项目 | 值 |
|---|---|
| 监听地址 | `127.0.0.1:27381`（固定，无鉴权） |
| MCP 端点 | `POST /mcp`（Streamable HTTP，返回 `application/json`） |
| 健康检查 | `GET /health` → `{"ok":true,"name":"liveprobe","version":"1.1.0","pid":…,"port":27381,"tools":37,"persistence":"memory-only"}` |
| 信息 | `GET /` → 名称、版本、传输方式、工具数 |
| 会话 | 无状态；服务端不强制 `Mcp-Session-Id`，`MCP-Protocol-Version` 可带可不带 |
| SSE | 不提供。`GET /mcp` 返回 `405 + Allow: POST, DELETE, OPTIONS` |
| `DELETE /mcp` | 无操作，返回 `{"ok":true}` |
| 响应编码 | 工具结果为 `content[0].text` 中的紧凑 JSON 字符串；工具内部错误 `isError: true` 且文本为 `{"error":"…"}` |
| 请求上限 | 64 MB；线程模型：每连接一个工作线程，工具主线程相关操作最长等待 3~8 秒 |

支持的 JSON-RPC 方法：`initialize`、`notifications/initialized`（及任何 `notifications/*`，返回 `202` 空响应）、`ping`、`tools/list`、`tools/call`、`resources/list`（空）、`resources/templates/list`（空）、`prompts/list`（空）、`logging/setLevel`（空）。
协议版本：服务端回显客户端请求的 `protocolVersion`，缺省 `2025-03-26`。

### 端口会话说明

- 每个加载了 probe.dylib 的进程都尝试 `bind 127.0.0.1:27381`。同一时刻只有第一个成功；其余进程静默失败（这些进程的 probe 工具不可访问）。
- 所以一次只让一个带 probe 的目标 App 在前台运行；调试另一个 App 前先杀掉前一个（或改用它重启）。

---

## 2. 连接方式

### 设备内直接调用

```bash
curl -s http://127.0.0.1:27381/health
```

### 电脑通过 USB 转发（如 `iproxy` 来自 libimobiledevice）

```bash
iproxy 27381 27381
# 新终端
curl -s http://127.0.0.1:27381/health
```

### MCP 客户端（支持 Streamable HTTP）

URL 填 `http://127.0.0.1:27381/mcp` 即可（Cursor / Cline / Claude Code 等）。

### 仅支持 stdio 的客户端（Claude Desktop 等）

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

---

## 3. 手工握手（curl）

```bash
# 1) 健康检查
curl -s http://127.0.0.1:27381/health

# 2) initialize（请求）
curl -s -X POST http://127.0.0.1:27381/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"curl","version":"1.0"}}}'
```

返回（节选）：

```json
{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"liveprobe","version":"1.1.0"},"instructions":"…"}}
```

```bash
# 3) 初始化完成通知（没有 id → 202 且无 body）
curl -s -i -X POST http://127.0.0.1:27381/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","method":"notifications/initialized"}'

# 4) 工具列表
curl -s -X POST http://127.0.0.1:27381/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'

# 5) 调用工具
curl -s -X POST http://127.0.0.1:27381/mcp \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"app_info","arguments":{}}}'
```

`tools/call` 响应形如：

```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "result": {
    "content": [{ "type": "text", "text": "{\"bundle\":{…},\"process\":{…}}" }],
    "isError": false
  }
}
```

为方便手工调试，建议在 shell 里定义：

```bash
probe() {
  local args="${2:-{}}"
  curl -s -X POST http://127.0.0.1:27381/mcp \
    -H 'Content-Type: application/json' \
    --data-binary "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"$1\",\"arguments\":$args}}"
}
probe app_info
probe memory_search '{"type":"int32","value":"9999","alignment":4,"writable_only":true,"limit":20}'
```

### 参数约定

- 地址参数（`address` / `start` / `end` / `since_id` / `offset` 等）接受 `"0x104a00000"` 或十进制整数，返回统一为 `"0x…"` 十六进制字符串。
- 布尔参数接受 `true/false`、`"1"/"0"`、`"true"/"false"`、`"yes"/"no"`。
- 所有 `limit`、`method_limit`、`max_*` 都会钳制到工具 schema 里的范围。
- 未知工具 → JSON-RPC 错误 `-32602`。工具内部异常 → `isError:true` + `{"error":"exception: …"}`。
- 返回中的 `persistence` 字段恒为 `memory-only`（或说明该工具只读）。

---

## 4. 工具总览

| 工具 | 作用 |
|---|---|
| `app_info` | 宿主 App / 进程 / 设备 / 内存 / 沙盒 / 环境变量 |
| `process_list` | sysctl 进程列表 |
| `module_list` | 已加载 Mach-O 镜像 |
| `addr_info` | 地址 → 区域权限 / 模块+偏移 / 可读性 |
| `memory_regions` | VM 区域枚举 |
| `memory_search` | 内存搜索（字节/文本/整数/浮点） |
| `memory_read` | 读内存（hex+ascii） |
| `memory_write` | 写内存（自动改页保护并恢复） |
| `objc_classes` | ObjC 类搜索 |
| `objc_class_info` | 类详情（方法/IMP/ivar/property/协议） |
| `objc_search_methods` | 全局方法名搜索 |
| `objc_dump` | 批量类描述（内存版 Class-Dump） |
| `ui_hierarchy` | UI 控件树 |
| `ui_buttons` | UIButton 列表 |
| `ui_tap` | 按标题或坐标触发点击 |
| `log_read` / `log_clear` / `log_control` | 内存日志读取/清空/启停 |
| `fs_list` / `fs_read` / `fs_write` / `fs_delete` / `fs_stat` | 沙盒文件操作 |
| `prefs_get` / `prefs_set` | NSUserDefaults 读写 |
| `config_scan` | 配置文件发现与解析 |
| `spoof_config` | 版本/机型/IDFV/IDFA 伪装 |
| `location_spoof` | 虚拟定位 |
| `wifi_spoof` | Wi-Fi 信息模拟 |
| `speed_config` | 时间函数变速 |
| `tweaks_config` | 代理/截屏/摇一摇/左滑/高刷/键盘/保活/触摸轨迹 |
| `mapping_config` | 文本/URL/请求头映射 |
| `autoclick_config` | 自动点击规则 |
| `security_info` | 签名/entitlements/provisioning |
| `keychain_dump` | Keychain 读取 |
| `pasteboard` | 剪贴板读写 |
| `clear_cache` | 清理缓存/数据/Keychain |

---

## 5. 基础调试工具

### 5.1 `app_info`

无参数。返回：

```json
{
  "bundle": {
    "identifier": "com.example.app",
    "name": "Example", "display_name": "Example",
    "version": "1.2.3", "build": "45", "minimum_os": "14.0",
    "executable": "Example",
    "bundle_path": "/private/var/containers/…/Example.app",
    "executable_path": "/private/var/containers/…/Example.app/Example"
  },
  "process": {
    "pid": 1234, "ppid": 1, "uid": 501, "euid": 501, "gid": 501,
    "process_name": "Example", "executable": "/private/var/…/Example",
    "os_version": "Version 18.2 (Build 22C152)",
    "os_product_version": "18.2", "os_build": "22C152",
    "device_model": "iPhone16,2", "hw_model": "D93AP",
    "physical_memory": 8589934592,
    "processor_count": 6, "active_processor_count": 6,
    "thermal_state": 0, "low_power_mode": false, "system_uptime": 1234.5,
    "sandbox_home": "/private/var/mobile/Containers/Data/Application/…",
    "tmp_dir": "/private/var/mobile/Containers/Data/Application/…/tmp",
    "environment": { "HOME": "…" },
    "memory": { "virtual_size": …, "resident_size": …, "resident_size_max": … }
  }
}
```

> 注：注入到 LiveContainer 本身时看到的是 LiveContainer 的 bundle / 沙盒；注入到 guest App 时看到的是 guest App 视角（LiveContainer 可能重定向 HOME，以实际返回为准）。

### 5.2 `process_list`

| 参数 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `filter` | string | 空 | 进程名/路径子串 |
| `limit` | int | 500 | 1..2000 |

返回 `{total, matched, returned, truncated, processes:[{pid, ppid, uid, name, path, is_self}]}`。
iOS 沙盒可能限制 `sysctl(KERN_PROC_ALL)` 的可见范围；失败时返回 `{"error":"sysctl(KERN_PROC_ALL) … failed: …"}`。

### 5.3 `module_list`

| 参数 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `filter` | string | 空 | 路径/文件名子串，忽略大小写 |
| `limit` | int | 2000 | 1..10000 |

返回 `{total_loaded, matched, returned, truncated, modules:[{index, name, path, base, header, slide, size}]}`。
`base` 是镜像最低段起始（含 `__TEXT`），`header` 是 Mach-O 头地址，`size` 为所有段覆盖范围。

### 5.4 `addr_info`

参数：`address`（必填）。
返回：

```json
{
  "address": "0x104a12340",
  "region": { "start": "0x104a00000", "end": "0x104b00000", "size": 1048576, "prot": "r-x" },
  "module": { "name": "Example", "path": "/…/Example", "base": "0x104a00000", "offset": "0x12340" },
  "readable": true
}
```

未映射时只有 `address` 和 `readable:false`。

### 5.5 `memory_regions`

| 参数 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `prot` | string | 空 | 必须包含的权限字符，如 `r`、`rw`、`rx`、`w` |
| `module` | string | 空 | 只保留模块名包含该子串的区域 |
| `include_modules` | bool | false | 给每个区域标注 `module` |
| `min_size` | 地址/整数 | 0 | 最小字节数 |
| `limit` | int | 1000 | 1..20000 |

返回 `{total_regions, returned, truncated, regions:[{start, end, size, prot, max_prot, module?}]}`。

### 5.6 `memory_search`

参数：

| 参数 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `type` | enum | `bytes` | 见下表 |
| `value` | string | 必填 | 搜索值 |
| `mask` | string | — | `bytes` 模式的 hex 掩码（等长） |
| `start` / `end` | 地址 | — | 限定扫描范围 |
| `limit` | int | 100 | 1..5000，达到后立即停止扫描 |
| `alignment` | int | 1 | 起始地址对齐步长（数值搜索可设 4/8 提速） |
| `prot` | string | `r` | 区域权限要求；可加 `w`、`x` |
| `writable_only` | bool | false | 等价于 `prot` 追加 `w` |
| `endian` | enum | `little` | 数值/浮点字节序 `little`/`big` |

`type` 与 `value` 写法：

| type | value 示例 | 说明 |
|---|---|---|
| `bytes` / `hex` | `"48 65 6c 6c 6f"`、`"9090c3"`、`"de ?? be ef"` | 十六进制，`??` / `**` 为通配字节；可用空格、`0x` 前缀 |
| `ascii` / `utf8` | `"coins"` | UTF-8 字节 |
| `utf16le` / `utf16be` | `"coins"` | UTF-16 编码字节 |
| `int8` `int16` `int32` `int64` | `"9999"`、`"-1"`、`"0x100"` | 有符号整数，十进制或 0x |
| `uint8` `uint16` `uint32` `uint64` | `"4294967295"`、`"0xdeadbeef"` | 无符号整数 |
| `float` / `double` | `"1.5"` | 浮点（按位精确比较） |

返回：

```json
{
  "type": "int32", "pattern_length": 4,
  "returned": 2, "limit_reached": false,
  "scanned_bytes": 734003200, "elapsed_ms": 812,
  "matches": [
    { "address": "0x105a2b3c4", "module": "Example", "module_offset": "0x2b3c4" },
    { "address": "0x112233440" }
  ]
}
```

说明：只扫描可读区域；区域内有不可读页时自动退化为按页读取并跳过坏页；`limit` 命中即停；`module` 只在命中地址位于已知镜像范围时出现；结果不包含上下文，需要时再 `memory_read`。

### 5.7 `memory_read`

| 参数 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `address` | 地址 | 必填 | 起始地址 |
| `size` | int | 64 | 1..1048576，超过 65536 时截断并置 `truncated:true` |

返回 `{address, size, hex, ascii, truncated?, requested_size?}`。不可读时返回错误。

### 5.8 `memory_write`

| 参数 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `address` | 地址 | 必填 | 目标地址 |
| `hex` | string | — | 十六进制字节串（空格/`0x` 可带），与 `text` 二选一 |
| `text` | string | — | UTF-8 文本 |
| `verify` | bool | true | 写入后回读比较 |

返回 `{address, bytes_written, verified, verify_skipped}`。
写入流程：逐页查询区域权限 → 缺 `w` 时 `vm_protect(… | VM_PROT_WRITE | VM_PROT_COPY)` → `memcpy` → 恢复原权限（可执行页额外 `sys_icache_invalidate`）。无法取得写权限时返回 `write failed … vm_protect failed (kr=…)`。

---

## 6. Objective-C 运行时

### 6.1 `objc_classes`

| 参数 | 默认 | 说明 |
|---|---|---|
| `filter` | 空 | 类名子串或正则 |
| `regex` | false | `filter` 按正则（忽略大小写）解释 |
| `limit` | 200 | 1..5000 |

返回 `{total_classes, matched, returned, truncated, classes:[{name, superclass|null, image}]}`。

### 6.2 `objc_class_info`

| 参数 | 默认 | 说明 |
|---|---|---|
| `class` | 必填 | 类名 |
| `include_class_methods` | true | 是否返回类方法（元类方法列表） |
| `method_limit` | 3000 | 每个方法列表上限 1..20000 |

返回字段：`class`、`superclass`、`superclass_chain`、`image`、`instance_size`、`is_meta`、`protocols[]`、`ivars[{name,type,offset}]`、`properties[{name,attributes}]`、`instance_methods[{selector,types,imp}]`、`instance_methods_total`、`class_methods[…同结构]`、`class_methods_total`、`methods_truncated`。
`imp` 为地址，可交给 `memory_read` / `addr_info` 进一步分析；`types` 为 ObjC type encoding。

### 6.3 `objc_search_methods`

| 参数 | 默认 | 说明 |
|---|---|---|
| `pattern` | 必填 | 子串（忽略大小写）或正则 |
| `regex` | false | 正则模式 |
| `class_filter` | 空 | 只搜类名包含该子串的类 |
| `include_class_methods` | true | 同时搜元类方法 |
| `limit` | 200 | 1..2000 |

返回 `{returned, truncated, matches:[{class, meta, selector, types, imp}]}`。

### 6.4 `objc_dump`

| 参数 | 默认 | 说明 |
|---|---|---|
| `filter` | 空 | 类过滤（空则全部，受 `limit` 限制） |
| `regex` | false | 正则过滤 |
| `limit` | 30 | 1..500 |
| `include_class_methods` | true | 透传 |
| `method_limit` | 200 | 1..5000 |

返回 `{total_classes, matched, returned, classes:[…与 objc_class_info 相同结构…]}`。只在响应里返回，不写任何文件。

---

## 7. UI

### 7.1 `ui_hierarchy`

| 参数 | 默认 | 说明 |
|---|---|---|
| `max_depth` | 24 | 0..200 |
| `max_nodes` | 1500 | 1..20000 |
| `include_hidden` | true | 是否包含隐藏视图 |

返回：

```json
{
  "screen": {"width": 393, "height": 852, "scale": 3, "maximum_frames_per_second": 120},
  "window_count": 1, "nodes": 42, "truncated": false,
  "windows": [{
    "class": "UIWindow", "ptr": "0x…", "bounds": {"x":0,"y":0,"w":393,"h":852},
    "level": 0, "key": true, "hidden": false,
    "root_view_controller": "ViewController",
    "tree": {
      "class": "UIView", "ptr": "0x…",
      "frame": {"x":0,"y":0,"w":393,"h":852},
      "window_frame": {"x":0,"y":0,"w":393,"h":852},
      "tag": 0, "alpha": 1, "hidden": false, "opaque": true,
      "user_interaction": true, "clips": false,
      "identifier": "loginView", "label": "…", "value": "…",
      "subviews": 3,
      "children": [ … ]
    }
  }]
}
```

节点可选字段：`text`（UILabel/UITextField/UITextView）、`placeholder`/`secure`（UITextField）、`editable`（UITextView）、`title`/`selected`（UIButton）、`enabled`（UIControl）、`on`（UISwitch）、`slider_value`（UISlider）、`selected_segment`（UISegmentedControl）、`content_offset`/`content_size`（UIScrollView）、`view_controller`（nextResponder 为 UIViewController 时）。
在主线程执行；主线程卡死超过 8 秒返回 `main thread busy or timed out (8s)`。

### 7.2 `ui_buttons`

| 参数 | 默认 | 说明 |
|---|---|---|
| `filter` | 空 | 标题子串 |
| `limit` | 100 | 1..1000 |
| `visible_only` | false | 只返回可见按钮 |

返回 `{returned, buttons:[{title, class, ptr, enabled, visible, hittable, frame?}]}`；`frame` 为相对 key window 的坐标。

### 7.3 `ui_tap`

参数（两种模式）：

- 标题模式：`title`（必填）、`exact`（默认 true）、`require_visible`（默认 true）。
- 坐标模式：`x`、`y`（单位 point，窗口坐标系）。

行为：

- 标题模式：遍历所有窗口找匹配 UIButton（可见、可交互、`hitTest` 命中自身或子视图），发送 `sendActionsForControlEvents:UIControlEventTouchUpInside`，返回 `{found:true, tapped:true, title, class, ptr, action}`。
- 坐标模式：`[window hitTest:point withEvent:nil]` 找到视图，沿 superview 链找最近 `UIControl` 并发送 `touchUpInside`；否则尝试 `accessibilityActivate`。返回 `{found, point, hit_class, hit_ptr, hit_frame, control_class?, action:"sendActions…"|"accessibilityActivate"|"none", tapped}`。
- 这是"触发控件动作"而非内核级触摸合成，不经过 UIKit 手势识别器；未命中返回 `{"found":false,"error":"…"}`。

---

## 8. 日志（内存）

日志来源：dylib 加载后对 `stdout`（fd 1）与 `stderr`（fd 2）做管道重定向，同时写回原始 fd 保持原输出不变。因此 `NSLog`、`print`、`printf`、`fprintf(stderr, …)` 以及第三方日志库写到 stderr/stdout 的内容都会被捕获。**不包含** `os_log` / 统一日志系统（那些不经过 stderr）。

缓冲：每条日志 `{id, ts, stream, text}`；最多 5000 条，超出丢弃最旧；全部在内存，不落盘。启动默认开启捕获。

### 8.1 `log_read`

| 参数 | 默认 | 说明 |
|---|---|---|
| `limit` | 200 | 1..2000 |
| `since_id` | — | 只返回 `id > since_id` 的条目；不传时取最后 `limit` 条 |
| `grep` | 空 | 子串（忽略大小写）或正则 |
| `regex` | false | 正则模式 |
| `stream` | 空 | `out` 或 `err` |

返回：

```json
{
  "entries": [{"id": 17, "ts": 1766300000.123, "stream": "err", "text": "[Example] hello"}],
  "returned": 1, "stored": 17, "last_id": 17, "capacity": 5000, "capturing": true
}
```

### 8.2 `log_clear`

无参数，清空缓冲，返回 `{cleared, stored:0}`。

### 8.3 `log_control`

`action`: `start` | `stop` | `status`（默认 `status`）。
`stop` 会把 fd 1/2 恢复到加载时的原文件描述符（之后不再捕获）；`start` 重新建立管道。返回 `{capturing, capacity, stored, persistence:"memory-only"}`。

---

## 9. 沙盒文件 / 配置 / 偏好

路径规则：缺省为沙盒根（`NSHomeDirectory()`）；支持 `~`；相对路径拼接到沙盒根；`..` 会被标准化。沙盒本身限制可访问范围。

### 9.1 `fs_list`

| 参数 | 默认 | 说明 |
|---|---|---|
| `path` | 沙盒根 | 目录 |
| `depth` | 1 | 1..8 |
| `limit` | 200 | 1..5000 |
| `show_hidden` | true | 包含点文件 |

返回 `{path, returned, truncated, entries:[{name, path, type:"dir"|"file", size, modified?, symlink?, target?}]}`。

### 9.2 `fs_read`

| 参数 | 默认 | 说明 |
|---|---|---|
| `path` | 必填 | 文件 |
| `offset` | 0 | 起始偏移 |
| `length` | -1 | -1=自动（最多 1MB）；显式上限 4MB |
| `encoding` | `auto` | `auto`→文本(utf8) 或 `base64`；`utf8` / `base64` / `hex` |

返回 `{path, file_size, offset, length, truncated, encoding, content}`（`text_truncated` 不存在于本工具；`decode_error` 在 utf8 解码失败时出现）。

### 9.3 `fs_write`

| 参数 | 默认 | 说明 |
|---|---|---|
| `path` | 必填 | 目标文件 |
| `content_text` | — | UTF-8 文本 |
| `content_base64` | — | Base64 二进制；与 `content_text` 二选一 |
| `append` | false | 追加模式（非原子） |
| `mkdir` | true | 自动创建父目录 |

非追加模式使用 `NSDataWritingAtomic`。返回 `{path, bytes_written, append}`。**这是显式落盘点之一。**

### 9.4 `fs_delete`

`path` 必填；`recursive` 默认 false。拒绝删除 `/`、沙盒根、主应用包；非空目录需 `recursive:true`。返回 `{path, deleted:true, was_dir}`。

### 9.5 `fs_stat`

`path` 必填。返回 `{path, exists, is_dir?, type?, size?, posix_mode?, owner?, group?, modified?, created?, link_target?}`。

### 9.6 `prefs_get`

| 参数 | 默认 | 说明 |
|---|---|---|
| `domain` | standard | 持久化域（bundle id 等） |
| `key` | — | 只取单键 |

返回 `{domain, values}`（整域，已做 JSON 安全化：NSData→`{"__data_base64__":…,"length":…}`，NSDate→`{"__date__":…}`）或 `{domain, key, found, value}`。

### 9.7 `prefs_set`

| 参数 | 说明 |
|---|---|
| `key` | 必填 |
| `value` | plist 兼容值（string/number/bool/array/dict）；省略即删除 |
| `domain` | 可选，缺省为 standard；指定域用 `persistentDomainForName:` 整域回写 |
| `remove` | true 时删除该键 |

校验值可被 `NSPropertyListSerialization` 序列化，随后 `synchronize`。**显式落盘点之一。**

### 9.8 `config_scan`

扫描默认根：沙盒根、`Documents`、`Library`、`Library/Preferences`、主应用包（可加 `paths`）。

| 参数 | 默认 | 说明 |
|---|---|---|
| `paths` | [] | 额外目录 |
| `extensions` | `plist,json,xml,ini,conf,cfg,yaml,yml,txt` | 扩展名集合 |
| `max_files` | 100 | 1..1000 |
| `max_size` | 524288 | 单文件上限 1024..8388608 |
| `depth` | 3 | 0..8 |
| `filter` | 空 | 路径子串 |

返回 `{returned, truncated, roots, files:[{path, size, type, modified, parsed? | text? | base64?, text_truncated?, note?}]}`。
`.plist` 解析为 JSON 安全对象，`.json` 解析为对象，其余按文本（超过 32768 字符截断）；超过 max_size 跳过。只读，不写文件。

---

## 10. FakeTools 等价工具

以下状态全部只在内存，重启进程即回到默认；不会创建 `com.xuuz.faketools.plist` / `tihuan.plist` / `classdump` 等文件。

### 10.1 `spoof_config`

| 参数 | 默认 | 说明 |
|---|---|---|
| `enabled` | — | 总开关；所有伪装只在 true 时生效 |
| `clear` | false | 清除全部字段并关闭 |
| `app_version` | — | 伪装 `CFBundleShortVersionString`（空串清除） |
| `build_version` | — | 伪装 `CFBundleVersion` |
| `system_version` | — | 例如 `"18.2"` |
| `device_model` | — | 例如 `"iPhone16,2"` |
| `idfv` / `idfa` | — | UUID 字符串 |
| `randomize_idfv` / `randomize_idfa` | false | 随机生成 UUID |

无参数调用 = 查询当前状态。返回所有字段 + `enabled` + `persistence:"memory-only"`。

实现（lazy、仅当 `enabled` 且有值时才改变行为）：
- `-[NSBundle objectForInfoDictionaryKey:]` / `-[NSBundle infoDictionary]`（仅主 bundle）
- `-[NSProcessInfo operatingSystemVersion]`、`-[UIDevice systemVersion]`
- `-[UIDevice identifierForVendor]`
- `ASIdentifierManager -advertisingIdentifier` / `-isAdvertisingTrackingEnabled`（运行时按类名 swizzle，类加载后通过 dyld image-added 回调补挂）
- fishhook：`sysctlbyname("hw.machine")`、`sysctlbyname("kern.osproductversion")`、`uname().machine`（仅对非 arm64e 的 App 镜像/GOT 生效，见 §12）

例：`{"enabled":true,"app_version":"9.9.9","system_version":"18.2","device_model":"iPhone16,2","randomize_idfv":true}`

### 10.2 `location_spoof`

| 参数 | 默认 | 说明 |
|---|---|---|
| `enabled` | — | 开关 |
| `latitude` | — | -90..90 |
| `longitude` | — | -180..180 |
| `altitude` | — | 米 |
| `horizontal_accuracy` | 5.0 | >0 |
| `vertical_accuracy` | 5.0 | >0 |

返回 `{enabled, latitude, longitude, altitude, horizontal_accuracy, vertical_accuracy, active_managers}`。

实现：swizzle `CLLocationManager -location`、`-startUpdatingLocation`、`-stopUpdatingLocation`、`-requestLocation`、`-startMonitoringSignificantLocationChanges`、`+locationServicesEnabled`。启用后：
- `manager.location` 返回伪造 `CLLocation`（时间戳为当前时间）。
- `startUpdatingLocation` / `startMonitoringSignificantLocationChanges` 把 manager 加入弱表，立即并向 delegate 投递一次 `locationManager:didUpdateLocations:`，之后主线程 1 秒定时器持续投递。
- `requestLocation` 不调用原实现，主线程异步投递一次。
- 不会伪造授权状态；App 仍需真实定位权限才会接收回调。只影响 `CLLocationManager`，不影响 `MKMapView.userLocation` 的坐标系，也不模拟雷达/区域进出。

### 10.3 `wifi_spoof`

| 参数 | 默认 | 说明 |
|---|---|---|
| `enabled` | — | 开关 |
| `ssid` | — | 例如 `"HomeWiFi"` |
| `bssid` | — | 例如 `"aa:bb:cc:dd:ee:ff"`（不做格式校验） |
| `ifname` | `en0` | 仅记录在状态里 |

无参数调用 = 查询状态。实现：
- fishhook `CNCopyCurrentNetworkInfo`：启用且配置非空时返回 `{SSID, BSSID, SSIDDATA}` 的 `CFDictionary`（retained），否则调用原函数（保留真实行为）。
- swizzle `NEHotspotNetwork -SSID` / `-BSSID`（类存在时，支持后续加载）；swizzle `+fetchCurrentWithCompletionHandler:`，启用时构造一个实例并回调。

只有 App 导入且调用上述符号/类时才有意义；未链接 `NEHotspotNetwork` 的 App 不受影响。

### 10.4 `speed_config`

| 参数 | 默认 | 说明 |
|---|---|---|
| `enabled` | — | 开关 |
| `scale` | 1.0 | 0.01..100（1.0 原速，2.0 两倍速） |
| `hooks` | 全部 | 数组，取值 `gettimeofday` `clock_gettime` `mach_absolute_time` `mach_continuous_time` |
| `gettimeofday` 等四个布尔 | — | 单独开关某个 hook |
| `reset` | false | 重新锚定当前时间（不改变倍率） |

无参数调用 = 查询。返回 `{enabled, scale, hooks:{…}, available:{gettimeofday, clock_gettime, mach_absolute_time, mach_continuous_time}}`；`available` 表示该符号是否在某个可重绑定镜像的 GOT 里被找到（找到后才能 hook）。

实现：加载时用 GOT 重绑定替换四个函数（始终挂钩，但只有 `enabled` 且对应开关打开才改写返回值）：
- `gettimeofday` / `CLOCK_REALTIME` 的 `clock_gettime`：按墙钟锚点线性缩放
- `CLOCK_MONOTONIC` 等单调时钟、`mach_absolute_time`、`mach_continuous_time`：按各自 anchor 线性缩放
- 任一次配置变更 / `enabled` 切换 / `reset` 都重新捕获锚点，缩放时间从当前真实时间连续开始
- 只影响经由 App 自身（非 arm64e）GOT 调用这些函数；dyld 共享缓存里的系统框架内部调用不会经过 App GOT，通常不受影响
- 不针对 Unity `Time.timeScale` / Unreal 等引擎变量
- 系统时间被缩放会影响依赖计时/超时的应用逻辑，暂停后再关闭可恢复（关闭时重新锚点后返回真实值）

### 10.5 `tweaks_config`

所有字段均为 bool，均可单独设置；无参数调用 = 查询全部状态。返回这 8 个开关 + `persistence:"memory-only"`。

| 字段 | 行为 | 限制 |
|---|---|---|
| `bypass_proxy` | fishhook：`CFNetworkCopySystemProxySettings`→空字典、`CFNetworkCopyProxiesForURL`→空数组、`getifaddrs` 过滤 `utun/ppp/ipsec/tun/tap/wg` 接口；`NSURLSessionConfiguration.connectionProxyDictionary` getter → `@{}`（枚举所有子类实现） | 只覆盖常见检测路径；App 自己发起的 HTTP 请求代理配置不受影响（它仍可按自己的配置工作） |
| `bypass_capture` | swizzle `UIScreen -isCaptured`→NO、`-mirroredScreen`→nil | 不改变系统的录屏状态，只改变可查询到的值 |
| `block_shake` | swizzle `UIWindow motionBegan/motionEnded/motionCancelled:`，`UIEventSubtypeMotionShake` 事件直接吞掉 | 只在 UIWindow 层拦截；VC 自己重写 motion 方法时可能收不到窗口拦截 |
| `swipe_back` | swizzle `UINavigationController -viewDidLoad` / `-pushViewController:animated:` / `-setViewControllers:animated:`；启用时立即遍历现有导航控制器设置 `interactivePopGestureRecognizer.enabled=YES`、`delegate=nil` | 对自定义转场/自定义返回按钮可能无效 |
| `high_refresh` | swizzle `CADisplayLink -setPreferredFramesPerSecond:` 与 `-setPreferredFrameRateRange:`，将请求值抬到 `UIScreen.maximumFramesPerSecond` | 仅提高 App 主动设置的值；120Hz 还需设备支持与 App 使用 CADisplayLink；重启或关闭后恢复 |
| `dark_keyboard` | swizzle `UITextField/UITextView -keyboardAppearance` → `UIKeyboardAppearanceDark` | 第三方自定义键盘不受影响 |
| `keepalive_background` | 开启：`AVAudioSession` Playback + 1 秒静音 WAV `AVAudioPlayer` 循环（volume 0.001，内存生成，无文件）+ `beginBackgroundTask` 后台任务；主线程 1 秒定时器在后台且剩余时间 <5 秒时结束旧任务并重新申请。关闭：停止播放、结束后台任务、反激活音频会话 | 真正持续后台还取决于目标 App 的 `UIBackgroundModes`（audio 等）；增加耗电；不保证绕过系统挂起 |
| `touch_trace` | swizzle `UIWindow -sendEvent:`；启用时在当前窗口添加 `userInteractionEnabled=NO` 的覆盖层，按触摸位置画红色圆点，抬手后移除；关闭时移除覆盖层 | 纯视觉；不会拦截触摸 |

### 10.6 `mapping_config`

| 参数 | 默认 | 说明 |
|---|---|---|
| `enabled` | — | 总开关 |
| `clear` | false | 清空所有映射表并关闭 |
| `text` | — | `{旧文本: 新文本}`，整体替换当前映射表 |
| `url` | — | `{旧片段: 新片段}`，整体替换当前映射表（子串替换） |
| `headers` | — | 数组 `[{url_contains?, name, value}]`，整体替换当前规则表 |

无参数调用 = 查询 `{enabled, text, url, headers, text_count, url_count, header_count, persistence}`。

生效点（仅 `enabled` 且表非空时）：
- 文本：swizzle `UILabel -setText:`、`UIButton -setTitle:forState:`、`UITextField -setText:`、`UITextView -setText:`、`UINavigationItem -setTitle:`；对赋入的字符串按 `text` 表依次做全量子串替换
- URL：swizzle `UIApplication -openURL:options:completionHandler:`、`-openURL:`、`-canOpenURL:`；对 URL 绝对字符串按 `url` 表做子串替换后重建 NSURL
- 网络：对所有 `NSURLSession` 子类的 `-dataTaskWithRequest:completionHandler:` 与 `-dataTaskWithRequest:` 打补丁：先应用 `url` 映射改写 `request.URL`，再按 `headers` 规则（`url_contains` 缺省或命中当前 URL 字符串时）`setValue:forHTTPHeaderField:`；无改动时原样透传

限制：已存在的文本不会追溯刷新；`NSAttributedString`、`setTitle:` 以外的按钮 API（`configuration` 等）、`NSURLConnection`、`WKWebView` 内部请求、`uploadTaskWithRequest:…` 不在覆盖范围内；表只在内存。

### 10.7 `autoclick_config`

| 参数 | 默认 | 说明 |
|---|---|---|
| `enabled` | — | 开关 |
| `clear` | false | 清空标题表、停止并清零计数 |
| `titles` | — | 目标按钮标题数组（整体替换） |
| `contains` | false | false=精确匹配，true=包含匹配（忽略大小写） |
| `interval_ms` | 500 | 100..60000 |

无参数调用 = 查询 `{enabled, titles, contains, interval_ms, tap_count, last_tapped, persistence}`。
实现：主线程 0.25 秒定时器；每隔 `interval_ms` 扫描所有窗口内的 `UIButton`，要求 `enabled`、可见（自身与所有父视图非 hidden、alpha>0.01、在窗口中）、`hitTest` 命中自身或子视图；取第一个匹配者发送 `sendActionsForControlEvents:UIControlEventTouchUpInside`，每个间隔最多点击一次。不合成真实触摸事件，不实现录制回放。

### 10.8 `ui_buttons` / `ui_tap` / `ui_hierarchy`

见 §7。`ui_buttons` + `autoclick_config` 配合确定标题；`ui_tap` 适合一次性触发。

### 10.9 `security_info`

无参数。返回：

```json
{
  "bundle_id": "com.example.app",
  "bundle_path": "/…/Example.app",
  "executable_path": "/…/Example.app/Example",
  "executable_uuid": "XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX",
  "entitlements": { "application-identifier": "TEAMID.com.example.app", "get-task-allow": true },
  "signing_identifier": "TEAMID.com.example.app",
  "team_identifier": "TEAMID",
  "get_task_allow": true,
  "provisioning_profile_path": "/…/embedded.mobileprovision",
  "provisioning_profile": {
    "Name": "…", "AppIDName": "…", "TeamName": "…", "TeamIdentifier": ["TEAMID"],
    "UUID": "…", "Platform": ["iOS"], "CreationDate": 0, "ExpirationDate": 0,
    "Entitlements": { … }, "ProvisionedDevices_count": 10, "DeveloperCertificates_count": 3
  }
}
```

实现：`LC_UUID` 读主镜像；entitlements 通过 `dlsym` 动态获取私有 `SecTaskCreateFromSelf` / `SecTaskCopyValuesForEntitlements`（取不到时 `entitlements_error`）；`embedded.mobileprovision` 中截取 `<?xml…</plist>` 解析；无 profile 时 `provisioning_profile: null`。

### 10.10 `keychain_dump`

| 参数 | 默认 | 说明 |
|---|---|---|
| `classes` | `["genp","inet","cert","idnt"]` | 可选 `genp` `inet` `cert` `idnt` `keys` |
| `limit` | 100 | 每类最多返回条数 1..1000 |

返回 `{ "genp": {"status":0,"count":2,"returned":2,"truncated":false,"items":[ … ]}, … }`。`items` 是 `SecItemCopyMatching` 的属性+数据字典经 JSON 安全化（二进制为 `{"__data_base64__":…,"length":…}`）。只读，不修改 Keychain。

### 10.11 `pasteboard`

- 无 `text`：主线程读取 `UIPasteboard.generalPasteboard` → `{string, urls, has_images, has_urls, has_strings, change_count}`。
- 带 `text`：写入剪贴板 → `{set:true, length}`。

会改变系统剪贴板状态（唯一非文件类副作用），由调用者显式触发。

### 10.12 `clear_cache`

| 参数 | 默认 | 说明 |
|---|---|---|
| `scope` | `caches` | `caches` `tmp` `documents` `library` `preferences` `keychain` `all` |
| `confirm` | false | 除 `caches`、`tmp` 外的 scope 必须为 true |

| scope | 动作 |
|---|---|
| `caches` | 删除 `Library/Caches` 内容 + `NSURLCache removeAllCachedResponses` |
| `tmp` | 删除 `NSTemporaryDirectory()` 内容 |
| `documents` | 删除 `Documents` 内容 |
| `preferences` | `removePersistentDomain(bundleId)` + 删除 `Library/Preferences` 内容 |
| `library` | 删除 `Library` 内容（含 caches/preferences） |
| `keychain` | 对 generic password / internet password / certificate / key / identity 执行 `SecItemDelete` |
| `all` | `caches` + `tmp` + `documents` + `preferences` + `library` + `keychain` |

返回 `{scope, removed:{caches|tmp|…: 数量, keychain_classes_cleared?}, errors:[最多 10 条], errors_truncated}`。**显式破坏性操作**；删除 `Library` 可能影响正在运行 App 的状态，由调用者确认。

---

## 11. 组合工作流

### 11.1 改一个数值（内存搜索 → 写回）

```bash
probe memory_regions '{"prot":"rw","limit":50}'
probe memory_search '{"type":"int32","value":"9999","alignment":4,"writable_only":true,"limit":20}'
# 游戏里让数值变化后，重新按新值搜索确认地址
probe memory_search '{"type":"int32","value":"10042","alignment":4,"writable_only":true,"limit":20}'
probe memory_read '{"address":"0x105a2b3c4","size":16}'
probe memory_write '{"address":"0x105a2b3c4","hex":"70 27 00 00","verify":true}'
```

### 11.2 定位并改一个文本

```bash
probe memory_search '{"type":"utf8","value":"coins","prot":"rw","limit":30}'
# 或 UTF-16：{"type":"utf16le","value":"coins","prot":"rw"}
probe memory_write '{"address":"0x…","text":"gems","verify":true}'
```

### 11.3 查看类与方法

```bash
probe objc_classes '{"filter":"CLLocationManager"}'
probe objc_class_info '{"class":"CLLocationManager","include_class_methods":true}'
probe objc_search_methods '{"pattern":"didUpdateLocations","class_filter":"CLLocation"}'
probe objc_dump '{"filter":"^My","regex":true,"limit":20,"method_limit":100}'
```

### 11.4 读配置

```bash
probe config_scan '{"max_files":50,"depth":3}'
probe fs_read '{"path":"Documents/settings.json"}'
probe prefs_get '{"key":"username"}'
probe prefs_set '{"key":"vip","value":true}'
```

### 11.5 伪装版本 + 虚拟定位 + Wi-Fi

```bash
probe spoof_config '{"enabled":true,"app_version":"9.9.9","system_version":"18.2","device_model":"iPhone16,2","randomize_idfv":true}'
probe location_spoof '{"enabled":true,"latitude":39.9042,"longitude":116.4074,"altitude":50}'
probe wifi_spoof '{"enabled":true,"ssid":"HomeWiFi","bssid":"aa:bb:cc:dd:ee:ff"}'
```

### 11.6 自动点击

```bash
probe ui_buttons '{"visible_only":true,"limit":50}'
probe autoclick_config '{"titles":["确认","跳过"],"contains":false,"interval_ms":800,"enabled":true}'
# 或一次性：
probe ui_tap '{"title":"确认"}'
probe ui_tap '{"x":200,"y":430}'
```

### 11.7 变速

```bash
probe speed_config '{"enabled":true,"scale":2.0,"hooks":["gettimeofday","clock_gettime","mach_absolute_time"]}'
probe speed_config '{"enabled":false}'
```

### 11.8 调试开关

```bash
probe tweaks_config '{"bypass_proxy":true,"bypass_capture":true,"block_shake":true,"swipe_back":true}'
probe tweaks_config '{"touch_trace":true}'
probe mapping_config '{"enabled":true,"text":{"原价":"免费"},"url":{"old://":"new://"},"headers":[{"url_contains":"api.example.com","name":"X-Debug","value":"1"}]}'
```

---

## 12. 限制与排错

**为什么 hook 有时不生效**
- 内置 GOT 重绑定（`sysctlbyname`、`uname`、`CNCopyCurrentNetworkInfo`、`CFNetwork*`、`getifaddrs`、`gettimeofday`、`clock_gettime`、`mach_absolute_time`、`mach_continuous_time`）只处理非 arm64e 的 App 镜像。App Store App 与 LiveContainer 主程序通常是 arm64 → 生效；dyld 共享缓存里的系统框架是 arm64e → 跳过（不会破坏 PAC 指针）。
- 目标符号必须真的出现在某个 App 镜像的 `__got` / `__nl_symbol_ptr` / `__la_symbol_ptr` 里（即 App 自己调用过/导入过）。App 不调用的符号无法被 GOT 重绑定。
- `speed_config` 返回的 `available` 可判断符号是否找到；`tweaks_config`/`spoof_config` 没有 `available`，以实际行为为准。

**常见错误**
- `curl: (7) Failed to connect`：App 未启动、probe 未注入、或别的进程先占用了 27381（单进程监听）；检查 LiveContainer 的 tweak 列表并重启目标 App。
- `{"error":"main thread busy or timed out (8s)"}`：主线程阻塞；稍后重试或减少 `ui_hierarchy` 的 `max_nodes`。
- `{"error":"unmapped or unreadable"}`：地址未映射/不可读，先用 `memory_regions` 或 `addr_info` 确认。
- `{"error":"…vm_protect failed (kr=…)"}`：该页不允许改成可写（代码签名 / arm64e 共享页），无法写入。
- `{"error":"scope '…' requires confirm=true"}`：`clear_cache` 的破坏性 scope 需显式 `confirm:true`。
- `{"error":"class not found: …"}`：类名拼写或 Swift 类需要模块前缀（用 `objc_classes` 搜索确认）。
- JSON-RPC `-32602 unknown tool`：核对 §4 的工具名。

**安全与残留**
- 无鉴权且监听 loopback；`iproxy` 转发后同机任何进程可访问，不建议再暴露到局域网（实现上也不会监听非 loopback 地址）。
- probe 自身不创建任何文件/临时文件/偏好 plist；`log_*`、`spoof_config`、`location_spoof`、`wifi_spoof`、`speed_config`、`tweaks_config`、`mapping_config`、`autoclick_config` 均只在内存。
- 卸载：从 LiveContainer 的 tweak 列表移除 `probe.dylib`（目标 App 与 LiveContainer 自身）→ 杀掉并重启目标 App。dylib 没有留下任何其他文件或路径。
