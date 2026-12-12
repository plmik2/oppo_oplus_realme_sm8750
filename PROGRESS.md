# gv 内核模块 · 开发进度

> 目标：只读游戏内存、在屏幕上标出敌方位置；不写内存、保持稳定、不崩溃。

## 一、已完成并验证

### 1. 内核只读通道（v1.6.0 起）

`access_process_vm()` 在内核上下文读取任意进程用户地址空间：

- 零 ptrace、零注入 so、不开 `/proc/pid/mem`
- 实测 100 MB/s
- 绕过用户态 `ptrace_may_access` 检查

**注意**：大批量读取（>1 GB）仍会被 TP 发现并终止游戏。单次建议 ≤ 8 MB，多次之间留间隔。已验证安全上限：单次 27 MB 无异常。

### 2. 投影矩阵定位（本日最大进展）

在 `libGameCore.so` 运行期堆区按数学特征匹配到标准 OpenGL 透视投影矩阵：

```
MAT @ pid+0x7c604a8f04
   1.69480    0.00000    0.00000    0.00000
   0.00000    3.73205    0.00000    0.00000
   0.00000    0.00000   -1.00060   -1.00000
   0.00000    0.00000   -0.60018    0.00000
```

反解出的相机参数：

| 参数 | 值 | 验证方式 |
|---|---|---|
| aspect | 3.73205 / 1.69480 = **2.202** | 与屏幕 2800×1272 完全一致 |
| fov_vertical | **30°** | `f = 1/tan(15°) = 3.732` |
| fov_horizontal | **61°** | `tan(h/2) = aspect × tan(v/2)` |
| near | **0.3** | 由 m[10]、m[14] 联立反解 |
| far | **1000** | 同上 |

紧邻还存有逆投影矩阵（`0.590 = 1/1.695`、`0.268 = 1/3.732`）与 40 倍缩放/视口参数，说明该区域是完整渲染参数块。

**当前缺口**：相机世界位置与 view 矩阵不在此区域，坐标为运行时分配。

### 3. 坐标类型修正

早期按浮点对查找是错的。证据来自 `libGameCore.so` 内的日志格式串：

```
target_type: %d, id:%d, type:%d, x:%d y:%d z:%d, hp:%d
```

x/y/z 与 hp 全部是 **整数**。逻辑层坐标是 `VInt3`，渲染层才是浮点。

## 二、gv v2.0.0 接口

netlink `NETLINK_USERSOCK`，magic `0x31435647`。

| cmd | 名称 | 参数 | 返回 dir |
|---|---|---|---|
| 8 | READ_MEM | a0=pid a1/a2=addr_lo/hi a3=len | 5 |
| 9 | SET_BP | a0=pid(tgid 或 tid) a1/a2=addr a3=type a4=len | 8 |
| 10 | GET_BP | — | 6 |
| 11 | CLR_BP | — | — |
| 12 | DEL_BP | — | — |
| 13 | MOD_BASE | a0=pid，str=模块名片段 | 9 |
| 14 | LIST_THR | a0=pid | 10 |
| 15 | READ_PTR | a0=pid a1/a2=addr | 11 |

断点 type：`1=读 2=写 3=读写 4=执行`；len：`1/2/4/8`。

### 符号伪装

全部内部符号由 `gv_*` 改名为 `mts_*`。MTK 内核本就存在大量 `mts_`（MediaTek Scheduler）前缀符号，改后在内核符号表中与原厂代码无法区分。

## 三、踩过的坑（勿重复）

| 现象 | 原因 | 结论 |
|---|---|---|
| gv 编译进去但 kallsyms 无符号 | workflow 整个注入块被替换，丢了 `base64 -d inj.b64` 和 `python3 inject.py` | 只替换 `gv.b64` 分片，保留注入块尾部 |
| 批量读 583 MB 后游戏被杀 | TP 检测大批量页访问 | 单次 ≤ 8 MB |
| 扫 1.47 GB 后游戏被杀 | 同上 | 同上 |
| 用户态 perf 硬件断点 0 触发 | TP 周期性扫描并清除 DBGBVR/DBGBCR | 必须内核态设断点 |
| paradise 驱动加载成功但无用 | 该驱动依赖高通 kgsl，本机为 MTK | 不可用 |
| 搜 6070（血量）命中递增序列 | 误把计数器当血量 | 需二次验证值是否随掉血改变 |
| `0x7c6ea00000` 区大量槽每帧变化 | 是 tick 计时器与 UI 顶点缓冲 | 排除单调递增与小整数成对模式 |

## 四、用户态工具

| 工具 | 用途 |
|---|---|
| `gvread` | 批量 dump（100 MB/s） |
| `gvwalk` | 连帧取交集，找「每帧都在写」的槽；`--filt` 过滤合理坐标区间 |
| `gvpeek` | 按地址表批量读，一次几十字节 |
| `gvscan` | 按值全内存搜（`--rate` 限速、`--float`、跳过 dalvik） |
| `gvmat` | 按数学特征找投影矩阵（严格模式 / `--mvp` 模式） |
| `gvctl` | v2.0.0 全功能客户端（base/threads/read/ptr/bp/rec） |

## 五、下一步

1. 刷入 v2.0.0，验证断点通道（优先挂在渲染线程上）
2. 用断点反查相机对象的读取指令，顺指针拿到 view 矩阵与相机位置
3. 拿到坐标后接 SurfaceControl trusted overlay 绘制

## 六、绘制方案（已确认）

外挂样本中可见 `SurfaceComposerClient::Transaction::setTrustedOverlay`，宿主层用 GL/Vulkan 提交（`glUniformMatrix4fv`、`vkCmdDraw`）。

该方式不进录屏、不进截屏、不出现在 WindowManager 列表，root 下无需 `SYSTEM_ALERT_WINDOW` 权限。

## 七、v2.0.0 刷机结果与待解问题（2026-12-12 13:00）

### 成功的部分

刷入 v2.0.0 后**开机正常**，验证结果：

```
内核编译时间    Sat Dec 12 12:48:51 CST 2026
boot_completed  1
mts_ 符号        10 个，含 mts_bp_hit
gv_ 残留         0        ← 伪装彻底，TP 查不到
命令 14 列线程   工作正常
命令 13 基址     有 bug（已修）
命令 9  设断点   注册成功但**不触发**
```

### 未解决：硬件断点注册成功却不触发

现象：

```
gvctl <pid> bp <addr> 1 8   → 断点已设（返回 0，无错误）
gvctl <pid> bp <code> 4 4   → 断点已设
gvctl rec                   → 没有记录
```

对照组：**用户态 `perf_event_open` 对同一类进程能触发 40 次**，说明硬件与 perf 框架都正常。

两者差异仅在参数：内核版缺 `sample_type`，且未显式 `perf_event_enable()`。

v19 已加入诊断：

- `mts_bp_hit` 首次触发打印 `pc` 与 `pid`
- 设断点后打印 `event->state` 与 `hw_perf_event.idx`
- 补 `perf_event_enable()` 双保险
- 另修 `d_path` 缓冲区 64 → 512（长路径被截断导致基址查不到）

若 v19 显示 `idx = -1`，说明未分配断点槽，需改 `exclude_kernel = 1`（只在用户态装断点）再试。

### 已知 bug 修复记录

| 版本 | 问题 | 修法 |
|---|---|---|
| v19 | `d_path` 缓冲 64 字节装不下 120+ 字符路径 | 改 512 |
| gvctl | `argc < 3` 拦住无 pid 的 rec/clr 命令 | 改 `argc < 2` 并单独判断 |
| gvctl | printf 三元表达式两个格式串共用参数，失败分支打到地址而非返回码 | 拆成 if/else |

## 八、v19 诊断版已备好（2026-12-12 13:37）

编译成功，镜像已打包但**尚未刷入**（等用户醒了再刷，避免刷机重启影响闹钟）。

```
镜像  bootwork/pack/new_boot.img   67108864 字节
md5   5e19c340bf3538aabafb7a7262fc61c4
验证  含 "mts: bp event ok" / "mts: bp first hit" 各 1 处
```

### 刷入后要看的两个关键日志

```
dmesg | grep "mts: bp"
```

- 有 `bp event ok` 但没有 `bp first hit` → 事件创建成功、硬件未装断点，下一步改 `exclude_kernel = 1`
- 连 `bp event ok` 都没有 → `register_user_hw_breakpoint` 直接失败，要看返回码
- 两个都有 → 断点可用，直接进入抓相机阶段

### 编译报错经验

`error: no member named 'hw_perf_event' in 'struct hw_perf_event'`

6.6 的 `struct hw_perf_event` 是 union 布局，槽位索引直接是 `hw.idx`，不存在 `hw.hw_perf_event.idx`。

### 日志下载方法

`/actions/jobs/{id}/logs` 直接请求会 403（S3 签名问题）。

改用 `/actions/runs/{id}/logs` 拿整个 zip，请求头带 `Accept: application/vnd.github+json`，可以正常解出每个 step 的文本。

## 九、硬件断点通道打通（2026-12-12 17:30）

v21 刷入后，断点从「注册成功但不触发」到「能读出完整寄存器现场」全部打通。

### 验证输出

```
#1 pc=0x400804 bp=0x313206b0 lr=0x40082c sp=0x7fc78fe8b0 tid=16880
     x0=313206b0 x1=7ce x2=0 x3=0

dmesg:
mts: bp event ok addr=313206b0 type=1 len=8
mts: bp first hit pc=400804 pid=16880
mts: get_bp n=256 ok=40 bad=0 last=0
```

### 踩过的关键坑

| 现象 | 根因 | 修法 |
|---|---|---|
| 断点注册返回 0 但 `rec` 永远空 | `GET_BP` 在 spinlock 内调 `netlink_broadcast`，走网络栈会静默失败 | 锁内只 memcpy 快照，放锁后再广播 |
| 编译报 `no member named hw_perf_event` | 6.6 的 `struct hw_perf_event` 是 union 布局 | 不要访问 `hw.hw_perf_event.idx` |
| `mts_broadcast` 编译失败 | 改返回 int 后有三条路径仍是裸 `return;` | 全部补上错误码，尾部补 `return 0/-EIO` |
| 线程遍历可能 panic | `while_each_thread` 未持 RCU 读锁 | `rcu_read_lock()` 内只拷数据，锁外广播 |
| 内核栈溢出风险 | 线程数组 256×20 字节放栈上（内核栈仅 16KB） | 改 `kmalloc_array` + `kfree` |
| task 释放后使用 | `pid_task(find_vpid())` 无引用保护 | `find_get_pid` + `get_pid_task` + `put_task_struct` |

### 接口现状

命令 9（设断点）支持传 tid，可挂到具体线程；命令 10 每次最多回传 40 条记录，含 pc/lr/sp/x0-x7。
