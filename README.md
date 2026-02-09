# OOM Guard (macOS)

后台守护服务：持续监控 macOS 性能异常，命中条件后弹窗提示，3 秒无响应自动清理。

## 触发条件

- CPU：全核心使用率 >= `99%` 持续 `10s`
- 内存：RAM 使用率 >= `97%` 或 Swap 使用率 >= `95%` 持续 `6s`
- 存储：任意磁盘分区同时满足
  - 使用率 >= `99.9%`（即 `99.8%` 视为可接受）
  - （可选）可用空间阈值 > 0 时才启用该条件
  - 持续 `10s`
- 网络栈：`netstat`（重传/丢包）+ `psutil`（错误/丢弃计数）联合判定持续异常
  - `psutil` 优先使用非回环网卡（排除 lo/utun 等虚拟接口）统计
  - `netstat` 采用低频采样缓存（默认每 10 秒）
  - 同时使用绝对阈值 + EWMA 动态阈值抑制噪声

## 低占用默认策略

为兼顾检测精度和开销：

- 默认开启低频 `netstat` 采样（10s 一次）+ 高频 `psutil` 采样
- 分频检查：CPU/内存/网络/磁盘默认均为 `0.5s`
- 主循环 sleep 默认 `0.5s`
- 进程优先级：`launchd ProcessType=Interactive` + 线程 QoS 提升到 `USER_INTERACTIVE` + 启动时 `renice -10` 尝试
- 磁盘监控会对分区做去重缓存并周期刷新，减少重复系统调用

## 自动清理策略

触发后弹窗（按钮：`忽略` / `立即清理`），`3s` 无响应时自动执行：

- 杀掉当前最耗性能进程（按触发原因自适应权重）
  - 内存/Swap/磁盘压力：内存权重更高（优先释放 RSS）
  - CPU 压力：CPU 权重更高
- 额外尝试杀掉 QQ / 微信相关进程

## 安装

1. 安装依赖：

```bash
python3 -m pip install psutil
```

2. 安装并启动 LaunchAgent：

```bash
chmod +x install_launch_agent.sh uninstall_launch_agent.sh
./install_launch_agent.sh
```

安装脚本会自动做一次系统采样（默认 8 秒）并写入推荐环境变量。  
可通过 `OOM_PROFILE_SECONDS` 调整采样时长：

```bash
OOM_PROFILE_SECONDS=12 ./install_launch_agent.sh
```

## 配置分析（手动）

```bash
python3 oom_guard.py --analyze --seconds 10
```

仅输出推荐环境变量（便于脚本处理）：

```bash
python3 oom_guard.py --print-recommended-env --seconds 10
```

## Z3 压测与 kill 验证

1. 启动 Z3 多核 CPU+内存压测（使用 Z3 内建并行参数）：

```bash
python3 scripts/z3_multicore_stress.py --threads "$(sysctl -n hw.logicalcpu)" --memory-mb 1024
```

2. 一键验证守护是否能 kill 压测进程：

```bash
./scripts/test_guard_kill_z3_stress.sh
```

## 卸载

```bash
./uninstall_launch_agent.sh
```

## 日志

- 主日志：`~/Library/Logs/oom-guard.log`
- launchd stdout：`~/Library/Logs/oom-guard.stdout.log`
- launchd stderr：`~/Library/Logs/oom-guard.stderr.log`

## 可调阈值（环境变量）

通过 launch agent plist 注入环境变量即可覆盖默认值：

- `OOM_CPU_CORE_FULL_THRESHOLD` (默认 `99`)
- `OOM_CPU_FULL_DURATION_SECONDS` (默认 `10`)
- `OOM_POLL_INTERVAL_SECONDS` (默认 `0.5`)
- `OOM_CPU_CHECK_INTERVAL_SECONDS` (默认 `0.5`)
- `OOM_MEMORY_CHECK_INTERVAL_SECONDS` (默认 `0.5`)
- `OOM_DISK_CHECK_INTERVAL_SECONDS` (默认 `0.5`)
- `OOM_NETWORK_CHECK_INTERVAL_SECONDS` (默认 `0.5`)
- `OOM_RAM_FULL_THRESHOLD` (默认 `0.97`)
- `OOM_RAM_FULL_DURATION_SECONDS` (默认 `6`)
- `OOM_SWAP_FULL_THRESHOLD` (默认 `0.95`)
- `OOM_DISK_FULL_THRESHOLD` (默认 `0.999`)
- `OOM_DISK_FREE_LOW_GB` (默认 `0.0`，`<=0` 表示禁用可用空间条件)
- `OOM_DISK_FULL_DURATION_SECONDS` (默认 `10`)
- `OOM_DISK_PARTITION_REFRESH_SECONDS` (默认 `30`)
- `OOM_NET_BLOCK_RETRANS_PER_SEC` (默认 `220`)
- `OOM_NET_BLOCK_DROP_PER_SEC` (默认 `120`)
- `OOM_NET_BLOCK_ERRDROP_PER_SEC` (默认 `120`)
- `OOM_NET_BLOCK_MIN_PACKETS_PER_SEC` (默认 `20`)
- `OOM_NET_BLOCK_ERRDROP_RATIO` (默认 `0.02`)
- `OOM_NET_BLOCK_RETRANS_RATIO` (默认 `0.05`)
- `OOM_NET_BLOCK_DURATION_SECONDS` (默认 `5`)
- `OOM_NET_USE_NETSTAT` (默认 `1`)
- `OOM_NET_NETSTAT_INTERVAL_SECONDS` (默认 `10`)
- `OOM_NET_EWMA_ALPHA` (默认 `0.2`)
- `OOM_NET_DYNAMIC_MULTIPLIER` (默认 `4.0`)
- `OOM_PRIORITY_SET_QOS_INTERACTIVE` (默认 `1`)
- `OOM_PRIORITY_TARGET_NICE` (默认 `-10`)
- `OOM_CLEANUP_TARGET_REGEX` (默认空；设置后仅清理命令行匹配该正则的进程，适合测试)
- `OOM_CLEANUP_KILL_QQ_WECHAT` (默认 `1`；测试时可设为 `0`)
- `OOM_DECISION_TIMEOUT_SECONDS` (默认 `3`)
- `OOM_TRIGGER_COOLDOWN_SECONDS` (默认 `120`)
- `OOM_IGNORE_DURATION_SECONDS` (默认 `60`)

`install_launch_agent.sh` 还支持以下安装参数：

- `OOM_PROCESS_TYPE` (默认 `Interactive`)
- `OOM_LAUNCHD_NICE` (默认 `0`，若负值导致 bootstrap 失败会自动回退到 `0`)
