# autoban 架构

autoban 是一个单进程、事件驱动的 fail2ban 兼容守护进程。配置在启动时编译，每个 jail 拥有独立的日志后端、过滤器、失败计数器和动作执行器；控制面、指标和 systemd 通知与日志数据面解耦。

## 总览

![autoban 系统架构](architecture.svg)

可编辑的 Graphviz 源文件：[architecture.dot](architecture.dot) · [PNG 版本](architecture.png)

### 组件职责

| 组件 | 代码位置 | 职责 |
|---|---|---|
| `autoban` daemon | `cmd/autoban` | 解析参数、加载配置、初始化日志、构建并启动 engine，处理信号和 systemd 通知 |
| `autoban-ctl` | `cmd/autoban-ctl` | 通过 Unix socket 发送 JSON 控制命令，格式化输出 |
| `autoban-regex` | `cmd/autoban-regex` | 离线编译 filter，扫描日志或 stdin，报告匹配数和 host 分布 |
| config | `internal/config` | INI 解析、include、`%(option)s` 插值、jail/filter/action 规格 |
| engine | `internal/engine` | 生命周期编排、jail 注册、reload、PID/socket、控制 API、metrics、save loop |
| jail | `internal/jail` | 单个 jail 的日志处理、动作生命周期、过期循环、状态和运行时选项 |
| backend | `internal/backend` | 轮询文件后端，处理 glob、轮转、截断、半行和读取位置快照 |
| filter | `internal/filter` | `prefregex` / `ignoreregex` / `failregex` 编译与匹配，提取 host 和日志时间 |
| ban | `internal/ban` | `findtime` 窗口、`maxretry`、`bantime`、递增/上限、`ignoreip`、失败与封禁快照 |
| action | `internal/action` | `actioncheck/start/stop/ban/unban/flush` 脚本，标签替换、超时和进程组清理 |
| store | `internal/store` | 原子写入 JSON 状态文件，按 `dbpurgeage` 清理过期数据 |
| metrics | `internal/metrics` | Prometheus 文本格式 `/metrics` 和 `/healthz` |
| systemd | `internal/systemd` | `sd_notify` 的 `READY` / `WATCHDOG` / `STOPPING` |
| logging | `internal/logging` | `slog` 输出到文件、syslog、stdout 或 stderr |

## 单个 jail 的数据路径

![jail 数据路径](architecture-jail.svg)

可编辑的 Graphviz 源文件：[architecture-jail.dot](architecture-jail.dot) · [PNG 版本](architecture-jail.png)

1. `FileBackend` 轮询 `logpath` glob，处理轮转、截断和半行，只把完整行交给 jail。
2. `Filter.Match` 依次执行 `prefregex`、`ignoreregex`、`failregex`，提取 host 和日志时间。
3. `Jail.resolveHost` 按 `usedns` 处理 IP、DNS 缓存和主机名；随后执行 `ignorecommand`。
4. `ban.Tracker.AddFailure` 清理 `findtime` 之外的记录、检查 `ignoreip`、累计失败；达到 `maxretry` 时创建 ban。
5. `action.Action` 执行 `actionban` / `actionunban`；一个 jail 可以配置多个 action，支持标签替换、超时和进程组清理。
6. 状态变化通过 jail 回调触发 engine 的 save loop，原子写入 JSON DB；重启时恢复未过期封禁并在 `actionstart` 后重新应用。
7. `expireLoop` 每秒检查到期封禁，执行 `actionunban`。

## 运行时生命周期

### 启动

1. 解析 `-config`、`-socket`、`-pidfile`、`-dbfile`、`-metrics` 等参数。
2. `config.LoadGlobal` 读取 `autoban.conf` / `jail.conf` / `jail.local`。
3. `engine.Build` 打开 store、加载 jail 规格、编译 filter 和 action。
4. `engine.Start` 获取 PID 锁、监听 Unix socket、启动 enabled jail（`actioncheck` / `actionstart`、重放现有封禁、启动 backend）、启动 metrics、写入初始快照、启动 save loop。
5. 发送 `READY=1`，启动 watchdog（仅在 `engine.Healthy()` 为 true 时发送 `WATCHDOG=1`）。

### 控制面

`autoban-ctl` 通过 Unix socket 发送 JSON 请求，engine 的 accept loop 为每个连接启动处理 goroutine。支持：

- `status` / `banned` / `failures`
- `start` / `stop` / `restart`
- `banip` / `unbanip` / `flush`
- `get` / `set` 运行时选项
- `reload` / `ping` / `version`

### Reload

`SIGHUP` 或 `autoban-ctl reload` 触发 `engine.Reload`：

1. 重新加载配置并构建新 jail，旧 jail 继续运行。
2. 停止旧 jail，保存它们的 ban/failure 与 backend 读取位置。
3. 把快照迁移到新 jail，启动新 jail。
4. 构建失败时保留旧 jail，不破坏运行状态。

### 关闭

`SIGTERM` / `SIGINT` 触发 `engine.Stop`：

1. 发送 `STOPPING=1`。
2. 停止 save loop、metrics、Unix listener 和控制连接。
3. 停止所有 jail 的 backend、过期循环和 action。
4. 保存快照、释放 PID 锁、关闭 `stopped` channel。

## 并发模型

- 每个 jail 有一个 backend 轮询 goroutine、一个每秒运行的过期 goroutine，以及按需执行 action 的 goroutine。
- engine 有一个 Unix socket accept loop、每个控制连接一个 goroutine、一个每 30 秒保存状态的 save loop。
- `Filter.Match` 是并发安全的；jail 状态、ban tracker、engine jail 注册表分别由锁保护。
- store 的保存操作串行化，避免并发写坏 JSON 快照。
- 系统信号、systemd watchdog 和控制命令可以同时到达，engine 用 `opMu` 串行化 build/start/reload/stop。

## 生成图表

SVG 由 Graphviz 生成：

```bash
dot -Tsvg docs/architecture.dot -o docs/architecture.svg
dot -Tsvg docs/architecture-jail.dot -o docs/architecture-jail.svg
```

图表使用统一的浅色卡片风格：控制面为靛蓝、数据面为薄荷绿、状态与存储为琥珀色、观测与通知为粉色、输入为天蓝、输出为珊瑚红。修改节点或连线时直接编辑 `.dot` 文件并重新渲染。
