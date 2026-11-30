# Prometheus metrics

autoban 提供一个可选的 HTTP 端点，用于 Prometheus 采集运行状态。

## 配置

在 `autoban.conf` 的 `[Definition]` 中配置监听地址：

```ini
[Definition]
metrics = 127.0.0.1:9191
```

- 默认值：未设置时禁用
- 推荐监听地址：`127.0.0.1:9191`
- 设置为空值可禁用：`metrics =`
- 只监听本机时保持默认即可；如果 Prometheus 在另一台机器上，改为内网地址或 `0.0.0.0:9191`，并配合防火墙限制来源。
- 修改地址需要重启 autoban，`reload` 只重载 jail 配置。

也可以用命令行覆盖：

```bash
autoban -config /etc/autoban -metrics 127.0.0.1:9191
```

## 端点

```text
GET /metrics   Prometheus text exposition format
GET /healthz   纯文本健康检查
```

示例：

```bash
curl -s http://127.0.0.1:9191/metrics | head
```

## Prometheus 配置

```yaml
scrape_configs:
  - job_name: autoban
    static_configs:
      - targets:
          - can-1.mzh.io:9191
          - can-2.mzh.io:9191
          - sin-1.mzh.io:9191
```

如果端点只绑定 `127.0.0.1`，可以让 Prometheus 通过 SSH 隧道、反向代理或同机 agent 访问。

## 指标

所有 jail 级指标都带 `jail` 标签。

| 指标 | 类型 | 说明 |
|---|---|---|
| `autoban_up` | gauge | 守护进程是否运行，固定为 1 |
| `autoban_info` | gauge | 版本信息，标签 `version` |
| `autoban_uptime_seconds` | gauge | 进程运行秒数 |
| `autoban_jail_started` | gauge | jail 是否启动 |
| `autoban_jail_files` | gauge | 当前监控的日志文件数 |
| `autoban_failures_current` | gauge | 当前 findtime 内的失败主机数 |
| `autoban_failures_total` | counter | 累计匹配失败次数 |
| `autoban_bans_current` | gauge | 当前生效封禁数 |
| `autoban_bans_total` | counter | 累计封禁次数 |
| `autoban_unbans_total` | counter | 累计解封次数 |
| `autoban_filter_matches_total` | counter | filter 累计命中行数 |
| `autoban_filter_ignored_total` | counter | 被 ignoreregex 忽略的行数 |
| `autoban_action_bans_total` | counter | actionban 执行次数 |
| `autoban_action_unbans_total` | counter | actionunban 执行次数 |
| `autoban_jail_max_retry` | gauge | 配置的 maxretry |
| `autoban_jail_findtime_seconds` | gauge | 配置的 findtime |
| `autoban_jail_bantime_seconds` | gauge | 配置的基础 bantime |
| `autoban_jail_bantime_multiplier_seconds` | gauge | 配置的线性 bantime 系数 |
| `autoban_jail_bantime_maxtime_seconds` | gauge | 配置的最大 bantime |

示例查询：

```promql
sum by (jail) (autoban_bans_current)
rate(autoban_failures_total[5m])
rate(autoban_bans_total[5m])
```

## 安全

metrics 端点没有认证，默认只绑定 `127.0.0.1`。如果绑定到公网或内网地址，请使用防火墙限制 Prometheus 来源，避免暴露 jail 名称、失败计数和封禁数量等信息。
