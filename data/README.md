# data/ 数据目录索引

本目录是公开数据集的浏览入口，只包含可直接消费的 `valid/` 与 `output/`：

```text
data/
├── valid/    清单与结构化 JSON 导出
└── output/   统计快照、徽章与图表
```

行格式、字段语义与变体规则的权威定义见 [`../docs/data-spec.md`](../docs/data-spec.md)。

## data/valid/

### 根级清单

| 文件 | 内容 |
|---|---|
| `all.txt` | 全部存活代理，按延迟升序 |
| `all_ltd.txt` | 每国速度最快的 10 条，按速度降序 |
| `all_cn.txt` | 中国大陆可达，按大陆实测延迟升序 |
| `all_cn_http.txt` | 大陆可达且应用层 HTTP 确认（条件产物） |
| `all_cn_stable.txt` | 连续 ≥2 轮大陆可达（条件产物） |
| `all_good.txt` / `all_premium.txt` | 综合最优 / 高端优质 |
| `all_balanced.txt` | 入口 /24 与 ASN 限额的均衡视图 |
| `all_diverse.txt` | 出口去重视图（每出口一条） |
| `all_46.txt` | 双栈出口（v4+v6） |
| `all_cn4.txt` / `all_cn6.txt` / `all_cn46.txt` | 大陆可达的 IPv4 / IPv6 / 双栈出口 |
| `all_rep.txt` | 按信誉分降序 |

根级还提供 `_ltd`、`_verified`、`_stable`、`_rep` 等变体及其组合，例如
`all_cn46_rep_ltd_verified.txt`。

### 按国家 / 集合 / 端口

```bash
data/valid/countries/<CC>/all.txt      # 该国全部存活
data/valid/countries/<CC>/ltd.txt      # 该国限量（默认 10 条）
data/valid/countries/<CC>/v4.txt       # 该国 IPv4 出口
data/valid/countries/<CC>/46.txt       # 该国双栈出口
data/valid/countries/<CC>/cn.txt       # 该国大陆可达
data/valid/countries/<CC>/cn4.txt      # 该国大陆可达且 IPv4 出口
data/valid/countries/<CC>/rep.txt      # 该国按信誉分降序
data/valid/countries/<CC>/good.txt     # 该国综合最优
data/valid/countries/<CC>/premium.txt  # 该国高端优质

data/valid/sets/<name>/all.txt         # 命名集合（如 europe、asia、hot）
data/valid/ports/<port>.txt            # 按监听端口分组（如 443.txt）
```

`countries/` 按**实测出口国**分组；`sets/` 是常用的地理/主题集合；`ports/` 按
入口监听端口分组。各目录同样提供 `ltd`/`v4`/`46`/`cn`/`cn4`/`rep`/`good`/
`premium` 等变体。

### JSON 导出

| 文件 | 内容 |
|---|---|
| `all.json` | 结构化数组，每条含 `ip`/`port`/`exit`/`latency_ms`/`speed_mbps`/`family`/`cn`/`type`/`tier`/`rep`/`uptime7`/`line`，以及 `cn_isp_ms`、`cn_isp_speed`、`cn_level`、`cn_streak`、`cn_flip`、`real_exit` 等字段 |
| `meta.json` | 本轮清单的元信息（`ts`、总数、检查数、存活数等） |
| `speed.json` | 每个存活代理的实测速度（MB/s） |
| `index.json` | `ip:port#CC` → 延迟 / 探测方式的轻量索引 |
| `history.jsonl` | 每轮规模与存活历史（每行一条 JSON） |

### 行格式

```text
ip:port#🇺🇸US←HK-电信-120ms-0.44MB/s-DC-fast-V4-CN-63-U100
```

- `#` 后是出口国（emoji 国旗 + 两位国家代号）。
- `←` 后是入口标签、运营商短名、延迟、速度；测速失败时省略速度段。
- 根级清单按延迟升序，`_ltd` 按速度降序。

常用 token：

| token | 含义 |
|---|---|
| `-CN` | 大陆可达 |
| `-CNH` | 大陆可达且应用层 HTTP 确认 |
| `-V4` / `-V6` / `-DS` | 实际出口家族 |
| `←CC` | 实测出口地区 |
| `-<N>` | 信誉分 0–100（越大越干净） |
| `-U<NN>` | 7 天滚动存活率 |
| `-RES` / `-DC` / `-MOB` / `-PROXY` | IP 类型：住宅/机房/移动/匿名 |
| `-fast` / `-mid` / `-slow` | 速度档（≥5 / 1–5 / <1 MB/s） |

完整字段与排序规则见 [`../docs/data-spec.md`](../docs/data-spec.md)。

## data/output/

| 文件 | 内容 |
|---|---|
| `stats.json` | 全量统计快照：`ts`、`unique`、`alive`、`alive_rate`、`cn_reachable`、`updated_ago`，以及国家/端口/延迟/速度/出口分布等 |
| `badge.json` | README 徽章数值 |
| `country_speed.json` | 国别速度分布 |
| `chart_*.svg` | 统计图表（趋势、国家/端口、延迟/速度、大陆连通、出口家族/形态/类型、信誉等） |

图表说明见仓库根目录 [`README.md`](../README.md#读图说明)。

## 新鲜度

- 权威时间看 `output/stats.json` 的 `ts` 与 `updated_ago`。
- 清单反映最近一轮检测结果；代理可能在检测后失效。需要更高稳定性时优先
  `_stable`（连续两轮存活）与 `_verified`（全链路测速通过）变体。
- 清单行数、国家目录数、集合数会随池波动，统计数字以 `stats.json` 为准。
