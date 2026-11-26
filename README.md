# proxyip

公开的代理 IP 数据集。定期更新，提供按延迟/速度排序的存活清单、按国家/端口/集合分组的子集、中国大陆可达清单（含分运营商延迟），以及结构化 JSON 导出与统计图表。

本仓库只发布可直接消费的数据；不包含采集、探测或调度服务。

[![Unique Proxies](https://img.shields.io/badge/dynamic/json?url=https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/stats.json&query=unique&label=Unique%20Proxies&color=blue)](https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/stats.json)
[![Alive](https://img.shields.io/badge/dynamic/json?url=https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/stats.json&query=alive&label=Alive&color=green)](https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/valid/all.txt)
[![Alive Rate](https://img.shields.io/badge/dynamic/json?url=https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/stats.json&query=alive_rate&label=Alive%20Rate&color=orange)](https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/valid/meta.json)
[![Updated](https://img.shields.io/badge/dynamic/json?url=https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/stats.json&query=updated_ago&label=Updated&color=informational)](https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/stats.json)
[![Status](https://img.shields.io/badge/endpoint?url=https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/badge.json)](https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/stats.json)
[![CN Reachable](https://img.shields.io/badge/dynamic/json?url=https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/stats.json&query=cn_reachable&label=CN%20Reachable&color=red)](https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/valid/all_cn.txt)
[![Multi-region exits](https://img.shields.io/badge/dynamic/json?url=https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/stats.json&query=exit_geo_multi_region&label=Multi-region%20exits&color=purple)](https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/stats.json)

![Trend](https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/chart_combo.svg)
<details>
<summary>📈 趋势与存活（点击展开 3 图）</summary>

![Country distribution](https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/chart_country.svg)
![Port distribution](https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/chart_port.svg)
![Churn](https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/chart_churn.svg)

</details>
<details>
<summary>🌍 地理与速度分布（点击展开 4 图）</summary>

![Latency & Speed distribution](https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/chart_latency_speed.svg)
![Sets](https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/chart_sets.svg)
![Country speed distribution](https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/chart_country_speed.svg)
![Within-country speed spread](https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/chart_speed_spread.svg)

</details>
<details>
<summary>🇨🇳 大陆连通（点击展开 2 图）</summary>

![Mainland China reachability](https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/chart_cn.svg)
![CN reachability 7-day trend](https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/chart_cn_7d.svg)

</details>
<details>
<summary>🔍 出口与质量（点击展开 6 图）</summary>

![Exit IP family](https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/chart_family.svg)
![Exit shapes](https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/chart_shapes.svg)
![Exit country top 15](https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/chart_exit.svg)
![Entry CC label audit](https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/chart_entry_audit.svg)
![IP type distribution](https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/chart_ip_type.svg)
![Reputation score](https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/chart_rep.svg)

</details>

## 快速开始

```bash
# 全部存活代理（按延迟升序）
curl -sL https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/valid/all.txt | head

# 中国大陆可达（按大陆实测延迟升序）
curl -sL https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/valid/all_cn.txt | head

# 结构化 JSON（首条）
curl -sL https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/valid/all.json | jq '.[0]'

# 统计快照
curl -sL https://raw.githubusercontent.com/Xiaobei09/proxyip/main/data/output/stats.json \
  | jq '{ts, alive, alive_rate, cn_reachable, updated_ago}'
```

> 建议使用 `raw.githubusercontent.com` 直链；其他 CDN 缓存可能滞后。

## 我该用哪个文件？

| 需求 | 首选文件 | 说明 |
|---|---|---|
| 大陆日常使用（最稳） | `data/valid/all_cn_stable.txt` | 连续 ≥2 轮大陆可达，抗误判/churn（条件产物，不满足时不生成） |
| 大陆 + 应用层确认 | `data/valid/all_cn_http.txt` | 过滤“TCP 通但被干扰”；无应用层证据时不生成 |
| 大陆全量 | `data/valid/all_cn.txt` | 全可达集，按大陆实测延迟升序 |
| 综合最优 | `data/valid/all_good.txt` | CN 可达 + 有信誉记录 + 非高风险 + 有国内速度 |
| 高端优质 | `data/valid/all_premium.txt` | CN 可达 + 信誉 ≥95 + 真实住宅 IP |
| 抗连坐（proxyIP 入口视角） | `data/valid/all_balanced.txt` | 入口 /24 与 ASN 限额，仍是 `all.txt` 子集 |
| 按国家/集合取用 | `data/valid/countries/<CC>/`、`data/valid/sets/<name>/` | 各目录含 `all/ltd/v4/46/cn/rep/good/premium` 多件套 |
| 程序化消费 | `data/valid/all.json`、`speed.json`、`index.json` | 结构化导出 + 速度/延迟索引 |

> `data/valid/` 根目录与各子目录的 `.txt` 清单都是可直接消费的 `ip:port` 列表；
> 根级清单按行内延迟升序，`_ltd` 按速度降序。

## 目录结构

```text
data/
├── valid/    可直接消费的清单与 JSON 导出
└── output/   统计快照、徽章与图表
```

`data/valid/` 下的常用路径：

```bash
data/valid/all.txt                         # 全部存活（延迟升序）
data/valid/all_ltd.txt                     # 每国速度最快的 10 条
data/valid/countries/US/all.txt            # 仅美国（含延迟/速度）
data/valid/countries/US/ltd.txt            # 美国限量（每国最快 10 条）
data/valid/countries/US/v4.txt             # 美国 IPv4 出口
data/valid/countries/US/46.txt             # 美国双栈出口（v4+v6）
data/valid/countries/US/cn.txt             # 美国且大陆可达
data/valid/countries/US/cn4.txt            # 美国且大陆可达、IPv4 出口
data/valid/countries/US/rep.txt            # 美国按信誉分降序
data/valid/all_good.txt                    # 全局综合最优
data/valid/all_premium.txt                 # 全局高端优质
data/valid/all_premium_v4.txt              # 高端优质（IPv4 出口）
data/valid/countries/US/premium.txt        # 美国高端优质
data/valid/sets/hot/premium.txt            # 热门集合高端优质
data/valid/sets/europe/all.txt             # 欧洲集合
data/valid/all_46.txt                      # 全部双栈出口
data/valid/ports/443.txt                   # 仅 443 端口
data/valid/speed.json                      # 实测速度（MB/s，按速度降序）
```

## 行格式

`data/valid/` 内每行一条：

```text
ip:port#🇺🇸US←HK-电信-120ms-0.44MB/s-DC-fast-V4-CNT-63-U100
```

- `#` 后是 **出口国**（emoji 国旗 + 两位国家代号，如 `🇺🇸US`）。
- `←` 后是入口标签、运营商短名、延迟（毫秒）、速度（MB/s）；测速失败时省略速度段。
- 后续可选 token 依次表示出口类型、速度档、地址族、大陆协议标记（`CNT`/`CNI`/`CND`/`CNH`/`CNS` 之一）、信誉分、7 天存活率。
- 根级清单按延迟升序；`_ltd` 按速度降序。

### 变体后缀

| 后缀 | 含义 |
|---|---|
| `_ltd` | 每国限量（默认 10 条），按速度降序 |
| `_verified` | 全链路验证：TLS + HTTP 2xx + 真实下载全部通过 |
| `_stable` | 连续两轮存活（质量侧为连续两轮大陆可达） |
| `_rep` | 按信誉分降序 |
| `_good` / `_premium` | 综合最优 / 高端优质子集 |

变体可以组合，例如 `all_cn46_rep_ltd_verified.txt`、`countries/US/cn4_stable.txt`。

### 行内 token 速查

| token | 含义 |
|---|---|
| `-CNT` | 大陆可达（TCP 传输层确认） |
| `-CNI` | 大陆可达（ICMP 主机存活确认） |
| `-CND` | 大陆可达（DNS/DoH/PTR 确认） |
| `-CNH` | 大陆可达且普通应用层 HTTP 确认 |
| `-CNS` | 大陆可达且 HTTPS 严格应用层确认（强制解析 + 强制 HTTP/2） |
| `-V4` / `-V6` / `-DS` | 实际出口家族（入口是 v4，实际出口常为 v6） |
| `←CC` | 实测出口地区（如 `←US`） |
| `-<N>` | 信誉分 0–100（越大越干净，如 `-29`；纯数字段，勿与前面的延迟毫秒段混淆） |
| `-U<NN>` | 7 天滚动存活率（如 `-U35`） |
| `-RES` / `-DC` / `-MOB` / `-PROXY` | IP 类型：住宅/机房/移动/匿名 |
| `-fast` / `-mid` / `-slow` | 速度档（≥5 / 1–5 / <1 MB/s） |

每行只发布**一个**大陆协议 token（取最强证据）；旧 `-CN`/`-CNH` 为迁移期兼容，
`-CNH` 不再蕴含 `-CN`。`all_cn_http.txt` 只认当期 `level=http2`（写 `-CNS`）。

## 中国大陆使用建议

- **优先消费**：`all_cn_stable.txt`（连续 ≥2 轮大陆可达，抗误判/churn）、
  `all_cn_http.txt`（HTTPS 严格应用层确认，过滤“TCP 通但被干扰”；条件产物）、
  `all_cn.txt`（全量大陆可达，按大陆实测延迟升序）、
  `all_good.txt`（综合最优）、`countries/<CC>/cn4.txt`（该国大陆可达且 IPv4 出口）。
- **可靠性叠加**：代理池 churn 快，检测时活着不代表使用时仍可用；需要更高稳定性时
  使用 `_stable`（连续两轮存活）与 `_verified`（全链路测速通过）变体。
- **分运营商延迟**：`all.json` 的 `cn_isp_ms` / `cn_isp_speed` 给出电信/联通/移动的
  实测延迟与速度；`cn_level` 表示大陆判定层级（`http2`/`http`/`dns`/`tcp`/`icmp`），`cn_streak` / `cn_flip`
  记录连续可达轮数与判定翻转次数。

## 数据更新与新鲜度

- 数据定期更新；权威时间看 `data/output/stats.json` 的 `ts` 与 `updated_ago`。
- 清单反映最近一轮检测结果，检测后仍可能失效；对稳定性要求高时优先 `_stable` /
  `_verified` 变体。
- 清单行数、国家目录数等会随池波动，统计数字以 `stats.json` 为准。

## 读图说明

- `chart_combo.svg` — 代理计数与存活率双轴折线（近 7 天窗口）
- `chart_churn.svg` — 每次更新的 added/removed（近 7 天窗口）
- `chart_country.svg` / `chart_port.svg` — 存活代理按国家 / 按端口的 top 分布
- `chart_latency_speed.svg` — 延迟与速度分桶
- `chart_country_speed.svg` — 各国速度分布（p25–p75 区间）
- `chart_speed_spread.svg` — 同国内速度分化（四分位差/中位数）
- `chart_sets.svg` — 各命名集合的存活规模
- `chart_cn.svg` / `chart_cn_7d.svg` — 大陆连通判定分布与近 7 天趋势
- `chart_family.svg` — 实际出口 IP 家族（v4/v6）分布
- `chart_shapes.svg` — 出口形态分布（SS 同国同 IP / SD 同国不同 IP / CD 跨境单国不同 IP / CP 跨境单国多 IP 池 / CM 跨境多国出口池）
- `chart_ip_type.svg` — 出口 IP 类型（机房/住宅/移动）分布
- `chart_exit.svg` — 出口国家 top 15
- `chart_entry_audit.svg` — 入口国标签审计汇总
- `chart_rep.svg` — 信誉分分布

日常轮次的 MB/s 是小文件短窗口采样：同一 CDN 本地化边缘下同国趋同，跨国差异明显属正常现象。需要精确对比时以 `chart_country_speed.svg`（各国中位速度）为准。

## 数据格式

行格式、备注段含义、限量版规则与国家集合定义见 [数据规范](docs/data-spec.md)；
文件层级与完整索引见 [数据目录](data/README.md)。

## 免责声明

本项目提供的代理 IP 列表来自公开来源，仅限学习与研究用途。使用代理访问网络时请遵守当地法律法规及目标网站的服务条款；本项目不对列表内容的可用性、合法性及由此产生的任何后果负责。
