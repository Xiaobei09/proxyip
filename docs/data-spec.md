# 数据规范

本文件只描述**如何消费本仓数据**：行格式、备注段 token 语义、文件组织与排序、各 JSON
产物的字段含义。数据的采集与处理方式不在公开树内。

目录浏览入口（层级视图与工件索引）见 [`../data/README.md`](../data/README.md)。

> 本文提到的 `data/raw/`、`data/download/`、`data/quality/`、`data/diff/` 路径
> 不随公开仓发布；公开可消费的稳定工件只有 `data/valid/` 与 `data/output/`。

## 行格式

- 未验证目录每行一条 `ip:port#国家代号`，例如 `1.2.3.4:443#US`
- `data/valid/` 每行一条 `ip:port#🇺🇸US←HK-电信-120ms-0.44MB/s`：`#` 后为 emoji 国旗 + **出口**国家代号 +
  箭头 `←` 后为**入口**国家代号 + 可选运营商短名段 + `-` + 延迟毫秒 + `-` + 速度（MB/s，两位小数）；
  测速失败时省略速度段（`ip:port#🇺🇸US←HK-120ms`）。**行首国家码恒为出口、`←` 后恒为入口标签**。
- **入口/出口地区（R1746 方案 B：出口优先）**：已标注出口的行把出口国旗+出口 ISO 写在 `#` 后**首位**
  （如 `1.2.3.4:443#🇺🇸US←HK-120ms-0.44MB/s`），箭头 `←` 后写**入口标签**。首个国家码是**出口**
  （目录分组与导出 `exit` 字段依据），箭头后为**入口标签**（去重键 `key` 依据；出口漂移不重键质量 JSON）。
  出口地区为 2 位 ISO 国家码（`US`/`JP`/`DE`…）。入口未知的 `#ALL` 行写 `#<出口>←ALL`
  （`ALL` 作为伪国家不会与阿尔巴尼亚 `AL` 混淆），**无出口观测的行不写箭头**——此时
  首个国家码是**入口标签**（非出口），导出 `exit` 字段为 `null`；「无箭头」表示**出口未观测**，
  **不等价于「出口 == 入口」**（出口==入口的真观测会写成 `#XX←XX`）。存量旧箭头 `→`（读取端长期兼容）
  与旧式「入口在前」行由一次性迁移脚本迁移为出口优先。
- **运营商段（R1746 方案 B）**：中国可达的行在入口 ISO 后写独立运营商短名段
  （`电信`/`联通`/`移动`；R838 起删除多线，取该 key `china.json.isp_ms` 最小 RTT 经 `CN_ISP_SHORT` 归一）；非 CN
  可达则省略。旧式末尾 `-<运营商>=<ms>ms` 复合 token 已废弃并删除。海外实测速度保持裸值，`≈XMB/s`
  仅表示大陆视角估算。
- **质量检测备注**：被检测的行在既有后缀后追加若干 `-` 分隔的 token。完整示例：
  `1.2.3.4:443#🇺🇸US←HK-电信-120ms-0.44MB/s-RES-fast-V4-CNT-29-U35`
- **去重**：同一 `ip:port` 组合在**同一国家标签内**唯一；同一入口可能被不同订阅标为多国
  出口（此时保留多国条目，池中存在少量跨标签重复属设计内）
- **排序**：
  - 未验证目录按 IP 数字序（八位组数值比较，`1.2.3.4 < 10.0.0.1`）
  - `data/valid/` 按延迟升序（`all_cn*.txt` 及其 http/stable 可靠性子集按**大陆实测延迟**
    升序；`all_cn4/6/46` 沿用全量池序）
  - `data/valid/*_ltd.txt`（及各目录 `ltd.txt`）按速度降序
  - `rep.txt` 按信誉分降序（同分按延迟升序）
  - `good.txt` 按应用层确认优先、再综合分降序（同层同分按延迟升序再按 IP 序）

## 备注段（note）与 token 语义

`ip:port#<出口><←入口标签><note>` 中 `key = ip:port#<入口标签>`（有箭头时取箭头后的国家码，无箭头时取首个国家码）；
`note` 为**标签国家码之后**直至行尾的剩余部分（含运营商段与延迟/速度 token，如
`1.2.3.4:443#🇺🇸US←HK-电信-120ms-RES-fast-V4-CNT-29-U35` 的 note 为 `-电信-120ms-RES-fast-V4-CNT-29-U35`）。
首个国家码（出口）不进入 key，故出口漂移不重键质量 JSON。

token 是 note 中以**段首或 `-` 为界**的独立子串，即 `(?:^|-)TOKEN(?:$|-)`。因此
`-RES-fast-V4-CNT-29-U35` 含 token `RES`、`fast`、`V4`、`CNT`、`29`、`U35`。
token 分隔符统一为 `-`（空格不是维护态分隔符）。

| token | 含义 |
|---|---|
| `<N>ms` | 实测延迟（毫秒） |
| `<N.MB>/s` | 实测速度（MB/s，两位小数） |
| `≈<N>MB/s` | 大陆视角速度估算（CN 系清单内，语义见下） |
| `DC` / `RES` / `MOB` / `PROXY` | 出口类型：机房 / 住宅 / 移动 / 匿名 |
| `DS` / `V6` | 双栈 / 纯 IPv6 |
| `V4` | 出口为 IPv4-only |
| `fast` / `mid` / `slow` | 速度档 |
| `CNT` | 大陆可达（TCP 传输层确认） |
| `CNI` | 大陆可达（ICMP 主机存活确认） |
| `CND` | 大陆可达（DNS/DoH/PTR 确认） |
| `CNH` | 大陆可达且普通应用层 HTTP 确认 |
| `CNS` | 大陆可达且 HTTPS 严格应用层确认（强制解析 + 强制 HTTP/2） |
| `<score>` | 信誉分 0-100（越大越干净），如 `-29` |
| `U<NN>` | 7 天滚动存活率百分比，如 `-U35` |

token 顺序：`<出口类型>` 后依次为速度档、家族、大陆标记、信誉分、`U<NN>`。
无结果的行保持原样。

大陆协议 token 是**键级（`ip:port#入口`）全局可达标记**，同一键在任意清单里
取值一致：每行只带**一个** token，取当期最强证据级别（`CNT`<`CNI`<`CND`<`CNH`<`CNS`）。
该标记由每轮可达检测刷新，并强制同步到全部视图（`all*`、`countries/*`、`sets/*` 及其
家族/good 变体），故消费方无需担心某清单落后一轮而出现「CN 视图速度 `≈` 却无
协议 token」的矛盾。不可达/非新鲜键清空整个大陆桶，不保留历史 token。

**历史 token**：流媒体标记 `NF(区域)` / `D+` / `YT` / `MX` / `PV` / `GPT` 仍被解析器容忍，
但**已停止生成**；`CF` 曾作为死标记生成，现已归一化丢弃，新行不含该 token。
消费时建议忽略这些 token。

**迁移期兼容**：旧 `CN`（通用可达）与旧语义 `CNH`（曾表示 http2）仍可被解析；
重注解时按当期 `level` 改写为 `CNT/CNI/CND/CNH/CNS` 之一。新写入路径先清旧桶再写
唯一 token，故生产行不会出现 `-CN-CNH` 之类的多 token 组合；`CNH` 不再蕴含 `CN`。

### 信誉分口径（勿跨文件混用）

存在两个不同口径的信誉分：

- 行尾 `-<score>` 注解与 `data/quality/reputation.json` 的 `score`：**不含**地理信号的
  静态信号分
- `data/quality/ipinfo.json` 的 `reputation`：**含**地理信号的运行维度分

两数在启用外部评分服务时差距可能不止单个来源的权重，**不可跨文件混用**。

## 国家集合

| 集合 | 覆盖国家/地区 | 用途 |
|---|---|---|
| `europe` | AL AT BE BG BY CH CY CZ DE DK EE ES FI FR GB GR HR HU IE IS IT LT LV MD MK NL NO PL PT RO RS RU SE SI SK UA（36） | 欧洲全域 |
| `asia` | AE AM AZ BH CN GE HK ID IL IN JP KG KH KR KZ MO MY OM PH SA SG TH TR TW UZ VN（26） | 亚洲全域 |
| `north_america` | CA MX US VG（4） | 北美 |
| `south_america` | AR BR CL CO EC（5） | 南美 |
| `oceania` | AU NZ（2） | 大洋洲 |
| `africa` | EG NA NG ZA（4） | 非洲 |
| `middle_east` | AE BH IL OM SA TR（6） | 中东 |
| `hot` | AU CA DE FR GB HK JP KR NL SG TW US RU（13） | 热门线路 |
| `cn_common` | HK TW SG JP KR US DE GB FR NL RU CA AU（13） | 中国大陆常用 |
| `hk_us_jp_sg_tw_kr` | HK US SG TW JP KR（6） | 港美日新台韩 |

## 限量版 `_ltd`

`*_ltd.txt` 是同目录 `all.txt` 的**限量版**，每国最多 10 条：按实测下载速度取最快
（速度并列或无速度时按延迟兜底），集合内与全量池按速度降序。
未验证目录侧的 `all_ltd.txt` 同理按 IP 序取每国前 10 条，`#ALL` 条目单独取前 10 条。

> **配额在 `annotate` 二次收敛（R689）**：`validate_proxies` 落笔时的出口国取自
> **它自己探测**的 `exit_geo`，出口观测缺失的键回退**入口国**；`annotate_classify`
> 随后用更全的出口源（ipinfo/external_check/upstream）回填 `←出口`，同一批键的出口国
> 因此可能与落笔时不同（顶层 `all_ltd.txt` 实测曾出现 CA=13、FI=12、FR/HK/PL/SE=11）。
> 由于 validate 的输入是扁平 `ip:port#CC`（**无** `←`，实测 0/24863 行带箭头），
> 此前**不会**「下次验证回归」，超限是长期的。现由 `annotate_classify.reconcile_views`
> 在出口标注收敛后按**出口国**复核每国 ≤10（`cap_ltd_exit_quota`，只截不补、保序、
> 幂等，空闲轮零改动），闭合本契约。

## 输出文件布局

- `data/valid/all.txt`、`all_ltd.txt`：全量存活池，格式
  `ip:port#🇺🇸US←HK-120ms-0.44MB/s`（行首=出口、`←` 后=入口标签）；`all.txt` 按延迟升序，`all_ltd.txt` 按速度降序。
  入口未知的行（`←ALL`）只出现在这两个文件，不进入 `countries/`
- `data/valid/countries/<国家>/`、`data/valid/sets/<集合>/`：按**国家目录**与**集合**
  分组的存活列表。国家目录按**出口国**（行首**首个国家码**；`←` 后的入口标签不参与
  **国家目录**归属）归属；集合目录成员按**入口标签且出口**同属集合（入口取 `←` 后
  国家码、出口取行首国家码，R313 用户裁决「set 内部不应出现他国出口」）归属，每目录含
  - `all.txt`（全量，延迟升序）、`ltd.txt`（限量，速度降序）
  - `rep.txt`（信誉排序）、`good.txt`（综合最优）
  - `ports/` 为按端口分组的平铺存活列表
  - 家族 × 大陆可达派生的清单（各带 `*_ltd.txt` 限量版，规则同 `ltd.txt`）：
    `v4.txt`（出口 IPv4-only）、`v6.txt`（IPv6-only）、`46.txt`（双栈 v4+v6）、
    `cn.txt`（大陆可达）、`cn4.txt`/`cn6.txt`/`cn46.txt`（大陆可达 × 对应家族）
  - **可靠性变体**：上述家族×大陆分组清单同步派生 `*_verified.txt` 与 `*_stable.txt`
    （如 `countries/US/cn4_verified.txt`）。其余根级清单（`all_cn`、
    `all_ipv4`/`all_ipv6`）无此直接变体
- 根级另有 `all_46.txt` / `all_cn4.txt` / `all_cn6.txt` / `all_cn46.txt`（及 `*_ltd.txt`）；
  v4/v6 复用既有 `all_ipv4.txt` / `all_ipv6.txt`

**空清单不落盘**（并清理上轮残留），故某文件不存在即表示该分组本轮为空。

CN 系清单（`cn*`/`all_cn*`）的**成员**只含当轮判定大陆可达的键：一旦某键被显式判为
非可达（`unreachable`/`uncertain`），即从全部 CN 系清单剔除（每小时可达刷新后即生效，
无需等 2h 全量重建）；无判定记录（未采样）的键不因此剔除。唯一例外是
`all_cn_http.txt`——它是应用层确认视图，对可达性**故意粘滞**（历史 HTTP 确认不因一次
失败重测而清除）。粘滞窗口精确为**一轮**：某键在失败/未再确认的当轮仍留在视图内
（实现口径「本轮 `level=http` ∪ 上轮 `level=http`」），下一轮若仍未取得应用层确认
即移除；故相邻两轮的「在视图不在 `all_cn`」集合可完全轮换（R785 实测 102→157
零重叠，属高 churn 下的正常轮换，非漂移或成员丢失）。

### 可靠性变体语义

- `*_verified` — **全链路验证**子集：本轮测速成功（TLS 握手 + HTTP 2xx + 真实下载全部
  通过），过滤"能握手但不吐数据"的半死代理
- `*_stable` — **连续两轮存活**交集：上一轮索引与本轮存活的交集，对抗代理池快速 churn；
  首轮无上一轮数据时不生成

**CN 系清单（`cn*` / `all_cn*`）的行内 ms 为大陆实测 RTT、速度为 `≈XMB/s` 大陆估算**，
与 `all_cn.txt` 口径一致：优先取最快运营商视角（各运营商最小 RTT 的全局最小）。
ms 另过**出口地理下限**——大陆出发到某出口国的 RTT 物理上不可能低于该地区下限
（境内 1ms / 港澳 5ms / 台 8ms / 日韩 12ms / 东南亚 25ms / 其他 40ms），低于者视为
噪声或共址假象剔除，杜绝 `US-15ms` 式失真行（用户 2026-10-10「部分国内延迟过低」）。

## 数据文件参考

**写入与损坏语义**：本仓 JSON 产物均以「临时文件 + rename」原子重写（消费端不会读到半截文件）；若产物因外部原因被写坏（坏字节/截断），读取侧一律按「缺失」降级（不抛异常），且下一次写入会跳过「内容相同」捷径并原位自愈——损坏不构成死锁（2026-10-19 起，见 R789）。文本行列表（`all*.txt` 等）读取同样容错：坏字节行整行剔除、其余行不受影响，并在下一轮回写时自愈（R790）。

### `data/output/stats.json`

统计汇总（供徽章与外部消费）：

| 字段 | 含义 |
|---|---|
| `ts` | 生成时间 |
| `updated_at` | 数据最后更新时间 |
| `unique` / `total` | 唯一 `ip:port` 数 / 全量清单条目数（按 `ip:port#CC` 键，＝ `data/download/all.txt` 行数）——同 IP 多国标签在 `total` 分别计、在 `unique` 只计一次（R729 实测差 24） |
| `countries` / `ports` | 国家数 / 端口数 |
| `sets` | 各集合条数 |
| `alive` / `alive_checked` / `alive_rate` | 存活数 / 检测数 / 存活率 |
| `alive_countries` / `alive_sets` | 存活国家数 / 存活集合条数 |
| `latency` | 延迟统计（`avg_ms`/`median_ms`/`p90_ms`/`max_ms`，毫秒） |
| `latency_dist` | 延迟分桶直方图（如 `0-100`、`1000+`，毫秒） |
| `speed` | 测速统计（`avg_mbps`/`median_mbps`/`p90_mbps`/`max_mbps`，MB/s） |
| `speed_dist` | 速度分桶直方图（如 `0-0.5`、`5+`，MB/s） |
| `ip_type` / `family` / `dual_stack` / `country_mismatch` | 出口 IP 类型分布 / 地址族分布 / 双栈数 / 错区数 |
| `age_s` / `updated_ago` / `stale` | 数据年龄（秒）/ 可读年龄（如 `4h ago`）/ 是否过期（超过 3h） |
| `history_records` / `alive_history_records` | 历史记录条数 |
| `cn_reachable` / `cn_http` / `cn_stable` / `cn_served` / `cn_ts` | CN 池规模：`reachable` = 当前判定可达数（真相；且须同时存在于当前 `data/valid/all.txt` 池，已淘汰节点不计数）；`http`/`stable`/`served` = 实际落盘 `all_cn_http.txt`/`all_cn_stable.txt`/`all_cn.txt` 行数（空组不落盘、波动后旧子集短暂残留属设计，消费此口径所见即所得）；`ts` = `china.json` 顶层 `ts`（测量阶段起算时钟，非提交/完成时刻，R752） |
| `cn_by_isp` / `cn_by_isp_oldest_age_h` | **分运营商** CN 可达/延迟：键为运营商短名（`电信`/`联通`/`移动`；R838 起删除多线），值为 `{sampled, reachable, min_ms, median_ms}`（与分运营商图**同一**计算：池限、逐运营商读数读侧按 **24h 账龄剔除**、延迟过噪声带与出口地理范围门）；`_oldest_age_h` = 参与读数的**最旧**条目年龄（小时，无则 `null`）。无 per-ISP 读数时 `cn_by_isp` 为空对象 |
| `cn_isp_pool` / `cn_isp_coverage` | 分运营商 **24h 覆盖率仪表**（用户「目标 24h 内 3 运营商全覆盖」，R838 删除多线）：`cn_isp_pool` = 当前存活池键数（分母）；`cn_isp_coverage` = `{短名: sampled/池规模}`（0~1，与 `cn_by_isp` **同一**池限口径；池空 ⇒ `{}`）。使「每个运营商已覆盖池内多少比例」成为可直接展示/告警的一条（R683） |
| `exit_multi_ip` / `exit_multi_region` / `exit_shared` / `exit_geo_ips` / `exit_geo_multi_region` / `exit_geo_families` / `exit_geo_families_active` | 出口多源/多出口计数（复用 `exit_family.json` 与 `exit_geo_multi.json` 的 `summary`，**不新增探测**）：多出口 IP（同族多源出口不一致）/ 多地区出口（互斥出口国并存）/ 共享出口 / 出口地理已裁决的出口 IP 数 / **出口 IP 级**多地区出口数 / 出口地理对比**配置**的来源族数 / 出口地理对比本轮**真有票**（≥1 次 `ok` 观测）的族数（`families_active`，与配置数并排即可发现运行时族退场，R693；均只报**数量**，来源真名不入公开产物，缺失回退 0） |
| `exit_shapes` | 出口形态分布（复用 `exit_family.json` summary 的 `shape_counts`，**不新增探测**）：固定 `SS`/`SD`/`CD`/`CP`/`CM` 五键、缺失补 0；SS 同国同 IP / SD 同国不同 IP / CD 跨境单国不同 IP / CP 跨境单国多 IP 池 / CM 跨境多国出口池（R738；R801 起 CDN 边缘伪出口不计入）。产物**没有** `shape_counts`（geo 缺失/旧产物）时为 `{}`——**未知 ≠ 全零**；用于看板与告警发现「形态判定整体塌方」（R807）；stats 轮同步渲染 `chart_shapes.svg`（R813） |
| `google_region` | Google 送中全量扫描摘要（R2253，`quality/google.region.json`）：`{ts, age_h, fresh, pool, checked, coverage, verdicts, send_cn, hk, run_id}`。`verdicts` 固定六键（`clean`/`hk`/`send_cn`/`captcha`/`dead`/`unknown`）；`send_cn`/`hk` 为便捷计数；`fresh` = 年龄 ≤ 24h；阳性 `send_cn` 标记 TTL 同为 24h。该链测的是**经池条目到 CF 边缘**的 Google/YouTube 区域判定，`send_cn` 不等同于 `exit`/`real_exit` 的直连出口地理；缺失 ⇒ `{}`（字段恒在） |
| `google_real_exit` | 真实出口 Google 扫描摘要（R2256，`quality/google.real_exit.json`）：`{ts, age_h, fresh, pool, attempted, reachable, coverage, reachable_ratio, verdicts, send_cn, hk, by_exit_cc, run_id}`。`verdicts` 固定七键（`send_cn`/`hk`/`clean`/`captcha`/`blocked_cf`/`inconclusive`/`unsupported`）；`coverage = attempted/pool`（每个键都尝试过直连，TLS 失败也计入）；`reachable = send_cn+hk+clean`，`reachable_ratio = reachable/pool`（正常约 4–5%，是能力上限而非缺口）；`by_exit_cc = {CC: {verdict: count}}`，CC 优先取探针在同一条直连出口实测的 `exit_cc`，其次 `cmli.json`，最后池行 `#CC`，仍没有记 `??`；`fresh` = 年龄 ≤ 24h；阳性 `send_cn` 标记 TTL 同为 24h。`send_cn`/`hk` 只来自 `Location`/最终 URL；正文链接与同意页 `gl=HK` 不再算 HK，`/sorry` 归 `captcha`（sidecar 另带 `sorry` 计数）。该链测的是**条目自己直连 Google** 的区域，与 `google_region` 的边缘层分开；缺失 ⇒ `{}` |
| `exit_tagged` / `exit_untagged` / `exit_untagged_ratio` | 出口标注覆盖率（只读 `data/valid/all.txt`）：含箭头 `←` 的行数（有出口地区观测）/ 无箭头的行数（**尚无任何出口观测**，即"没有出口标志"）及其占比（`untagged/total`，缺失回退 0）。用于跟踪"部分 IP 无出口标志"收敛进度 |
| `exit_marked_multi_region` / `exit_marked_multi_exit` | 多出口/多地区**标记落盘量**（只读 `data/valid/all.txt`）：含 `⇋`（多地区出口）行数 / 含 `⇄`（同族多出口）行数（缺失回退 0） |
| `exit_multi_ip_published` / `exit_multi_region_published` | 与 `exit_marked_*` **同宇宙**（同一发布轮 `data/valid/all.json` 逐键标志）的**期望量**：`real_exit.multi_source` / `real_exit.multi_region_exit` 为真的条目数（缺失回退 0）。**同宇宙对账**：`exit_marked_multi_exit` ⇔ `exit_multi_ip_published`、`exit_marked_multi_region` ⇔ `exit_multi_region_published`（实测 101=101、31=31）。⚠ 勿与 `exit_multi_ip`/`exit_multi_region` 直接相减——后者取自 `exit_family.json` 的 `summary`，宇宙＝本轮 exit_family **全部键**（含 `carried` 存量键，可能不在当前存活清单），相减会幻读出「已成立但未标注」（口径错配，非滞后） |

### `data/output/badge.json`

Status 徽章端点数据（shields.io `endpoint` 格式，供 README 徽章与外部 `![](…badge.json)`
消费）：

| 字段 | 含义 |
|---|---|
| `schemaVersion` | 恒为 `1` |
| `label` | 恒为 `status` |
| `message` | `fresh`（数据未过期）或 `stale`（年龄超过 3 小时） |
| `color` | 对应 `brightgreen` / `red` |

### `data/output/country_speed.json`

按国家（ISO2 代码）的出口测速分布。键为 `cc`，值为：

| 字段 | 含义 |
|---|---|
| `n` | 该国参与测速的代理数 |
| `p25` / `p50` / `p75` | 速度分位数（MB/s） |
| `max` | 该国测速最大值（MB/s） |
| `spread_pct` | 国内容量差异度：`round((p75-p25)/p50×100)`，取整 |

示例：`"US": {"max": 47.64, "n": 2000, "p25": 3.43, "p50": 3.94, "p75": 6.2, "spread_pct": 70}`

### `data/quality/cn_history.jsonl`

CN 分运营商趋势，每行一快照 `{ts, cn_reachable, cn_by_isp}`（R441 起还可能带
顶层 `cn_reachable_cached` 平滑读数，供 7d 图的平滑线；旧行可缺）。`ts` 是该行
写入时刻（stats 预写/watchdog 心跳，UTC），**不是** `china.json.ts`；
`cn_reachable`/`cn_by_isp` 取写入时最新的 `china.json`，其测量时刻见
`stats.cn_ts`（可能比行 `ts` 旧）；7d 图 x 轴用行 `ts`。`cn_by_isp` 为
`{运营商: {sampled, reachable, min_ms, median_ms}}`（无读数时为 `{}`），外加
顶层单值 `cn_wide`（R393/R418）为 CN 口径可达参考（池内 `verdict==reachable`
键数，含无分运营商读数的可达键）。R418 起 `cn_wide` 不再逐家复制——各运营商
`reachable`/`sampled` 为逐运营商实测，反映真实覆盖差异。保留最近 8 天。

> **写入时机（R828 起）**：`stats.yml` 在 Generate stats and charts **之前**
> 先跑 `health_alert.py --record-cn-history` 预写本轮快照，Health watchdog 步
> 用 `--no-record-cn-history` 跳过重复追写 ⇒ `chart_cn_7d.svg` **包含当前轮**。
> 预写步 `continue-on-error: true`；失败时退化为 R827 的旧顺序（图表少当前轮，
> 下一轮 stats 补上，不是数据丢失）。当前快照仍可看 `chart_cn.svg` / `stats.cn_*`。
>
> **空窗（R835 起）**：若 `china.json` 缺失或 `proxies` 为空，预写/watchdog
> 视为**本轮未评估**，不追加历史行——不会拿 `alert_state` 的旧 `cn_ts` 重复
> 写旧快照；7d 图保持上一已提交点。

### `data/valid/meta.json`

| 字段 | 含义 |
|---|---|
| `total` / `checked` / `alive` / `dead` | 总条目 / 实际检测数（含重试）/ 存活 / 失效 |
| `elapsed_s` / `checked_per_s` | 耗时（秒）/ 吞吐（条/秒） |
| `by_method` | 各判定方法的存活数 |
| `latency` | 延迟统计（`avg_ms`/`median_ms`/`p90_ms`/`max_ms`） |
| `latency_dist` | 延迟分桶直方图（毫秒） |
| `speed` | 测速统计（`avg_mbps`/`median_mbps`/`p90_mbps`/`max_mbps`） |
| `speed_dist` | 速度分桶直方图（MB/s） |
| `per_country` / `per_port` | 各国 / 各端口存活数 |
| `prefiltered` | 被 `--quick-prefilter` 廉价 TCP 预筛**跳过**的条目数（未启用时为 0）；这些键不做完整检测、直接计入 `dead` |
| `sets` | 各集合存活条数 |
| `ext_check` | 外部 API 检测汇总（启用多源验证时出现）：`ext_check_total`/`ext_check_ok`/`ext_check_uncertain`/`ext_check_dead`/`ext_avg_response_ms` |

### `data/valid/index.json`

单行 JSON，键为 `ip:port#国家`，值为 `[延迟ms, 检测方法]`，按延迟升序：

```json
{"proxies": {"1.2.3.4:443#US": [640.1, "tls"], "5.6.7.8:8443#JP": [80.1, "tls"]}}
```

### `data/valid/speed.json`

单行 JSON，键为 `ip:port#国家`，值为实测速度（MB/s，两位小数），按速度降序
（仅含测速成功的代理）：

```json
{"proxies": {"5.6.7.8:8443#JP": 1.25, "1.2.3.4:443#US": 0.44}}
```

数据未变化时文件不变（避免无意义提交）。运行时间见 `meta.json` 的 `ts`。

### `data/valid/ext_check.json`

外部 API 多源验证逐条结果（仅启用时生成），单行 JSON，键为 `ip:port#国家`：

```json
{
  "sources": ["<源1>", "<源2>"],
  "alive": true,
  "response_ms": 120.5,
  "colo": "LAX",
  "ipv4_ok": true,
  "ipv6_ok": false,
  "dual_stack": false,
  "inferred_stack": "ipv4",
  "exit_geo": {"countryCode": "US", "city": "Los Angeles", "asn": 13335, "org": "Example Networks"}
}
```

| 字段 | 含义 |
|---|---|
| `sources` | 确认存活的源数量（共识需 ≥2 个） |
| `alive` | 共识结果：`true`/`"uncertain"`（仅 1 源确认）/`false` |
| `response_ms` | 最快响应时间（毫秒） |
| `colo` | 边缘机房 IATA（仅部分源回报） |
| `ipv4_ok` / `ipv6_ok` | IPv4/IPv6 出口可达 |
| `dual_stack` | 双栈出口 |
| `inferred_stack` | 推断出口栈类型：`ipv4`/`ipv6`/`dual` |
| `exit_geo` | 出口地理信息（`countryCode`、`city`、`asn`、`org`） |

数据未变化时文件不变。

### `data/quality/external_check.json`

外部出口地理回显探测结果（**单一来源**）：顶层 `proxies` 键为 `ip:port#国家`，值为
`{success, response_ms, colo, ipv4_ok, ipv6_ok, exit_geo}`。与
`data/valid/ext_check.json` 不同：本文件**不写** `sources`/`dual_stack`
（双栈权威在 `exit_family.json`）。

### `data/quality/ipinfo.json`

单行 JSON，顶层 `proxies` 键为 `ip:port#国家`，值为出口 IP 信息：

`exit_ip`、`country`/`country_code`/`region`/`city`（出口地理）、`asn`/`org`/`isp`、
`proxy`/`hosting`/`mobile` 标志、`ip_type`（DC/RES/MOB/PROXY）、`listed_country` 与
`country_match`（是否错区）、`geo_checked`（是否查到出口地理）、
`reputation`（0-100 运行维度分，口径见上）、`rep_flags`（共识确定的语义维度：
proxy/vpn/tor/hosting/mobile/abuse/listed/scraper/crawler/anonymous）、
`reputation_source`（公开面不提供逐源标识；
多源时为 `multi`）、`risk`（由信誉分推导）。

注：地址族（`family`）与双栈（`dual_stack`）信息在 `exit_family.json` 中，不在本文件。

### `data/quality/exit_family.json`

出口家族探测结果。顶层 `ts` + `proxies`：每个 `ip:port#国家` 的值为**下列完整字段**
（探测字段之外的可推导项如 line/ip/port/cc 刻意不落盘；缺字段视为该维度无数据）：

- `method`（探测方式）、`ts`（该条目探测时刻）、`family`
  （ipv4/ipv6/dual/unknown；分组/清单的**权威来源**，优先于行内 `-V4`/`-V6`/`-DS` 备注）、
  `evidence`（回显证据强度，见 evidence 语法）。
- `v4_src` / `v6_src`（各家族获胜回显服务）、`exit_v4` / `exit_v6`（实测出口 IP）、
  `shared_exit`（复用同一出口的条数，>1 时出现）。
- **R415 多出口标记（只增字段）**：`v4_seen` / `v6_seen`（同族多源回显的**不同字面量数**，
  >1 即「同族多出口」硬证据）、`multi_exit`（`v4_seen>1` 或 `v6_seen>1`）。
- **R463 证据强度（只增字段）**：`v4_votes` / `v6_votes`（获胜字面量的共识**票数**）与
  `v4_total` / `v6_total`（**观测数**）——`v4_seen`/`v6_seen` 只说"有几种字面量"：
  2-2（两个出口各获两票）与 2-1（单个离群回显）的 `seen` 同为 2，只有票数/观测数
  能分辨；`votes == total` 即全源一致，`votes * 2 == total` 即等票对峙。
- **R597 多出口/多地区（只增字段）**：`v4_lits` / `v6_lits`（同族多源回显的**不同出口
  字面量清单**，仅在 `v4_seen`/`v6_seen` > 1 时出现——R415 只带计数，消费方无从知道
  是哪几个出口）、`carried`（True = 该条目**非本轮观测**，因运行级时间预算截断由上一轮
  产物并回；`ts` 仍为该次观测时刻，新鲜度按 `ts` 判龄）。
- **R740 出口形态两位标记（只增字段）**：`shape`——`SS` 同国同 IP / `SD` 同国不同
  IP / `CD` 跨境单国不同 IP / `CP` 跨境单国多 IP 池 / `CM` 跨境多国出口池；由出口
  IP 集合（`exit_v4`/`exit_v6` ＋多出口字面量 `v4_lits`/`v6_lits`）与
  `data/quality/exit_geo_multi.json` 的逐 IP 国别共识判定——任一出口国别不可判或
  出口集合为空则**不落字段**（不编造）；R801：落在已知 CDN 边缘网段（Cloudflare
  公布块）的**字面量**不计入该集合（探测端点自身经 CDN 前置产生的伪出口），共识
  字段 `exit_v4`/`exit_v6` 不受此过滤。
- 上游交叉验证（按需填充：`upstream_*` 只在有 v6 出口探测结果时出现）：
  `upstream_client_ip`（上游观测出口）、`upstream_family`、`upstream_absent`、
  `upstream_match`（家族级比较）、`upstream_ip_match`（实测出口**字面量**与上游
  `clientIp` 地址等价比较（IPv6 归一化）；True/False，任一侧未知时省略——
  比 `upstream_match` 的家族级比较更严）。
- 顶层 `summary` 计数块（R597；R740 增 `shape_counts`）：`{total, probed, sample, partial,
  carried, time_budget_s, multi_exit, multi_region_exit, shared_exit, shape_counts}`——
  `probed`/`sample`
  为本轮实探/计划数，`partial=True` 即被时间预算截断（未探键按 `carried` 并回），
  `multi_exit`（同族多源出口不一致）/`multi_region_exit`（独立出口地理源互斥，
  与 `all.json` 的 `real_exit.multi_region_exit` 同源同口径）为产物全域计数；
  `shape_counts`（R740）为出口形态分布（`{SS/SD/CD/CP/CM: 条数}`，无标记键不计入）。

### `data/quality/exit_geo_multi.json`

按**实测出口 IP** 逐族查国的多源共识（「出口需要多源对比，不要听信一家之言
（至少 10 个源）」；口径见本规范）。
顶层 `{ts, ips, summary}`：

- `ips`：`{<出口 IP>: {votes, consensus, top_votes, total_votes, distinct_cc,
  multi_region, ok_sources, providers}}`——`votes` 为**族去重**一票制
  （同一供应商多端点合 1 票；低质源保留观测但不计票）；`consensus` 无唯一
  多数时为 `null`（宁缺勿假）；`multi_region`（`distinct_cc ≥ 2`，即互斥出口
  国并存）与 `all.json` 的 `real_exit.multi_region_exit` 及行尾 `⇋` 标记同源；
  `providers` 为逐端点原始观测（fail-open：单源失败不投票）。
- `summary`：`{ips, families_configured, families_active, families_target,
  providers, multi_region, budget}`——`families_configured` 为**配置**族数（静态源表
  推出，恒定），`families_active` 为本轮**真有票**（≥1 次 `ok` 观测）的族数，
  `providers` 为逐端点 `ok` 次数（源退化可归因，如慢性 429 的端点）；配置族数
  < 目标（10）或**实际有票**族数 < 目标时分别出 `::warning::`（诚实告警，
  不判死；R693）。`budget` 为**预算记账**（R811）：`{seconds, candidates,
  cache_hits, cold_total, cold_probed, cold_skipped, backfill_skipped,
  exhausted}`——`cold_probed` 为本轮**已提交**的冷 IP 数（在途任务收尾计入，
  探测失败也计入；实际成功记录数以 `ips` 为准），`cold_skipped` 为时间预算
  耗尽时**未提交**的冷 IP 数、`backfill_skipped` 为因预算跳过的命中补票数、
  `exhausted` 为 `cold_skipped or backfill_skipped`（**只表示预算耗尽，不
  表示探测成功**）；恒等式 `cache_hits+cold_total=candidates`、
  `cold_probed+cold_skipped=cold_total`；缓存命中不计入 `cold_*`（命中仍
  全额输出，R795）。探测失败率看 `families_active`/`providers`（R693），
  不从 `budget` 推断。
- 数据源按**族**计：公共地理 API 族（含免 key 与付费端点，其中一个低质族
  0 票）+ 本地库族（DB-IP Lite，运行时下载、不随仓库分发；©
  [DB-IP.com](https://db-ip.com)，数据
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)；脚本兼容同型
  LITE CSV）。

### `data/quality/exit_geo_cache.json`

出口地理多源查询**缓存**（`exit_geo_multi.py --cache` 默认路径；随公开树跟踪，
**非发布产物**）。顶层 `{<IP>: {at, record}}`：`at` 为该 IP 最近一次完整多源
观测的 unix 秒，`record` 与上文 `exit_geo_multi.json` 的逐 IP 记录**同口径**
（`votes` 族去重一票制、`consensus` / `top_votes` / `total_votes` /
`distinct_cc` / `multi_region` / `ok_sources` / `providers`）。探测侧命中窗口
`--cache-ttl` 默认 **7 天**（窗口内 `cache_fresh` ⇒ 该 IP 不重探，省源站额度）。

使用纪律：消费方应优先 `exit_geo_multi.json`；仅当产物缺某 IP 时，形态判定
（`exit_family.merge_geo_cache`，R797）才回退读本缓存补 `consensus`——**只补
缺失、产物优先**，读侧 TTL **30 天**；无 `at` / 非数值 `at` / 非 dict 记录
一律跳过（R804 起顶层非 dict 或 `ips` 非 dict 亦降级为空，不打断形态步）。
写侧每轮保存前 `prune_cache` 删除 `at` 超 30 天或缺失/畸形的记录（R800，与
读侧同窗），防止无界增长（2026-10-19 实测 3,945 条 / 6.4MB）。本文件是加速
缓存，完整度随探测预算波动，**不要**当作稳定数据源二次分发。

### `data/quality/node_seen.json` 与 `data/quality/uptime.json`

`node_seen.json`：`{runs: {<YYYY-MM-DD>: 轮次计数}, proxies: {<key>: [出现日期…]}}`
——滚动 45 天窗口的按轮存活记录。

`uptime.json`：`{proxies: {<key>: {pct7, pct30, hits7, hits30, last_seen}}, runs7, runs30, ts}`。
pct 为窗口内存现天数 ÷ **窗口内实际有质量轮的日期数**（去重，同日多轮算 1 天）的百分比
——存现与分母同按日粒度，每个运行日都在场即 100%，缺一天按比例扣分。

### `data/valid/all.json`

结构化代理池导出，数组元素：
`{line, key, ip, port, flag, cc, exit, latency_ms, speed_mbps, family(V4|V6|DS|null), cn(bool), type, tier, rep, uptime7}`，
并按来源**按需**附加可选字段（命中才出现、缺省即整字段省略；只增不改不删）：

- `cn_isp_speed` / `cn_isp_ms` —— 分运营商大陆**速度/延迟**：值形如 `{"中国电信": 1.8}` / `{"中国电信": 202.1}`，运营商键域为三网（`中国电信`/`中国联通`/`中国移动`；R838 起导出侧过滤历史多线），按 `ip:port#EXIT` 精确 join。两者均逐家过**出口地理下限**：低于该出口国物理 RTT 下限的读数（如大陆→US 12ms、→HK 1ms）地理上不可能，不导出；故某家可能只出现在 `cn_isp_ms` 而不在 `cn_isp_speed`，或两家皆无。`china.json` **被认可的汇聚值** `isp_ms` 在**写侧**即套用物理可信带（R699：非 bool、有限、>2.0ms 噪声带且 ≤1000ms）——>1s 的 SYN 重传伪读数不再落盘；逐源**原始**读数仍完整保留在 `proxies[*].sources[*].isp_ms` 作证据，仅导出的 `all.json` 再套用**逐家出口地理下限**。
- `cn_level` / `cn_streak` / `cn_flip` —— 大陆**证据分级/连续可达轮数/翻转计数**：`cn_level ∈ http2|http|dns|tcp|icmp`：`http2` 为强制解析 + 强制 HTTP/2(HTTPS) 的严格应用层确认（行内 `CNS`），`http` 为普通 HTTP 确认（`CNH`），`dns` 为 DoH/PTR 确认（`CND`），`tcp` 为仅传输层（`CNT`），`icmp` 为仅主机存活（`CNI`）。
- `send_cn` —— Google 送中的**阳性**标记（R2253/R2256）：当 `quality/google.region.json`（CF 边缘层）或 `quality/google.real_exit.json`（真实出口直连层）任一为 24h 内的新鲜扫描、且该键被判定 `send_cn` 时出现 `true`；**不写 `false`**。`send_cn_source` 标 `edge` / `real_exit` / `both`，标明哪一层（或两层）命中。边缘层回答「经该池条目到 Cloudflare 边缘的 Google/YouTube 请求是否被重定向到大陆（`google.cn`/`hkredirect`/`gl=CN`）」；真实出口层回答「该条目自己直连 Google 时 Google 看到哪个区域」。两者都不等同于 `exit`/`real_exit` 的直连出口地理；未出现 ≠ 清白（`captcha`/`dead`/`blocked_cf`/`unsupported` 属未判出结论）。
- `real_exit` —— 实测**真实出口**元数据：`family`（ipv4/ipv6/dual/unknown）、`v4`/`v6`（实测出口 IP）、`shared`、`upstream_match`、`multi`（v4≠v6=多个出口）、`multi_source`（R415：同族多源回显**不一致**=同族多出口）、`upstream_ip_match`（R415：实测出口字面量与上游 `clientIp` 地址等价比较）、`differs`（出口 IP 均 ≠ 入口 IP = 出入 IP 不同）、`geo`（实测出口**地区** `{"country","city","colo"}`，来自 `upstream_meta.json` 按入口 IP join）、`region_differs`（出口地区国 ≠ 入口标签国 = 出入地区不同）、`exit_ccs`（R419：出口地理源观测国**集合**，跨 external_check 实测出口 ∪ upstream CF Worker 观测，排 ipinfo 入口地理）、`multi_region_exit`（R419：`exit_ccs` 含 ≥2 互斥出口国 = **多地区出口**）。**缺 `real_exit` 即省略该字段**：仅剩两类且均为刻意省略——①行内无 `←` 出口观测（`exit` 为 `null`）；②有 `←` 但出口国 == 入口国、且 `exit_family.json`/`external_check.json`/`upstream_meta.json` 均无该键观测（只知国家、不知出口 **IP**）。行内箭头是**国家**级观测，不会提升为 IP 级字段（实测 2026-10-13 快照 20358 键中仅 12 个缺 `real_exit`）。

`cn` 为该行 note 中存在任一大陆协议 token（`CNT`/`CNI`/`CND`/`CNH`/`CNS`，或迁移期 `CN`/`CNH`）或历史 `CN4`/`CN6`/`CN46` 变体即 true；
`exit` 为行首**出口**国家码（有出口观测即 `←` 前的首个 CC，无箭头观测时为 `null`）；
`latency_ms`/`speed_mbps` 只取 note 中首个 `Nms`/`N.MB/s` token——
`≈XMB/s` 大陆估算 token 因 `≈` 前缀无法经 `float()` 解析，`speed_mbps` 记 `null`。

### 导出侧车（内部，不发布）

R1940 起 `export_json.py` 把 `all.json` 的自证元数据（`schema_version` /
`generated_at` / `source` / `source_sha256` / `source_lines` / `source_keys` /
`entries`）写到不随公开仓发布的侧车文件（用户 2026-11-17：「不要发布中间数据，
也就是只发布 ip」）。

⚠ **跨工作流滞后是设计内的**：`all.txt` 由 update / quality / china / exit 各链写，
`all.json` 只由 stats 写（单一写入者，R456 基线实测 505/315 键双向不对称）。
判断「发布面是否异常」应看内部侧车的 `generated_at` 与 `export_json.py --check`
的 `stale`/`missing` 比例，而不是要求两份文件逐键相等。

维护侧命令行（阈值可覆盖）：

- `export_json.py --check` —— 只读比对，超阈值退出码 1。阈值：`--max-stale-ratio`
  （默认 `0.10`）、`--max-missing-ratio`（默认 `0.05`）、`--max-age-hours`
  （默认 `6`，侧车年龄）。
- `conditional_check.py` —— 条件能力诊断，输出内部 `quality/conditional_cmno.json`，
  **不发布**。`--max-age-hours`（候选鲜度，默认 `24`）；`--insecure` 仅用于
  调试（跳过证书校验），生产必须保持默认的校验开启。

### `data/valid/all_diverse.txt`

出口多样性视图：按实测出口 IP（缺省回退入口 /24 网段）分组，每组仅保留综合分最高一条，
全表按分数降序。

> ⚠ 该视图按**出口**去重，适合「出口覆盖」类分析；edgetunnel 消费的是**入口**
> `ip:port`，出口只是该入口的上游，故主池的抗连坐视图见
> `all_balanced.txt`（入口 ASN//24 限额）。

### `data/valid/all_balanced.txt`

入口网络均衡视图（R1942，edgetunnel proxyIP 视角）：从 `all.txt` 按综合分降序
贪心取行，每 **入口 ASN** 至多 20 条、每 **入口 /24** 至多 8 条（阈值定义在
`BALANCED_CAP_ASN` / `BALANCED_CAP_NET24`）。目的不是「挑更好」，而是避免同一
机房/同一上游的节点把清单占满——它们同时被封的概率高度相关。

- 仍是 `all.txt` 的**子集**：不新增任何未验证节点，全部可直接作为 `proxyIP`。
- 入口 ASN 证据优先取 `quality/entry_geo.json`，缺失时回退
  `quality/upstream_meta.json`；两者都没有的 IP **不按 ASN 分组**（只受 /24 约束）。
- 与 `all_diverse.txt` 的轴不同：后者按出口去重，不与本文件互相替代。

### `data/quality/quality_meta.json`

质量检测汇总：`ts`（ISO-8601）、`total`（代理总数）、`tls`（参与本轮质量检测的键数）、
`by_type`（IP 类型分布）、`ext_check_total`/`ext_check_ok`、`country_mismatch`（错区数）、
`risk`、`abuse_checked`、`reputation_checked`（获分条数）、`rep_dist`（0-25/25-50/50-75/75-100
分桶）、`rep_avg`/`rep_median`、`skipped`（本轮**未执行或明显降级**的相位标记列表；限速/
截断轮次会追加一条「geo 相位限速」标记——此时实时解析率骤降、但 geo 覆盖率被上一版
有效回填托住仍在高位，须靠本列表而非覆盖率识别该降级；空列表=完整批次，供下游识别降级批）。

### `data/quality/abuse.json`

滥用分与标志（启用该服务时输出），键为 `ip:port#国家`，值为 `{service, score, risk, ...}`。

### `data/quality/entry_audit.json`

入口国家标签审计：顶层 `generated_at`/`total`/`summary`（verdict 计数），`proxies` 键为
`ip:port#国家`，值为 `{listed, exit_cc, entry_ip, entry_geo, verdict, asn}`：
`listed` 为订阅行内 `#CC` 标签，`exit_cc` 为汇聚后的出口国（无观测时 `None`），
`entry_ip` 为入口 IP（域名入口时为 `null`），`entry_geo`/`asn` 为实测出口信息，
`verdict` 取值 `ok`/`ok_with_drift`/`tag_mismatch`/`cf_fronted`/`domain_entry`/`entry_unknown`。
只读不改行、不参与门控。

### `data/quality/entry_geo.json`

入口地理缓存：顶层 `updated_at`（ISO-8601）与 `ips`（`{ip: {cc, asn}}`）。`ips` 跨批
**只增不减**（无裁剪路径）：已离池的入口 IP 保留原实测值、不再复查（入口 geo 近乎静态）。

### `data/quality/premium_meta.json`

`{ts, file_count, proxy_count}`——生成时间与落盘的 `premium*.txt` 文件数/总行数
（空清单时 `proxy_count=0`）。

### `data/quality/reputation.json`

单行 JSON，顶层 `proxies` 键为 `ip:port#国家`，值为
`{score, risk, source, sources, flags, numeric[, deep_bonus]}`：`score` 为 0-100 信誉分
（越大越干净），`risk` 为 `high`（<30）/`medium`（<75）/`low`（≥75），
`source` 为源归属（公开面不提供逐源标识；多源时为 `multi`）、
`sources` 为实际参与合分的源列表，`flags` 为共识确定的语义维度列表，
`numeric` 为参与连续型罚分的源列表，`deep_bonus` 为有深测带宽加成时的 +0~10 值（无则缺省）。
按分数降序、同分按键序排列。

### `data/quality/cmli.json`

单行 JSON，`{ts, proxies}`，键为 `ip:port#国家`，值为
`{ok, rt_ms, stack, colo, ts}`。它是质量链的**可选缓存**，不是发布契约：
2026-11-16 起公开行不再发布 `CMOK`/`CMNO`（OpenCode 测试 `OC2`/`OC4` 已删除），
判定仅保留在缓存中供 CN 准入门与出口 IP 补证消费；缓存缺失或 `proxies` 为空时，
下一轮按 24h TTL 重新查询，不影响已发布备注。整批疑似上游退化或全部请求失败时，
写入侧保留旧缓存与旧文件级 `ts`，不会用空结果或新时间戳伪装成刷新成功
（R754/R775）。读取侧对上游字段做类型归一：字符串 `"false"` 不得当真、
`responseTime:"0"` 归一为 0、`inferred_stack` 大小写归一，确保退化批守卫
不会被类型漂移绕过（R776）；`Infinity`/`NaN` 等非有限时间值直接归 None，
避免 `int(inf)` 让整个校验相位失败；`success` 的 NaN/±Inf 同样不判真（R777）。
缓存条目自身 `ts` 的坏形态（字符串/None）按 0 视作过期重查，不中断其余键
（R780）。该归一同样覆盖相位**返回视图**：坏 `ts` 且不在本轮查询集合内的
条目按过期剔除，不会让 `int()` 崩掉整相位；`ok` 读取侧复用宽松归一，
手工写坏的 `"ok": "false"` 不会被当成可用判定（R782）。

### `data/quality/reputation_cache.json`

单行 JSON，顶层 `proxies` 键为**出口 IP**，值为 `{<source>: {"ts": …, "data": …}}`
——每个源独立记录最近一次查询的 epoch 秒时间戳与原始信号（逐源独立 TTL，默认 7 天）。
过期条目不删除：每轮尝试刷新，失败则回退最近一次缓存信号，直至被新条目挤出缓存上限
（表按每个 IP 最近信号时间封顶 4 万条，超限裁剪最旧）。读取侧对条目 `ts` 做归一：
坏形态（字符串/列表/NaN）等同过期（下轮重查）或按最旧参与裁剪，不抛异常（R783）。

### `data/valid/all_rep.txt`

全量存活池的**信誉排行**：按信誉分降序（同分按延迟升序再按 IP 序），无分数条目排在末尾
保持原序；每行携带完整备注。每国/每集合目录下的 `rep.txt` 用同样排序规则。

### `data/valid/all_good.txt` 及各目录 `good.txt`

**综合最优清单**：从对应池（根级 / 各国家、集合目录 `all.txt`）中筛选同时满足：

1. 大陆可达（当轮判定 `reachable`）
2. 信誉分无门槛（有 `reputation.json` 记录即可，分数仅作综合分输入；
   2026-10-08 起不再要求 ≥ 80，低信誉靠 `(信誉/80)³` 因子自然沉底——
   2026-10-10 用户指令把权重自 `(信誉/90)²` 收紧为 `(信誉/80)³`，高信誉优先）
3. 非高风险（`risk != high`）
4. 有国内速度（大陆视角 `≈XMB/s`；行内须带正速度读数——海外实测
   `N.MB/s` 或 CN 视图 `≈N.MB/s` 任一形态；2026-10-09 用户指令「good
   必须要国内速度」，无速度读数整行剔除）

每个来源池都派生全套变体：`_verified`、`_stable`、`_uptime`、`_top`（组内前 25% 分位）、
`_fast`/`_mid`/`_slow`（行备注速度档）——全池与 `_ltd` 限量池一视同仁；
家族维度另出 `good_{g}` / `good_{g}_ltd`——**仅家族轴 `v4/v6/46`**：每份 good 清单都只含大陆可达行，`cn` 轴（`cn/cn4/cn6/cn46`）与其家族轴孪生完全重叠，故不单独产出（用户 2026-10-10「good 和 goodcn 存在重叠」）。

按**应用层确认优先**（`china.json` 的 `level == "http2"`，即 `-CNS`；确认行排在
未确认行前，层内再按综合分降序，用户 2026-10-10「优化 CN 可用」），层内综合分为
乘积（越大越好）。缺大陆实测 RTT、该出口国无有效基准，
或缺国内速度读数 ⇒ 整行剔除（good 同时要求有中国延迟和国内速度，不用 0 分
占位）。同层同分依次按大陆延迟升序、IP 序。

**每一份 `good` 清单都是仅含大陆可达行的 CN 列表，因此全部输出统一渲染 CN 视图**：
行内 ms 为大陆实测 RTT、速度 token 改写为 `≈XMB/s`；无大陆 RTT 数据时行保持原样。

另：`good_ltd` 的**每国配额覆盖度**汇总在 `data/quality/good_meta.json.ltd_per_country`
（`{target, countries, satisfied, below, below_pct, min, counts}`，R702）——`target`＝
每出口国配额（`PER_COUNTRY_LIMIT`=10），`counts` 为逐出口国命中数（父池 `all_good.txt`
里有行、`_ltd` 里 0 行的国家补 0，避免「整国掉光」从缺口里消失）。用户
「goodltd 的每个国家数量达不到 10」此前只有合计 `proxy_count`、看不到缺口分布，
现可直接读出「哪几国缺、缺多少」（实测 2026-10-18 15:25 产物：30 国中 16 国 <10、
min 1）。该块**新增**，旧产物无此字段。

自 R706 起同块追加**漏斗归因**（`supply_counts`＝父 good 池逐国计数、
`raw_counts`＝原始 `all.txt` 逐国计数、`blocked_by`＝未达标国家 → 阶段、
`stage_totals`＝三类各几国）：阶段 `pool`＝原始池该国就不足（供给侧）、
`good`＝池够但父 good 池不足（筛选门）、`quota`＝父 good 池够却没打满
（**选择器/配额缺陷信号**）。只看 `counts` 无法区分「池里没有 / good 门筛掉 /
配额没打满」三义性——实测（2026-10-18）16 个未达标国家中 13 个卡在 `good`
（如 SG 池 776 行→父 good 池仅 2）、3 个卡在 `pool`、0 个 `quota`，即瓶颈在
good 门与供给而非配额逻辑。缺 `pool_lines` 的调用或旧产物下后四项为 `{}`，
消费侧按「无证据」跳过。

自 R707 起同块再追加**逐门拒绝归因**：`reject_by`（未达标国家 → 各门计数）与
`reject_totals`（全池各门合计），`reason` ∈ `cn`（大陆不可达/无键）＞ `risk`
（高危）＞ `rep`（信誉 ≤75）＞ `speed`（无正速度令牌）＞ `ms`（无可用大陆 RTT）；
**一门优先**（同一行只记首个未过的门），计数互斥、可加总。只有知道卡在哪一门
才能在「加 CN 数据」与「调门槛」之间做对判断——实测（2026-10-18）池 20015 行
→ `good` 669 行，其中 `cn` 拒 **78%**（15613）、`rep` 16.4%、`risk` 2.1%、
`ms`/`speed` 合计 0.1%；未达标的 SG/HK 等国同样以 `cn` 门为绝对主因 ⇒ 瓶颈在
**大陆可达集的新鲜度/覆盖**，非信誉门也非配额逻辑。缺该输入时两项为 `{}`。
消费侧可用 `stage_totals.quota > 0` 直接判**构建异常**（池与 good 供给都充足却仍
未打满配额＝选择器/配额逻辑问题，而非供给问题），并用 `reject_totals` 中占比最高
的门读「首要约束」（`cn`＝大陆可达供给，`rep`＝信誉，`risk`＝高危，`speed`＝无速度
读数，`ms`＝缺大陆 RTT）。

### `data/valid/all_premium.txt` 及各目录 `premium.txt`

**高端优质清单**（比 `good` 更严格）：

1. 大陆可达（同 `good` 规则）
2. 信誉分 ≥ 95
3. 真实住宅 IP（`ip_type == "RES"` **且** `geo_checked == true`——查不到出口地理时不得
   当作实测住宅）
4. 非高风险

综合分与 `good` **不同**：加权和 `round(0.6×信誉分 + 0.2×延迟分 + 0.2×速度分)`（信誉为主），
按综合分降序。同样统一渲染 CN 视图。同步派生 `_verified.txt`/`_stable.txt`/`_uptime.txt`
可靠性变体与 `_<tier>.txt` 速度档变体；另按出口家族派生 `*_v4.txt`/`*_v6.txt`/`*_46.txt`
分支。

### `data/quality/china.json`

顶层含 `ts`（**`china_check.py main()` 统一时钟**，即测量阶段起算时刻；非轮次
创建时刻、也非提交/完成时刻——长轮次可早于完成约 1.5h，R752 定谳），`proxies`
为逐条检测明细，键为 `ip:port#国家`，值为：

| 字段 | 含义 |
|---|---|
| `ip` / `port` / `cc` | 基本标识 |
| `verdict` | `reachable` / `unreachable` / `uncertain` / `skipped` |
| `basis` | 判据源代号（取值域为受控注册表枚举的运行时代号） |
| `ms` | 可达延迟（大陆实测 RTT） |
| `level` | 证据分级：任一成功源给出应用层 HTTP 确认 → `http`；仅传输层 TCP → `tcp`；无成功源 → `null` |
| `streak` | 连续可达轮数（跨轮累计） |
| `sources` | 各源原始结果；批量源含 `level` |
| `ts` | 检测时间 |
| `fallback` | 上一轮可达、本轮未获确认而经历史兜底并入的键置位 |
| `flip` | 本轮起连续翻转计数（稳定子集准入排除慢性抖动） |
| `last_ok_ts` | 最近一次**连续可达确认**时刻（epoch）；非可达即清，消费方据此判续保 |
| `last_seen_ok_ts` | 最近一次**观测可达**时刻（epoch）；与 `last_ok_ts` 语义分离——非可达时**保留**上一轮值（如实变旧），供「可用 ip 缓存」按窗口把可用量平滑一个窗口，避免单轮探测抖动造成可用量大幅波动；旧格式缺省，不参与 `streak`/`flip`/stable 判定 |
| `cn_mainland` | 大陆视角 RTT 是否低于门槛 |
| `isp_ms` | 各运营商最小 RTT 汇聚，`{运营商: ms}`。R838 用户裁决删除多线：写侧 `merge_isp_ms` 只收 `中国电信`/`中国联通`/`中国移动`，下轮起 raw `china.json.isp_ms` 也不再含 `中国多线`；历史提交中的旧多线仅作证据痕迹。`stats.cn_by_isp`、`export_json.cn_isp_ms`、`cn_best_isp`/`cn_fastest_ms`/`cn_isp_speed` 同步只认三网；取 fastest-isp 时即最快运营商视角。无读数则不写该字段 |
| `isp_ms_at` | 与 `isp_ms` 成对写的逐家落盘时刻；读侧据此执行 24h 新鲜度 TTL，账龄 >24h 的家在取值端被剔除。写侧 `merge_isp_ms` 同 TTL 落盘（过期丢弃/≤TTL 携带并保留原戳）；**调度侧**的「证据齐全」判据同样按 24h 账龄判定——全过期的键视为缺口、重回补测候选，避免「raw 齐全但全过期」的键被判『不缺』而永久排除在补测之外（R686） |
| `isp_speed` | 该条**逐运营商估算速度** `{运营商: MB/s}`，由 `isp_ms` 按与大陆清单 `≈XMB/s` 同口径派生；某家延迟低于其**实测出口**国物理 RTT 下限时不派生（避免把共址假象放大成物理上不可能的高速度，宁缺勿假）。无 `isp_ms` 则不写该字段 |
| `checked_at` | 本条**探测时刻**（epoch）；新鲜度账龄的条目级回退戳（逐家 `isp_ms_at` 缺失时读侧改用它，两者皆缺则不臆造年龄）。探测侧缓存 R1852 起为 `--cn-cache-ttl 86400`，R1924 起为 **64800（18h）**：按**逐运营商 `isp_ms_at` 最老戳**判复用，仅 `verdict=reachable`、三家运营商证据齐全且最老读数未过期的键可跳过复测；`uncertain` 即便未过期也每轮复测。18h = 24h 读数 TTL − 6h 临期余量，保证到期前至少复测一次 |
| `exit_cc` | 仅当行内**实测出口**与标签国家不一致（跨出口标签，如 `#US←HK`）时落盘：供按实测出口取 RTT 下限，避免用标签国下限放过共址假象；一致或无箭头标记时**不写**（读侧回退 `cc`） |
| `lines` | MTR/路由逐跳 ASN 证据的线路聚合 `{线路: 票数}`；线路 ∈ `gia`/`cn2`/`u9929`/`cmin2`/`163`/`u169`/`cmnet`，以及国际/科教骨干 `ctg`/`cmi`/`cug`/`cernet`/`cstnet`，多骨干并存记 `mixed`。R2140 起 `gia` 仅在出现 `59.43.0.0/16` 且无 `202.97.0.0/16` 骨干跳时判定，其余 CN2 记 `cn2`。仅在回包抵达目标且拿到路由证据时落盘；无证据**不写**（绝不猜）。覆盖电信/联通/移动三网 |
| `lines_by_carrier` | 与 `lines` 成对的逐运营商线路证据 `{运营商: {线路: 票数}}`，运营商只含三网；某运营商无路由证据时不写该键 |
| `lines_at` | `lines`/`lines_by_carrier` 的证据账龄戳（epoch）；跨轮携带线路证据时保留原始观测时刻，读侧据此执行 24h TTL，超期不携带。无线路证据则不写 |
| `lines_tried_at` | 最近一次向该键派发**线路追踪源**（MTR/traceroute）的时刻（epoch）；仅用于补缺口候选的公平轮转（全 timeout 的键试过一次即排到队尾），**不表示**线路证据新鲜度，也不参与 `lines` 的 TTL。旧产物缺省；未派发过线路源的键不写 |
| `cnh_tried_at` | R2144：严格 cnh（HTTP/2 解析）最近一次**确定性**尝试的时刻（epoch）——`ok` 或 `fail` 才写，`error`/`rate_limited`/`timeout` 属配额/网络噪声不写；24h 内不再重复派工，避免同一死键每轮白烧配额。旧产物缺省 |
| `sources_carried` | 本轮有效点 <11 且无新鲜 `fail` 时，从上一轮 24h TTL 内携带的源行数（int）；携带行在 `sources` 内带 `carried=true` / `carried_at`，逐源轮次统计会跳过它们。无携带不写 |
| `sources_carried_at` | 上述携带行对应的上一轮 `checked_at`（epoch）；仅在有携带行且时间戳有效时写，用于核对携带账龄 |
| `fresh_fails` | 本轮新鲜失败源数快照（int）；仅携带键写 `0`，避免携带行里的旧 `fail` 阻断「本轮只有 error、上一轮可达」的 fallback 判定 |
| `low_point_gate` | R2007：可达但有效 CN 探测点 <11 的键在发布前降为 `uncertain` 的标记；下一轮优先补点，补到 ≥11 点后恢复可达 |
| `floor_cc` | R2012：入口实测地理（`entry_geo.json`）比出口/标签更近时记录的放宽依据（国家代号）；只放宽该条目的 RTT 物理下限、不收紧，入口更远/缺失/CF anycast 时清除 |

**条目级字段只增不改**：上表为该产物**已发布条目字段的全集**——新增字段必须同时更新本表与产出代码；未列出的键消费方应按未知键自动降级、不参与判据。

**`isp_ms` 只增不改**：新增运营商表现为新增键，不得改动或移除既有键。

非 `reachable` 键无 `ms`/`isp_ms` 字段属预期——`ms` 缺失大多出现在未确认可达的行。
`all_cn.txt` 可达清单**通常**逐行有 ms，但历史 fallback 超过 24h 后会按 TTL 剥掉陈旧
读数；若原始行也没有可信延迟，就会出现「可达但无 ms」的行。该比例由
`meta.list_health.no_ms` 如实记账（实测基线约 1.6%），不是清单损坏，也不能据此把
这些键误判为不可达。

顶层另含两个 **additive** 键（读侧对未知键自动降级，不参与判据）：

- `isp_ms_sources` — 逐源 per-ISP 归属记账（键为注册表源名；R1973 起源 id 层已删除，该文件不随公开仓发布，公开产物不含源标识）：`ran`＝该源出现过的键数（**下界**，含跨轮携带，只用于阈值/排序），`made`＝其中产出**可信带内** `isp_ms`（R699：非 bool、有限、>2.0ms 噪声带且 ≤1000ms；此前为宽松的 `v > 0`）的键数。R701 起，CN 链 stderr 的「G01 批量产出自证」核算与「`isp_ms` 零产出源」告警（`isp_ms_zero_yield_sources`）**共用同一谓词**——此前两者仍留宽松 `v > 0`，会把 >1000ms（实测最长 6477ms 的 SYN 重传）/≤噪声带的伪读数记成「有产出」，使零产出告警**漏报**真零产出源。R701 起每条另带 `capable` 能力位（通道 ∈ {tcping,http} 且未被注册表标为结构性不产）：把「结构上不产 `isp_ms`」（ping/trace/ssl/scan/status/dns，单源实测 `ran` 达 4788）与「该产却全灭」在**产物内**分开，看门狗据此另算**能力源子集**的真浪费（实测基线 capable `ran` 13014 / `made` 6216＝47.8% 产出率、零产出派工 52.2%，远低于全源视角），只在能力源几乎全灭（≥80%）时告警；能力位**缺席**的旧产物自动跳过（fail-open）。看门狗据此监控 per-ISP 读数**供给**：实测基线 ran 15918 / made 4080（25.6%），38 个 `ran>0` 却零产出的源吃掉 68.6% 派工——产出率 <10% 或零产出派工占比 ≥90% 时告警。R703 起该证据**回流到下发侧**：CN 链下一轮把「capable 且上一轮 `ran ≥ 200` 却零读数」的源配额钳到哨兵 60（不归零，恢复可自证），在 stderr 印 `dispatch capped to 60 (R703: …)`；语义不变、纯省时——单轮墙钟缩短即每日轮次增加（CN 链一轮跑完自派发下一轮）。
- `meta` — **数据新鲜度/覆盖可见性**快照（`schema: "freshness-coverage/v1"`）：

  | 子键 | 含义 |
  |---|---|
  | `age` | 条目账龄分档 `{total, fresh(<=1d), mid(1-7d), stale(>7d), unparsable}`；`mid` 的精确语义是 `(1d,7d]`（R757 起按精确时长分桶，不再用 `timedelta.days` 向下取整）；`fresh` 即本轮实测比例 |
  | `pool_coverage` | 已发布条目 vs 可测候选池重合度 `{total, pool, in_pool, outside, outside_no_source, pool_usable}` |
  | `carrier_breakdown` | 逐运营商 `isp_ms` 覆盖 `{total, per, full, partial, zero}` |
  | `carrier_speed_breakdown` | 逐运营商 `isp_speed` 覆盖 `{total, per, ms_per, noise, floor, full, partial, zero, ms_only, speed_only}` |
  | `unsourced_reachable` | `reachable` 却零 `sources` 证据的条目数 `{total, reachable, unsourced_reachable, in_pool, outside_pool}`；后两项把该集合拆成「在可测候选池内（可被重测修复）」与「池外（不可测）」 |
  | `list_health` | CN 清单（`all_cn.txt`）落地自检报告 `{count, no_ms, junk_ms}`：`no_ms`＝无 ms token 的行数（大陆延迟重写失效的信令；实测基线 289/18220＝1.6%），`junk_ms`＝ms 低于该行出口国物理下限的行数（正常恒 0）。看门狗在 `no_ms/count > 10%` 或 `junk_ms > 100` 时告警 |
  | `probe_priority` | 本轮**派工样本**的四档构成 `{total, hold, no_data, uncertain, has_data}`：派工顺序＝续保桶 → 当前无数据 IP → uncertain → 已有数据，把「优先探测无数据 IP」的逐轮兑现度记成账（此前排序键零痕迹，只能事后反推 `prev`） |
  | `node_evidence` | 逐键探测点账本的落盘账 `{keys, with_nodes}`（R1880）；明细在 `data/quality/china.nodes.json`（见该节）。sidecar 记账失败时缺失或保留上一轮值，不影响 `china.json` 本身 |

  只追加、不改动、不删除既有键；`per` 等子字段的键为三网（`中国电信`/`中国联通`/`中国移动`；R838 起删除多线）；
  R838 起公开报告与导出只列三网。

> **`meta.age` 口径迁移（R757/R779/R784）**：R757 起 `age` 用精确时长分桶。
> 2026-10-19T16:17Z 的 China 提交（`fff4657`）起已切到精确口径：本轮
> `fresh=13905 / mid=8037 / stale=9569 / unparsable=0`（总 31511），与运行
> 日志 `<=1d=44.1%` 一致；R779 说明提到的 floor 口径产物
> （14058/30150，2026-10-19T10:06Z）已成历史。消费者可直接信任 `age`
> 分桶，无需、也不应重算或手改产物。

> **池外历史 TTL（R1778）**：`china.json` 中不在当前 `all.txt` 候选池的条目
> 无法再被采样。R1778 起在统计/写盘前删除其中账龄 >24h 的条目，仅保留
> 24h 内的池外条目作为可用 IP 缓存；池内历史不受影响（轮转/fallback 仍
> 需要）。生产试算 28,028→14,508 条，`age.stale` 12,195→29，避免不可测
> 历史永久抬高陈旧率；`meta.pool_coverage.outside` 只统计仍保留的池外缓存。

> **生成侧可观测性（R778）**：长批量阶段按批输出 `start`/`progress` 行
> （目标数、并发、截止秒数、已完成数、已落盘键数），用于区分「正常推进 /
> 停滞 / 已转回退」。这些行只进运行日志，不写入任何产物字段，也不改变
> 数据契约。

> **运行时 sidecar（非发布契约）**：China 主探测的
> `data/quality/china.partial.json` 是 R946 增量 checkpoint，不是稳定产物；
> 取消/中断轮可能经 `commit_data.sh` 强制提交以支持跨轮恢复。其条目必须已
> 归一化、带 `checked_at`，且 `sources`/`basis` 的键直接使用注册表源名。
> CN 源标识层已整层删除——调查确认公开数据从未包含该族标识；sidecar
> 与 `china.json` 一样不随公开仓发布，公开仓
> 不提交 `quality/`。写入侧只保留带 `sources` 的完整记录，缺
> `sources` 的半记录/旧最终记录不会进入 sidecar，只有全 dict 的裸源表
> 才归一（R771）；从 `prev` 合并的条目还必须有 `checked_at`，只有
> `sources` 而无 `checked_at` 同样不写入（R772）；`sources` 的每个值
> 也必须是源结果 dict，标量值在写入与读取两侧都拒绝（R773）。sidecar
> 是旁路：单条坏数据或写盘异常只会让本次不落盘，不会中断主探测
> （R774）。消费者只读 `china.json`，不要把 sidecar 当数据契约。

### `data/quality/china.nodes.json`

逐键探测点账本（R1880）：`china.json` 的 `sources` 只保留每源聚合计数
（`nodes`/`ok_nodes`/`ratio`），而合并判据里的**跨源探测点多数**
（`china_engine.probe_point_majority`）算完即弃。本 sidecar 把「这个键为什么
判 `uncertain`」所需的输入落盘，供离线复核；不改 `china.json` 的条目级契约。

单行 JSON：

| 字段 | 含义 |
|---|---|
| `ts` | 发布轮次时钟，与同轮 `china.json` 的 `ts` **同源**（两份产物可按轮对齐） |
| `keys` | 账本键数（= `proxies` 长度） |
| `with_nodes` | 其中带逐节点明细的键数（运行时明细或固定点目录兜底） |
| `proxies` | `ip:port#国家` → 证据行 |
| `catalog` | **仅当**固定点目录被用于兜底时出现：`{源名: [节点元数据]}`；卡片据此补齐地点/提供商/运营商 |

证据行：

| 字段 | 含义 |
|---|---|
| `verdict` / `level` | 与 `china.json` 同名字段一致（判据仍只活在 `merge_verdict`） |
| `points` | `[有数据的源数, 探测点总数, 可达探测点数]`；**直接复用** `probe_point_majority`，不是平行实现 |
| `checked_at` | 该条证据的探测时刻（epoch）；缺失/非数值时不写 |
| `nodes` | **仅当**源结果带逐节点字段或命中固定点目录时出现：`{源名: [节点读数, ...]}`；单源最多 64 个节点 |

`points` 口径与判定层一致：多节点源按 `nodes`/`ok_nodes` 计点，单节点源各计
1 点；只有 `status ∈ {ok, fail}` 的源计入分母（`error`/`skipped` 是无观测）。
因此 `points[1] < 10` 的键本就不适用「点多数」规则——账本如实展示这一事实，
而不是重新裁定。

节点读数的稳定字段是 `operator`（运营商）与 `ms`（`null` 表示该节点明确回样
但丢包）。按用户要求，R1910 起还保留可得的 `node`（节点名）、`location`
（地点）、`provider`（探针服务方）、`host`（云/机房托管方）、`asn`、
`network`、`ok` / `status`；只有源确实提供（或命中固定点目录）时才写，
不给下游落一堆 `null`。

`nodes` 的键直接使用注册表源名（源标识层已删除，不再有公开别名封存
或占位）。本 sidecar 不随公开仓发布，公开产物不发布 CN 源标识；固定点目录
（`china_check.CN_PROBE_CATALOG`）只登记代码/文档已实证的地点，不猜测回包
未暴露的位置；运行时源若回逐节点明细，其字段优先于目录。

> **扩展点**：插件只回聚合计数时，固定点目录把源级 `ms/ok/status` 挂到已知
> 节点；任一源结果开始携带 `per_node` / `nodes_detail` / `node_results`（见
> `china_check.NODE_EVIDENCE_FIELDS`）时，本文件自动带上真实明细，无需再改
> 宿主。写盘采用 fail-open：sidecar 记账失败只打印 stderr，不阻断
> `china.json` 发布。

### `data/valid/all_cn.txt`

**全量大陆可达清单**：从全量存活池中筛出本轮判 `reachable` 的行，按最强证据追加**唯一**
大陆协议 token（`CNT`/`CNI`/`CND`/`CNH`/`CNS`）；按**大陆实测延迟升序**（缺失垫底、同值稳定）。
清单保持完整（正常水平 ≥1 万），不按大陆延迟门槛精简。

每行的 ms 为大陆视角读数（最快运营商视角优先，即各运营商最小 RTT 的全局最小），
速度 token 同步改写为 `≈XMB/s` 大陆视角估算。落地自带健康自检（行数 ≥1 万、
低于出口地理下限的 ms **计数**、缺 ms 行**计数**）——它**如实计数并告警，不保证
两项为零**：基线（2026-10-18 发布产物）为 18220 行中 289 行缺 ms（1.6%，探到
可达但本轮无任何可信大陆读数的键）与 0 行低于下限。两个计数经
`china.json.meta.list_health` 持久化，消费端为 stats 链的
`check_cn_list_health` 看门狗（`no_ms/count > 10%` 或 `junk_ms > 100` 时告警）。

> **快照语义（R455 披露）**：本清单由**独立工作流**读**已提交**的
> `data/valid/all.txt` 生成，因此可能**滞后于当期池**——某节点若在后续轮次被
> 重写**入口标签**（键＝`ip:port#<入口标签>`，标签变则键变）或被淘汰，其旧键
> 仍会留在清单里，直到下一次 CN 链运行。实测一例：18345 行中 **344 个键不在
> 当期 `all.txt`**（其中 329 个 ip:port 整条不在池中），而这些键在当期
> `china.json` 中均存在且 `verdict=reachable`。故 `stats.json` 的
> `cn_reachable`（已按当期池过滤）与本清单行数（`cn_served`）本就可能不同；
> 若需要严格「当前池」语义，请自行与 `all.txt` 取交。
> **清单不含凭空构造的行**：每一行都曾是某轮真实池行。

### `data/valid/all_cn_http.txt` / `data/valid/all_cn_stable.txt`

两个可靠性子集（均按大陆实测延迟升序）：

- `all_cn_http.txt` — **HTTPS 严格应用层确认**子集：仅本轮任一成功源给出
  `level=http2`（强制解析 + 强制 HTTP/2(HTTPS)）且通过可达/点数门的行，行内写 `-CNS`。
  旧 `-CNH` 不再作为 http2 证据，历史粘性旁路已删除；TCP 通但应用层被干扰、
  或只有明文 HTTP（`-CNH`）的代理不会进入此清单
- `all_cn_stable.txt` — **跨轮稳定**子集：连续 ≥2 轮判 `reachable` 的行（strict，
  不含历史大陆协议 token 兜底），对抗单轮误判与快速 churn

**推荐消费顺序**：`all_cn_stable.txt` > `all_cn_http.txt` > `all_cn.txt`。

### `data/valid/all_46.txt` / `all_cn4.txt` / `all_cn6.txt` / `all_cn46.txt`

根级分组文件：`all_46.txt` 为全部出口双栈（v4+v6）代理，
`all_cn4.txt`/`all_cn6.txt`/`all_cn46.txt` 为大陆可达 × 对应家族；顺序沿用全量池
（延迟升序）。家族判定优先 `exit_family.json`，无记录回退行内 `-V4`/`-V6`/`-DS`，
记录 `unknown` 不回落。对应 `all_*_ltd.txt` 为按每国限量的速度降序版。

### `data/quality/history.jsonl`（每行一条）

`ts`、`total`、`unique`、`countries`、`ports`、`sets`、`added`、`removed`。
数据未变化时跳过，最多保留最近 1000 条。

### `data/valid/history.jsonl`（每行一条）

`ts`、`total`、`checked`、`alive`、`dead`。与上一条完全相同则跳过，最多 1000 条。

### `data/quality/source_history.json`

每次更新**追加**一轮各来源的 `unique` 数快照：
`{"runs": [{"ts": <ISO-8601>, "counts": {<来源标识>: 去重数}}]}`，保留最近 14 轮。
来源标识口径同 `ip_sources.json`（内置补充源为不透明公开 id）。供
`health_alert.check_sources` 检测上游源覆盖率骤降（相对近 8 轮中位数下降 > 55% 且历史规模 ≥ 500 触发告警）。
**配置内源整体失败留 `0` 行**：源本轮抓取异常或解析为空时仍记 `0`（而非整轮消失），
使「源从正常基数掉到 0」可被骤降判据看见（否则末值仍为其最近一次成功值 ⇒ 总停摆静默）。

自 R705 起同轮另记 `totals`：`{"ts": …, "counts": {…unique…}, "totals": {<来源标识>: 原始产出}}`
（原始产出 = 该来源本轮抓到手并留在池中的裸 IP 数，即 `source_stats.json` 的 `total`）。
**为什么两个字段都要**：`counts` 记的是 `unique`（相对全池的**边际新增**），于是源**已死**
与源**健康但完全重叠**（其 IP 全部同时来自主源）在 `counts` 里都记 `0`、无法分辨；
`totals` 为 0 才是「本轮什么都没抓到」的充分信号。`health_alert.check_sources` 据此补一条
**结构性死源**判据：某来源在窗口内**每轮都有 `totals` 记录**、且**连续 ≥3 轮原始产出全 0**
⇒ 告警「structurally dead」（按设计常驻 0 的缓存补回阀豁免；`totals` 缺失的旧轮按
「无证据」跳过，不拿半个窗口下结论）。该判据门槛（3 轮）**独立于**骤降判据的 8 轮
样本门槛——否则新收录即死的来源要等 8 轮才可能被告警。

### `data/quality/upstream_meta.json`

上游导出的逐 IP 元数据（keyed by 代理 IP）。每个值含 `clientIp`（该代理的真实出口 IP）、
`family`（由 `clientIp` 派生，ipv4/ipv6）、`asn`、`asOrganization`、`country`、`city`、
`region`、`continent`、`colo_iata`。

### `data/quality/upstream_parse.json`

上游 `all.json` 解析漏斗（R1879）：逐轮记录「上游给了多少 → 解析丢在哪一步 →
CF 边缘端口剩多少」。单行 JSON，只含计数，**不含上游原文**（原文里的
`asOrganization`/`city` 等字符串受真名门禁约束，刻意不落盘）。

| 字段 | 含义 |
|---|---|
| `ts` | 本文件写入时刻 |
| `format` | `all.json`（主源走结构化解析）或 `zip`（回退路径；此时仅表示「本轮无结构化漏斗」，各计数为 0/缺省） |
| `entries_total` | payload `data` 列表长度 |
| `invalid_ip` | IP 非法而丢弃的条目数 |
| `missing_country` | 缺 `meta.country` 而丢弃的条目数（主源口径） |
| `bad_port_type` | `port` 不是列表而丢弃的条目数 |
| `empty_port_list` | `port` 为空列表的条目数 |
| `no_int_port_entries` | `port` 非空但没有任何整数端口、整条被丢弃的条目数 |
| `non_int_port` | `port` 列表中被跳过的非整数元素数 |
| `accepted_entries` | 至少贡献 1 个整数端口的条目数 |
| `pairs_appended` | 追加到 `by_port` 的 `(ip, port, country)` 行数 |
| `pair_duplicates` | 按 `(port, country, ip)` 去重时消失的重复行数 |
| `pairs_parsed` | 去重后全部端口的行数 |
| `pairs_cf_edge` | 其中端口属于 `CF_EDGE_PORTS` 的行数（真正可能入池） |
| `pairs_non_cf_port` | 端口不在白名单、随后被过滤掉的行数 |
| `ips_kept` | 解析后仍有端口的唯一 IP 数 |
| `meta_missing` | 无 `meta` 的条目数（与上述丢弃原因正交，可重叠） |
| `meta_overwritten` | 同一 IP 多条 `meta` 时被后写覆盖的次数（`meta_map` 按 IP 建键） |

对账关系：`entries_total =` 各条目级丢弃原因之和 `+ accepted_entries`；
`pairs_appended − pair_duplicates = pairs_parsed = pairs_cf_edge + pairs_non_cf_port`。
本文件只覆盖主源；extra 源的净留量看 `source_stats.json`。

### `data/quality/dead_reasons.json`

逐键死因账（R1880）：`data/valid/meta.json` 只汇总 `alive`/`dead` 两个数，
本文件回答「**每一个** dead 键死在哪一步」。单行 JSON；键空间与
`valid/index.json` 同源（`ip:port#国家`），不含上游真名。

| 字段 | 含义 |
|---|---|
| `ts` | 本文件写入时刻 |
| `total` / `checked` / `alive` / `dead` / `prefiltered` | 与同轮 `valid/meta.json` 逐字相同（复制一份便于独立解读） |
| `reasons` | 原因代码 → 键数（按键名字典序） |
| `keys` | `ip:port#国家` → 原因代码（按键名字典序） |

`sum(reasons.values())` 恒等于 `len(keys)`；`dead` 与 `len(keys)` 相等，
**除非**同一 `ip:port#国家` 在输入清单里重复出现（`dead` 按条目计、`keys`
按字符串去重，重复的死键只留一条）。

原因词表是**固定代码，不含异常文本**——`str(exc)` 可能带目标地址（甚至
凭据），公开产物一律只落类名：

| 代码 | 含义 |
|---|---|
| `prefilter_tcp` | 上一轮未存活、本轮廉价 TCP 预筛连不通而跳过（`--quick-prefilter`） |
| `tls_cert` | TLS 证书校验失败（确定性死亡，不重试） |
| `tls_error` | 其他 TLS 握手错误（可重试；重试仍失败则保留此码） |
| `timeout` | 连接/握手超时（先于 `connect` 判别：`TimeoutError` 是 `OSError` 子类） |
| `connect` | 其余连接错误（拒绝/不可达/重置等） |
| `bad_address` | 地址非法（`ValueError`） |
| `ext_dead` | 外部 API 多源复核判死 |
| `ext_uncertain` | 外部 API 复核未能确认（非明确死，但未复活） |
| `ext_skipped` | 外部 API 无可用源/全 error（「没测到」≠「实测死」） |
| `exception:<类名>` | 探测线程抛未预期异常；只记类名 |

键从 `keys` 中**消失**即表示本轮最终判活（重试或外检翻活会即时移除），
故本文件与 `valid/index.json` 互补、不会互相矛盾。`prefiltered` 与
`meta.json` 同义：**被预筛跳过**的条目数（不是进入全检的条目数）。

### `data/quality/ip_sources.json`

逐 IP 下载源归属。键为 `ip:port#CC`，值为**来源标识**：

- `"main"`（主源）、`"multi"`（多来源重叠）、`"unknown"`、`mirror-*/all`（通用清单名消歧）
  ——这些是**语义哨兵**，可读
- `"pool_cache"`：本轮由**仓库内 ip 池缓存**补回的键（不是本轮任何来源抓到的）。
  自 R684 起该缓存同时作为**一等来源**登记进 `source_stats.json`/
  `source_history.json`（`{total,unique,overlap}`，按裸 IP 去重；阀值常态为 0 ⇒ `total=0`）
- 内置补充来源的逐源归属**不随公开仓发布**；公开面不发布源标识，
  只保留 `main`/`multi`/`unknown`/`mirror-*` 等语义哨兵。同站多文件合并
  为一条归属，故一条归属可对应多个抓取地址。

公开仓、公开数据产物与公开 Actions 日志均不出现来源真名或任何派生 id；
逐源统计若需要公开，只发布聚合口径，不发布可按源拆分的数据。

### `data/quality/source_quality.json`

各来源质量指标。顶层含 `ts`、`total_proxies`、`total_alive`、`sources`（逐源指标）。
每个源含：`total`/`alive`/`survival_rate`、`avg_latency`/`median_latency`、
`avg_speed`/`median_speed`、`avg_reputation`、`reputation_dist`、
`china_reachable_count`/`china_reachable_rate`（= 大陆可达数 ÷ 该源**存活数**，
反映存活代理的大陆可用占比）、`family_dist`、`country_dist`/`port_dist`。

### `data/quality/deep_speed.json`

深测结果。顶层含 `generated`（`YYYY-MM-DDTHH:MM:SSZ` 生成时间，超 10 天过期）、
`proxies`（逐键明细）与 `meta`（参数快照）三个平级键。
`proxies[key]` 结构为 `{tls_ms: <TLS 建连耗时 ms>, <target>: {"agg_mbps": <该目标多流总吞吐
MB/s>, "streams_ok": <成功流数>, "streams_total": <并发流总数>, "samples": [<逐流 MB/s 或
null>]}, …}`——`tls_ms` 与各 target 平级置于顶层（最先测得）。

### `data/diff/`

- `data/diff/latest.json`：最近一次 `added`/`removed` 列表
- `data/diff/<时间戳>.json`：有变化时按次归档，最多保留最近 50 份
- `data/quality/history.jsonl`：每条记录含 `added`/`removed` 计数

`data/diff/` 每次更新写在工作树，但**刻意不进版本库**；它只留存于 CI/本地磁盘供审计。

## 消费防御约定

所有 `data/quality/` 与 `data/valid/` 下的 JSON 一律按**「解析失败或缺文件返回空对象」**
的约定读取，且**合法非对象顶层**（数组/字符串/数字/布尔/null）也被规范化为空对象——
一处防御覆盖全部 `.get("proxies", {}).items()` 消费点，避免 `None.get`/`str.get` 崩溃。
消费侧另加 entry 级 `isinstance(entry, dict)` 守卫，形成顶层 + 条目双层防御。
