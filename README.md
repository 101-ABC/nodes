# NODARIUM · 节点军械库

一个纯静态的免费节点聚合站：**每 3 小时**在 GitHub Actions 里自动抓取 16 个高星（≥1000★）GitHub 源 → 解析去重 → TCP 预筛 → **用 sing-box 真连测活**（204 + 256KB 下载 + 出口归属）→ 剔除已死节点、只留真能用的 → 生成 Clash / Base64 / sing-box 三套订阅（全量 + 精选共 6 份）→ 页面即时展示。

- 前端：单文件 `web/index.html`（构建时替换占位符生成根目录 `index.html`），无后端、无外部依赖
- 采集器：`collector/*.py`，**只用 Python 标准库**，不用 pip 安装任何东西；测活内核（sing-box / mihomo）由 `fetch_cores.py` 在 CI 里现下
- 托管：GitHub Actions 定时跑 + GitHub Pages 静态托管，零费用
- 你手机、电脑都只需要填同一个订阅地址，客户端自己拉取；**不在你本机测速**

---

## 目录结构

```
.
├─ index.html                 # 构建产物（由 web/index.html 替换 USERNAME / 镜像地址后生成）
├─ web/index.html             # 页面模板（改这里，生成时会覆盖根目录 index.html）
├─ collector/
│  ├─ sources.json            # 数据源清单 + 测活参数 + 输出配置（唯一需要改的配置）
│  ├─ parse.py                # 订阅文本 → 标准节点（vless/vmess/trojan/ss/hysteria2/tuic）
│  ├─ probe.py                # asyncio TCP 预筛 + sing-box 分批真连测活（204/下载/出口）
│  ├─ build.py                # 生成 Clash / base64 / sing-box / nodes.json（补齐 flow/reality/ws/grpc 等参数）
│  ├─ fetch_cores.py          # 从 GitHub Releases 下载最新 sing-box / mihomo 内核
│  ├─ validate.py             # 用 sing-box check / mihomo -t 校验订阅是否合法、有无重名
│  ├─ main.py                 # 主流程
│  └─ report.py               # Actions 摘要（Step Summary）
├─ sub/                       # 订阅产物（自动生成）
│  ├─ clash.yaml / clash-best.yaml
│  ├─ base64.txt / base64-best.txt
│  ├─ singbox.json / singbox-best.json
│  └─ *-asia.* / *-us.* / *-eu.*（分地区订阅，全量与精选各有）
├─ data/                      # 页面数据 + 真活档案（自动生成）
│  ├─ nodes.json / nodes.js   # 页面数据（node.js 给前端注入 window.__NODES__）
│  ├─ state.json              # 真活档案：只保存本轮真连通过的节点（fp → 连续轮数/延迟历史/出口）
│  └─ log.json                # 每轮新增/剔除/保留
└─ .github/workflows/update.yml
```

---

## 订阅地址（手机 / 电脑填同一个）

| 用途 | 全量（本轮所有真连通过） | 精选（连续真活 ≥6 轮，日常推荐） |
|---|---|---|
| Clash Verge Rev / Mihomo Party / Stash / Karing | `/sub/clash.yaml` | `/sub/clash-best.yaml` |
| v2rayNG / 小火箭 Shadowrocket / v2rayN | `/sub/base64.txt` | `/sub/base64-best.txt` |
| sing-box 官方客户端 / NekoBox | `/sub/singbox.json` | `/sub/singbox-best.json` |

完整地址：`https://101-abc.github.io/nodes/sub/<文件名>`；镜像：`https://cdn.jsdelivr.net/gh/101-ABC/nodes@main/sub/<文件名>`（github.io 打不开时用，jsDelivr 有几分钟到几小时缓存）。

页面「订阅中心」里直接点复制、扫码或一键导入（Clash 系 `clash://install-config?url=`，sing-box `sing-box://import-remote-profile?url=`，Base64 `v2rayng://install-sub?url=`）。

---

## 判定逻辑（什么叫“真能用”）

1. **抓取**：16 个高星源，GitHub API（带 token）→ raw → fastly.jsdelivr → jsDelivr 多路回退；星数与最近更新时间每轮用 GitHub API 实时读
2. **解析去重**：`sha1(协议|服务器|端口|密钥|传输|路径|SNI|reality公钥|flow)` 前 16 位做指纹，同一节点被 N 个源收录只留一条（记录所有来源）
3. **TCP 预筛**：1.5 秒握手，端口不通直接淘汰（只为省时间，不代表能用）
4. **真连测活**（sing-box 1.14 分批复现全部协议参数，curl 走 `--socks5-hostname` 发真实请求）：
   - 访问 `http://www.gstatic.com/generate_204`，返回 **204** 才算活；失败重试 1 次
   - 延迟 = 这次 204 请求的完整往返耗时（毫秒），是**真代理延迟**，不是 TCP 握手
   - 经节点下载 256KB（`speed.cloudflare.com/__down?bytes=262144`，备选 cachefly），**低于 30 KB/s 剔除**
   - 访问 `cloudflare.com/cdn-cgi/trace` 取出口 IP / 国家，再批量查 ip-api 补 ASN / 运营方 / IP 类型（机房/宽带/未知）
5. **剔除与留存**：每轮只把真连通过的节点写进 `data/state.json`；上一轮在、这一轮没过的节点直接消失（不保留墓碑），订单独缺不留
6. **地区配额与综合分**：全量最多 250 条，按地区配额（亚洲 110 / 北美 60 / 欧洲 40 / 其他 40）挑选，地区内按综合分（延迟 + 近 5 轮波动 ×0.4 − 速度加成）排序；同一域名只留 1 条、同一出口 IP 最多 3 条、同一 ASN 最多 20 条，协议占比 vmess ≤40%、ss ≤30%，避免被单一机房或单一协议刷屏。另生成 `asia / us / eu` 三套分地区订阅
7. **连续真活轮数（streak）**：连续多少轮都真连通过，掉一次就清零；`streak ≥ 6`（约 18 小时）进精选，最多 50 条，按地区比例（24 / 14 / 8 / 4）补齐，不足 10 条时用全量节点按同样配额垫位
8. **命名**：`国旗 + 出口地区 + 协议 + 指纹前 4 位`，重名自动加长指纹前缀，保证 250 条以内零重名
9. **校验**：每轮用 `sing-box check` 验 JSON、`mihomo -t` 验 YAML（还会查重名），全部订阅文件（含分地区变体）都校验不过不让提交

> 延迟与可用性是 **GitHub Actions 海外机房** 视角的真连结果，只能当参考：一个节点在机房能通，不代表你所在的国内网络/运营商也能握手；反过来机房到欧美节点 RTT 天然比国内高。建议结合「连续轮数」挑，连续活得久、延迟靠前的优先。

---

## 数据源标准（`collector/sources.json`）

- 只收 **≥1000 星**、近期仍在更新的公开仓库；几十星的小仓一律不用（怕投毒/早已停更）
- 当前 16 个：Pawdroid/Free-servers、free-nodes/v2rayfree、ermaozi/get_subscribe、chengaopan/AutoMergePublicNodes、awesome-vpn/awesome-vpn、free18/v2ray、mahdibland/V2RayAggregator、mahdibland/ShadowsocksAggregator、peasoft/NoMoreWalls、Barabama/FreeNodes、barry-far/V2ray-Config、ripaojiedian/freenode、snakem982/proxypool、Leon406/SubCrawler、Au1rxx/free-vpn-subscriptions、0xRadikal/Free-v2ray-Configs
- 已剔除：`w1770946466/Auto_proxy`（405 星且 2024 年停更）、各种改名/404 的老仓库（`barry-far/V2ray-Configs`→`V2ray-Config`、`aiboboxx/v2rayfree`→`free-nodes/v2rayfree` 等已修正）、以及只有 Clash YAML 输出、无法解析的源
- 新增源只需在 `sources.json` 里加一行 `{id, repo, branch, path, stars, cat}`，并确认 `https://cdn.jsdelivr.net/gh/<repo>@<branch>/<path>` 能打开

---

## 关键参数（`collector/sources.json`）

| 字段 | 含义 | 默认 |
|---|---|---|
| `interval_hours` | 同步间隔（同时改 `update.yml` 的 cron） | 3 |
| `probe.tcp_timeout` / `tcp_concurrency` | TCP 预筛超时、并发 | 1.5s / 800 |
| `probe.test_timeout` / `test_concurrency` | 单节点 204 超时、并发 | 8s / 48 |
| `probe.batch_size` | 每批 sing-box 实例的节点数（一批一个本地端口） | 150 |
| `probe.test_url` | 真连测活地址（要返回 204） | `http://www.gstatic.com/generate_204` |
| `probe.speed_bytes` / `speed_timeout` / `min_speed_kbps` | 轻量下载大小、超时、最低下载速度 | 256KB / 10s / 30 KB/s |
| `probe.best_min_streak` / `best_limit` / `full_limit` | 精选门槛、精选上限、全量上限 | 6 / 50 / 250 |
| `probe.region_quota` / `best_region_quota` | 全量/精选按地区配额 | asia 110 / us 60 / eu 40 / other 40；精选 24/14/8/4 |
| `probe.max_per_host` / `max_per_exit_ip` / `max_per_asn` | 单域名、单出口 IP、单 ASN 数量上限 | 1 / 3 / 20 |
| `probe.proto_cap` | 协议占比上限 | vmess 0.4 / ss 0.3 |
| `sources[].enable` | 单个源开关 | true |

---

## 本地调试

```bash
# 只抓取解析，不测活不写盘（看源还活着没）
python collector/main.py --dry

# 调试：只处理前 200 个节点，跳过 sing-box 真连，产物写到别处（勿用于上线）
python collector/main.py --limit 200 --skip-real --out ./_dev

# 真连调试（需先准备内核）
python collector/fetch_cores.py --dir ./.bin --os windows   # 或 --os linux
SING_BOX_BIN=./.bin/sing-box.exe python collector/main.py --limit 200 --out ./_dev
SING_BOX_BIN=./.bin/sing-box.exe MIHOMO_BIN=./.bin/mihomo.exe python collector/validate.py --root ./_dev
```

> 本机在墙内时 `raw.githubusercontent.com` 直连会失败（URLError），采集器会自动回退到 `fastly.jsdelivr.net`；Actions 在海外机房则优先走 GitHub API（带 `GITHUB_TOKEN`），更快更稳。

---

## 常见问题

**Q：Actions 跑完但页面没变？**
Pages 构建有延迟，等 1–2 分钟刷新；或看 Actions 里有没有红色失败。页面侧栏底部 `BUILD LIVE` 表示拿到的是真实构建数据。

**Q：某天真连通过变少？**
公共免费节点本来就死得快。正常一轮约 1.5 万条原始节点、TCP 预筛通约 1 万条、真连+速度达标约 6 千条，最终按地区配额选 250 条；如果骤降，看 Actions 摘要里是不是像 GitHub 限流/源停更。

**Q：会不会被 GitHub 暂停？**
仓库连续 60 天没有任何提交才会暂停。每 3 小时一次自动提交，不会触发。

**Q：花钱吗？**
公开仓库的 Actions 分钟数不计费，Pages 免费额度 100 GB/月，这个站用量不到 1%。

---

## 免责（务必看）

- 节点全部来自公开仓库，本站只做聚合与**真连连通性测试**，不存储、不代理任何流量，也不对任何节点的安全性负责
- 所有源仓库只提供纯文本订阅，**不要从任何来源下载/运行来历不明的客户端、安装包、脚本或证书**
- 免费公共节点运营方可以看到你的真实 IP、访问域名、流量大小等元数据；不要用免费节点登录银行、支付、邮箱、政务、公司内网等高价值账号
- 测活是自动化程序发的 204/256KB 请求，不代表节点“干净”或“安全”，只代表它此刻能连通
