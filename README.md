# 双出口路由变更预检 API（route-precheck）

改动 Linux 双出口策略路由前，值班员把**变更前后**两份 `ip -j -4 rule show` 和
`ip -j -4 route show table all` 的 JSON，连同源、目的 IPv4 CIDR 一起提交给
`POST /precheck`；接口返回**转发结果有变化的地址对**，按（变更前结果 → 变更后结果）
分组，每组给出十进制字符串计数、一对示例地址和两侧的选路依据。

一次评审里办公网、监控网等多个待查范围常常重叠，所以同一个接口也接受**批量预检**：
一份共享快照 + 2～8 组带名称的源、目的 CIDR，按提交顺序逐组返回原格式报告或该组
自己的错误。批内完全相同的（源子网, 目的子网）组合，每侧快照最多只做一次选路判定。

计数是**符号化**完成的：引擎把 源CIDR × 目的CIDR 的地址空间递归切成
"两侧结果都恒定"的矩形，再按矩形面积（2 的幂）求和。计算量只取决于策略规模，
与地址数量无关，`0.0.0.0/0 × 0.0.0.0/0`（2^64 对）也能秒出。

## 启动

```bash
docker compose up --build      # 监听 0.0.0.0:8000
# 或本地： pip install -r requirements.txt && uvicorn app.main:app --port 8000
```

打开 <http://localhost:8000/docs>（Swagger UI），`POST /precheck` 与
`POST /precheck/batch` 都已预填示例，直接 "Try it out" 即可。
`GET /` 重定向到 `/docs`，`GET /healthz` 用于健康检查。

## 单组输入（`POST /precheck`）

```json
{
  "source_cidr": "10.0.0.0/8",
  "destination_cidr": "198.51.100.0/24",
  "before": {"rules": [/* ip -j -4 rule show 的 JSON 数组 */],
             "routes": [/* ip -j -4 route show table all 的 JSON 数组 */]},
  "after":  {"rules": [...], "routes": [...]}
}
```

* 两个 CIDR 都可以是 `0.0.0.0/0`（也接受 `all`/`default` 写法；带主机位会被归一化）。
* `rules`/`routes` 直接粘贴两条 `ip -j` 命令解析后的 JSON 数组即可。

## 批量输入（`POST /precheck/batch`，或同一路径的 `POST /precheck`）

```json
{
  "before": {"rules": [...], "routes": [...]},
  "after":  {"rules": [...], "routes": [...]},
  "ranges": [
    {"name": "office",      "source_cidr": "10.0.0.0/8",   "destination_cidr": "198.51.100.0/24"},
    {"name": "monitoring",  "source_cidr": "10.20.0.0/16", "destination_cidr": "198.51.100.0/24"},
    {"name": "edge-subnet", "source_cidr": "10.0.0.0/12",  "destination_cidr": "198.51.100.128/25"}
  ]
}
```

* `ranges` 必须 2～8 组，每组带非空 `name`；`ranges`/`targets`/`groups` 与
  `source_cidr`/`src_cidr`/`src` 等写法都接受。
* **共享快照只解析、校验一次**：任何一侧快照超出支持模型，整批返回 `400`。
* 每组按提交顺序返回一项：`report`（与该组单独调用 `POST /precheck` 完全相同：
  `summary` 的地址对计数、`group_count`、`groups` 及其计数与示例）或
  `error` + `error_code`（该组自己的问题，不影响其他组）。成功项的
  `summary`/`groups` 也在顶层镜像一份，便于直接读取。
* 切分上限（100,000 个决策单元格）按组独立计算，与单独预检一致；某个宽范围超限只让
  该组报 `too_many_cells`，同批还能算完的窄范围仍得到完整报告。
* 每个转发分组的示例地址对都落在本组 CIDR 内，`basis_before`/`basis_after`
  分别是这对示例地址在两侧快照里的实际选路依据。
* 批内共享一份判定缓存：同一个（源子网, 目的子网）组合在每侧快照上最多判定一次；
  缓存只存纯判定结果，因此计数、切分几何和依据与逐组单独预检完全一致。

```json
{
  "results": [
    {"name": "office", "source_cidr": "10.0.0.0/8",
     "destination_cidr": "198.51.100.0/24",
     "report": {"summary": {...}, "groups": [...]}, "error": null},
    {"name": "monitoring", "source_cidr": "10.20.0.0/16",
     "destination_cidr": "198.51.100.0/24",
     "report": {"summary": {...}, "groups": [...]}, "error": null}
  ]
}
```

某一组失败时：

```json
{"name": "bad", "source_cidr": "10.0.0.0/33", "destination_cidr": "198.51.100.0/24",
 "report": null, "summary": null, "groups": null,
 "error": "source_cidr: invalid IPv4 prefix '10.0.0.0/33' (...)",
 "error_code": "invalid_cidr"}
```

`error_code` 取值：`invalid_cidr`（该组 CIDR 非法）、`too_many_cells`（该组切分超限）；
`error` 是给人看的说明，与单组 `400` 的 `detail` 同格式。

## 选路语义（与任务约定一致）

* **略过 local 表和指向它的规则**；其余规则按**互异的优先级从小到大**依次查表。
* 规则只用 `src`/`dst` 选择器匹配源和目的。
* 表内前缀唯一，按**最长前缀**匹配；支持单路径 `unicast`（`dev` + 可选
  `gateway`）、`throw`、`blackhole`。
* 查无路由或命中 `throw` → 继续查下一条规则；`blackhole` → 立即丢弃；
  所有规则耗尽 → 结果记为 `no_route`。
* 转发结果的同一性 = 出口网卡 + 下一跳的组合（`dev`, `gateway`），另有
  `blackhole` 与 `no_route` 两类；不比较 preferred-src、metric 等属性。

## 输出（单组 / 批量中的 `report`）

```json
{
  "summary": {"total_pairs": "...", "changed_pairs": "...", "unchanged_pairs": "...",
              "group_count": 2, "source_cidr": "...", "destination_cidr": "..."},
  "groups": [{
    "before": {"type": "unicast", "dev": "eth1", "gateway": "198.51.100.1"},
    "after":  {"type": "blackhole"},
    "count": "2147483648",
    "example": {"source": "10.0.0.0", "destination": "198.51.100.128"},
    "basis_before":  {"rule_priority": 100, "table": "100", "route_prefix": "0.0.0.0/0",
                      "route_type": "unicast", "dev": "eth1", "gateway": "198.51.100.1"},
    "basis_after":   {"rule_priority": 100, "table": "100", "route_prefix": "198.51.100.128/25",
                      "route_type": "blackhole"}
  }]
}
```

只报告结果有变化的地址对；未变化的只体现在 `summary.unchanged_pairs` 总数里。

## 错误处理

* 单组 `400`：输入合法 JSON 但超出支持模型（见下"限制"），`detail` 说明原因与位置
  （如 `before route #3: unsupported route type 'prohibit' ...`）。
* 批量 `400`：**共享快照**超出支持模型，整批失败（各组 CIDR 的问题不在此列，
  而是逐组 `error`）。
* `422`：请求体不符合 schema（缺字段、类型错误、`ranges` 不在 2～8 组、
  同时给单组和批量字段等）。

## 已实现

* FastAPI 服务：`POST /precheck`（单组；也接受批量负载）、`POST /precheck/batch`、
  `GET /`（跳转 /docs）、`GET /healthz`，/docs 预填双出口示例。
* 符号化决策引擎 `app/routing.py`（纯标准库）：规则排序与 src/dst 匹配、
  最长前缀、unicast/throw/blackhole、throw/查无路由继续查、blackhole 立即丢弃、
  local 表及指向它的规则跳过、表名/表号归一（`main`/`253`、`100`/`"100"`、
  自定义名按名匹配）。
* 按（前结果 → 后结果）分组：十进制字符串计数、示例地址对、两侧选路依据；
  结果区分 (dev, gateway) 组合、blackhole、no_route。
* 批量预检：一次校验共享快照、2～8 组按提交顺序返回、逐组错误隔离、
  每组上限与单独预检一致、每侧快照对相同（源子网, 目的子网）组合只判定一次。
* 输入校验：多路径（`nexthops`）、`nhid`、encap、非 unicast/throw/blackhole 路由、
  规则带 fwmark/iif/tos 等额外属性或非 lookup 动作、优先级重复、同表前缀重复、
  IPv6、非法 gateway、unicast 缺 `dev` 等一律报 400。
* Dockerfile + docker-compose.yml（`docker compose up --build` 即可启动）。
* 测试：`tests/`（pytest，56 例）。

## 已验证

* `python3 -m pytest`：56 例全部通过（Python 3.11，fastapi 0.165 / pydantic 2.14）。
  包括：网关/网卡变化计数、黑洞切分目的前缀、throw 穿透与 blackhole 不穿透、
  查无路由继续查、local 表跳过、最长前缀、规则 src/dst 选择器切分地址空间、
  `/0 × /0` = 2^64 计数、各类非法输入报错。
* **随机对拍**：`test_symbolic_engine_matches_bruteforce` 用随机策略（含 throw/
  blackhole/local 噪声）在 64×64 地址空间上把符号引擎与独立的逐地址暴力查找
  逐一比对——分组计数、示例地址归属、依据类型完全一致。
* **批量一致性**：`test_batch_matches_standalone_on_random_policies` 用随机策略与
  随机重叠范围，比对批内每组的 `report` 与单独预检逐字节一致，并用逐地址暴力查找
  验证每组示例地址对落在本组 CIDR 内、两侧依据都确实对应这对地址。
  `test_identical_subnet_pairs_decide_once_per_snapshot` 统计判定次数，确认重复
  （源子网, 目的子网）组合在每侧快照上只判定一次。
* 端到端冒烟：uvicorn 起服后 curl `/docs`、`/precheck`（示例与 `/0 × /0`）、
  `/precheck/batch`、400/422 错误路径均符合预期。

## 未完成 / 限制

* 仅 IPv4；规则仅支持 src/dst 选择器 + 查表动作（fwmark/iif/oif/tos/uidrange/
  sport/dport/ipproto/not/goto 等提交即 400）。
* 路由仅支持单路径 unicast/throw/blackhole；multipath、nexthop 对象（nhid）、
  unreachable/prohibit/nat、encap 等提交即 400。
* 规则优先级必须互异、同表前缀必须唯一（违反即 400，不猜测语义）。
* 结果同一性不看 preferred-src、metric、MTU 等；经 throw/查无路由继续查找时，
  "选路依据"只记录最终决策点（规则/表/前缀），不记录中间跳过的表。
* 决策单元格上限 100,000 **每组独立计算**（防御病态碎化输入，超限该组报
  `too_many_cells`；单组调用则整体 400）。
* 批量判定缓存以（源子网, 目的子网）为键；不同但重叠的范围只在各自切分出的相同
  子网组合上共享结果，不做跨范围的进一步合并。
* 本环境无 docker，Dockerfile/compose 未实际构建过，仅经过静态核对。

