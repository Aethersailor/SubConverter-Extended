# 贡献指南

SubConverter-Extended 接受缺陷修复、兼容性改进、文档修正和可验证的功能建议。提交前，请先确认现有 README、[Wiki](https://github.com/Aethersailor/SubConverter-Extended/wiki) 和 [Issue](https://github.com/Aethersailor/SubConverter-Extended/issues) 尚未解决同一问题。

## 分支与文档边界

- `dev` 是默认分支，用于 v1.x 维护。通用修复和依赖更新先合入 `dev`，再从 `dev` 同步到 `v2`。
- `v2` 用于统一策略模型及其专属功能。相关 PR 以 `v2` 为目标，正式合流前保持两个版本独立。
- 两条开发分支分别构建 Docker Hub 和 GHCR 上的 `:dev` 与 `:v2` 镜像，均为 Linux amd64。依赖刷新和生成文件自动回写只在 `dev` 执行。
- `master` 用于正式 Release。从对应的开发分支运行 `Prepare Formal Release`。准备 v2 时必须选 `v2`，旧 `dev` 工作流不会因填写 v2 版本号而切换源码。两个分支共用正式发布渠道，切换后停止从旧分支推进 `master` 和 `latest`。如需仅构建候选包，使用带 `package_version` 的手动构建，详见[版本与制品说明](.github/RELEASE_IDENTITY.md)。
- README 和配图只在 `dev` 维护。README、Wiki 和 Docker Hub 说明面向用户，描述当前正式 Release 和与之对应的 Docker `latest`。尚未发布的行为只应出现在贡献说明、代码注释或内部开发文档中。

## 开发版 HTTP 服务迁移

HTTP 服务统一使用 Boost.Beast。升级后可删除旧配置中的 `max_server_threads` 和环境变量 `SUBCONVERTER_MAX_SERVER_THREADS`、`SUBCONVERTER_HTTP_BACKEND`。普通模式通过 `max_concurrent_threads` 设置 HTTP 工作线程数，`force_max` 按可用资源自动计算。启用统计后，可在 `/dashboard/data` 的 `beast_connections.handler_threads` 查看实际线程池大小。

## 提交流程

1. 从对应的最新开发分支创建功能分支。
2. 只修改解决当前问题所必需的文件，并保留现有兼容性边界。
3. 使用 Conventional Commits：`<type>(<scope>): <concise description>`。
4. 完成与改动相关的构建和人工验证，记录实际结果及未验证的范围。
5. 向对应的开发分支提交 PR，说明问题、方案、兼容性影响和验证结果。只在已有可跟踪项时引用实际 Issue；不要猜测编号。

## 人工验证

- 转换逻辑或配置解析变更：使用受影响的输入格式和目标客户端，检查实际转换结果；涉及兼容性时，同时检查原有用法。
- Mihomo 解析桥变更：按 [`bridge/README.md`](bridge/README.md) 的顺序运行生成器并重新构建，再检查受影响的订阅输入。
- 构建或打包变更：构建对应平台的制品，检查安装、启动和版本信息。
- 用户文档变更：核对命令、路径、默认值、内部链接和目标格式，并确认内容仅描述已发布能力。

CodeQL 扫描 `dev` 和 `v2`，两条分支的 PR 都会执行依赖审查。构建和发布流程负责生成制品、记录版本身份和防止覆盖历史版本。功能与兼容性由维护者人工验证。

## 逐订阅前置代理

在生成 Clash/ClashR 完整配置时，HTTP(S) 订阅来源可用 `dialer-proxy:` 指定前置代理。以下示例为外层 `url` 查询参数解码后的内容。

```text
tag:Landing,provider:Landing,dialer-proxy:FrontProxy,https://landing.example/sub|tag:Front,provider:Front,https://front.example/sub
```

将整段来源字符串编码为 `url` 参数。示例在 `Landing` 的 `override.dialer-proxy` 中写入 `FrontProxy`。在 `config` 中定义 `FrontProxy`，让它只引用 `Front`，再由业务策略组引用 `Landing`。现有链接可直接用于新版。

## 逐订阅 User-Agent 的开发验证

`target=clash` 的 HTTP(S) proxy-provider 来源支持可选 `ua:` 前缀，可与 `provider:`、`tag:`、`interval:`、`proxy_direct:` 组合。以下为外层 `url` 查询参数解码后的来源字符串：

```text
provider:A,ua:ClientA%2F1.0,https://a.example/sub|provider:B,ua:ClientB%2F2.0,https://b.example/sub
```

UA 先按 URI 组件百分号编码，再将组合后的来源字符串编码为 `url` 参数。组件只解码一次，`+` 保持字面含义。解码后最多 512 字节，仅允许可打印 ASCII；去除首尾空格后不得为空。同一来源的重复 `ua:`、非法编码和超出作用范围的用法返回 HTTP 400。`target=auto` 最终解析为 Clash 时同样支持；`list=true`、直接节点和其他输出目标不支持该前缀。

显式 UA 只写入对应 provider 的 `header.User-Agent`，允许浏览器和工具 UA；即使值看似数字或布尔值，也按 YAML 字符串输出，以保持请求头原文。未指定时保留现有自动继承及排除规则。provider 名称保持原命名规则；显式 UA 的缓存路径包含 URL 与规范化 UA 的完整身份摘要，避免复用其他 UA 对应的内容。更换 UA 可能留下旧缓存文件，本功能不自动删除客户端文件。

人工验证应覆盖真实 Mihomo 的请求头、同 URL 不同 UA 的节点和缓存隔离、冷/热启动与 ETag、编码及错误边界，以及未设置 `ua:` 时的逐字节输出对照。日志和 explain 仅记录显式 UA 的来源与长度，不应回显其完整内容。

## Emoji 总开关与 Provider Emoji 的开发验证

后端偏好配置的 `emojis.enabled` 是内置 Emoji 添加和清理的总开关，支持 INI、TOML、YAML，缺省为 `false`。关闭或缺少该字段时，Provider、服务端解析、`list=true` 和混合输入均停止内置 Emoji 处理；请求中的 `emoji`、`add_emoji`、`remove_emoji`，以及外部配置和 `pref` 中的添加、清理开关均不能重新启用它。已有 Emoji 保留，正常 rename 规则继续执行；rename 本身包含的 Emoji 替换仍按规则执行。

旧配置无需补字段即可正常加载，但升级后需显式设置 `emojis.enabled=true` 才会恢复原有 Emoji 处理。INI、TOML 在 `[emojis]` 节中设置 `enabled=true`，YAML 在 `emojis` 节下设置 `enabled: true`。配置重载时删除该字段会恢复关闭。`explain` 会将受总开关禁用的请求参数标记为忽略。

总开关开启后，Clash/ClashR 的 HTTP proxy-provider 仅在请求明确传入 `emoji=true` 时生成 Emoji 处理规则；`emoji=false`、空值或省略参数均不生成 Emoji 清理、添加规则。独立的 `add_emoji`、`remove_emoji` 参数以及外部配置和 `pref` 中的开关不能单独启用 Provider Emoji；规则内容仍沿用现有配置来源。

启用后保持现有原版兼容逻辑：清理名称开头原有范围内的 Emoji、执行 rename、添加首条匹配的 Emoji。不改为只清理国旗，不清理名称中间的 Emoji，也不增加前缀防重。已有的正则兼容限制和告警策略继续保留。

总开关开启后，服务端解析、`list=true` 和混合输入中的直接节点保持原有参数语义；其中 `emoji=false` 仍表示去旧、不添加，不能用它代替总开关关闭。开发验证应覆盖三种配置格式的开启、关闭、缺省及重载删除字段，检查请求与外部配置不能绕过关闭状态，并验证原有 rename、混合输入、传统输出和远程订阅模式。开启状态需与改动前的结果对照，确认 Provider 的订阅地址、缓存路径和其他字段不变。测试使用仓库外临时用例，不新增仓库测试或 CI 门禁。

## Surge 6 的 VLESS 导出

Surge iOS 6.0.0 和 Surge Mac 6.12.0 起可使用原生 VLESS 策略。将 Clash 订阅转换为节点列表时，使用 `/sub?target=surge&ver=6&list=true&url=<编码后的订阅地址>`。验证完整配置时，使用同一输入并移除 `list=true`。如果服务端启用了 `policy-path`，远程订阅仍按现有设置处理。

人工验证应覆盖 TCP、WebSocket、HTTPUpgrade、gRPC 和基础 XHTTP，并分别核对 TLS 的 SNI、WebSocket 的 Host、REALITY 公钥和短 ID。Vision 仅用于兼容的传输与加密组合。客户端 TLS 指纹沿用 Surge 的默认设置。包含 mKCP、拆分上下行的 XHTTP 或无法保留的证书配置时，应跳过相应节点。混合列表保留可导出的节点，全部节点均不兼容时返回 HTTP 400。旧版 Surge 和 Surfboard 不输出 VLESS。

使用保留地址和测试凭据构造样例，将生成的策略放入完整测试配置，再用 [Surge 官方配置校验服务](https://manual.nssurge.com/tools/profile-validation.html) 检查语法。传输与安全组合见 [Surge VLESS 手册](https://manual.nssurge.com/policies/vless.html)。

## SCE Policy 编辑与预检

在 `v2` 实例中打开 `/v2/editor`。可以从示例开始，也可以导入完整策略或个人覆盖文件。编辑器支持修改组、成员、探测参数、规则顺序、客户端选项和兼容策略。改动组 ID 时会更新当前文档中的引用。导入后直接下载可保留原文，表单修改会重新排版 YAML 并移除注释。需要保留注释时请用源码模式编辑。

在匹配成员中展开“按来源和地区筛选”，可多选来源、选择地区、设置排除关键词。检查正则预览后再应用。多选会展开为有序的 `source-id` 成员，改动订阅顺序后请重新核对。部分客户端的远程过滤器不支持排除条件使用的负向前瞻。组依赖、循环和悬空引用可在本地检查。预检后返回编辑页可查看各目标对当前组的处理，输入变化后旧结果失效。

编辑和导出在浏览器本地完成。离线副本内嵌解析器和初始示例，不包含当前草稿。离线页不发送预检请求。页面使用随仓库分发的 [js-yaml 4.3.3](https://github.com/nodeca/js-yaml/tree/4.3.3)，[MIT 许可](resources/policy/vendor/js-yaml.LICENSE.txt)也随页面提供。

**只有主动选择预检时**，页面才向同源的 `POST /v2/analyze` 提交所列文档、模拟来源及选项。服务会读到策略中的域名、规则地址、父文档地址等内容。请勿提交真实订阅、凭据或含私人参数的地址。预检不下载任何资源、不读取本地资源路径，不运行模板、脚本或生成上传。需要保密的策略可用本机命令行预检。

### 命令行离线预检

在仓库根目录执行以下命令，或将示例路径改成自己的文件。

```sh
subconverter --analyze-policy < base/config/example_policy.yml
```

该命令只读标准输入，使用内置默认选项。它不读取实例偏好、不启动 HTTP 服务，也不请求网络。输入为单份 YAML 时模拟一个本地节点。使用 `--analyze-policy --json` 可以传入与 HTTP 接口相同的 JSON。合法策略会返回矩阵并退出 0，部分目标受阻也会列在矩阵中。无效输入退出 2。

### 跨客户端预检接口

HTTP 预检使用实例生效的参数，接受 `application/yaml`、`text/yaml` 或 `application/json`，请求不带查询参数。可将下面的示例管道输出直接送给 `subconverter --analyze-policy --json`，也可以提交给本地服务。

```sh
python3 -c 'import json, pathlib
files = ["example_policy_personal.yml", "example_policy.yml"]
print(json.dumps({
    "documents": [(pathlib.Path("base/config") / name).read_text(encoding="utf-8") for name in files],
    "sources": [{"type":"remote", "tag":"East"}, {"type":"node"}],
    "surge_version": 6, "list": False, "expand": False
}))' | curl --fail-with-body -H 'Content-Type: application/json' \
  --data-binary @- http://127.0.0.1:25500/v2/analyze
```

- `documents` 为 1 到 8 个 YAML 字符串，从当前文件依次到直接父文档，最后为完整策略。提供的父文档用作本次模拟，服务不会核实它们与远程版本是否相同。缺少父文档时返回 `parent-required`。
- `sources` 为 1 至 32 个模拟来源，顺序从 0 开始，省略时按一个 `node` 处理。`remote` 表示普通远程订阅，`node` 表示本地直链。不接受 URL。可选 `tag` 限 64 个 UTF-8 字节。`surge_version` 是 1 至 99 的整数，默认 3。`list`、`expand` 必须是布尔值，默认关闭。
- `targets` 按目标给出 `ready`、`warning`、`blocked` 或 `nodes-only`，后者只输出节点。查看 `reason`、`fallback`、可选的 `group_index`、`rule_index` 定位原因，索引均从 0 开始。`group_details` 最多展示前 128 组，汇总统计覆盖全部已规划项。受阻后未继续规划的项目不计数。
- `no-source-match` 表示组内没有固定成员，且选择器无法匹配所列模拟来源。例如仅提供来源 0 时，指定 `source-id: 1` 的组会收到提示。未提供标签的原生远程引用无法匹配 `source-tag`，服务端解析后才确定的分组则留待实转检查。节点备注和客户端更新后的成员仍需在实际使用时核对。
- `rules.inline/client/server` 表示规则输入的获取方式。某些客户端还会在最终配置中直接引用服务端已读取的来源。预检不验证真实节点、文件可读性、规则内容、联网结果或客户端实际加载情况。对实际转换使用 `/v2/sub?explain=true` 和 `/inspect`。
- `group_details` 和 `rule_details` 各展示前 128 项。组的 `action` 表示类型如何映射，`decision` 和 `reason` 还反映探测选项调整、来源不匹配等已知限制。规则的 `decision` 在预检阶段只说明预计如何取得输入，实际写出结果见实转诊断。
- 请求正文最多 2 MiB，文档仍共用 1 MiB 限制。语法或参数错误返回 400，超出正文限制返回 413，错误媒体类型返回 415。遇到 503 时降低并发并按 `Retry-After` 重试。只提交模板，避免把私人来源作为模拟标签。

### 本地生成文件

在偏好文件所在目录准备 `generate.ini`，将两个策略示例放到该目录的 `base/` 下。例如下面的配置只使用一个保留测试地址。

```ini
[personal]
path=personal.yaml
target=clash
config=base/example_policy_personal.yml
url=trojan://sample@192.0.2.1:443#Example
```

运行 `subconverter --gen-policy -f /absolute/path/to/pref.ini --artifact personal`。省略 `--artifact` 会处理所有生成项。也可用 `profile` 指定配置档。每个生成项独立写入，单项失败保留该项原文件并返回非零退出码，已成功的其他项不会回滚。仅下载、上传、诊断输出和 `profile_data` 不用于此模式。原有 `-g` / `--gen` 继续处理传统模板。

本地生成不启动 HTTP 服务，不经公共转换实例，关闭自动托管更新头。默认会按偏好和策略访问所需资源，包括远程策略、规则集及允许下载的订阅。本地生成默认要求展开规则集，仍遵守目标的原生交付方式。若已规划的规则来源完全没有写出结果，生成失败。原有规则数量上限和节点过滤依旧生效。配置中仍可能包含节点凭据和 Provider 地址，应保护本地文件及日志。

如需限制生成过程中的网络访问，在上述命令中加上 `--offline`。例如使用随附的本地偏好和两个示例文档时可运行以下命令。

```sh
subconverter --gen-policy --offline -f /absolute/path/to/pref.ini --artifact personal
```

- 此选项仅适用于 `--gen-policy`。读取偏好时即生效，禁止程序发起 HTTP 请求、查询 DNS 或运行用户 JavaScript。远程内容即使已有下载缓存也不能使用。遇到这些操作时命令非零退出，保留当前项原文件并停止后续生成项，先前成功的项仍然有效。
- 请使用可信的本地文件。直链、内联数据及只由客户端更新的原生引用仍可使用。生成的配置可能包含远程地址，客户端加载时仍可联网。此选项不控制操作系统或网络文件系统。仅需查看静态矩阵时使用 `--analyze-policy`。

## 从 v1 验证升级和回退

原有部署继续使用同一份偏好、模板和持久化路径。用户保持原订阅链接，继续使用 `/sub` 或原有别名，命令行仍可使用 `-g`。使用新策略功能才需显式切换到新版入口。已有同名别名优先。如果静态目录中已存在 `v2/sub` 文件或 `v2/editor` 目录，原有 GET、HEAD 和目录跳转也会保留。

便携版请直接使用 v1.16.1 自带的更新器演练首跳。检查偏好目录下新增和改写的本地模板、规则、脚本与静态文件，同时确认未改动的出厂文件随新包更新。保持包内的 `BASE-RESOURCES.json` 完整。迁移边界与冲突备份见 [Linux 更新说明](scripts/templates/portable-update-readme.txt)及 [Windows 更新说明](scripts/templates/portable-update-readme-windows.txt)。验证进程不会运行定时任务、预拉取规则或增加统计启动次数，正常服务仍按原偏好运行。

验证升级时，在隔离副本上保留环境变量、挂载、认证设置及统计目录。分别用原镜像、候选镜像、原镜像启动，核对健康状态、订阅响应、托管更新地址、偏好文件校验值、统计首次启动时间和累计数。避免两个实例同时写入同一份统计数据。记录各镜像的不可变摘要以供回退。新版入口仅在运行新版后端时可用。

## SCE Policy 开发版验证

开发分支提供可选的 `GET /v2/sub` 和 `HEAD /v2/sub`。原有 `/sub`、CLI 和 INI、YAML、TOML 外部配置继续按原语义处理。使用新格式时，显式指定 `target`、`url` 和 `config`。旧配置加载失败与新策略加载失败相互独立，新入口不会尝试默认外部配置。已有的同名路径别名保留优先权。

[完整示例](base/config/example_policy.yml) 可供本地实例验证。在运行目录内放置示例，确保 `config` 指向的文件位于允许的本地资源目录中。以下命令假定该文件位于默认信任根 `base/` 下，使用保留地址和示例凭据。

```sh
curl --get 'http://127.0.0.1:25500/v2/sub' \
  --data-urlencode 'target=clash' \
  --data-urlencode 'config=base/example_policy.yml' \
  --data-urlencode 'url=trojan://sample@192.0.2.1:443#Example'
```

用 `explain=true` 查看生效策略、组类型映射数、跳过的组数和调整的探测配置数。`/inspect` 接受带路径的新版请求。仅粘贴查询字符串时，诊断台继续使用 `/sub`。托管配置默认回到原请求入口更新，明确传入的 `profile_data` 仍有优先权。请求参数会出现在托管地址中，分享配置和日志前应移除私人订阅和访问凭据。

### 查看实际转换结果

在上面的请求中增加 `--data-urlencode 'explain=true'`，或者在 `/inspect` 粘贴完整的新版请求。诊断会执行生成器并抑制上传。只有新版入口的成功诊断包含 `policy_plan`。来源、组和规则的 `index` 均从 0 开始，按输入顺序排列。这里不返回原始订阅地址、标签、组名或筛选表达式。

| 数组 | 如何解读 |
|---|---|
| `sources` | 每项对应 `url` 中的一个来源，序号取导入展开前的位置。`delivery` 为 `client` 时由客户端更新，`parse` 交给节点解析器，`import` 展开来源列表。`parser-input` 也可能包含随后识别出的订阅。整体回退原因见 `mode.remote_subscription_reason`。 |
| `nodes` | 按生成器收到的节点顺序展示前 256 项，完整数量为 `node_count`。此时节点已经过解析、过滤和排序，序号与原始订阅行号可能不同。客户端自行获取的远程节点不在其中。 |
| `groups` | `action` 说明类型是否原生支持、映射、跳过或未启用。`planned_type` 和 `emitted_type` 分别为计划类型和实际生成形式。组只有一项时可能降为 `static` 或折叠为 `builtin`。`probe_adjusted` 包含这类运行期变化带来的探测选项损失。原有 `adjusted_probes` 汇总仍只统计规划时已知的调整。 |
| `rules` | `acquisition` 说明输入由服务端读取（含本地文件）、交给客户端、使用内联值或未启用。`emitted` 列出实际写出的内联规则 `inline`、展开规则 `expanded`、原生引用 `direct` 和托管引用 `managed`。一个来源可同时产生多种形式。空数组表示该输入未写出规则，例如被过滤或已达到规则数量上限。 |

各项的 `decision` 使用 `native`（原生）、`server-side`（服务端处理）、`equivalent`（等效表达）、`approximate`（存在差异）和 `unsupported`（无法按要求表达）。未参与该次转换的项可以没有此字段。实际保留、跳过、回退或报错仍取决于执行结果和兼容策略。

节点的 `protocol`、`action`、`reason` 与 `fields` 说明协议、生成结果和已知的参数调整。Surge 的 `minimum_version` 取自生成器的版本判断，达到门槛后仍需符合传输方式和参数限制。规则的 `filtered_count` 记录导出阶段明确跳过的规则行数，`limited` 表示达到数量上限后仍有来源或规则待处理。两者不统计上游解析前已丢弃的内容。没有实际写出的来源可通过 `reason` 区分数量上限、空内容、格式不支持及其他情况。

仅在新版实转诊断中，显式请求 `tls13` 后可按实际写入数区分全部、部分或未生效，统计覆盖全部生成节点。单个规则来源可能同时遭遇过滤和选项损失，`omitted_options` 会单独列出被忽略的 `no-resolve`。HTTP 预检沿用实例的默认插入开关；如实际请求覆盖此开关，结果可能不同。

`local_members` 包含组引用和内置动作，按移除空组引用后、自动兜底前的结果统计。`remote_references` 是客户端引用的资源数。若组有远程引用，`membership` 为 `dynamic` 或 `mixed`，实际节点数要等客户端更新后才能确定。

Clash 和 ClashR 的空组使用 `REJECT` 兜底，并保留显式指定的 `DIRECT` 和中继链的必要跳点。仅含 Provider 的组保留远程引用，`fallback: reject` 表示客户端筛选不到节点时拒绝流量。使用新版策略且已启用 Provider 时，如果组既没有本地成员，也没有选中任何 Provider，仍会在生成前报错。其他目标仍按各自的规则兜底。

当 `clash` 或 `clashr` 为 `udp`、`scv`（`skip-cert-verify`）、`tfo` 设置了覆盖值时，`node_options` 列出各项的配置值及实际写出情况。只统计 Mihomo 解析器生成的本地节点映射。

- `applied`、`fixed`、`unsupported`、`http_specific` 分别统计采用覆盖值、保留协议固定值、协议不支持覆盖和使用 HTTP 专用处理的节点数。
- `true_count`、`false_count` 和 `no_boolean` 统计写入的布尔值及未提供布尔值的情况。例如 SS 的 UDP 在项目的 Mihomo 能力表中标记为固定值，`udp=false` 时仍可能保留原节点的 `udp: true`。
- `provider_overrides` 只统计生成的 Provider 覆盖字段。客户端加载远程订阅后才知道各节点的实际值。

### 文档结构

完整策略是一份 YAML，根字段为 `apiVersion: sce/v1`、`kind: Policy`、必填的 `groups` 及可选的 `rules`、`targets`、`compatibility`。策略本身不执行 Inja、脚本或传统模板导入。客户端基础模板仍按原流程渲染。文档及组名引用累计展开量分别限 1 MiB，YAML 最多 65,536 个节点、五层集合。未知或重复字段、空值、自定义标签、锚点、别名、循环或缺失的组引用都会被拒绝。整数和布尔值使用未加引号的十进制数和 `true` / `false`。

- **策略组**　每组使用唯一的 `id` 和显示名称 `name`。ID 由英文字母、数字、点、下划线和连字符组成。允许前向引用。更改显示名称时，成员与规则继续引用 ID。
- **成员**　`members` 按书写顺序处理。每项可写成 `{group: auto}`、`{builtin: DIRECT}`、`{builtin: REJECT}` 或 `{match: '^HK'}`。正则可附带 `source-id: 0` 或 `source-tag: '^East$'`，二选一。混合输入中的直链也占据来源位置。Mihomo 的一个组只支持一套 Provider 过滤条件，来源之间无法共用时请拆组。
- **类型**　支持 `select`、`relay`、`url-test`、`fallback`、`load-balance` 和 `smart`。后四种需指定 `health-check.url` 与正整数 `interval`，可选非负 `timeout`、`tolerance`。`load-balance` 另支持 `strategy: consistent-hashing` 或 `round-robin`。
- **分流规则**　按顺序填写 `source` 和 `policy`，后者引用组 ID 或内置动作。可指定 `format`（`surge`、`quanx`、`clash-domain`、`clash-ipcidr`、`clash-classic`）、`interval` 和 `no-resolve`。`no-resolve` 沿用 Clash IP-CIDR 的目标限制。终结项 `{final: main}` 只能出现在最后，也计入规则集上限。缺省或空的规则列表不会导入服务端默认规则集。使用本地 Clash 格式规则集时可用 `expand=true` 避免生成不可下载的客户端地址。
- **客户端选项**　`targets` 下的 `mihomo` 对应 `clash` 和 `clashr`，其余键为 `surge`、`surfboard`、`loon`、`stash`、`quan`、`quanx`、`mellow`、`singbox`。各目标可用 `base` 指定基础模板。Mihomo 还支持 `prefer-providers`、`provider-health-check`（含 `url` 和 `interval`），Surge 支持 `prefer-policy-path` 和 `minimum-version`。显式关闭原生订阅会要求后端解析。

### 继承公共模板并覆盖个人设置

将[公共策略](base/config/example_policy.yml)和[个人覆盖文件](base/config/example_policy_personal.yml)一起放到实例的 `base/` 目录。沿用上面的请求，把 `config` 改成 `base/example_policy_personal.yml`，订阅地址仍只通过请求的 `url` 传入。生成结果会把 `auto` 改名为“我的自动选择”，并在公共策略的规则前插入 `DOMAIN,example.org,我的自动选择`。

也可以只写差异，用绝对 HTTP(S) 地址引用另一份策略。

```yaml
extends: https://example.com/public-policy.yaml
overrides:
  groups:
    - id: auto
      name: 我的自动选择
  rules:
    prepend:
      - domain: example.org
        policy: auto
```

- 覆盖文件必须同时提供 `extends` 和非空的 `overrides`。可同时省略 `apiVersion` 和 `kind`。父文档可以是另一层覆盖，最终必须指向完整的 `sce/v1` 策略。
- `groups` 只按已有 ID 调整显示名。其他组和规则对它的引用随之更新。同层改名同时生效，可互换名称。重复 ID、未知 ID、组间重名或显式指定的组名与生成的本地节点重名会被拒绝。
- 完整策略和继承策略都会检查最终导出的本地节点名。与策略组或内置动作同名时拒绝生成。Stash 仍会为与未改名组冲突的节点自动加后缀。Mihomo 保留 `DIRECT`、`REJECT`、`REJECT-DROP`、`COMPATIBLE`、`PASS`、`PASS-RULE`，允许自定义 `GLOBAL` 组，但节点不能占用该名。远程 Provider 内的节点名只有客户端更新后才能确定。
- `rules.prepend` 接受规则来源或精确域名，不允许 `final`。各层内部保持书写顺序，个人层优先，然后是父层，最后是公共策略原有规则。客户端基础模板原有规则的顺序不变。完整策略的 `rules` 也支持 `domain`，使用 ASCII 域名或 Punycode，不含通配符、端口、路径或末尾的点。精确域名不匹配子域，无需下载规则集。
- 父策略的 `targets` 和 `compatibility` 保持生效。覆盖文件不能放宽订阅下载限制。各层配置仍需由服务端读取。远程文件只能继承 HTTP(S) 地址。本地文件还可引用实例工作目录下允许读取的相对路径，路径以实例工作目录为准。
- 整条链含完整策略最多 8 份，共用 1 MiB 文档预算、65,536 个 YAML 节点及 `max_allowed_rulesets` 配额。循环、加载失败或校验失败时拒绝转换，不回退到默认模板。
- 使用 `explain=true` 或 `/inspect` 查看合并后的规则顺序。继承时 `policy_plan.override_layers` 和 `prepended_rules` 分别给出覆盖层数和前置规则总数。诊断只显示域名规则的类型与处理结果。

### 兼容策略

| 字段 | 默认值 | 其他选择 |
|---|---|---|
| `unsupported-group` | `error` | `skip` 可跳过无法导出的组。若产生悬空引用或没有剩余组，仍返回错误。 |
| `unsupported-node` | `skip` | `error` 在后端检测到来源解析失败或生成器过滤节点时拒绝生成。客户端自行下载的节点无法由后端逐个验证。 |
| `empty-group` | `fallback` | `error` 在实际导出的组没有成员和远程引用时拒绝生成。显式指定的 `DIRECT`、有效的组引用和客户端管理的远程资源都算成员。仅输出节点时不检查组。 |
| `approximate-mapping` | `warn` | `error` 拒绝已知的组类型替换和探测选项损失。因实际成员筛选而发生的单成员折叠还会在写文件或上传前复核。 |
| `server-side-subscription` | `allow` | `deny` 禁止后端下载节点订阅及导入来源列表。直链和内联数据可在本地解析，客户端仍可更新原生资源。此项不限制正常的策略文档、基础模板和规则下载。 |

示例选择了 `deny`。切换到需要后端下载订阅的目标时，使用直链或明确调整该选项。即使启用 `deny`，转换服务依然能看到请求中的订阅地址，请仅使用可信实例。

默认的空组处理沿用各目标原有行为，部分客户端会补入直连或全部节点。若不希望某个地区的节点全部失效后意外直连，请在完整策略的 `compatibility` 中设置 `empty-group: error`。预检能确定来源不匹配时会将提示升级为阻止生成。实际转换还会检查正则筛选、协议过滤和客户端特有的空组处理结果。该选项无法保证远程资源将来一定有可用节点。

新版策略拒绝 sing-box 无法引用的 `REJECT` 出站、与自动生成的 `GLOBAL` 同名的组、Mellow 无法表达的内置成员和组引用，以及 Stash、Mellow 的 `list=true`。这不改变传统入口的历史处理方式。

## 敏感信息和安全问题

不要在 Issue、PR、日志、截图、样例或复现数据中提交真实订阅 URL、节点凭据、Token、Cookie、私有主机名或其他秘密。使用 `example.com`、保留的测试网段和明确的占位符构造最小复现。

未修复的安全漏洞请通过 [GitHub 私密漏洞报告](https://github.com/Aethersailor/SubConverter-Extended/security/advisories/new) 提交，不要创建公开 Issue。
