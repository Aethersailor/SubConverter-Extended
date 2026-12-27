SubConverter-Extended 便携版自动更新

更新来源固定为本项目的最新稳定 GitHub Release。更新器会依次尝试内置公共反向代理和 GitHub 直连，并验证仓库、稳定版本、平台、架构、文件大小、SHA-256 与 BUILD-INFO.json。

Linux 命令：

  ./update.sh status
  ./update.sh check
  ./update.sh apply
  ./update.sh rollback

启用自动检查和自动安装：

  ./update.sh enable-auto

禁用自动安装：

  ./update.sh disable-auto

选择更新连接模式：

  ./update.sh set-proxy auto
  ./update.sh set-proxy gh-proxy
  ./update.sh set-proxy yylx
  ./update.sh set-proxy direct

程序与用户数据

继续使用原安装路径和 start.sh。默认关闭自动更新。启用后，启动器会先检查稳定版。请用平时运行服务的账号安装和更新。更新前请备份安装目录和同级的 SubConverter-Extended.update。程序运行时切换版本不会改变当前进程，下次启动才会使用选中的版本。

安装根目录始终是用户目录。base、profiles、规则、模板、脚本、静态资源、缓存和统计都留在原处。PREF_PATH 继续支持相对安装根目录的路径和绝对路径。配置中的相对文件路径按偏好文件所在目录解析。程序切换不会清空统计，也不会用旧快照恢复已经删除的文件。

全新安装随附 SCE-RUNTIME。后续版本保存在同级更新目录的 versions 子目录，active.json 一次记录当前和上一个程序。更新器在隔离目录内用临时配置检查版本、健康和转换结果，验证通过才切换。它不检查用户的远端订阅和脚本。请在实际启动后核对 /version 和常用订阅。安装根的 BUILD-INFO.json 标识最初的安装包，当前选中的版本请用 ./update.sh status 查看。

仅把自定义文件放在自己的目录或原有 base 下。保留程序入口、原始出厂清单、SCE-RUNTIME、原有运行库及持久更新目录，不要将业务数据放入版本目录。从 v1 接管后，sce-origin 是回退用的原程序。应用读取模板时优先保留手动改过的文件，未修改的出厂资源和新增资源可从当前版本读取。

从 v1.16.1 首次升级

现有自动升级入口继续可用。旧更新器会先复制部分受管文件并交换目录。第一次运行新版启动器或更新命令时，会把原始安装目录本身放回原路径，安装固定引导程序，并登记新旧版本。若手动运行了旧更新器，请在修改任何文件前先运行 ./update.sh status 完成这一步。旧更新器产生的临时目录保留在同级更新目录内，不作为用户数据源。不要在首次切换中途移动目录。

如果旧更新器因单个受管文件超过 32 MiB 等原因拒绝升级，它尚未执行新程序。保留原文件和统计。在最新稳定版为 v1.16.2 或更新版本时，校验同平台和架构的便携包，在原程序目录旁单独解压到 update-tools。停服后从原程序目录的父目录执行以下命令，按实际安装名称替换路径。

  ./update-tools/SubConverter-Extended/subconverter-update apply --root './SubConverter-Extended'

外置更新器会按原更新设置下载并校验最新稳定版，在原目录安装引导程序。已接管的目录即使回退到 v1，也可继续使用原来的 ./update.sh apply 升级，无需再使用外置工具。

回退和中断恢复

  ./update.sh disable-auto
  ./update.sh rollback
  ./update.sh recover

apply 或 rollback 返回退出码 10 表示已完成切换。自动启动流程会重新进入选中的版本。连续执行 rollback 会在最近两个版本间来回切换，始终使用同一份当前数据。若切换后自行修改了偏好或模板，请确保目标版本也支持这些设置。

首次接管被断电中断时，请保留同级更新目录。若原入口暂时不可见，可从原程序目录的父目录执行以下命令。

  ./update-tools/SubConverter-Extended/subconverter-update recover --root './SubConverter-Extended'

恢复失败时保留现场，勿覆盖安装目录或删除更新状态。若需迁移到其他位置，应先完成恢复，再一同移动安装目录和持久更新目录。自定义的绝对路径需另行核对。

外部规则与模板

自定义本地配置、规则和模板可以放在程序目录之外。请先在主配置中明确指定受信任目录。以 /volume1/subconverter-custom 为例，在 base/pref.toml 中设置：

  [common]
  base_path = "/volume1/subconverter-custom"

  [template]
  template_path = "/volume1/subconverter-custom/templates"

base_path 是本地资源的信任根，不是路径前缀，不会自动改变 clash_rule_base 等配置项的路径。保留默认的 base/all_base.tpl 等设置即可继续使用便携包自带的模板，无需复制到外部目录，也无需自行跟进这些内置文件。

外部 INI 中可以用绝对路径引用自定义规则和基础模板，例如：

  [custom]
  enable_rule_generator=true
  overwrite_original_rules=true
  ruleset=DIRECT,/volume1/subconverter-custom/rules/custom.list
  clash_rule_base=/volume1/subconverter-custom/templates/custom.yaml

config= 参数也可指向该受信任目录中的配置文件。作为 URL 查询参数时，需要对文件路径进行 URL 编码。本地相对路径相对于主配置文件所在目录解析，不相对于外部 INI 所在目录解析。默认 Linux 启动器使用程序目录下的 base/pref.toml。

template_path 单独限制模板 include 的读取范围。设置后，相对 include 名称从该目录解析。未设置时，include 仍受主配置工作目录限制。public/strict 的公开请求还必须通过已有的受信任目录检查。路径校验使用真实路径，符号链接和 .. 不能绕过配置的边界。仅信任专用资源目录，不要把 / 或整个卷设为信任根。

明确指定的本地规则集不存在、不可读或越界时，转换会返回错误，并在日志中记录 RULESET_LOCAL_SOURCE_UNAVAILABLE，不再成功返回缺少这些规则的配置。远程规则下载失败沿用原有处理方式。
