SubConverter-Extended Windows 便携版自动更新

更新来源固定为本项目的最新稳定 GitHub Release。更新器会依次尝试内置公共反向代理和 GitHub 直连，并验证仓库、稳定版本、平台、架构、文件大小、SHA-256 与 BUILD-INFO.json。

PowerShell 命令：

  .\update.ps1 status
  .\update.ps1 check
  .\update.ps1 apply
  .\update.ps1 rollback

也可以使用 update.bat 执行相同命令。

启用自动检查和自动安装：

  .\update.ps1 enable-auto

禁用自动安装：

  .\update.ps1 disable-auto

选择更新连接模式：

  .\update.ps1 set-proxy auto
  .\update.ps1 set-proxy gh-proxy
  .\update.ps1 set-proxy yylx
  .\update.ps1 set-proxy direct

默认不自动检查或安装。执行 enable-auto 后，start.ps1 和 start.bat 会在主程序启动前检查稳定 Release；有新版时，更新器先在独立端口验证候选程序，再切换程序目录。升级会继承 pref.toml、pref.yml、pref.yaml、pref.ini、generate.ini、gistconf.ini、profiles、cache，以及默认的 stats 或 base\stats 目录。更新期间不要同时启动主程序。

从 v1.16.1 使用随包更新器升级到 v2 时，base\ 下新增和修改过的常规文件会随原目录迁移，包括自定义模板、规则、脚本、静态站点和相对路径统计数据。无需改动现有相对路径。未修改的出厂资源采用新版本。请保留包内的 BASE-RESOURCES.json，后续更新需要这份出厂清单。

额外迁移的本地资源只支持每个文件不超过 32 MiB 的常规文件。遇到符号链接、特殊文件或无法安全处理的冲突时，更新会中止并保留原版本。大文件和外部程序建议放在便携包之外，按相应配置引用。

v1.16.1 更新器的安装后启动校验限时 45 秒。首次迁移最多使用其中 30 秒，超时则停止迁移，由旧更新器回滚。若资源较多或存储较慢，可先把大文件移到外部受信任的目录，并调整相应路径。

由新版更新器回退至官方 v1.16.1 时，旧程序先读取实际偏好并验证启动条件，不会执行生成项、启动定时任务或累计启动统计。读取偏好仍可能按原设置访问远程导入或规则。HTTP 健康、版本和转换检查使用临时配置。若实际偏好无法加载，自动恢复新版目录。发生中断时，若已由旧版恢复程序接管，则仍沿用该旧版本的验证行为。

回退会保留当前自建资源的修改、删除和恢复默认的操作。如果回退目标的同名文件也是不同的自定义版本，更新器会先将该旧副本另存到持久更新目录的 previous-resources-* 子目录，并在更新日志中记录位置。更新前仍应保留程序目录、持久更新目录和外部资源的独立备份。

持久更新数据保存在 SubConverter-Extended.update 目录。该目录与 SubConverter-Extended 程序目录位于同一父目录。移动便携版时，需要同时移动这两个目录。

如果目录切换被系统断电中断，程序目录可能暂时不可见。不要删除 SubConverter-Extended.update。运行以下命令：

  powershell -NoProfile -ExecutionPolicy Bypass -File .\SubConverter-Extended.update\recover.ps1

恢复脚本验证事务两侧的 BUILD-INFO.json 和运行行为，只接受能够确认身份的程序目录。恢复失败时，停止更新并保留 SubConverter-Extended.update 以便排查。
