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

使用 PREF_PATH 指向程序包内的专用目录时，例如 tenant\pref.ini，更新时也要使用相同设置。更新器会保留该目录中的常规文件，包括相对路径的模板和统计数据。请将它作为私有配置目录，不要与程序、系统文件或其他应用共用。程序包外的偏好文件仍在原处使用，不会复制进程序目录。

程序根目录中散放的自定义模板、规则、脚本、隐藏文件及用户目录会保留在原相对路径，无需调整 PREF_PATH 或手动搬移数据。这些常规文件可超过 32 MiB，更新器采用流式复制。根目录的程序、启动器、更新器、运行库（包括 .exe 和 .dll）及构建元数据由新包提供。请使用独立的便携版目录，不要与其他应用共用。

切换前请停止服务并确认备份完成。切换时以当前版本的用户文件、profiles、generate.ini、gistconf.ini、统计目录和缓存为准。已删除的文件不会从回退目录恢复，缓存保留原修改时间。自定义资源遇到链接、特殊文件或无法安全处理的冲突时会停止切换。

v1.16.1 更新器复制旧版受管文件时，单个文件超过 32 MiB 就会停止。此时尚未启动新版程序，安装目录和原始统计仍在。新版更新器支持 stats、base\stats 及专用配置目录下 stats 中的 statistics-v2-a.bin 和 statistics-v2-b.bin，会校验大检查点的文件头、长度和校验和，最大有效载荷为 128 MiB。base 中的一般资源和其他受管统计文件仍限单文件 32 MiB。

若已有大统计检查点，可直接使用新版更新器完成首次升级。在 v2 已发布为最新稳定版后，下载同平台和架构的 v2 便携包，核对发布摘要，解压到原程序目录旁的 v2-tools 目录。保留原有 PREF_PATH，从原程序目录的父目录执行以下命令，按实际名称替换路径。

  & '.\v2-tools\SubConverter-Extended\subconverter-update.exe' apply --root '.\SubConverter-Extended'

命令沿用原更新设置下载并校验最新稳定版，退出码 10 表示切换完成。无需清空统计或覆盖原安装目录。回退至 v1.16.1 后若仍有大检查点，再次升级时沿用这条命令。

如需回退，使用同一份外置更新器。

  & '.\v2-tools\SubConverter-Extended\subconverter-update.exe' rollback --root '.\SubConverter-Extended'

如果切换时断电，即使原程序目录暂时不存在，也请保留外置更新器和持久更新目录，从同一个父目录执行恢复命令。外置更新器没有运行原目录中的 update.ps1，recover.ps1 可能不存在或仍指向旧版。

  & '.\v2-tools\SubConverter-Extended\subconverter-update.exe' recover --root '.\SubConverter-Extended'

v1.16.1 更新器安装后的启动校验限时 45 秒，其中首次资源迁移最多 30 秒，超时会停止迁移并回退。

由新版更新器回退至官方 v1.16.1 时，旧程序先读取实际偏好并验证启动条件，不会执行生成项、启动定时任务或累计启动统计。读取偏好仍可能按原设置访问远程导入或规则。HTTP 健康、版本和转换检查使用临时配置。若实际偏好无法加载，自动恢复新版目录。发生中断时，若已由旧版恢复程序接管，则仍沿用该旧版本的验证行为。

回退会保留当前自建资源的修改、删除和恢复默认的操作。如果回退目标的同名文件也是不同的自定义版本，更新器会先将该旧副本另存到持久更新目录的 previous-resources-* 子目录，并在更新日志中记录位置。更新前仍应保留程序目录、持久更新目录和外部资源的独立备份。

持久更新数据保存在 SubConverter-Extended.update 目录。该目录与 SubConverter-Extended 程序目录位于同一父目录。移动便携版时，需要同时移动这两个目录。

如果目录切换被系统断电中断，程序目录可能暂时不可见。不要删除 SubConverter-Extended.update。运行以下命令：

  powershell -NoProfile -ExecutionPolicy Bypass -File .\SubConverter-Extended.update\recover.ps1

恢复脚本验证事务两侧的 BUILD-INFO.json 和运行行为，只接受能够确认身份的程序目录。恢复失败时，停止更新并保留 SubConverter-Extended.update 以便排查。
