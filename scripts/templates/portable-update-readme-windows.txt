SubConverter-Extended 便携版更新说明

请从安装目录运行 start.bat 或 start.ps1。保留安装目录和同级的“安装目录名.update”目录。根目录入口选择要启动的程序。实际程序和配套库位于 SCE-RUNTIME 或 .update 下的版本目录中，请勿单独启动或覆盖其中的文件。

新版的主程序入口是 sce.exe，更新器是 sce-update.exe。旧版升级需要包中保留的兼容入口，请勿删除。使用 v1.16.2 启动器的安装请继续使用原有启动和更新脚本。

旧版首次升级

已启用自动安装的正式版照常启动即可。使用 v1.16.2 启动器的安装继续沿用原有版本目录。其他旧版首次更新时，旧更新器会先复制部分文件并交换目录。旧更新器结束后，第一次从原安装路径启动或执行新更新命令（含 status）会还原原始数据目录、保存旧程序，并完成版本选择。此后升级和回滚只切换程序。

如需手动更新，请先停止服务，备份安装目录及其 .update 目录。关闭占用安装目录的窗口，打开 PowerShell，从安装目录外执行。

  & "D:\Apps\SubConverter-Extended\update.bat" apply
  & "D:\Apps\SubConverter-Extended\start.bat"

apply 或 rollback 返回 10 表示已切换，返回 0 表示无需切换。首次更新期间请等原路径启动完成再编辑配置。旧更新器交换目录后至首次接管前，对临时副本的编辑保存在 .update/first-update-copy 中，不会自动合并到原始数据。请按需核对，勿把该目录整体覆盖回安装目录。

旧更新器无法继续时

旧平铺更新器在运行候选程序前可能因单个文件超过 32 MiB、旧包大小上限或文件系统限制而失败。请保留用户数据，停止服务，将新包解压到独立位置。在新包目录对原安装目录执行下列命令。该操作仍会从本项目最新稳定 Release 下载并校验程序。发现自定义启动脚本时会停止接管并保留原文件。

  .\sce-update.exe apply --root "D:\Apps\SubConverter-Extended"

日常使用

使用与服务相同的账号执行。更新和回滚前请停止服务。以下命令针对正式版。开发构建不会自动切换到稳定版。

  .\update.ps1 status
  .\update.ps1 check
  .\update.ps1 apply
  .\update.ps1 rollback

回滚只恢复上一个程序版本，保留现有偏好、模板、统计及其他用户文件。默认关闭自动更新。开启后，启动脚本会在服务启动前检查稳定版。更新器校验发行身份和文件摘要，使用独立端口验证程序，再原子切换 active.json。

  .\update.ps1 enable-auto
  .\update.ps1 disable-auto

选择更新网络路径

  .\update.ps1 set-proxy auto
  .\update.ps1 set-proxy gh-proxy
  .\update.ps1 set-proxy yylx
  .\update.ps1 set-proxy direct

恢复

安装中断时，先从原安装路径执行 .\update.ps1 recover，再用 status 核对。若入口暂时不可用，可以从独立的新包目录执行下列命令。

  .\sce-update.exe recover --root "D:\Apps\SubConverter-Extended"

旧更新器尚未完成目录交换时，优先使用原 .update 目录下的恢复工具。保留 active.json、handoff.json、pending.json、switch.json、versions、original-launchers 和其他事务文件。
