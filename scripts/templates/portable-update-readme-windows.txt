SubConverter-Extended 便携版更新说明

从安装目录运行 start.bat 或 start.ps1。保留安装目录及其同级的 .update 目录。用户偏好、模板、规则、脚本、缓存、统计和生成文件仍保留在原位置。程序包的 SCE-RUNTIME 是初始运行版本，也供已安装的 v1.16.2 启动器读取。

旧版首次升级

• 已使用 v1.16.2 版本目录的安装继续用原来的启动和更新命令。
• 从平铺版本（含 v1.16.1）迁移时，先备份自定义文件并停止服务。将新便携包解压到独立目录，保留原安装目录。在包含目标版本的新稳定版已经发布后，从新目录运行下面的命令。它会查询最新稳定版并下载匹配的发行包。

  .\subconverter-update.exe apply --root "D:\Apps\SubConverter-Extended"

只允许接管已识别的官方启动脚本。发现自定义启动器、未完成的旧事务或身份不一致时，保留原文件并检查报错。旧平铺更新器会在运行新程序前复制部分用户文件，可能遗漏自定义资源或拒绝大文件。不要删除统计文件来规避错误，也不要把新包直接覆盖到旧目录。

通过外置更新器首次接管后，请始终使用 start.bat 或 start.ps1 启动。为保留回滚能力，原平铺主程序仍在原位，直接运行该旧文件会绕过已选版本。

日常使用

使用与服务相同的账号执行。安装或回滚前请先停止服务。检查与应用针对本项目稳定 Release。未发布的开发分支不能通过此入口更新。

  .\update.ps1 status
  .\update.ps1 check
  .\update.ps1 apply
  .\update.ps1 rollback

回滚只恢复上一个程序版本。不会回滚期间修改的用户配置或统计。发布失败或新旧配置存在差异时，检查当前生效的版本和服务日志。

默认关闭自动更新。开启后，启动器在服务启动前执行检查。更新器校验发行身份和文件摘要，在独立端口验证候选程序，再原子切换 active.json。

  .\update.ps1 enable-auto
  .\update.ps1 disable-auto

选择更新网络路径

  .\update.ps1 set-proxy auto
  .\update.ps1 set-proxy gh-proxy
  .\update.ps1 set-proxy yylx
  .\update.ps1 set-proxy direct

恢复

常规切换被中断时，重新启动前先执行 .\update.ps1 status 核对当前选择。首次接管中断时可使用 .\update.ps1 recover。若旧启动脚本仍在，请从新包目录执行 .\subconverter-update.exe recover --root "D:\Apps\SubConverter-Extended"。不要手动删除 active.json、switch.json、versions、original-launchers 或其他事务文件。如果尚有旧版 pending.json 或 adoption.json，请先用对应的旧版恢复工具完成恢复。
