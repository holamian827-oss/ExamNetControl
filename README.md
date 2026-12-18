# ExamNetControl — 学校电脑室考试网络控制系统

纯局域网运行的 Windows 10/11（64 位）考试网络控制系统，打包为两个独立的单文件 `.exe`（无需在学生机安装 .NET 运行库，无需外网服务）。

## 核心特性
- **零驱动、不改系统防火墙规则**：学生端使用 Windows 原生 **WFP 动态会话 (`FWPM_SESSION_FLAG_DYNAMIC`)** 独立子层过滤，不触碰 Windows Defender 防火墙全局配置。
- **崩溃 / 重启必恢复**：进程意外崩溃、被终止或电脑重启时，Windows 内核（BFE）自动回收全部规则；同时内置**教师端失联自动解锁**兜底（默认 60 秒）。
- **多机房隔离**：每个教室独立的 `教室编号 (RoomId)` + `通信密钥 (Secret)`，全链路 `HMAC-SHA256` 签名校验。
- **防普通学生关闭**：学生端以 `LocalSystem` Windows 系统服务开机自启，普通标准用户无法在任务管理器结束或停止服务；支持设置卸载/解锁管理员密码。
- **灵活控制**：支持全班一键锁定/解锁、单台锁定/放行/恢复跟随、白名单实时下发与 `.txt` 模板导入导出。

---

## 一、编译与打包（仅在开发机执行一次）

1. 安装 **.NET 8 SDK**（x64）：
   ```powershell
   winget install Microsoft.DotNet.SDK.8
   ```
   或从微软官网下载：https://dotnet.microsoft.com/download/dotnet/8.0
2. 安装完成后**重新打开** PowerShell，进入 `ExamNetControl` 目录运行：
   ```powershell
   .\build.ps1
   ```
3. 打包完成后，在 `dist\` 目录获得两个独立文件：
   - `ExamNetTeacher.exe`（教师端）
   - `ExamNetStudent.exe`（学生端）

---

## 二、部署步骤

### 1. 教师机部署
1. 将 `ExamNetTeacher.exe` 复制到教师机任意目录（例如 `D:\ExamNet\`），双击运行。
2. 首次启动时，若 Windows 防火墙弹出提示，请勾选 **专用网络/域网络** 并点击 **允许访问**（需放行 TCP `45679` 和 UDP `45678`）。
   - 如需手动放行（管理员 PowerShell）：
     ```powershell
     netsh advfirewall firewall add rule name="ExamNetTeacher-TCP" dir=in action=allow protocol=TCP localport=45679
     netsh advfirewall firewall add rule name="ExamNetTeacher-UDP" dir=in action=allow protocol=UDP localport=45678
     ```
3. 点击 **系统设置 / 导出配置**：
   - 修改本教室的 **教室编号**（如 `room-101`、`room-102`）和 **通信密钥**（建议点击“随机”）。
   - 可选填写 **学生端卸载/解锁密码**（如 `teacher123`）。
   - 若机房禁止 UDP 广播或教师机与学生机跨网段，请填写 **固定教师端 IP**。
   - 点击 **导出 student-config.json** 并点击 **保存设置**。

### 2. 学生机部署（在解除还原卡/冰点保护后执行）
将 `ExamNetStudent.exe` 和导出的 `student-config.json` 放到学生机同一目录（如 U 盘或同传目录），以 **管理员身份** 打开命令行执行：

```cmd
ExamNetStudent.exe --install --config student-config.json
```

程序会自动：
- 复制自身到 `C:\Program Files\ExamNetControl\ExamNetStudent.exe`
- 保存配置到 `C:\ProgramData\ExamNetControl\student-config.json`
- 注册为开机自启 Windows 服务 `ExamNetStudentService`（`LocalSystem` 权限，崩溃自动重启）并立即启动

安装完成后重新开启还原卡保护即可。

---

## 三、常用运维命令（学生机管理员运行）

```cmd
:: 查看服务状态
ExamNetStudent.exe --status

:: 紧急解锁（立即停止服务并恢复网络）
ExamNetStudent.exe --unlock --password 你的密码

:: 卸载学生端服务
ExamNetStudent.exe --uninstall --password 你的密码

:: 前台调试模式（用于本机测试，查看日志输出）
ExamNetStudent.exe --run-console
```

---

## 四、常见问题与注意事项
1. **白名单与 HTTPS 路径**：HTTPS 加密了 URL 路径，系统仅支持**域名级**放行。如果粘贴了 `https://example.com/exam`，程序会自动提取 `example.com`。
2. **多台机房学生机时间差**：通信签名允许最多 **10 分钟** 的时钟偏差，请尽量保持教师机与学生机系统时间接近。
3. **局域网内网始终放行**：`127.0.0.0/8`、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`169.254.0.0/16`、`fc00::/7`、`fe80::/10` 以及已连接的教师机 IP 默认永久放行。
4. **学生机没有出现在列表中**：
   - 检查双方 `RoomId` 与 `SharedSecret` 是否一致。
   - 检查教师机是否放行了 TCP `45679` 端口。
   - 如果机房交换机禁用了 UDP 广播，请在导出配置时填写 **固定教师端 IP**。
