# ExamNetControl — 学校电脑室考试网络控制系统 (v1.1.1)

纯局域网运行的 Windows 10/11（64 位）考试网络控制系统，打包为两个独立的单文件 `.exe`（无需在学生机安装 .NET 运行库，无需外网服务）。

## v1.1.1 核心特性
- **真 TLS SNI + HTTP Host 域名过滤（默认 WinDivert 引擎）**：
  - 内嵌官方签名 `WinDivert 2.2.2`（`WinDivert.dll` + `WinDivert64.sys`），运行时自动释放到安装目录，保持单文件部署。
  - **彻底免疫 CDN IP 漂移**：按首包 TLS `ClientHello` SNI（支持 Chrome ML-KEM 大包分片重组与 TCP 重传去重）与 HTTP `Host` 实时判定，自动拦截外网 UDP 443 (QUIC) 强制走 TCP TLS，未命中白名单直接回 `TCP RST` 秒拒（并同步切断锁定前已建立的外网长连接）。
  - **支持通配符与非标准端口**：支持 `*.luogu.com.cn`、`*.edu.cn` 及自定义端口网站（如 `https://oj.edu.cn:8888`）；中途修改白名单时**不中断仍在白名单中的活跃连接**。
  - **内网零损耗 + 热路径零阻塞**：环回与全部私有网段在内核层直接跳过；网卡 DNS 扫描与流表清理独立在后台定时运行。
  - **全面放行 DNS (端口 53)**：动态扫描网卡全部系统 DNS 服务器 + 常用公共 DNS（仅放行 53 端口，不放行 443 防 DoH 绕过）。
- **WFP 动态会话自动兜底**：若个别机器因杀软策略拦截驱动加载，自动降级为 Windows 原生 **WFP 动态会话 (`FWPM_SESSION_FLAG_DYNAMIC`)** 独立子层过滤，不改系统原有防火墙规则。
- **崩溃 / 重启必恢复**：WinDivert 句柄关闭或 WFP 动态会话断开时，系统瞬间自动放行全部流量；同时内置**教师端失联自动解锁**看门狗（默认 60 秒，可调）。
- **大机房同传与安全加固**：
  - **原生兼容母盘同传 / 还原卡克隆**：`StudentId` 不写入配置文件，运行时按当前计算机名 + 物理网卡 MAC 动态生成，克隆 60–100 台学生机绝不冲突。
  - **Challenge-Response 会话密钥**：每次连接由教师端下发随机 Challenge 派生会话密钥 + 单调递增序号，**完全免疫老旧机房主板电池没电导致的时间偏差**。
  - **配置文件权限锁定**：`--install` 自动用 `icacls` 移除 `C:\ProgramData\ExamNetControl` 的普通用户读取权限（仅 `SYSTEM` 与管理员可读），防止学生偷看通信密钥。
  - **教师端防双开 + 考试掉线提醒**：单实例 Mutex 防止重复打开报错；锁定期间若有学生机断线/拔网线，顶部红色警报条高亮 + 声音提醒。

---

## 一、编译与打包（开发机）

1. 安装 **.NET 8 SDK**（x64）：
   ```powershell
   winget install Microsoft.DotNet.SDK.8
   ```
2. 重新打开 PowerShell，进入 `ExamNetControl` 目录运行：
   ```powershell
   .\build.ps1
   ```
3. 产物生成在 `dist\` 目录：`ExamNetTeacher.exe` 和 `ExamNetStudent.exe`。

---

## 二、部署步骤

### 1. 教师机部署
1. 复制 `ExamNetTeacher.exe` 到教师机任意目录双击运行。
2. 首次启动允许 Windows 防火墙放行 TCP `45679` 和 UDP `45678`（或管理员运行）：
   ```powershell
   netsh advfirewall firewall add rule name="ExamNetTeacher-TCP" dir=in action=allow protocol=TCP localport=45679
   netsh advfirewall firewall add rule name="ExamNetTeacher-UDP" dir=in action=allow protocol=UDP localport=45678
   ```
3. 点击 **系统设置 / 导出配置**，设好本教室的 **教室编号**、**通信密钥**（建议点“随机”），可选设 **学生端卸载/解锁密码**，点击 **导出 student-config.json** 并保存。

### 2. 学生机部署（解除还原卡保护后执行）
将 `ExamNetStudent.exe` 与 `student-config.json` 放同一目录，以 **管理员身份** 运行：

```cmd
ExamNetStudent.exe --install --config student-config.json
```

> **杀软提示**：如果机房安装了 360 / 火绒 / 腾讯电脑管家等安全软件，建议在开启还原卡前将 `C:\Program Files\ExamNetControl\` 加入信任白名单，避免拦截 `WinDivert64.sys`（即使被拦截也会自动降级到 WFP，但加信任可享受完整 SNI + 通配符体验）。

---

## 三、常用运维命令（学生机管理员运行）

```cmd
:: 查看服务状态
ExamNetStudent.exe --status

:: 自检 WinDivert 过滤语法、TLS SNI / HTTP Host 解析与通配符匹配
ExamNetStudent.exe --selftest

:: 紧急解锁（立即停止服务并恢复网络）
ExamNetStudent.exe --unlock --password 你的密码

:: 卸载学生端服务
ExamNetStudent.exe --uninstall --password 你的密码

:: 前台调试模式
ExamNetStudent.exe --run-console
```

---

## 四、第三方组件说明
本项目内嵌官方签名版 [WinDivert 2.2.2](https://github.com/basil00/Divert)（LGPLv3 / GPLv2 双协议），详见 [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt)。
