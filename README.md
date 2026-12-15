<div align="center">

# Grok Register + Live Panel

Based on [AaronL725/grok-register](https://github.com/AaronL725/grok-register) (MIT).

批量注册 Grok 账号（Camoufox）+ Web 监控面板  
启停 / 并发 / ASN 黑名单 / 1h·3h·12h 成功率 / **Token 鉴权**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)
![Stars](https://img.shields.io/github/stars/lij768423-svg/grok-register-panel?style=flat)

**仓库：** https://github.com/lij768423-svg/grok-register-panel

</div>

---

> **声明：** 仅供自动化流程研究、自有环境联调与个人学习。请遵守 xAI / 邮箱 / 代理服务商条款与当地法律，勿用于未授权批量滥用。

## 功能一览

| 能力 | 说明 |
|------|------|
| 注册全链路 | 邮箱 OTP → 资料页 → Turnstile → SSO → Device / OAuth → 写入 CPA / Grok2API |
| 多邮箱后端 | Cloudflare Worker 邮、DuckMail、YYDS、MailNest、CloudMail 等 |
| 反检测浏览器 | [Camoufox](https://camoufox.com/)（Gecko 层指纹） |
| 出口预检 | 启动前解析出口 IP / ASN，命中黑名单直接换口 |
| 风控早停 | `botFlagSource=1` + `policy=deny` 时跳过后续 OAuth，避免无效重试 |
| BFS 检测 | access_token/SSO JWT 的 `bfs` 风控 claim 检测；注册自动标记 + 面板扫描 CPA/Grok2API 目录 |
| 编排器 | 多轮 batch、风控满 N 暂停、ASN 自动扩黑；规则写入 JSON 状态，不修改源码 |
| **Live 面板** | 启停、并发、再跑 N、黑名单、时段成功率和账号补录；操作 API 需 `MONITOR_TOKEN` |
| 外部代理池 | 面板单条/批量导入、去重、探活、启停、删除；记录出口 IP、ASN、延迟和冷却状态 |
| 邮箱域名池 | 自有域名/子域名导入、provider 绑定、连续拒绝阈值、自动拉黑、活跃数限制和手动重置 |
| 服务端邮件清理 | 面板一键/定时删除自建邮箱服务 N 小时前的历史邮件，防止 D1 涨满并压低每日行读取配额消耗（默认保留 1 小时、每小时一次） |
| 失败恢复 | 待处理 SSO / accounts 文本补录 CPA，跳过已有账号，成功后自动出队 |
| 安全存储 | 代理、账号、SSO、日志、auth 与运行状态默认使用 owner-only 权限 |

## 界面预览

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/dashboard-dark.png">
  <img alt="Grok Register 注册控制台" src="docs/screenshots/dashboard-light.png">
</picture>

控制台集中展示任务参数、批次进度、时段成功率、账号补录和黑名单状态；图片会跟随 GitHub 的深浅主题自动切换。

## 架构示意

```text
┌─────────────────┐     HTTP proxy      ┌──────────────────┐
│  Camoufox 注册机 │ ──────────────────► │ 本地代理 mixed 口 │
│  (多 worker)     │   127.0.0.1:79xx    │ (可选链式 dialer) │
└────────┬────────┘                     └────────┬─────────┘
         │                                        │
         │ SSO / Device Flow                      ▼
         ▼                                 住宅出口 / 其它出口
   cpa_auth/ · grok2api_auth/
         │
         ▼
┌─────────────────┐
│ webui/monitor   │  读 log/register_results.jsonl · CPA 目录
│ :8787 Live 面板 │  启停 run_until_100 / run_batch_headless
│ + Bearer token  │  浏览器填「访问令牌」→ localStorage
└─────────────────┘
```

说明：**注册机本身只配置一层 HTTP 代理 URL**。若需要「先节点再家宽」等链式出口，在代理客户端（如 mihomo `dialer-proxy`）配置，对注册机透明。

## 快速开始

### 环境

- Python 3.10+
- 能访问注册页、临时邮箱 API、`auth.x.ai` 的网络

| 平台 | 支持状态 | 批处理启动方式 |
|------|----------|----------------|
| Linux | 正式支持 | 有显示会话时直启；无显示时面板自动调用 `xvfb-run` |
| macOS | 正式支持 | 直接使用本机显示会话，不依赖 Xvfb |
| Windows | 实验性 | 已兼容虚拟环境路径与面板进程启停；浏览器批处理链路仍需自行验证 |

Linux 容器必须保留 procfs（通常为默认的 `/proc` 挂载），面板依赖它读取并安全停止
当前项目的任务进程。

### 安装

```bash
git clone https://github.com/lij768423-svg/grok-register-panel.git
cd grok-register-panel

python3 -m venv .venv
source .venv/bin/activate          # Linux / macOS
# Windows PowerShell: .venv\Scripts\Activate.ps1

pip install -r requirements.txt
python -m camoufox fetch           # 必须：下载浏览器引擎（约数百 MB）

cp config.example.json config.json
# 编辑 config.json：邮箱、proxy、cpa_auth_dir 等
```

> `pip install` 只装 Python 依赖；**不执行 `camoufox fetch` 无法启动浏览器**。

### 配置（`config.json`）

| 字段 | 说明 |
|------|------|
| `email_provider` | `cloudflare` / `duckmail` / `yyds` / `mailnest` / `cloudmail` / `moemail` |
| `defaultDomains` | 临时邮域名（如二级 CF 域） |
| `cloudflare_*` / `duckmail_*` 等 | 对应邮箱 API |
| `moemail_api_base` | MoeMail 站点根 URL，例如 `https://mail.example.com` |
| `moemail_api_key` | MoeMail OpenAPI 的 `X-API-Key` |
| `moemail_domain` | 可选固定域名；留空时自动读取 `/api/config` 的可用域名 |
| `moemail_expiry_ms` | `3600000` / `86400000` / `604800000` / `0`，分别为 1 小时、1 天、7 天、永久 |
| `proxy` | 默认 HTTP 代理，如 `http://127.0.0.1:7890` |
| `proxy_fallback_to_local` | 面板代理池无健康且启用代理时回退本地网络：`true` 用 `proxy`（留空则浏览器直连），默认 `false` |
| `proxies.txt` | 可选的旧版多行代理文件；未配置面板代理池时继续兼容 |
| `register_workers` | 并发浏览器数（建议先 2～3） |
| `register_count` | 单次目标数量 |
| `accounts_per_ip` | 每个真实出口最多完成的账号槽位；`0`=不限（只按连续失败换 IP）；成功和最终失败都计数 |
| `ip_failure_rotate_threshold` | 连续最终失败多少次后换 IP（始终生效），默认 `3` |
| `sso_wait_timeout` | SSO 总等待窗口，默认 `50` 秒，范围 `15-180` |
| `sso_poll_interval` | SSO Cookie 轮询间隔，默认 `0.5` 秒，范围 `0.2-2.0` |
| `sso_retry_count` | 自然跳转失败后推进 grok.com 的次数，默认 `3`，范围 `0-5` |
| `sso_retry_interval` | 两次 SSO 推进之间的间隔，默认 `6` 秒，范围 `3-30` |
| `cpa_auto_add` | 是否 SSO→OAuth 并写入 auth |
| `cpa_auth_dir` | 本地 CPA 目录（`xai-*.json`） |
| `grok2api_auth_dir` | 最新 Go 版 Grok2API 可导入的 `grok_build` OAuth JSON 目录 |
| `cpa_remote_url` / `cpa_management_key` | 远程 CPA Management API（可选） |
| `push_token` | 任务完成推送的 Bearer token（可选；也可用环境变量 `PUSH_TOKEN`） |

### 环境变量

| 变量 | 默认 | 说明 |
|------|------|------|
| `MONITOR_TOKEN` | （空） | **必设**：面板写接口鉴权；未设时 start/stop/control 一律 401 |
| `MONITOR_HOST` | `127.0.0.1` | 面板绑定地址；**绑定失败不会回退到 `0.0.0.0`** |
| `MONITOR_PORT` | `8787` | 面板端口 |
| `MONITOR_STOP_TASKS_ON_EXIT` | `1` | 关闭面板（Ctrl+C、SIGTERM、终端 SIGHUP）时同时停止注册任务；设为 `0` 才允许任务脱离面板继续运行 |
| `PANEL_INCLUDE_TAIL` | 本机 `1`，远程 `0` | 控制面板是否显示已脱敏日志尾部；可显式设为 `0`/`1` |
| `CPA_AUTH_DIR` | `./cpa_auth` | 编排器 / 面板统计 CPA 数量 |
| `BATCH_LOG` | 自动发现最新 `log/batch*.log` | 面板跟踪的日志 |
| `BLACKLIST_STATE_FILE` | `./log/blacklist_state.json` | 运行时 ASN 黑名单状态 |
| `GROK_BATCH_IDLE_TIMEOUT` | `360` | batch 子进程连续无输出多少秒后自动重建（最小 60 秒） |
| `GROK_BATCH_MAX_RESTARTS` | `8` | 单批发生驱动崩溃或卡死时最多自动恢复次数 |
| `GROK_PYTHON_BIN` | 项目 `.venv` 或当前解释器 | 可选：显式指定面板启动任务所用的 Python，支持项目外共享虚拟环境 |
| `GROK_USE_XVFB` | `auto` | `auto`：仅 Linux 无显示时启用；`1`：Linux 强制启用；`0`：直接启动 |
| `PROXY_POOL_STATE_FILE` | `./log/proxy_pool.json` | 外部代理池凭据、健康与冷却状态，文件权限 `0600` |
| `PROXY_NETWORK_COOLDOWN_SECONDS` | `90` | 运行时网络异常的短冷却秒数 |
| `PROXY_RISK_COOLDOWN_SECONDS` | `1800` | 注册风控后的长冷却秒数 |
| `EMAIL_PROVIDER_CONFIG_FILE` | `./config.json` | 面板邮箱服务配置文件；保存时保持 `0600` |
| `EMAIL_DOMAIN_POOL_STATE_FILE` | `./log/email_domain_pool.json` | 邮箱域名池状态与规则，文件权限 `0600` |

生成 token 示例：

```bash
# Linux / macOS
python3 -c "import secrets; print(secrets.token_urlsafe(24))"
```

### 跑起来

**A. Web 面板（推荐）**

```bash
source .venv/bin/activate         #非首次启动时先启动虚拟环境
export MONITOR_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"   # 必设，否则点启动会 401
export MONITOR_HOST=127.0.0.1         # 仅本机；局域网请改成具体网卡 IP
export MONITOR_PORT=8787
export CPA_AUTH_DIR=./cpa_auth

echo "面板 Token: $MONITOR_TOKEN"   #将输出的字符填写到web页面的访问令牌处

python webui/monitor.py
# 浏览器打开 http://127.0.0.1:8787/
```

从面板或编排器启动批处理时会自动选择运行方式：Linux 无 `DISPLAY` /
`WAYLAND_DISPLAY` 时使用 Xvfb，Linux 有显示以及 macOS/Windows 均直接启动。

1. 页面顶部 **控制** 区找到 **面板 Token** 输入框  
2. 填入与 `MONITOR_TOKEN` **相同**的字符串（自动写入 `localStorage`）  
3. 选择 IP 注册数量控制策略，设置 workers / batch 数量与对应阈值 → **启动**
4. 需要多出口时打开顶部 **代理池**，导入代理并等待检测完成
5. 打开顶部 **邮箱服务**，选择 provider、填写对应参数，保存后执行一次连接测试
6. 需要多个自有收信域名轮换时，再展开 **域名轮换 · 高级设置** 导入域名并保存规则

也可在控制台手动写入：

```js
localStorage.setItem('MONITOR_TOKEN', '你的长随机串')
location.reload()
```

若未填 token 点启动，会看到：

```text
unauthorized: set MONITOR_TOKEN and pass Authorization: Bearer <token>
```

这是预期行为，不是注册链路崩溃。

**B. 命令行单批**

```bash
# Linux 无头
xvfb-run -a python -u run_batch_headless.py 20 3
#                        数量↑        并发↑

# Linux 有显示 / macOS / Windows
python -u run_batch_headless.py 20 3
```

macOS 已有桌面环境，直接运行：

```bash
.venv/bin/python -u run_batch_headless.py 20 3
```

单批由独立监督进程运行。Playwright/Camoufox 驱动崩溃，或连续超过
`GROK_BATCH_IDLE_TIMEOUT` 没有输出时，监督进程会结束故障子进程并按原子进度文件
继续剩余数量；已经写入的账号、SSO 和 CPA 文件不会回滚。

**C. 编排器**

```bash
# 由面板写入 log/monitor_control.json（workers / add_count / risk_pause …）
python -u run_until_100.py
```

**D. GUI**

```bash
python grok_register_ttk.py
```

## Live 面板说明

### 控制

| 控件 | 作用 |
|------|------|
| **面板 Token** | 与环境变量 `MONITOR_TOKEN` 一致；启停/保存/重置黑名单必填 |
| 模式 Orch | 跑 `run_until_100.py` 多轮直到目标 CPA |
| 模式 单批 | 只跑一轮 `run_batch_headless` |
| workers | 并发浏览器 |
| batch 数量 | 单批账号数上限相关 |
| **再跑 N 个** | 从**当前** CPA 再注册 N 个（目标已满时点启动不会秒退） |
| 风控满 N 暂停 | 本轮注册风控达到 N 后停 batch 并分析 ASN |

### 鉴权约定

| 接口 | 鉴权 |
|------|------|
| `GET /` · `GET /api/health` | 可匿名；不返回运行数据 |
| `GET /api/status` · `/api/stats` · `/api/control` · `/api/blacklist` · `/api/recovery` · `/api/proxies` · `/api/email-domains` | 配置了 Token 后必须鉴权 |
| `POST /api/start` · `/api/stop` · `/api/control` · `/api/logs/cleanup` · `/api/blacklist/reset` · `/api/recovery/*` · `/api/proxies/*` · `/api/email-domains/*` | 必须 `Authorization: Bearer <MONITOR_TOKEN>` |
| `PATCH /api/proxies/{id}` · `DELETE /api/proxies/{id}` · `PATCH/DELETE /api/email-domains/{id}` | 必须 `Authorization: Bearer <MONITOR_TOKEN>` |

前端 `api()` 会从 Token 输入框 / `localStorage.MONITOR_TOKEN` / `window.MONITOR_TOKEN` 自动带头。

### 外部代理池

- 支持单条或批量粘贴 `http://user:pass@host:port`、`host:port:user:pass`，也兼容 HTTPS / SOCKS URL
- 支持粘贴整段 Base64 订阅文本，或通过面板“订阅地址”拉取 VLESS / VMess / Trojan / Hysteria2 / TUIC / Shadowsocks 节点（明文或 Base64 列表）；订阅 Token 只保存在本机 `log/proxy_subscription.json`（0600），接口和界面仅显示脱敏地址
- 高级协议节点按需由本机 `sing-box` 转成临时本地 HTTP 端点（查找顺序：`PROXY_SINGBOX_PATH`、`config.proxy_singbox_path`、`bin/sing-box`、`PATH`）；`proxy_protocol_backend=native-only` 可关闭该路径；进程缓存上限与空闲回收分别由 `proxy_runtime_cache_max`（默认 16）和 `proxy_runtime_idle_ttl_sec`（默认 120 秒）控制
- 导入时规范化并去重，随后后台并发探活；GET 接口轮询检测进度
- 明细采用服务端分页，每页可选 25 / 50 / 100 / 200 条；支持本页全选、跨页保留选择、批量检测和批量删除
- 一次检测超过 200 条时自动按每批最多 200 条顺序执行，例如 498 条会拆成 `200 + 200 + 98`
- API 和 UI 只返回脱敏端点及 `has_auth`，不会返回代理账号或密码
- worker 只选择“健康 + 启用”的条目，并在每个新账号创建浏览器前热加载一次
- 一个账号从注册、SSO 到 OAuth 始终固定同一代理，不会中途更换出口
- 静态代理网络异常进入短冷却、注册风控进入长冷却；动态 Resin 模板只淘汰当前 `{session}`，不会让整条模板失效
- 面板池已有条目但没有健康代理时任务会明确停止，不会绕过状态回退到旧文件
- `proxies.txt` 可从界面导入；只有面板池完全未配置时，worker 才直接兼容旧文件 / `config.proxy`

代理池不抓取、不分发公共代理，只管理操作者自己提供的外部代理。

macOS 从安装到 Resin、CPA、grok2api 导入的完整说明见
[docs/MAC_LOCAL_START.md](docs/MAC_LOCAL_START.md)。

#### 使用订阅出口（Resin / 机场订阅）

面板“外部代理池”支持直接填写订阅地址导入 VLESS / VMess / Trojan / Hysteria2 /
TUIC / Shadowsocks 节点；高级协议由本机 `sing-box` 按需转成本地 HTTP 端点，未安装
可将 `sing-box` 放到 `bin/sing-box` 或设置 `PROXY_SINGBOX_PATH`。Resin 的 HTTP
正向代理入口仍走原生路径，Camoufox/Firefox 不支持带用户名密码认证的 SOCKS5 代理，
因此 Resin 开启强制认证时必须使用 `http://`。
Resin 在远端服务器
仅监听 `127.0.0.1:2260` 时，可在本机先建立隧道：

```bash
ssh -N -L 2260:127.0.0.1:2260 ubuntu@服务器地址
```

然后在面板代理池导入一条会话模板并检测：

```text
http://Default.{session}:RESIN_PROXY_TOKEN@127.0.0.1:2260
```

`{account}` 与 `{session}` 等价。面板会按 worker 和轮换序号生成
`grokreg-wN-rN` 身份；同一轮账号保持同一 Resin 粘性出口，下一轮换身份后仍会
核验公网 IP 确实变化。一条健康模板可供多个 worker 使用，不受“代理条数少于
并发数”的静态代理限制。固定用户名（例如 `Default.macbook`）也能连接，但所有
worker 会共享一个 Resin 身份，不适合多并发轮换注册。

订阅链接和 Resin Token 都属于密钥；不要粘贴到日志、截图或公开 Issue。已经公开
过的订阅链接应在服务端立即轮换。

### 邮箱服务与高级域名轮换

- 顶部“邮箱服务”统一配置 `cloudflare`、`duckmail`、`yyds`、`mailnest`、`cloudmail`、`moemail`
- 切换服务商时只显示该服务实际支持的字段；保存后新的注册任务读取 `config.json`
- 已保存的 API Key、JWT 和密码不会通过接口或页面回显；密钥输入留空会保留原值，必须点“清除”并保存才会删除
- “测试当前提供商”使用表单中的未保存内容做非破坏性连通性检查，不会改写 `config.json`
- `config.json` 以原子方式更新并保持 `0600`，现有无关配置项不会被覆盖

域名轮换位于邮箱服务页的高级设置中：

- 支持导入根域名或已有子域名，并绑定 `cloudflare`、`cloudmail`、`moemail`、`yyds` provider
- 多个域名直接在面板文本框中每行填写一个；服务商必须与 `config.json.email_provider` 一致。面板会自动选中当前运行服务商，并在不一致时二次确认
- 每个 provider 可设置最大活跃域名数；超出部分待命，活跃域名停用或拉黑后自动补位
- xAI 明确拒绝邮箱域名时累计连续失败，达到阈值后自动拉黑；成功提交邮箱后清零连续失败
- 邮箱 API、验证码超时和普通网络异常不会处罚域名，避免把基础设施故障误判成域名质量问题
- 通过“启用”“重置”“删除”管理条目；对应 provider 的面板池配置后，域名池耗尽不会回退旧配置
- `duckmail` 与 `mailnest` 的域名由上游服务分配，不能在面板中伪造自定义域名池

域名池只保存域名和运行统计，不保存邮箱账号密码或 provider 密钥。

### 任务完成提醒

任务完成时自动调用 `notify_push.py` 向推送服务发送「任务完成」提醒，
重复发送 3 次、间隔 5 秒，避免单次推送丢失。**推送失败只记日志、不抛异常，
不会影响注册主流程。**

- 编排器 `run_until_100.py`：达到目标 CPA 或全部轮次结束后，推送一次并附带
  CPA 数量 / 目标 / 本轮新增；它启动的批次子进程会自动抑制，避免重复推送
- 单批 `run_batch_headless.py`（面板“单批”模式或命令行直接运行）：批次结束后推送一次

默认请求体：
`{"title":"任务完成","content":"当前任务已完成，请尽快开始新的注册任务。","type":"text"}`
请求头：`Authorization: Bearer <token>`，目标 `https://push.zizheng7zfb.com/api/push`。

token 来源（按优先级）：环境变量 `PUSH_TOKEN` > `config.json` 的 `push_token` 字段。
未配置时跳过推送并记录一条 `[notify] 未配置 push_token…` 日志。也可命令行手动触发：

```bash
.venv/bin/python notify_push.py --title "任务完成" --content "..."
```

可调参数（环境变量）：`PUSH_URL`、`PUSH_RETRIES`（默认 3）、`PUSH_INTERVAL`（默认 5 秒）、
`PUSH_TIMEOUT`（默认 10 秒）。

### 账号汇总与 grok2api

每个注册任务单独一个文件夹 `accounts/tasks/<任务ID>/`（任务ID 形如
`20260807-143000-n40`），存放该任务产生的所有账号文件：

- `accounts/tasks/<任务ID>/<邮箱>.txt`：每账号一条
- `accounts/tasks/<任务ID>/accounts_all.txt`：本任务 `账号----密码----sso` 总表
- `accounts/tasks/<任务ID>/grok2api_web_sso.txt`：本任务每行一个 SSO
- `accounts/tasks/<任务ID>/grok2api_web_accounts.jsonl`：本任务 Grok Web JSONL
- `accounts/tasks/<任务ID>/mail_credentials.txt`、`sso_pending.txt`、`sso_risk_rejected.txt`：本任务附属文件

每次写入以及每轮任务结束时会原子刷新该任务目录内的聚合文件；根目录不再生成
聚合文件（历史遗留账号仍兼容刷新根目录聚合）。另：
- `grok2api_auth/g2a-*.json`：开启 SSO→OAuth 后生成的最新版单账号 Build JSON
- `grok2api_auth/grok2api_build_accounts.jsonl`：自动汇总的 Build 批量导入文件

最新版 grok2api 中，推荐先把 JSONL 导入 **Grok Web**，再执行
**Web → Build 转换**。SSO 注册成功并不等同于已经存在 Grok Build OAuth 凭据。

旧版配置也可在单个 `defaultDomains` 字段中用逗号或空白分隔多个
CloudMail 域名，例如 `"defaultDomains": "mail-a.example.com,mail-b.example.com"`；
不要在 JSON 中重复写两个同名键。只要面板中已配置 CloudMail 域名池，运行时就优先使用面板池。

### 时段成功率

基于 `log/register_results.jsonl`（纯 JSON Lines，无横幅污染）：

```text
成功率 = ok / (ok + fail + risk) × 100%
窗口：近 1 小时 / 3 小时 / 12 小时
```

### 黑名单

- 下号前解析出口 ASN，命中则换 sticky / 代理口  
- 编排器在风控累计到阈值后，对「几乎只有失败」的 ASN 扩黑  
- 自动扩展写入 `log/blacklist_state.json`，不会改写或执行 Python 源码
- 面板可 **刷新列表**；**重置** 为写操作，同样需要 Token  

### 账号补录

- **补录待处理**：读取 `accounts/sso_pending.txt`，跳过 CPA 已存在邮箱，成功一条立即原子出队
- **扫描全部账号**：递归扫描 `accounts/`（含 `tasks/` 下各任务目录）并对缺失 CPA 的记录执行转换，不删除原账号文件
- 补录运行在独立子进程，面板可查看数量、上次结果和停止任务
- 命令行等价入口：

```bash
python sso_to_auth_json.py \
  --sso accounts/sso_pending.txt \
  --from-config config.json \
  --consume-success \
  --report-json log/recovery_report.json
```

## 工程实践备忘（非教程承诺）

以下为社区常见踩坑方向，**环境差异大，仅供参考**：

1. 邮箱：二级域名临时邮往往比批发一级域 / 大盘 Outlook·Google 更省事  
2. 出口：质量与冷却窗口影响大；同一出口短时间打太满容易抬失败率  
3. 风控字段：服务端 deny 后宜尽早结束 OAuth 路径  
4. 并发建议从 2～3 起跳，过高易空页、Turnstile 卡住、代理打满  
5. 「资料填写失败」有时是资料页人机未过，不一定是姓名密码写不进  
6. 链式代理在客户端配，不在注册机 Python 里写死  

## 数据存储方案（数据库评估结论）

**当前规模下不需要引入 SQLite/数据库，文件 + 原子写 + 文件锁方案继续使用。**

评估依据（2026-08）：

| 数据 | 存储 | 规模量级 | 并发模型 |
|------|------|----------|----------|
| 注册结果 | `log/register_results.jsonl`（>5MB 自动轮转归档，`results_store.py` 累计摘要） | 数千行 | 追加写 + 文件锁 |
| IP 使用统计 | `log/ip_usage.json`（counts/limits/meta 原子写） | 数十个 IP | 文件锁 |
| 邮箱多配置档 | `log/email_provider_profiles.json`（原子写） | ≤50 档 | 文件锁 |
| 代理池 / 域名池 / 黑名单 / 控制状态 | `log/*.json` 原子写 + 锁 | 数百项 | 文件锁 |
| 账号输出 | `accounts/tasks/<taskID>/` 按任务目录 + 任务级聚合 | 千级 | 追加写 |

为什么文件方案够用：

1. **写放大极低**：写入都是"追加一行"或"单键更新"，没有跨表事务；
2. **并发模型简单**：单进程注册 worker + 面板进程，`exclusive_file_lock` 已保证原子性，
   与 SQLite 的 `BEGIN IMMEDIATE` 没有本质差别；
3. **可读可审计**：JSONL/JSON 可直接 tail/grep，故障恢复无需导出；
4. **SQLite 的收益场景这里都不存在**：无复杂聚合查询（统计是流式计数）、
   无多表 JOIN、无高并发随机读写（写并发 ≤ 24 worker 且可被文件锁串行化）。

**触发升级的阈值**（满足其一再考虑 SQLite / 服务化数据库）：

- 单表数据量超过 10 万行，或 jsonl 轮转周期短于 1 天；
- 需要跨数据集的复杂聚合 / 报表（当前 `results_store` 计数摘要已覆盖）；
- 需要多进程高并发随机读写（当前文件锁可串行化，worker 数上限 24）。

如触发升级，推荐顺序：SQLite（WAL 模式，零运维）→ Postgres（多机/远程面板场景），
迁移路径为各 `*_store.py` 的 `_load/_save` 收口到统一 DAO，面板 API 层不变。

## 目录结构

```text
.
├── grok_register_ttk.py       # GUI + CLI 主程序
├── register_flow.py           # 注册页流程 / Turnstile
├── browser_session.py         # 会话、出口探测、ASN 黑名单
├── sso_to_auth_json.py        # SSO → OAuth / 写 CPA（auth 文件 0600）
├── camoufox_adapter.py
├── connectivity.py
├── run_batch_headless.py      # 无头批量（包根 Path 后 chdir）
├── run_until_100.py           # 编排器
├── notify_push.py             # 任务完成推送提醒（3 次重试，间隔 5 秒）
├── results_store.py           # 注册结果 jsonl 统计 / 轮转归档 / 累计摘要
├── ip_usage_store.py          # IP 使用次数、每 IP 上限与元数据持久化
├── account_exports.py         # 账号按任务目录输出与任务级聚合
├── webui/
│   ├── monitor.py             # Live 面板 HTTP 服务
│   ├── security_utils.py      # redact / token 校验
│   ├── blacklist_store.py     # 锁保护的 JSON 黑名单状态
│   ├── proxy_store.py         # 外部代理池、探活、冷却与脱敏视图
│   ├── email_domain_store.py  # 邮箱域名池、拒绝阈值与轮换状态
│   ├── email_provider_store.py# 邮箱服务商单配置 + 多配置档（profiles）
│   ├── process_utils.py       # 当前项目实例的进程发现 / 停止
│   ├── recovery_ops.py        # SSO / accounts 异步补录
│   └── blacklist_ops.py       # 面板黑名单接口
├── email_providers/
├── tests/                     # 结构 / 脱敏 / chdir 冒烟
├── scripts/                   # xvfb 辅助脚本
├── config.example.json
├── proxies.example.txt
├── requirements.txt
├── DEPLOYMENT.md
├── LICENSE · NOTICE
└── README.md
```

## 自检

```bash
# 无需 pytest；运行全部发布检查
PYTHON_BIN=.venv/bin/python scripts/run_tests.sh
```

部署前还应执行：

```bash
.venv/bin/python -m pip check
.venv/bin/python scripts/harden_runtime_permissions.py .
```

## 常见问题

**Q: 点启动报 `unauthorized: set MONITOR_TOKEN...`？**  
A: 服务端已启用写接口鉴权。启动 monitor 时 `export MONITOR_TOKEN=...`，浏览器 **面板 Token** 填同一串（或 `localStorage.setItem`）。硬刷新后再点启动。

**Q: 日志尾部显示 `raw log tail disabled`？**  
A: 非本机地址默认关闭日志回传。需要时 `export PANEL_INCLUDE_TAIL=1` 后重启 `monitor.py`。

**Q: 点启动立刻结束？**  
A: CPA 已达旧目标。面板填大 **再跑 N 个** 再启动；编排器用 `add_count` 抬目标。

**Q: 全是「无法解析出口 IP」？**  
A: 打开顶部“代理池”查看异常和冷却原因，重新检测后只启用健康条目。旧版单代理仍可用 `curl -x http://127.0.0.1:端口 https://httpbin.org/ip` 单独探活。

**Q: 提示“面板代理池没有健康且启用的代理”？**
A: 导入项尚未检测、已停用、检测失败或仍在冷却。先在代理池页面执行“检测全部”；面板池已配置时不会回退复用旧文件中的坏代理。

**Q: 邮箱域名被自动拉黑，或域名池没有可用项？**
A: 只有 xAI 明确拒绝邮箱域名才会累计。打开“邮箱服务”并展开“域名轮换 · 高级设置”查看连续拒绝次数，确认 provider 与域名绑定正确；可手动重置或启用其它待命域名。邮箱 API、验证码超时不会触发域名拉黑。

**Q: 邮箱 API 401？**  
A: 打开“邮箱服务”检查对应 provider 的 Key / JWT / `auth_mode`，保存后点“测试当前提供商”。页面不会回显已保存密钥，输入框留空表示保留原值。

**Q: `Address already in use` / 面板打不开？**  
A: 8787 被其它进程占用（例如同机其它服务）。换 `MONITOR_PORT`，或先释放端口。绑定失败**不会**自动改绑 `0.0.0.0`。

**Q: 启动任务报 `[Errno 2] No such file or directory: '/proc'`？**
A: 旧版面板直接读取 Linux `/proc`，macOS 上必然失败；更新后面板改用 `psutil`。若新版仍在 Linux 容器中提示无法读取进程列表，说明容器没有挂载 procfs，请恢复默认 `/proc` 挂载后重启面板。不要用“忽略进程检测”绕过，否则可能重复启动任务。

**Q: Windows？**  
A: 面板已适配 `.venv\\Scripts\\python.exe`、进程发现和停止；Camoufox 浏览器批处理链路仍标为实验性。生产使用优先 Linux 或 macOS。

**Q: 面板和真实进程不一致？**  
A: 看 `log/orch100-stdout.log` 与最新 `log/batch-*.log`；欢迎提 issue / PR。

**Q: accounts 文本或待处理 SSO 怎么补录 CPA？**
A: 在控制台使用“账号补录”。待处理模式成功后自动出队；扫描全部账号模式会保留原始文本，并跳过本地 CPA 已存在邮箱。

## 安全

- **必须**设置 `MONITOR_TOKEN`；不要把 token 提交进仓库或贴进公开 issue  
- **不要提交** `config.json`、`accounts/`、`cpa_auth/`、`proxies.txt`、`log/proxy_pool.json`、`log/email_domain_pool.json`、真实 stickies、`log/monitor.token`
- `.gitignore` 已忽略上述路径  
- 运行数据、日志、PID、代理和账号文件使用 0600，父目录使用 0700
- API 响应带 CSP、禁止 iframe、安全类型与 Referrer Policy；请求体上限 64 KiB
- 停止任务只匹配当前项目根目录，不按全系统模糊命令行误杀
- 开源前自查：`grep -R api_key --include='*.json' .`（勿提交真实配置）  
- 本机面板默认显示已脱敏日志尾；远程/生产环境建议固定 `PANEL_INCLUDE_TAIL=0`

## 更新记录（摘录）

| 提交方向 | 内容 |
|----------|------|
| 面板鉴权 | `MONITOR_TOKEN` + Bearer；UI 内 Token 输入；CORS 不开放 `*` |
| 绑定安全 | 失败不回退 `0.0.0.0`；日志尾仅在 loopback 默认开启，远程默认关闭 |
| 脱敏 | `webui/security_utils.py`；JSONL / 日志去凭据 |
| 路径 | `run_batch_headless` / blacklist 使用包相对 ROOT，无硬编码机器路径 |
| 稳定性 | `from __future__` 置顶；`Path` 先于 `chdir`；workers DOM id 拆分 |
| 结果流 | `register_results.jsonl` 仅 JSON 行 |

## Star History

<a href="https://github.com/lij768423-svg/grok-register-panel/stargazers">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/star-history-dark.svg">
    <img alt="Grok Register Panel GitHub Star 增长趋势" src="docs/star-history-light.svg">
  </picture>
</a>

图表根据 GitHub Stargazer 时间戳生成，由 GitHub Actions 每日更新，不依赖第三方绘图接口。

## 相关项目

- [grok2api-egress-enhancements](https://github.com/lij768423-svg/grok2api-egress-enhancements) — grok2api 出口增强补丁：固定代理快速恢复 + 出口质量守护（被动 Token/s 熔断、硬阈值隔离、最低健康节点、管理面板）

## 友情链接

- [LINUX DO](https://linux.do) — 新的理想型社区

## License

[MIT](LICENSE) — 见 [NOTICE](NOTICE) 对 AaronL725/grok-register 的归属说明。面板内嵌 Geist 字体使用 [SIL OFL 1.1](LICENSES/OFL-1.1-Geist.txt)。

## 致谢

- [Camoufox](https://camoufox.com/)
- [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI) 等下游生态
- 上游 [AaronL725/grok-register](https://github.com/AaronL725/grok-register)
- 社区里分享风控字段与工程经验的各位

---

Star 鼓励一下 → https://github.com/lij768423-svg/grok-register-panel
