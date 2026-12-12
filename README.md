# HA 服务守卫（ha_service_guard）

宝塔面板插件，负责“可信重启”：Cupbearer 只调用插件，插件返回旧/新 PID、实际 exe 路径与哈希、端口归属、失败码。插件本身不启动、不停止任何服务，只有 `restart/ensure` 被显式调用时才操作目标项目。

## 目录

```text
Cupbearer-aaPanel/（原 Cupbearer/panel-plugin/）
├── build_package.py                 # 产出可导入的 zip
├── tests/                           # 假进程/假 pid 文件测试，不依赖面板
└── ha_service_guard/                # 插件本体，zip 顶层目录
    ├── info.json
    ├── config.example.json
    ├── install.sh
    ├── index.html
    ├── ha_service_guard_main.py     # 面板插件入口
    ├── cli.py                       # 本机 CLI，与插件方法共用 core
    └── core/
        ├── discovery.py             # pid 文件 + /proc 扫描、归属校验
        ├── stopper.py               # SIGTERM → 轮询 → SIGKILL → 超时失败
        ├── verify.py                # /proc/<pid>/exe realpath + sha256、端口、健康
        ├── orchestrator.py          # flock、request_id 幂等、编排
        ├── auth.py                  # HMAC + 时间窗 + nonce + IP 白名单
        ├── panel_projects.py        # 只读读取面板 Go 项目配置
        ├── launchers.py             # panel / native 启动器
        ├── config.py / lock.py / audit.py / results.py / selftest.py
```

## 设计边界

- **不能复用 `goModel.restart_project`**：它在 pid 文件缺失时直接报“项目未启动”、SIGTERM 后不等待、start 只睡 1 秒。插件自己实现停止/等待/SIGKILL/验证。
- **配置读取复用面板**：`panel_projects.py` 只读 `sites` / `project_config`。
- **启动可选择复用 `goModel.start_project`**：默认 `start_mode=panel`，让面板 pid 文件/状态保持一致；如果项目目录不能接受 `chown -R`，用 `start_mode=native`。
- **失败不自动回滚**：插件返回 `old_exe_path/old_sha256/old_pids`，由 Cupbearer 恢复旧产物后再调用一次。
- The restart API checks the project allowlist. The local CLI can also restart projects created by Cupbearer after verifying their ownership marker.

## 失败码

`ok`、`already_current`、`not_found`、`pid_missing_reconciled`、`pid_ambiguous`、`pid_mismatch`、`stop_timeout`、`start_failed`、`exe_mismatch`、`hash_mismatch`、`port_not_owned`、`health_failed`、`locked`、`incompatible`、`invalid_request`。

其中以下情况**一定不会启动**：

- `pid_ambiguous`：发现多个独立进程树；
- `pid_mismatch`：pid 文件指向无关进程；
- `hash_mismatch`：磁盘产物哈希与请求不一致（启动前预检）；
- `stop_timeout`：SIGTERM/SIGKILL 后旧进程仍未退出；
- `locked`：同项目并发请求。

## 本机 CLI（推荐）

```bash
PY=/www/server/panel/pyenv/bin/python
PLUGIN=/www/server/panel/plugin/ha_service_guard

$PY $PLUGIN/cli.py --config $PLUGIN/config.json ping
$PY $PLUGIN/cli.py --config $PLUGIN/config.json self-test
$PY $PLUGIN/cli.py --config $PLUGIN/config.json list-projects

$PY $PLUGIN/cli.py --config $PLUGIN/config.json dry-run \
  --project Armorial \
  --expected-exe /www/wwwroot/ha/current/Armorial \
  --expected-sha256 <64位sha256>

$PY $PLUGIN/cli.py --config $PLUGIN/config.json restart \
  --project Armorial \
  --expected-exe /www/wwwroot/ha/current/Armorial \
  --expected-sha256 <64位sha256> \
  --request-id deploy-20261201-001
```

`restart` 总是重启；`ensure` 在目标哈希已在运行时返回 `already_current`；`dry-run` 只读。

## Panel project lifecycle

Set `lifecycle_root` in the plugin's `config.json` to the absolute deployment root for Cupbearer-managed projects. The default empty value disables project mutations. Keep the installation secret across plugin upgrades because ownership markers depend on it.

- `ensure-project --project Demo --expected-exe /www/wwwroot/managed/demo/current/demo --port 9000 --domain demo.example.com --dry-run` checks whether the plugin can register the project.
- Drop `--dry-run` after the release executable is in place. The panel registers and starts the project and can map the selected domains via HTTP. The command returns the panel project ID.
- `remove-project --project Demo --expected-exe /www/wwwroot/managed/demo/current/demo --panel-id 42` checks the ownership marker and the panel project ID, stops the service, and delegates project removal to the panel. The release files and application data remain in place.

These operations are local CLI commands. The target panel must provide compatible Go project create and remove methods.

## Static sites and imported certificates

The rollout script can call `apply-web --phase check|sites|certificates` on the panel host. The command reads a JSON plan from stdin. A `static_sites` entry contains `domain` and an absolute `root` below `lifecycle_root`. Use the directory where the application writes its public output. Existing output stays in place. A matching site is reused on a repeated rollout.

A `certificates` entry contains `domains`, `fullchain`, and `private_key`. Use absolute paths to local PEM files. OpenSSL validates the key and certificate, and the plugin checks that one certificate covers all aliases of each affected site. The panel must run Nginx and own the target domains through projects created by this plugin. The plugin verifies the certificate served on port 443 for every affected domain. Existing different certificates and ACME renewals are preserved.

## HTTP 模式（默认关闭）

在 `config.json` 中设置：

```json
{
  "http_enabled": true,
  "ip_allowlist": ["10.0.0.12"],
  "project_allowlist": ["Armorial"],
  "secret": "<安装时生成，勿泄露>"
}
```

请求：

```http
POST /ha_service_guard/restart.json HTTP/1.1
Content-Type: application/x-www-form-urlencoded
X-HA-Ts: 1790000000
X-HA-Nonce: 6f1c2f0d9b7a4c3e
X-HA-Signature: <hex>

project=Armorial&expected_exe=...&expected_sha256=...&request_id=...
```

签名串：`METHOD\nPATH\nTS\nNONCE\n` + 按 key 排序的 `k=v&...`，HMAC-SHA256。时间窗 ±300 秒，nonce 600 秒内不可重放，签名常量时间比较。

安全提醒：插件运行在面板 root 进程内，HTTP 是 root 攻击面。默认只开 CLI；只有 Cupbearer 不能同机/不能 root 时才开 HTTP，并用防火墙把面板端口限制到 Cupbearer 出口 IP。

## 打包

```bash
python3 build_package.py
```

输出 `dist/ha_service_guard-<version>.zip`，zip 顶层目录名与 `info.json` 的 `name` 一致，并打印 sha256。`config.json`、`logs/`、`run/`、`__pycache__` 不会打进包。

## 测试

```bash
python3 -m unittest discover -s tests -t . -v
```

测试会启动真实的本地假进程（复制后的 `sleep`/`bash`）和临时 pid 文件，不连接面板、不操作任何线上服务。覆盖：

- pid 文件缺失但能唯一认出进程；
- pid 文件指向无关进程；
- 旧进程忽略 SIGTERM；
- stop_timeout 不启动；
- pid_ambiguous 不启动；
- 启动前哈希不符不停止；
- 新进程 exe 哈希不符；
- 并发 flock；
- 未带 token / 错误签名 / 过期时间戳 / nonce 重放。

## 安装（必须在面板 UI 中操作）

1. 本地构建 zip：`python3 build_package.py`，记录 sha256。
2. 面板 → **软件商店 → 第三方应用 → 导入插件**，上传 zip。
3. 点击安装。`install.sh install` 只创建 `logs/run`、生成 0600 `config.json` 与 secret，并执行一次只读 `ping`；**不会启动/停止任何服务**。
4. 打开插件设置页，确认版本与安全说明。
5. 编辑 `config.json`：填入 `project_allowlist`；只有需要 HTTP 时才把 `http_enabled` 改为 true，并配置 `ip_allowlist`。
6. 在本机运行 `cli.py self-test` 与 `dry-run`。
7. 在测试项目上做一次受控 `restart`，核对返回的 PID/exe/hash/端口。
8. 确认未带 token 的 HTTP 请求被拒绝、错误签名被拒绝，再交给 Cupbearer。

> 第三方插件本地导入是否受面板版本/企业认证限制，需在目标面板现场确认。

## 验收清单（8 条）

1. `ping` 返回 `status=true`，面板版本 + 插件版本可见。
2. `self-test` 全部通过（配置、目录、/proc、面板项目读取、启动器可导入）。
3. 未带 token 的 `restart` 被拒绝；错误签名 / 过期时间戳 / 重放 nonce 被拒绝。
4. `dry-run` 返回真实 PID/exe/hash/端口，且不改变进程。
5. 测试项目 `restart`：旧 PID 消失、新 PID 出现、`/proc/<pid>/exe` realpath 与 sha256 等于期望、端口归属新 PID。
6. 人为删除 pid 文件但保留进程：插件返回 `pid_missing_reconciled` 或 `pid_ambiguous`，**不能盲目双开**。
7. 人为让旧进程忽略 SIGTERM：插件升级 SIGKILL；若仍不退出，返回 `stop_timeout` 且不启动。
8. 人为让磁盘产物哈希不匹配：插件在启动前返回 `hash_mismatch`，不停止旧进程。

## 调用方纳管条件（同机 CLI）

纳管要**两个条件同时成立**，缺一不可：

1. 全局开关 `orchestration.panel_guard.enabled: true`；
2. 项目清单声明 `baremetal.process.panel`（`panel: {}` 即按默认值启用），
   或经 `orchestration.overrides.<项目>.panel_managed: true` 注入。

只把 `manager` 覆盖成 `aapanel` 不授予重启权——进程仍是只读 foreign。

接线约束：

- **`project_allowlist` = 面板里的项目名**，默认取清单 `project`
  （可用 `baremetal.process.panel.project_name` / `overrides.<项目>.panel_project` 改）。
  与面板实际显示名不一致时以面板为准，并在清单里显式声明。
- **面板 Go 项目的 `project_exe` 必须指向软链** `/www/wwwroot/<root>/current/<bin>`：
  让 `project_cmd` 也从该软链启动。切换软链后，守卫仍可识别同一部署根目录
  `releases/<版本>/<bin>` 下的旧进程。首次从扁平路径迁移时，先用面板停止旧进程，
  再将项目改指软链并纳管。
- **只有 `project_type == go` 的面板项目可见**：JVM 插件类
  （MatchCoreArena-VelocityGate、BedwarsRel-MCA）永远进不了这条通道。
- **Cupbearer 自己不纳管**：清单刻意不声明 `panel`，编排器从不重启自己
  （部署运行中重启会把这次运行一起带走）。

## 面板升级后检查

1. 插件仍在“已安装”列表，`checks` 路径存在；
2. `cli.py ping` 返回插件版本、面板版本、自检摘要；
3. `self-test` 检查 `sites`/`project_config` 字段、`goModel` 适配层、pid 目录；
4. 外部验收确认无 token 请求仍被拒绝；
5. 在测试面板/测试项目做一次 canary `restart`；
6. 任一检查失败 → 插件返回 `incompatible`，Cupbearer 显式失败，不回退到面板原生重启。
