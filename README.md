# OPC UA PLC 测试工具

基于 [asyncua](https://github.com/FreeOpcUa/opcua-asyncio) 的 Python OPC UA 客户端测试程序，支持 **浏览 / 读 / 写 / 订阅**，参数可通过 `config.yaml` 或命令行配置。

## 文件

| 文件 | 说明 |
|---|---|
| `opcua_tester.py` | 测试程序主体 |
| `config.yaml` | 配置文件（地址、安全、账号、浏览/订阅参数、节点别名） |
| `sim_server.py` | 本地模拟 PLC 服务器，无硬件时测试用 |
| `requirements.txt` | 依赖 |
| `docs/opcua_security_guide.html` | 安全策略原理与手工配置手册（面向新手，用浏览器打开） |

## 安装

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## 快速体验（模拟 PLC）

```bash
python sim_server.py            # 终端 1
python opcua_tester.py read     # 终端 2：读取 config.yaml 中所有别名节点
```

## 用法

```bash
# 查看服务器端点与支持的安全策略/认证方式（不登录）
python opcua_tester.py info
# 服务器状态 & 命名空间列表
python opcua_tester.py status

# 浏览
python opcua_tester.py browse                                   # 从 config 的 browse.root 开始
python opcua_tester.py browse -r "ns=3;s=DataBlocksGlobal" -d 4 # 西门子 S7-1500 DB
python opcua_tester.py browse --vars-only --no-values

# 读（支持别名 / NodeId / 浏览路径，可一次读多个）
python opcua_tester.py read counter "ns=2;s=Demo.Temperature" /Objects/2:Demo/2:Name
python opcua_tester.py read -v            # 显示状态、读写权限、时间戳

# 写（自动按变量当前数据类型转换）
python opcua_tester.py write setpoint 42.5
python opcua_tester.py write running true
python opcua_tester.py write array "[1,2,3,4,5]"
python opcua_tester.py write "ns=3;s=\"DB1\".\"Speed\"" 100 -t Int16   # 强制类型

# 订阅
python opcua_tester.py sub counter temperature -i 200 -t 10   # 200ms 间隔，持续 10 秒
python opcua_tester.py sub                                     # 订阅所有别名，Ctrl+C 结束

# 交互模式（一个会话内连续操作）
python opcua_tester.py shell
```

### 全局参数（覆盖配置文件）

```
-c/--config 配置文件     -e/--endpoint 服务器地址   -u/--user  -p/--password
--policy 安全策略        --mode 安全模式            --cert --key 证书/私钥
--timeout 超时秒数       --log-level DEBUG/INFO/...
```

示例：`python opcua_tester.py -e opc.tcp://192.168.0.1:4840 -u admin browse`

### 安全策略与证书

默认使用 **Basic256Sha256 + SignAndEncrypt**（加密连接，用户名密码不会明文传输）。

- 首次运行时如果 `certs/client_cert.der` / `certs/client_key.pem` 不存在，会自动生成自签名客户端证书
  （ApplicationUri 与 `connection.application_uri` 一致）。`certs/` 已加入 `.gitignore`。
- **首次连接 PLC 前需要在 PLC 端信任该证书**，否则会报 `BadCertificateUntrusted` / `BadSecurityChecksFailed`：
  - 西门子 TIA Portal：PLC 属性 → OPC UA → 服务器 → 安全 → 受信任的客户端（或启用"自动接受客户端证书"后下载）
  - CODESYS：设备 → 安全屏幕 → 将被隔离 (Quarantined) 的证书移到受信任 (Trusted)
  - 大多数 PLC 首次被拒绝后会把证书放进"被拒绝/隔离"列表，在 PLC 端点一下信任即可，再连接一次
- 临时用不加密：`--policy None`（模式自动变为 None）；只签名不加密：`--mode Sign`
- 使用已有证书：配置 `security.certificate` / `security.private_key`，或用 `--cert` / `--key`

生成 / 查看客户端证书（不连接 PLC）：

```bash
python opcua_tester.py cert                       # 不存在则生成, 然后显示证书信息与指纹
python opcua_tester.py cert --pem                 # 另外导出 PEM 格式 (certs/client_cert.pem)
python opcua_tester.py cert --new --days 3650 --ip 192.168.1.100 --dns mypc   # 按参数重新生成
python opcua_tester.py cert --new-key             # 连私钥一起重新生成
```

证书里的 ApplicationUri 来自 `connection.application_uri`，改了这个配置之后要用 `cert --new` 重新生成。
重新生成后，PLC 端要重新信任新证书。默认参数（CN、组织、国家、有效期）在 `security.cert_*` 中配置。
- 用 `info` 命令可以查看 PLC 实际开放了哪些 安全策略/模式 组合

### 密码输入

- 指定了用户名（`-u` 或 `auth.username`）但没有密码时，程序会提示 `请输入用户 xxx 的密码:`，输入内容不回显。
  这种方式不需要转义 `$` 等特殊字符，密码也不会留在 shell 历史里，**推荐使用**。
- `-P/--ask-password`：强制交互输入，忽略配置文件中的密码；没有用户名时会先提示输入用户名。
- 在非交互环境（脚本/CI）中需要密码时会直接报错退出，此时请用 `-p '密码'`（单引号）或配置文件提供。
- `info` 命令不登录，不会提示输入密码。

## 节点标识写法

- **别名**：`config.yaml` 中 `nodes:` 下定义的名字，如 `counter`
- **NodeId**：`ns=2;s=Demo.Counter`、`ns=3;i=1001`、`i=85`
- **浏览路径**：以 `/` 开头，如 `/Objects/2:Demo/2:Counter`

## 常见 PLC 注意事项

- **西门子 S7-1500**：需在 TIA Portal 中启用 OPC UA 服务器；变量需勾选"可从 HMI/OPC UA 访问"；
  DB 变量 NodeId 形如 `ns=3;s="DB_Name"."Var"`（命令行里注意引号转义，写在 config 别名里最省事）。
  写入时程序只发送 Value，不带时间戳（S7 不接受带时间戳的写入）。
- 写入时数据类型需与 PLC 变量一致（如 `Int16` 对应 S7 的 `Int`，`Float` 对应 `Real`），默认自动识别，必要时用 `-t` 指定。

## 退出码

`0` 成功，`1` 读/写失败，`2` 参数错误，`3` 连接失败，`4` OPC UA 协议错误。
