# OTA 固件分发服务

设备通过 HTTPS 从本机拉取 `manifest.json`，比对版本后下载固件自动升级。
证书为自签名，其内容会被编译进固件，因此设备做的是**真实的 TLS 校验**而不是跳过校验。

## 三步使用

```powershell
# 1. 首次使用（只需一次）：生成自签名证书
python ota_server/ota_server.py --gen-cert

# 2. 编译并烧写设备（证书会在这步被嵌入固件）
idf.py build flash monitor

# 3. 发布当前固件到 firmware/（版本号自动从固件二进制里读出）
python ota_server/ota_server.py --publish

# 4. 启动服务并保持窗口开着（首次会被 Windows 防火墙询问，选“允许专用网络”）
python ota_server/ota_server.py
```

> 规则很简单：**带参数 = 做完就退出**（`--gen-cert` / `--publish` / `--list`），**不带参数 = 启动服务**。
> 因此服务可以一直开着，发布新版本时不会去抢端口。

## 发布一次新版本

```powershell
# 1. 改 CMakeLists.txt 里的版本号：project(12_ESP32P4_TEST VERSION 1.0.1)
# 2. 重新构建
idf.py build
# 3. 发布（服务不用重启，manifest 是实时生成的）
python ota_server/ota_server.py --publish
# 4. 重启设备，它会自己升级
```

## 常用命令

| 命令 | 作用 |
|------|------|
| `--list` | 列出 `firmware/` 里的固件及各自版本 |
| `--publish` | 把 `build/12_ESP32P4_TEST.bin` 复制成 `firmware/12_ESP32P4_TEST_<版本>.bin` |
| `--port 8443` | 改监听端口（改了要同步改固件里的 URL 并重新编译） |
| `--force-cert` | 强制换证书（**换完必须重新编译并烧写设备**，否则校验失败） |

## 自检

```powershell
curl -k https://127.0.0.1:8443/manifest.json
curl -k -o test.bin https://127.0.0.1:8443/firmware/12_ESP32P4_TEST_1.0.1.bin
```

## 目录约定

- `firmware/` 存放待发布固件；`/manifest.json` 自动指向**最后写入**的那个 bin
- `certs/server.crt` 是证书本体，**必须入库**（固件要嵌入它）
- `certs/server.key` 是私钥，**已在 .gitignore 中排除，永不提交**
- `ota_server/firmware/*.bin` 已在 .gitignore 中排除（构建产物，2~3MB）

## 排错

| 现象 | 原因 |
|------|------|
| 设备日志 `certificate verify failed` | 固件里的证书和服务器的不是同一张：跑 `--gen-cert` 后重新编译烧写 |
| 设备日志 `ESP_ERR_HTTP_CONNECT` / 脚本收不到任何请求 | **写的 IP 与设备不在同一网段**（多网卡最常见：脚本按默认路由选了有线网卡，设备却在无线的网段）。对照设备日志里的 `Got IP`，用 `--ip` 指定同网段地址，重新编译烧写 |
| 之前能升级，过几天又连不上 | 本机 DHCP 续租换了 IP：重跑脚本复制新的 `#define OTA_SERVER_BASE_URL ...` 后重新编译烧写。想彻底避免就在路由器上给 PC 保留固定 IP |
| 设备完全连不上、脚本也没收到请求 | Windows 防火墙拦了入站：控制面板 → Windows Defender 防火墙 → 允许应用通过防火墙 → 勾选 python 的“专用网络” |
| 启动服务报“无法监听 8443/端口被占用” | 已有一个 `ota_server.py` 在跑，先停掉它，或改用 `--port` |
| `curl` 报证书错误 | 自签名证书的正常现象，加 `-k` |
| 设备一直不升级 | 服务器上固件版本与设备当前版本相同；改版本号重新 `--publish` |
