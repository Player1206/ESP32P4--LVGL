#!/usr/bin/env python3
"""
ESP32-P4 OTA 固件分发服务（HTTPS + 自签名证书）

它做三件事：
  1. 生成/复用自签名证书 —— 证书会被编译进固件，设备据此校验服务器身份
  2. 发布固件（--publish）—— 把 build/ 里的 bin 按真实版本号复制到 firmware/
  3. 提供 HTTPS 接口 —— /manifest.json 供设备比对版本，/firmware/<file> 供下载

典型用法：
    python ota_server/ota_server.py --gen-cert --publish   # 首次：生成证书并发布当前构建
    python ota_server/ota_server.py                        # 启动服务（保持窗口开着）
    python ota_server/ota_server.py --list                 # 查看 firmware/ 里已有固件
    python ota_server/ota_server.py --publish              # 改完版本号重新构建后再发布一次
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import shutil
import socket
import ssl
import sys
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse

# ======================== 常量 ========================

# 应用镜像头里的 app 描述符位置（已用真实固件验证）
APP_DESC_MAGIC = 0xABCD5432
APP_DESC_OFFSET = 0x20          # 描述符起始（魔数）
APP_DESC_VERSION_OFFSET = 0x30  # version[32]
APP_DESC_VERSION_LEN = 32

PROJECT_NAME = "12_ESP32P4_TEST"
DEFAULT_BIN_NAME = f"{PROJECT_NAME}.bin"
DEFAULT_PORT = 8443
DEFAULT_BIND = "0.0.0.0"
CHUNK_SIZE = 64 * 1024

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
CERT_DIR = SCRIPT_DIR / "certs"
CERT_FILE = CERT_DIR / "server.crt"
KEY_FILE = CERT_DIR / "server.key"
DEFAULT_FIRMWARE_DIR = SCRIPT_DIR / "firmware"
DEFAULT_BUILD_BIN = REPO_ROOT / "build" / DEFAULT_BIN_NAME


def log(msg: str = "") -> None:
    print(msg, flush=True)


def rule(title: str = "") -> None:
    log("=" * 72)
    if title:
        log(title)
        log("=" * 72)


# ======================== 工具函数 ========================

def lan_ip() -> str:
    """探测本机在局域网中的 IP（不实际发包，只让内核选出出口网卡）"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def local_ipv4_candidates() -> list[str]:
    """
    列出本机所有可用 IPv4 地址。
    多网卡（有线 + 无线 + 虚拟网卡）时，出口网卡未必和设备在同一网段，
    必须让使用者能看见全部候选并挑对的那个——否则设备根本连不上服务器。
    """
    addrs: list[str] = []
    primary = lan_ip()
    if primary and primary != "127.0.0.1":
        addrs.append(primary)
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip not in addrs:
                addrs.append(ip)
    except OSError:
        pass
    usable = [ip for ip in addrs if not ip.startswith("127.") and not ip.startswith("169.254.")]
    return usable or ["127.0.0.1"]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(CHUNK_SIZE), b""):
            digest.update(block)
    return digest.hexdigest()


def parse_app_version(path: Path) -> str:
    """从应用镜像的 app 描述符中读出真实版本号（与 CMakeLists 的 VERSION 一致）"""
    need = APP_DESC_VERSION_OFFSET + APP_DESC_VERSION_LEN
    with path.open("rb") as f:
        head = f.read(need)
    if len(head) < need:
        raise ValueError(f"{path.name} 体积异常（{len(head)} 字节），不是合法的应用镜像")
    magic = int.from_bytes(head[APP_DESC_OFFSET:APP_DESC_OFFSET + 4], "little")
    if magic != APP_DESC_MAGIC:
        raise ValueError(
            f"{path.name} 在 0x{APP_DESC_OFFSET:X} 处未找到 app 描述符魔数"
            f"（读到 0x{magic:08X}，期望 0x{APP_DESC_MAGIC:08X}）"
        )
    raw = head[APP_DESC_VERSION_OFFSET:need]
    return raw.split(b"\x00", 1)[0].decode("utf-8", "replace").strip()


def pick_latest_firmware(firmware_dir: Path) -> Path | None:
    """取 firmware/ 里最后写入的那个 bin（按修改时间）"""
    if not firmware_dir.is_dir():
        return None
    bins = [p for p in firmware_dir.glob("*.bin") if p.is_file()]
    if not bins:
        return None
    return max(bins, key=lambda p: p.stat().st_mtime)


def build_manifest(firmware_dir: Path) -> dict | None:
    """manifest 每次请求实时生成，发布新固件后无需重启服务"""
    fw = pick_latest_firmware(firmware_dir)
    if fw is None:
        return None
    return {
        "version": parse_app_version(fw),
        "file": fw.name,
        "size": fw.stat().st_size,
        "sha256": sha256_file(fw),
    }


def file_fingerprint(path: Path) -> str:
    return sha256_file(path)[:32]


# ======================== 证书 ========================

def ensure_cert(force: bool = False, ip: str | None = None) -> bool:
    """确保存在自签名证书。返回 True 表示本次新生成（固件必须重新编译才能匹配）"""
    CERT_DIR.mkdir(parents=True, exist_ok=True)

    if CERT_FILE.exists() and KEY_FILE.exists() and not force:
        log(f"  证书已存在，直接复用：{CERT_FILE}")
        log(f"  证书指纹(SHA256 前 32 位)：{file_fingerprint(CERT_FILE)}")
        return False

    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    except ImportError:
        sys.exit("缺少 cryptography 模块，请先执行：pip install cryptography")

    ip = ip or lan_ip()
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ESP32P4 OTA Lab"),
        x509.NameAttribute(NameOID.COMMON_NAME, "esp32p4-ota-server"),
    ])
    now = datetime.now(timezone.utc)
    san = x509.SubjectAlternativeName([
        x509.DNSName("localhost"),
        x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
        x509.IPAddress(ipaddress.IPv4Address(ip)),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=3650))
        # CA:TRUE 让这张自签名证书可以直接充当自己的信任锚（固件端按内容固定信任）
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(san, critical=False)
        .sign(key, hashes.SHA256())
    )

    CERT_FILE.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    KEY_FILE.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    try:
        KEY_FILE.chmod(0o600)
    except OSError:
        pass  # Windows 上 chmod 语义有限，失败不影响功能

    log(f"  已生成自签名证书：{CERT_FILE}")
    log(f"  私钥：{KEY_FILE}（已加入 .gitignore，不会进版本库）")
    log(f"  证书指纹(SHA256 前 32 位)：{file_fingerprint(CERT_FILE)}")
    log(f"  有效期至：{(now + timedelta(days=3650)).strftime('%Y-%m-%d')}")
    log("")
    log("  ⚠ 固件里内嵌的是这张证书的内容，换证书后必须重新编译并烧写一次固件。")
    return True


# ======================== 发布固件 ========================

def do_publish(build_bin: Path, firmware_dir: Path) -> Path:
    if not build_bin.exists():
        sys.exit(f"找不到构建产物：{build_bin}\n请先执行：idf.py build")

    version = parse_app_version(build_bin)
    firmware_dir.mkdir(parents=True, exist_ok=True)
    dest = firmware_dir / f"{PROJECT_NAME}_{version}.bin"
    shutil.copy2(build_bin, dest)

    log(f"  已发布：{dest.name}")
    log(f"    版本：{version}")
    log(f"    大小：{dest.stat().st_size / 1024 / 1024:.2f} MB")
    log(f"    sha256：{sha256_file(dest)}")
    return dest


def list_firmware(firmware_dir: Path) -> None:
    rule("firmware/ 目录内容")
    if not firmware_dir.is_dir():
        log(f"  目录不存在：{firmware_dir}")
        return
    bins = sorted(firmware_dir.glob("*.bin"), key=lambda p: p.stat().st_mtime)
    if not bins:
        log("  （空）先用 --publish 发布一个固件")
        return
    latest = bins[-1]
    for path in bins:
        mark = "  <- 设备将下载这个" if path == latest else ""
        try:
            ver = parse_app_version(path)
        except ValueError as exc:
            ver = f"<解析失败: {exc}>"
        log(f"  {path.name:44s} 版本 {ver:10s} {path.stat().st_size / 1024 / 1024:5.2f} MB{mark}")


# ======================== HTTP 处理 ========================

def make_handler(firmware_dir: Path):
    class OtaRequestHandler(BaseHTTPRequestHandler):
        server_version = "Esp32P4OtaServer/1.0"
        protocol_version = "HTTP/1.1"  # 需要 Content-Length 精确，设备端才不用等超时

        def log_message(self, fmt: str, *args) -> None:
            stamp = datetime.now().strftime("%H:%M:%S")
            log(f"  [{stamp}] {self.address_string()} {fmt % args}")

        # ---- 响应辅助 ----
        def _send_json(self, code: int, obj: dict, head_only: bool) -> None:
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if not head_only:
                self.wfile.write(body)

        def _send_text(self, code: int, text: str, head_only: bool) -> None:
            body = text.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if not head_only:
                self.wfile.write(body)

        def _send_file(self, path: Path, head_only: bool) -> None:
            size = path.stat().st_size
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(size))
            self.send_header("Content-Disposition", f'attachment; filename="{path.name}"')
            self.end_headers()
            if head_only:
                return
            remaining = size
            with path.open("rb") as f:
                while remaining > 0:
                    chunk = f.read(min(CHUNK_SIZE, remaining))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    remaining -= len(chunk)

        # ---- 路由 ----
        def do_GET(self) -> None:
            self._route(head_only=False)

        def do_HEAD(self) -> None:
            self._route(head_only=True)

        def _route(self, head_only: bool) -> None:
            route = urlparse(self.path).path

            if route in ("/healthz", "/"):
                self._send_text(200, "ok", head_only)
                return

            if route == "/manifest.json":
                manifest = build_manifest(firmware_dir)
                if manifest is None:
                    self._send_json(503, {"error": "no firmware published"}, head_only)
                else:
                    self._send_json(200, manifest, head_only)
                return

            if route.startswith("/firmware/"):
                name = unquote(route[len("/firmware/"):])
                # 防目录穿越：只允许 firmware/ 下的直接文件名
                if not name or "/" in name or "\\" in name or name.startswith("."):
                    self._send_text(404, "not found", head_only)
                    return
                target = (firmware_dir / name).resolve()
                if target.parent != firmware_dir.resolve() or not target.is_file():
                    self._send_text(404, "not found", head_only)
                    return
                self._send_file(target, head_only)
                return

            self._send_text(404, "not found", head_only)

    return OtaRequestHandler


class OtaHttpServer(ThreadingHTTPServer):
    """
    刻意关闭 SO_REUSEADDR：
    Windows 上它允许两个进程绑定同一端口，会导致请求被随机交给旧进程——
    表现为"发布了新版本但设备还是下载到旧的"。这里选择绑定失败并明确报错。
    """

    allow_reuse_address = False
    daemon_threads = True


# ======================== 主流程 ========================

def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="ESP32-P4 OTA 固件分发服务（HTTPS + 自签名证书）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"监听端口（默认 {DEFAULT_PORT}）")
    parser.add_argument("--bind", default=DEFAULT_BIND, help=f"监听地址（默认 {DEFAULT_BIND}）")
    parser.add_argument("--ip", default=None,
                        help="对外宣告的本机 IP；多网卡时指定与设备同网段的那个（默认取默认路由出口网卡）")
    parser.add_argument("--dir", type=Path, default=DEFAULT_FIRMWARE_DIR, help="固件存放目录（默认 ota_server/firmware）")
    parser.add_argument("--build-bin", type=Path, default=DEFAULT_BUILD_BIN, help="--publish 的源文件")
    parser.add_argument("--gen-cert", action="store_true", help="生成自签名证书（已存在则跳过）")
    parser.add_argument("--force-cert", action="store_true", help="强制重新生成证书（固件必须重新编译）")
    parser.add_argument("--publish", action="store_true", help="把 build/ 里的固件发布到 firmware/")
    parser.add_argument("--list", action="store_true", help="列出 firmware/ 里的固件后退出")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    firmware_dir = args.dir.resolve()

    if args.list:
        list_firmware(firmware_dir)
        return 0

    # 约定：带了动作参数（--gen-cert / --publish）就只做那件事然后退出，
    # 不带参数才进入服务循环。这样运行中的服务不会被新的 publish 抢端口。
    if args.gen_cert:
        rule("生成自签名证书")
        created = ensure_cert(force=args.force_cert, ip=args.ip)
        log("")
        if created:
            log("接下来：")
            log("  1) idf.py build flash monitor        ← 证书会在这一步被嵌入固件")
            log("  2) python ota_server/ota_server.py    ← 启动固件分发服务")
        else:
            log("证书已存在，未做改动。要换证书请加 --force-cert（换完必须重新编译烧写设备）。")
        if not args.publish:
            return 0

    if args.publish:
        rule("发布固件")
        do_publish(args.build_bin.resolve(), firmware_dir)
        log("")
        log("已发布。正在运行的服务会自动使用最新固件（manifest 是实时生成的），无需重启服务。")
        log("若服务还没启动：python ota_server/ota_server.py")
        return 0

    # ==================== 服务模式 ====================
    rule("ESP32-P4 OTA 固件分发服务")

    log("[1/4] 检查证书")
    if ensure_cert(force=args.force_cert, ip=args.ip):
        log("  ⚠ 本次自动生成了新证书：请重新执行 idf.py build flash，")
        log("    否则设备固件里的旧证书与服务器不匹配，升级会因校验失败而中止。")

    firmware_dir.mkdir(parents=True, exist_ok=True)

    log("")
    log("[2/4] 生成 manifest")
    manifest = build_manifest(firmware_dir)
    if manifest is None:
        log(f"  ⚠ {firmware_dir} 里没有 .bin，/manifest.json 会返回 503")
        log("    先执行：idf.py build，然后 python ota_server/ota_server.py --publish")
    else:
        log(f"  {json.dumps(manifest, ensure_ascii=False)}")

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile=str(CERT_FILE), keyfile=str(KEY_FILE))

    log("")
    log("[3/4] 监听端口")
    try:
        httpd = OtaHttpServer((args.bind, args.port), make_handler(firmware_dir))
    except OSError as exc:
        log(f"  ✗ 无法监听 {args.bind}:{args.port} —— {exc}")
        log("    该端口很可能已被另一个 ota_server.py 占用，检查：")
        log(f"      Get-NetTCPConnection -LocalPort {args.port} -State Listen")
        log("    停掉旧进程，或改用 --port 指定其他端口（同时要更新固件里的 URL 并重新编译）")
        return 1
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)

    ip = args.ip or lan_ip()
    base_url = f"https://{ip}:{args.port}"
    candidates = local_ipv4_candidates()
    log("")
    log("[4/4] 服务已启动")
    log(f"  监听：{args.bind}:{args.port}（TLS 1.2+）")
    log(f"  固件目录：{firmware_dir}")
    log(f"  端点：{base_url}/manifest.json · {base_url}/firmware/<file> · {base_url}/healthz")
    log("")
    log("  ── 本机可用 IP（设备必须与其中一个同网段，否则永远连不上）──")
    for cand in candidates:
        mark = "   ← 当前使用（默认路由出口）" if cand == ip else ""
        log(f"    {cand}{mark}")
    if len(candidates) > 1:
        log("  挑错网段是「设备连不上、脚本也收不到请求」的最常见原因：")
        log("    对照设备串口日志里的 Got IP，选同网段的那个，例如：")
        log("    python ota_server/ota_server.py --ip <与设备同网段的那个 IP>")
    log("")
    log("  ── 把下面这行粘进 main/config/app_config_private.h（没有该文件就新建）──")
    log(f'  #define OTA_SERVER_BASE_URL "{base_url}"')
    log("")
    log("  改了这一行后必须重新编译烧写：idf.py build flash")
    log("")
    log("  自检（另开一个窗口）：")
    log(f"    curl -k {base_url}/manifest.json")
    log("")
    log("  按 Ctrl+C 停止服务")
    rule()

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        log("")
        log("已停止。")
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    # Windows 控制台默认可能不是 UTF-8，中文输出会崩，这里强制切一次
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        except (AttributeError, OSError):
            pass
    sys.exit(main())
