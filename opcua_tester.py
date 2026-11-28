#!/usr/bin/env python3
"""
OPC UA PLC 测试工具

功能:
  browse     浏览 PLC 地址空间中的节点/变量
  read       读取一个或多个变量
  write      写入变量 (自动按变量数据类型转换)
  subscribe  订阅变量值变化
  info       查看服务器端点与安全策略
  shell      交互模式, 一个会话内连续执行上述命令

示例:
  python opcua_tester.py browse --root "ns=3;s=DataBlocksGlobal" --depth 4
  python opcua_tester.py read counter "ns=2;s=Demo.Temperature"
  python opcua_tester.py write setpoint 42.5
  python opcua_tester.py write array "[1,2,3]"
  python opcua_tester.py subscribe counter temperature --interval 200 --duration 10
  python opcua_tester.py -c my_plc.yaml -e opc.tcp://192.168.0.1:4840 shell
"""
from __future__ import annotations

import argparse
import getpass
import asyncio
import json
import logging
import shlex
import sys
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml
from asyncua import Client, Node, ua

log = logging.getLogger("opcua_tester")

DEFAULT_CONFIG: Dict[str, Any] = {
    "connection": {
        "endpoint": "opc.tcp://127.0.0.1:4840",
        "timeout": 10,
        "session_timeout": 60000,
        "application_uri": "urn:plc-test:opcua:client",
    },
    "security": {
        "policy": "Basic256Sha256",
        "mode": "SignAndEncrypt",
        "certificate": "certs/client_cert.der",
        "private_key": "certs/client_key.pem",
        "auto_generate_cert": True,
        "server_certificate": "",
    },
    "auth": {"username": "", "password": ""},
    "browse": {"root": "i=85", "max_depth": 3, "show_values": True, "variables_only": False},
    "subscription": {
        "publishing_interval": 500,
        "sampling_interval": 100,
        "queue_size": 10,
        "duration": 0,
    },
    "nodes": {},
    "logging": {"level": "INFO"},
}


# --------------------------------------------------------------------------- #
# 配置
# --------------------------------------------------------------------------- #
def deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    result = dict(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(result.get(k), dict):
            result[k] = deep_merge(result[k], v)
        else:
            result[k] = v
    return result


def load_config(path: Optional[str]) -> Dict[str, Any]:
    cfg = DEFAULT_CONFIG
    if path:
        p = Path(path)
        if p.exists():
            with p.open("r", encoding="utf-8") as f:
                cfg = deep_merge(cfg, yaml.safe_load(f) or {})
        elif path != "config.yaml":
            raise SystemExit(f"配置文件不存在: {path}")
    return cfg


def apply_cli_overrides(cfg: Dict[str, Any], args: argparse.Namespace) -> None:
    if args.endpoint:
        cfg["connection"]["endpoint"] = args.endpoint
    if args.timeout is not None:
        cfg["connection"]["timeout"] = args.timeout
    if args.user is not None:
        cfg["auth"]["username"] = args.user
    if args.password is not None:
        cfg["auth"]["password"] = args.password
    if args.policy:
        cfg["security"]["policy"] = args.policy
        if not args.mode:  # 未指定模式时随策略自动调整
            if args.policy == "None":
                cfg["security"]["mode"] = "None"
            elif cfg["security"].get("mode") in (None, "", "None"):
                cfg["security"]["mode"] = "SignAndEncrypt"
    if args.mode:
        cfg["security"]["mode"] = args.mode
    if args.cert:
        cfg["security"]["certificate"] = args.cert
    if args.key:
        cfg["security"]["private_key"] = args.key
    if args.log_level:
        cfg["logging"]["level"] = args.log_level


def prompt_password(cfg: Dict[str, Any], args: argparse.Namespace) -> None:
    """配置了用户名但没有密码 (或指定 -P) 时, 交互输入密码, 输入内容不回显."""
    if args.command in ("info", "cert"):  # 不登录, 无需密码
        return
    auth = cfg["auth"]
    user = auth.get("username")
    if args.ask_password and not user:
        try:
            user = input("用户名: ").strip()
        except (EOFError, KeyboardInterrupt):
            raise SystemExit(130)
        auth["username"] = user
    if not user:
        return
    if args.ask_password or not auth.get("password"):
        if not sys.stdin.isatty():
            raise SystemExit("需要输入密码, 但当前不是交互式终端; 请用 -p 或配置文件提供密码")
        try:
            auth["password"] = getpass.getpass(f"请输入用户 {user} 的密码: ")
        except (EOFError, KeyboardInterrupt):
            print()
            raise SystemExit(130)


# --------------------------------------------------------------------------- #
# 安全 / 证书
# --------------------------------------------------------------------------- #
SECURITY_POLICIES = ("None", "Basic128Rsa15", "Basic256", "Basic256Sha256",
                     "Aes128Sha256RsaOaep", "Aes256Sha256RsaPss")
SECURITY_MODES = ("None", "Sign", "SignAndEncrypt")


def _cert_paths(cfg: Dict[str, Any]) -> "tuple[Path, Path]":
    sec = cfg["security"]
    cert = Path(sec.get("certificate") or "certs/client_cert.der")
    key = Path(sec.get("private_key") or "certs/client_key.pem")
    sec["certificate"], sec["private_key"] = str(cert), str(key)
    return cert, key


def generate_client_certificate(cfg: Dict[str, Any], *, days: Optional[int] = None,
                                common_name: Optional[str] = None,
                                extra_dns: Optional[List[str]] = None,
                                extra_ip: Optional[List[str]] = None,
                                new_key: bool = False) -> None:
    """生成自签名客户端证书 (DER) 和私钥 (PEM); 已有私钥时默认复用."""
    import ipaddress
    import socket

    from asyncua.crypto.cert_gen import (dump_private_key_as_pem, generate_private_key,
                                         generate_self_signed_app_certificate)
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding, load_pem_private_key
    from cryptography.x509.oid import ExtendedKeyUsageOID

    sec = cfg["security"]
    cert, key = _cert_paths(cfg)
    cert.parent.mkdir(parents=True, exist_ok=True)
    key.parent.mkdir(parents=True, exist_ok=True)

    if key.is_file() and not new_key:
        pkey = load_pem_private_key(key.read_bytes(), password=None)
    else:
        pkey = generate_private_key()
        key.write_bytes(dump_private_key_as_pem(pkey))
        key.chmod(0o600)

    app_uri = cfg["connection"]["application_uri"]
    host = socket.gethostname()
    sans: List[x509.GeneralName] = [x509.UniformResourceIdentifier(app_uri), x509.DNSName(host)]
    sans += [x509.DNSName(d) for d in (extra_dns or [])]
    sans += [x509.IPAddress(ipaddress.ip_address(i)) for i in (extra_ip or [])]
    subject = {k: v for k, v in {
        "organizationName": sec.get("cert_organization", "plc-test"),
        "countryName": sec.get("cert_country", "CN"),
    }.items() if v}
    certificate = generate_self_signed_app_certificate(
        pkey, common_name or sec.get("cert_common_name") or "PLC OPC UA Tester", subject, sans,
        [ExtendedKeyUsageOID.CLIENT_AUTH], days=int(days or sec.get("cert_days") or 3650),
    )
    cert.write_bytes(certificate.public_bytes(Encoding.DER))
    log.warning("已生成自签名客户端证书 %s (私钥 %s), 需在 PLC 端信任该证书", cert, key)


def show_client_certificate(cfg: Dict[str, Any], export_pem: bool = False) -> None:
    from datetime import timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.serialization import Encoding

    cert, key = _cert_paths(cfg)
    c = x509.load_der_x509_certificate(cert.read_bytes())
    try:
        san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        uris = san.get_values_for_type(x509.UniformResourceIdentifier)
        dns = san.get_values_for_type(x509.DNSName)
        ips = [str(i) for i in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        uris, dns, ips = [], [], []
    app_uri = cfg["connection"]["application_uri"]
    now = datetime.now(timezone.utc)
    nb, na = c.not_valid_before_utc, c.not_valid_after_utc
    status = "有效" if nb <= now <= na else "已过期/未生效"

    def thumb(alg: hashes.HashAlgorithm) -> str:
        return c.fingerprint(alg).hex(":").upper()

    print(f"\n证书文件:     {cert.resolve()}")
    print(f"私钥文件:     {key.resolve()}")
    print(f"主题:         {c.subject.rfc4514_string()}")
    print(f"ApplicationUri: {', '.join(uris) or '-'}"
          + ("" if app_uri in uris else f"   ⚠ 与配置 {app_uri} 不一致, 连接会被拒绝, 请用 cert --new 重新生成"))
    print(f"DNS / IP:     {', '.join(dns + ips) or '-'}")
    print(f"有效期:       {nb.astimezone():%Y-%m-%d} ~ {na.astimezone():%Y-%m-%d}  ({status})")
    print(f"序列号:       {c.serial_number:X}")
    print(f"SHA1 指纹:    {thumb(hashes.SHA1())}")
    print(f"SHA256 指纹:  {thumb(hashes.SHA256())}")
    if export_pem:
        pem = cert.with_suffix(".pem")
        pem.write_bytes(c.public_bytes(Encoding.PEM))
        print(f"已导出 PEM:   {pem.resolve()}")
    print("\n将证书文件导入 PLC 的受信任客户端证书列表 (TIA Portal 可直接导入 .der, 部分 PLC 需要 .pem/.crt)")


async def ensure_client_certificate(cfg: Dict[str, Any]) -> None:
    """证书/私钥不存在时自动生成自签名证书."""
    cert, key = _cert_paths(cfg)
    if cert.is_file() and key.is_file():
        return
    if not cfg["security"].get("auto_generate_cert", True):
        raise SystemExit(f"客户端证书或私钥不存在: {cert} / {key}, 可用 cert 命令生成")
    generate_client_certificate(cfg)


async def apply_security(client: Client, cfg: Dict[str, Any]) -> str:
    """按配置设置客户端安全策略, 返回描述字符串."""
    sec = cfg["security"]
    policy, mode = sec.get("policy") or "None", sec.get("mode") or "None"
    if policy not in SECURITY_POLICIES:
        raise SystemExit(f"不支持的安全策略 {policy}, 可选: {', '.join(SECURITY_POLICIES)}")
    if mode not in SECURITY_MODES:
        raise SystemExit(f"不支持的安全模式 {mode}, 可选: {', '.join(SECURITY_MODES)}")
    if (policy == "None") != (mode == "None"):
        raise SystemExit(f"安全策略与模式不匹配: policy={policy}, mode={mode} "
                         "(None 策略只能搭配 None 模式, 反之亦然)")
    if policy == "None":
        return "None/None"
    await ensure_client_certificate(cfg)
    sec_str = f"{policy},{mode},{sec['certificate']},{sec['private_key']}"
    if sec.get("server_certificate"):
        sec_str += f",{sec['server_certificate']}"
    await client.set_security_string(sec_str)
    return f"{policy}/{mode}"


# --------------------------------------------------------------------------- #
# 工具函数
# --------------------------------------------------------------------------- #
def fmt_value(v: Any, limit: int = 80) -> str:
    if isinstance(v, (bytes, bytearray)):
        s = v.hex(" ")
    elif isinstance(v, datetime):
        s = v.isoformat(sep=" ", timespec="milliseconds")
    else:
        s = repr(v) if isinstance(v, str) else str(v)
    return s if len(s) <= limit else s[: limit - 3] + "..."


def convert_value(text: str, vtype: ua.VariantType, is_array: bool) -> Any:
    """把命令行输入的字符串转换成目标变量类型的 Python 值."""
    if is_array:
        try:
            items = json.loads(text)
        except json.JSONDecodeError:
            items = [x.strip() for x in text.strip("[]").split(",") if x.strip()]
        if not isinstance(items, list):
            items = [items]
        return [convert_scalar(str(i) if not isinstance(i, str) else i, vtype) for i in items]
    return convert_scalar(text, vtype)


def convert_scalar(text: str, vtype: ua.VariantType) -> Any:
    VT = ua.VariantType
    if vtype == VT.Boolean:
        t = text.strip().lower()
        if t in ("1", "true", "on", "yes", "y", "t"):
            return True
        if t in ("0", "false", "off", "no", "n", "f"):
            return False
        raise ValueError(f"无法转换为 Boolean: {text}")
    if vtype in (VT.SByte, VT.Byte, VT.Int16, VT.UInt16, VT.Int32, VT.UInt32, VT.Int64, VT.UInt64):
        return int(text, 0)
    if vtype in (VT.Float, VT.Double):
        return float(text)
    if vtype in (VT.String, VT.XmlElement):
        return text
    if vtype == VT.ByteString:
        return bytes.fromhex(text.replace(" ", ""))
    if vtype == VT.DateTime:
        return datetime.fromisoformat(text)
    if vtype == VT.LocalizedText:
        return ua.LocalizedText(text)
    if vtype == VT.NodeId:
        return ua.NodeId.from_string(text)
    if vtype == VT.QualifiedName:
        return ua.QualifiedName.from_string(text)
    raise ValueError(f"暂不支持写入的数据类型: {vtype.name}")


# --------------------------------------------------------------------------- #
# 核心类
# --------------------------------------------------------------------------- #
class SubHandler:
    """订阅回调."""

    def __init__(self, names: Dict[str, str]):
        self.names = names
        self.count = 0

    def datachange_notification(self, node: Node, val: Any, data: Any) -> None:
        self.count += 1
        dv = data.monitored_item.Value
        ts = dv.SourceTimestamp or dv.ServerTimestamp or datetime.now()
        if ts.tzinfo is not None:
            ts = ts.astimezone()  # 转为本地时间
        status = dv.StatusCode.name if dv.StatusCode else "Good"
        name = self.names.get(node.nodeid.to_string(), node.nodeid.to_string())
        print(f"[{ts.strftime('%H:%M:%S.%f')[:-3]}] {name:<35} = {fmt_value(val):<30} ({status})")

    def status_change_notification(self, status: Any) -> None:
        print(f"[订阅状态变化] {status}")


class OpcUaTester:
    def __init__(self, cfg: Dict[str, Any]):
        self.cfg = cfg
        conn = cfg["connection"]
        self.client = Client(url=conn["endpoint"], timeout=conn["timeout"])
        self.client.session_timeout = conn["session_timeout"]
        self.client.application_uri = conn["application_uri"]
        self.client.name = "PLC OPC UA Tester"

        auth = cfg["auth"]
        if auth.get("username"):
            self.client.set_user(auth["username"])
            self.client.set_password(auth.get("password") or "")

        self.aliases: Dict[str, str] = {k: str(v) for k, v in (cfg.get("nodes") or {}).items()}

    # ---------------- 连接 ----------------
    async def connect(self) -> None:
        sec_desc = await apply_security(self.client, self.cfg)
        log.info("正在连接 %s (安全=%s, 用户=%s)",
                 self.cfg["connection"]["endpoint"], sec_desc,
                 self.cfg["auth"].get("username") or "匿名")
        await self.client.connect()
        log.info("连接成功")

    async def disconnect(self) -> None:
        try:
            await self.client.disconnect()
            log.info("已断开连接")
        except Exception as e:  # noqa: BLE001
            log.debug("断开连接异常: %s", e)

    async def __aenter__(self) -> "OpcUaTester":
        await self.connect()
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.disconnect()

    # ---------------- 节点解析 ----------------
    async def resolve_async(self, ident: str) -> Node:
        """支持: 别名 / NodeId 字符串 (ns=2;s=xxx, i=85) / 浏览路径 (/Objects/2:Demo/2:Counter)."""
        ident = self.aliases.get(ident, ident)
        if ident.startswith("/"):
            parts = [p for p in ident.split("/") if p]
            root = self.client.nodes.root
            return await root.get_child(parts)
        return self.client.get_node(ident)

    # ---------------- 服务器信息 ----------------
    async def info(self) -> None:
        endpoints = await self._get_endpoints()
        print(f"\n服务器端点 ({len(endpoints)}):")
        for ep in endpoints:
            tokens = ", ".join(t.TokenType.name for t in ep.UserIdentityTokens)
            print(f"  - {ep.EndpointUrl}")
            print(f"      安全策略: {ep.SecurityPolicyUri.split('#')[-1]}  模式: {ep.SecurityMode.name}")
            print(f"      认证方式: {tokens}")

    async def _get_endpoints(self) -> List[Any]:
        tmp = Client(url=self.cfg["connection"]["endpoint"], timeout=self.cfg["connection"]["timeout"])
        return await tmp.connect_and_get_server_endpoints()

    async def diagnose(self) -> None:
        """逐步执行连接流程, 定位失败在哪一步."""
        conn, auth = self.cfg["connection"], self.cfg["auth"]
        url = conn["endpoint"]

        def step(n: int, name: str, ok: bool, msg: str = "") -> None:
            print(f"  [{n}] {name:<28} {'OK ' if ok else 'FAIL'} {msg}")

        print(f"\n诊断 {url}\n")
        # 1~3: 不建立会话, 获取端点
        c = Client(url=url, timeout=conn["timeout"])
        n = 0
        try:
            n = 1
            await c.connect_socket()
            step(1, "TCP 连接", True)
            n = 2
            await c.send_hello()
            step(2, "Hello/Acknowledge", True)
            n = 3
            await c.open_secure_channel()
            step(3, "OpenSecureChannel (None)", True)
            n = 4
            eps = await c.get_endpoints()
            step(4, "GetEndpoints", True, f"共 {len(eps)} 个端点")
            for ep in eps:
                toks = ", ".join(t.TokenType.name for t in ep.UserIdentityTokens)
                print(f"        - {ep.EndpointUrl}  {ep.SecurityPolicyUri.split('#')[-1]}/"
                      f"{ep.SecurityMode.name}  认证: {toks}")
            await c.close_secure_channel()
        except Exception as e:  # noqa: BLE001
            names = {1: "TCP 连接", 2: "Hello/Acknowledge", 3: "OpenSecureChannel (None)", 4: "GetEndpoints"}
            step(n, names[n], False, f"{type(e).__name__}: {e}")
            c.disconnect_socket()
            print("\n  -> 在建立会话前就失败了, 检查: IP/端口、PLC 是否启用 OPC UA 服务器、"
                  "端点 URL 路径、是否需要非 None 的安全策略")
            return
        c.disconnect_socket()

        # 5~6: 用当前配置的安全策略 + 匿名/用户名分别尝试建立会话
        attempts = [("匿名", None, None)]
        if auth.get("username"):
            attempts.append((f"用户名 {auth['username']}", auth["username"], auth.get("password") or ""))
        for label, user, pwd in attempts:
            c = Client(url=url, timeout=conn["timeout"])
            c.application_uri = conn["application_uri"]
            if user:
                c.set_user(user)
                c.set_password(pwd)
            try:
                sec_desc = await apply_security(c, self.cfg)
                label = f"{label}, {sec_desc}"
                await c.connect_socket()
                await c.send_hello()
                await c.open_secure_channel()
                try:
                    await c.create_session()
                    step(5, f"CreateSession ({label})", True)
                except Exception as e:  # noqa: BLE001
                    step(5, f"CreateSession ({label})", False, f"{type(e).__name__}: {e}")
                    continue
                try:
                    await c.activate_session(username=user, password=pwd, certificate=c.user_certificate)
                    step(6, f"ActivateSession ({label})", True)
                    await c.close_session()
                except Exception as e:  # noqa: BLE001
                    step(6, f"ActivateSession ({label})", False, f"{type(e).__name__}: {e}")
            except Exception as e:  # noqa: BLE001
                step(5, f"建立安全通道 ({label})", False, f"{type(e).__name__}: {e}")
            finally:
                c.disconnect_socket()
        print()

    async def server_status(self) -> None:
        ns = await self.client.get_namespace_array()
        state = await self.client.get_node(ua.ObjectIds.Server_ServerStatus_State).read_value()
        cur = await self.client.get_node(ua.ObjectIds.Server_ServerStatus_CurrentTime).read_value()
        try:
            state = ua.ServerState(state).name
        except ValueError:
            pass
        if isinstance(cur, datetime) and cur.tzinfo is not None:
            cur = cur.astimezone()
        print(f"\n服务器状态: {state}   当前时间: {cur}")
        print("命名空间:")
        for i, uri in enumerate(ns):
            print(f"  ns={i}: {uri}")

    # ---------------- 浏览 ----------------
    async def browse(self, root: Optional[str] = None, depth: Optional[int] = None,
                     show_values: Optional[bool] = None, variables_only: Optional[bool] = None) -> int:
        bcfg = self.cfg["browse"]
        root = root or bcfg["root"]
        depth = bcfg["max_depth"] if depth is None else depth
        show_values = bcfg["show_values"] if show_values is None else show_values
        variables_only = bcfg["variables_only"] if variables_only is None else variables_only

        node = await self.resolve_async(root)
        name = (await node.read_browse_name()).to_string()
        print(f"\n浏览: {name} ({node.nodeid.to_string()})  深度={depth}\n")
        counter = {"vars": 0, "nodes": 0}
        await self._browse_rec(node, 0, depth, show_values, variables_only, counter)
        print(f"\n共 {counter['nodes']} 个节点, 其中变量 {counter['vars']} 个")
        return counter["vars"]

    async def _browse_rec(self, node: Node, level: int, max_depth: int,
                          show_values: bool, variables_only: bool, counter: Dict[str, int]) -> None:
        if level >= max_depth:
            return
        try:
            children = await node.get_children()
        except Exception as e:  # noqa: BLE001
            print("  " * level + f"  <无法浏览: {e}>")
            return
        for child in children:
            counter["nodes"] += 1
            try:
                ncls = await child.read_node_class()
                bname = (await child.read_browse_name()).to_string()
            except Exception as e:  # noqa: BLE001
                print("  " * level + f"├─ {child.nodeid.to_string()} <读取失败: {e}>")
                continue
            indent = "  " * level
            nid = child.nodeid.to_string()
            if ncls == ua.NodeClass.Variable:
                counter["vars"] += 1
                extra = ""
                try:
                    vt = await child.read_data_type_as_variant_type()
                    extra = f" [{vt.name}]"
                except Exception:  # noqa: BLE001
                    pass
                if show_values:
                    try:
                        val = await child.read_value()
                        extra += f" = {fmt_value(val, 50)}"
                    except Exception as e:  # noqa: BLE001
                        extra += f" = <{type(e).__name__}>"
                print(f"{indent}├─ (V) {bname:<30} {nid}{extra}")
            elif not variables_only:
                tag = {ua.NodeClass.Object: "O", ua.NodeClass.Method: "M"}.get(ncls, ncls.name[:1])
                print(f"{indent}├─ ({tag}) {bname:<30} {nid}")
            if ncls in (ua.NodeClass.Object, ua.NodeClass.Variable):
                await self._browse_rec(child, level + 1, max_depth, show_values, variables_only, counter)

    # ---------------- 读 ----------------
    async def read(self, idents: List[str], verbose: bool = False) -> Dict[str, Any]:
        nodes = [await self.resolve_async(i) for i in idents]
        results: Dict[str, Any] = {}
        # 批量读取 Value 属性
        dvs = await self.client.read_attributes(nodes, ua.AttributeIds.Value)
        print()
        for ident, node, dv in zip(idents, nodes, dvs):
            label = ident if ident in self.aliases else node.nodeid.to_string()
            if not dv.StatusCode.is_good():
                print(f"{label:<35} ERROR {dv.StatusCode.name}")
                results[ident] = None
                continue
            val = dv.Value.Value
            results[ident] = val
            vt = dv.Value.VariantType.name if dv.Value else "?"
            line = f"{label:<35} = {fmt_value(val):<30} [{vt}]"
            if verbose:
                ts = dv.SourceTimestamp or dv.ServerTimestamp
                acc = await node.read_attribute(ua.AttributeIds.UserAccessLevel)
                lvl = acc.Value.Value or 0
                rw = ("R" if lvl & 1 else "-") + ("W" if lvl & 2 else "-")
                line += f"  status={dv.StatusCode.name} access={rw} ts={ts}"
            print(line)
        return results

    # ---------------- 写 ----------------
    async def write(self, ident: str, text: str, vtype_name: Optional[str] = None) -> bool:
        node = await self.resolve_async(ident)
        label = ident if ident in self.aliases else node.nodeid.to_string()
        if vtype_name:
            vtype = ua.VariantType[vtype_name]
            is_array = text.strip().startswith("[")
        else:
            # 读取当前值以确定类型与是否为数组
            dv = await node.read_data_value()
            vtype = dv.Value.VariantType
            is_array = isinstance(dv.Value.Value, list)
            if vtype == ua.VariantType.Null:
                vtype = await node.read_data_type_as_variant_type()
        value = convert_value(text, vtype, is_array)
        old = await node.read_value()
        # 只写 Value, 不带时间戳 (西门子等 PLC 不接受带时间戳的写入)
        dv = ua.DataValue(ua.Variant(value, vtype))
        try:
            await node.write_attribute(ua.AttributeIds.Value, dv)
        except ua.UaStatusCodeError as e:
            print(f"写入失败 {label}: {e}")
            return False
        new = await node.read_value()
        print(f"写入成功 {label} [{vtype.name}]: {fmt_value(old)} -> {fmt_value(new)}")
        return True

    # ---------------- 订阅 ----------------
    async def subscribe(self, idents: List[str], interval: Optional[int] = None,
                        duration: Optional[float] = None) -> int:
        scfg = self.cfg["subscription"]
        interval = interval or scfg["publishing_interval"]
        duration = scfg["duration"] if duration is None else duration

        nodes = [await self.resolve_async(i) for i in idents]
        names = {n.nodeid.to_string(): (i if i in self.aliases else n.nodeid.to_string())
                 for i, n in zip(idents, nodes)}
        handler = SubHandler(names)
        sub = await self.client.create_subscription(interval, handler)
        await sub.subscribe_data_change(
            nodes,
            queuesize=scfg["queue_size"],
            sampling_interval=scfg["sampling_interval"],
        )
        dur_txt = f"{duration}s" if duration else "直到 Ctrl+C"
        print(f"\n已订阅 {len(nodes)} 个变量, 发布间隔 {interval}ms, 持续 {dur_txt}\n")
        try:
            if duration:
                await asyncio.sleep(duration)
            else:
                while True:
                    await asyncio.sleep(1)
        except (asyncio.CancelledError, KeyboardInterrupt):
            pass
        finally:
            try:
                await sub.delete()
            except Exception:  # noqa: BLE001
                pass
            print(f"\n订阅结束, 共收到 {handler.count} 次数据变化通知")
        return handler.count

    # ---------------- 交互模式 ----------------
    async def shell(self) -> None:
        help_txt = (
            "命令:\n"
            "  browse [root] [depth]        浏览节点\n"
            "  read <node> [node ...]       读取变量 (read -v 显示详情)\n"
            "  write <node> <value> [type]  写入变量, type 可选如 Int16/Float/Boolean\n"
            "  sub <node> [node ...] [-t 秒] 订阅变量 (Ctrl+C 结束)\n"
            "  alias                        列出节点别名\n"
            "  status                       服务器状态与命名空间\n"
            "  help / quit\n"
        )
        print(help_txt)
        loop = asyncio.get_event_loop()
        while True:
            try:
                line = await loop.run_in_executor(None, input, "opcua> ")
            except (EOFError, KeyboardInterrupt):
                print()
                break
            try:
                parts = shlex.split(line)
            except ValueError as e:
                print(f"解析错误: {e}")
                continue
            if not parts:
                continue
            cmd, rest = parts[0].lower(), parts[1:]
            try:
                if cmd in ("quit", "exit", "q"):
                    break
                elif cmd in ("help", "h", "?"):
                    print(help_txt)
                elif cmd == "browse":
                    root = rest[0] if rest else None
                    depth = int(rest[1]) if len(rest) > 1 else None
                    await self.browse(root, depth)
                elif cmd == "read":
                    verbose = "-v" in rest
                    targets = [r for r in rest if r != "-v"]
                    if not targets:
                        print("用法: read <node> [node ...]")
                        continue
                    await self.read(targets, verbose)
                elif cmd == "write":
                    if len(rest) < 2:
                        print("用法: write <node> <value> [type]")
                        continue
                    await self.write(rest[0], rest[1], rest[2] if len(rest) > 2 else None)
                elif cmd in ("sub", "subscribe"):
                    dur: Optional[float] = None
                    if "-t" in rest:
                        i = rest.index("-t")
                        dur = float(rest[i + 1])
                        rest = rest[:i] + rest[i + 2:]
                    if not rest:
                        print("用法: sub <node> [node ...] [-t 秒]")
                        continue
                    task = asyncio.ensure_future(self.subscribe(rest, duration=dur))
                    try:
                        await asyncio.shield(task)
                    except (KeyboardInterrupt, asyncio.CancelledError):
                        task.cancel()
                        await asyncio.gather(task, return_exceptions=True)
                elif cmd == "alias":
                    for k, v in self.aliases.items():
                        print(f"  {k:<20} {v}")
                elif cmd == "status":
                    await self.server_status()
                else:
                    print(f"未知命令: {cmd}, 输入 help 查看帮助")
            except KeyboardInterrupt:
                print("\n已中断")
            except Exception as e:  # noqa: BLE001
                print(f"错误: {type(e).__name__}: {e}")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="OPC UA PLC 测试工具 (浏览 / 读 / 写 / 订阅)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split("示例:")[1] if __doc__ else None,
    )
    p.add_argument("-c", "--config", default="config.yaml", help="配置文件路径 (默认 config.yaml)")
    p.add_argument("-e", "--endpoint", help="OPC UA 服务器地址, 如 opc.tcp://192.168.0.1:4840")
    p.add_argument("-u", "--user", help="用户名")
    p.add_argument("-p", "--password", help="密码 (不建议; 省略时会提示交互输入)")
    p.add_argument("-P", "--ask-password", action="store_true",
                   help="强制交互输入密码 (忽略配置文件中的密码)")
    p.add_argument("--policy", help="安全策略, 如 None / Basic256Sha256")
    p.add_argument("--mode", help="安全模式: None / Sign / SignAndEncrypt")
    p.add_argument("--cert", help="客户端证书路径")
    p.add_argument("--key", help="客户端私钥路径")
    p.add_argument("--timeout", type=float, help="请求超时(秒)")
    p.add_argument("--log-level", help="日志级别 DEBUG/INFO/WARNING/ERROR")

    sp = p.add_subparsers(dest="command", required=True)

    b = sp.add_parser("browse", help="浏览节点")
    b.add_argument("--root", "-r", help="起始节点 (NodeId/别名/浏览路径)")
    b.add_argument("--depth", "-d", type=int, help="递归深度")
    b.add_argument("--no-values", action="store_true", help="不显示变量值")
    b.add_argument("--vars-only", action="store_true", help="只显示变量节点")

    r = sp.add_parser("read", help="读取变量")
    r.add_argument("nodes", nargs="*", help="NodeId 或别名, 缺省读取配置中所有别名")
    r.add_argument("-v", "--verbose", action="store_true", help="显示状态/访问权限/时间戳")

    w = sp.add_parser("write", help="写入变量")
    w.add_argument("node", help="NodeId 或别名")
    w.add_argument("value", help="要写入的值, 数组用 JSON 格式如 [1,2,3]")
    w.add_argument("--type", "-t", dest="vtype",
                   help="强制指定数据类型 (Boolean/Int16/Int32/Float/Double/String ...)")

    s = sp.add_parser("subscribe", aliases=["sub"], help="订阅变量变化")
    s.add_argument("nodes", nargs="*", help="NodeId 或别名, 缺省订阅配置中所有别名")
    s.add_argument("--interval", "-i", type=int, help="发布间隔(毫秒)")
    s.add_argument("--duration", "-t", type=float, help="持续时间(秒), 0=直到 Ctrl+C")

    sp.add_parser("info", help="查看服务器端点/安全策略 (无需登录)")
    sp.add_parser("diagnose", aliases=["diag"], help="逐步诊断连接问题")

    ce = sp.add_parser("cert", help="生成/查看客户端证书 (不连接 PLC)")
    ce.add_argument("--new", action="store_true", help="重新生成证书 (已存在也覆盖, 需在 PLC 端重新信任)")
    ce.add_argument("--new-key", action="store_true", help="同时重新生成私钥 (隐含 --new)")
    ce.add_argument("--days", type=int, help="有效期天数 (默认 security.cert_days 或 3650)")
    ce.add_argument("--cn", help="证书 CommonName (默认 PLC OPC UA Tester)")
    ce.add_argument("--dns", action="append", default=[], help="额外的 DNS 名称, 可重复")
    ce.add_argument("--ip", action="append", default=[], help="额外的 IP 地址, 可重复")
    ce.add_argument("--pem", action="store_true", help="另外导出一份 PEM 格式证书")
    sp.add_parser("status", help="查看服务器状态与命名空间")
    sp.add_parser("shell", help="交互模式")
    return p


async def run(args: argparse.Namespace, cfg: Dict[str, Any]) -> int:
    if args.command == "cert":
        cert, key = _cert_paths(cfg)
        exists = cert.is_file() and key.is_file()
        if args.new or args.new_key or not exists:
            if exists:
                log.warning("将覆盖已有证书 %s, PLC 端需要重新信任新证书", cert)
            generate_client_certificate(cfg, days=args.days, common_name=args.cn,
                                        extra_dns=args.dns, extra_ip=args.ip,
                                        new_key=args.new_key)
        elif args.days or args.cn or args.dns or args.ip:
            print("证书已存在, 如需按新参数生成请加 --new")
        show_client_certificate(cfg, export_pem=args.pem)
        return 0

    tester = OpcUaTester(cfg)
    if args.command == "info":
        await tester.info()
        return 0
    if args.command in ("diagnose", "diag"):
        await tester.diagnose()
        return 0

    async with tester:
        cmd = args.command
        if cmd == "browse":
            await tester.browse(args.root, args.depth,
                                show_values=False if args.no_values else None,
                                variables_only=True if args.vars_only else None)
        elif cmd == "read":
            nodes = args.nodes or list(tester.aliases)
            if not nodes:
                print("请指定要读取的节点, 或在配置文件 nodes 中配置别名")
                return 2
            res = await tester.read(nodes, args.verbose)
            return 0 if all(v is not None for v in res.values()) else 1
        elif cmd == "write":
            ok = await tester.write(args.node, args.value, args.vtype)
            return 0 if ok else 1
        elif cmd in ("subscribe", "sub"):
            nodes = args.nodes or list(tester.aliases)
            if not nodes:
                print("请指定要订阅的节点, 或在配置文件 nodes 中配置别名")
                return 2
            await tester.subscribe(nodes, args.interval, args.duration)
        elif cmd == "status":
            await tester.server_status()
        elif cmd == "shell":
            await tester.shell()
    return 0


def main() -> None:
    args = build_parser().parse_args()
    cfg = load_config(args.config)
    apply_cli_overrides(cfg, args)
    prompt_password(cfg, args)
    logging.basicConfig(
        level=getattr(logging, str(cfg["logging"]["level"]).upper(), logging.INFO),
        format="%(asctime)s %(levelname)-7s %(message)s",
        datefmt="%H:%M:%S",
    )
    # asyncua 内部日志较多, 默认调低
    if cfg["logging"]["level"].upper() != "DEBUG":
        logging.getLogger("asyncua").setLevel(logging.WARNING)
    try:
        code = asyncio.run(run(args, cfg))
    except KeyboardInterrupt:
        code = 130
    except (OSError, asyncio.TimeoutError) as e:
        log.error("连接失败: %s: %s", type(e).__name__, e)
        code = 3
    except ua.UaError as e:
        log.error("OPC UA 错误: %s", e)
        name = type(e).__name__
        if "Certificate" in name or "SecurityChecks" in name or "SecurityPolicyRejected" in name:
            log.error("提示: 请在 PLC 端将客户端证书 %s 设为受信任, 或确认 PLC 已启用 %s/%s 端点 "
                      "(可用 info 命令查看)", cfg["security"]["certificate"],
                      cfg["security"]["policy"], cfg["security"]["mode"])
        code = 4
    sys.exit(code)


if __name__ == "__main__":
    main()
