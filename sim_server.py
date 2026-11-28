#!/usr/bin/env python3
"""
本地模拟 PLC 的 OPC UA 服务器, 用于在没有真实 PLC 时测试 opcua_tester.py

  python sim_server.py [--endpoint opc.tcp://0.0.0.0:4840/freeopcua/server/]

变量 (ns=2):
  Demo.Counter      Int32    每秒 +1 (只读)
  Demo.Temperature  Double   正弦波模拟温度 (只读)
  Demo.Setpoint     Float    可写
  Demo.Running      Boolean  可写
  Demo.Name         String   可写
  Demo.Array        Int16[]  可写
"""
import argparse
import asyncio
import logging
import math
import socket
from pathlib import Path

from asyncua import Server, ua
from asyncua.crypto.cert_gen import setup_self_signed_certificate
from cryptography.x509.oid import ExtendedKeyUsageOID


async def main(endpoint: str) -> None:
    server = Server()
    await server.init()
    server.set_endpoint(endpoint)
    server.set_server_name("Simulated PLC")
    server.set_security_policy([
        ua.SecurityPolicyType.NoSecurity,
        ua.SecurityPolicyType.Basic256Sha256_Sign,
        ua.SecurityPolicyType.Basic256Sha256_SignAndEncrypt,
    ])
    # 服务器证书, 不存在则自动生成
    cert_dir = Path(__file__).parent / "certs"
    cert_dir.mkdir(exist_ok=True)
    srv_cert, srv_key = cert_dir / "sim_server_cert.der", cert_dir / "sim_server_key.pem"
    await setup_self_signed_certificate(
        srv_key, srv_cert, "urn:freeopcua:python:server", socket.gethostname(),
        [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH],
        {"commonName": "Simulated PLC"},
    )
    await server.load_certificate(str(srv_cert))
    await server.load_private_key(str(srv_key))

    idx = await server.register_namespace("urn:plc-test:simulated-plc")
    plc = await server.nodes.objects.add_object(ua.NodeId("Demo", idx), ua.QualifiedName("Demo", idx))

    async def var(name, value, vtype, writable):
        node = await plc.add_variable(ua.NodeId(f"Demo.{name}", idx), ua.QualifiedName(name, idx),
                                      ua.Variant(value, vtype))
        if writable:
            await node.set_writable()
        return node

    counter = await var("Counter", 0, ua.VariantType.Int32, False)
    temp = await var("Temperature", 25.0, ua.VariantType.Double, False)
    await var("Setpoint", 50.0, ua.VariantType.Float, True)
    await var("Running", False, ua.VariantType.Boolean, True)
    await var("Name", "Line-1", ua.VariantType.String, True)
    await var("Array", [0, 0, 0, 0, 0], ua.VariantType.Int16, True)

    print(f"模拟 PLC 已启动: {endpoint}  (Ctrl+C 退出)")
    async with server:
        n = 0
        while True:
            await asyncio.sleep(1)
            n += 1
            await counter.write_value(ua.Variant(n, ua.VariantType.Int32))
            await temp.write_value(round(25 + 5 * math.sin(n / 10), 3))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--endpoint", default="opc.tcp://0.0.0.0:4840/freeopcua/server/")
    a = ap.parse_args()
    logging.basicConfig(level=logging.WARNING)
    try:
        asyncio.run(main(a.endpoint))
    except KeyboardInterrupt:
        pass
