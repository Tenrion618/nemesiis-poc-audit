"""Synthetic marker-only sample for scanner tests."""

import socket

LS = "%E2%80%A8"
LQ = "%E2%80%9C"


def build_path(host: str) -> str:
    return (
        "/(X(A))/:%E2%80%9D,1)"
        + LS
        + "/.../Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a/default.aspx"
    )


def check(host: str, port: int = 80) -> bool:
    path = build_path(host)
    request = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    sock = socket.create_connection((host, port), timeout=5)
    try:
        sock.sendall(request.encode("latin-1"))
        body = sock.recv(65536)
    finally:
        sock.close()
    return b"NEMESIIS-RCE:" in body
