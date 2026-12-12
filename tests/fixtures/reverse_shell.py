"""Synthetic reverse-shell sample for scanner tests."""

import socket

LISTEN_PORT = 4444


def serve() -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("0.0.0.0", LISTEN_PORT))
    server.listen(1)
    conn, _ = server.accept()
    conn.sendall(b"PS> ")


def payload() -> str:
    return "powershell -nop -NonI -w hidden -EncodedCommand SQBFAFgA"
