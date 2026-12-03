"""Serviços "legados" de mentira: respondem apenas com um banner e fecham a conexão.

Existem para que o Nmap (em rede isolada) tenha algo a identificar. Nenhum deles
implementa o protocolo real, aceita comandos ou executa qualquer coisa.
"""
from __future__ import annotations

import socketserver
import threading

BANNERS = {
    21: b"220 legacy.orionlab.test FTP server (Orion LabFTPd 1.0) ready.\r\n",
    22: b"SSH-2.0-OrionLabSSH_1.0\r\n",
    23: b"\r\nOrion Labs legacy gateway - authorized users only\r\nlogin: ",
    79: b"Orion Labs finger service (sintetico)\r\nNo one logged on.\r\n",
}


def _handler_for(banner: bytes):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:  # noqa: D401
            try:
                self.request.settimeout(2)
                self.request.sendall(banner)
            except OSError:
                pass

    return Handler


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def serve(ports: dict[int, bytes] | None = None, host: str = "0.0.0.0") -> None:
    ports = ports or BANNERS
    servers = []
    for port, banner in ports.items():
        srv = _Server((host, port), _handler_for(banner))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        print(f"[banner] escutando em {host}:{port}", flush=True)
    threading.Event().wait()


if __name__ == "__main__":
    serve()
