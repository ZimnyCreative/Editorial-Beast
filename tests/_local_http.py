"""Exercise stdlib HTTP over loopback, with a socketpair fallback for restricted CI."""

import errno
import os
import socket
from http.server import ThreadingHTTPServer
from queue import SimpleQueue
from socketserver import BaseServer
from unittest.mock import patch

from frontier.llm import _Cancellation


class _LocalStreamServer(ThreadingHTTPServer):
    def __init__(self, address, handler):
        self.server_name, self.server_port = address[0], address[1] or 49152
        BaseServer.__init__(self, (self.server_name, self.server_port), handler)
        self._signal, self._notify = socket.socketpair()
        self._clients = SimpleQueue()

    def fileno(self):
        return self._signal.fileno()

    def get_request(self):
        os.read(self._signal.fileno(), 1)
        return self._clients.get(), ("127.0.0.1", 49153)

    def connect(self, timeout):
        client, server = socket.socketpair()
        self._clients.put(_LocalStream(server))
        os.write(self._notify.fileno(), b"\0")
        return _LocalStream(client)

    def server_close(self):
        self._signal.close()
        self._notify.close()


class _LocalStream:
    """A connected stream with TCP setup operations handled by the test server."""

    def __init__(self, sock):
        self._sock = sock

    def settimeout(self, _timeout):
        pass

    def makefile(self, mode, buffering=-1):
        return os.fdopen(os.dup(self._sock.fileno()), mode, buffering)

    def sendall(self, data):
        remaining = memoryview(data)
        while remaining:
            remaining = remaining[os.write(self._sock.fileno(), remaining):]

    def setsockopt(self, level, option, value):
        if (level, option) != (socket.IPPROTO_TCP, socket.TCP_NODELAY):
            self._sock.setsockopt(level, option, value)

    def __getattr__(self, name):
        return getattr(self._sock, name)


def local_http_server(address, handler, cleanup):
    if address[0] != "127.0.0.1":
        raise ValueError("Tests require loopback HTTP")
    try:
        return ThreadingHTTPServer(address, handler)
    except PermissionError as error:
        if error.errno not in {errno.EPERM, errno.EACCES}:
            raise
    # The sandbox can deny bind() as well as AF_INET. Run the same HTTP
    # protocol over a connected kernel stream with no listen or connect calls.
    server = _LocalStreamServer(address, handler)

    def connect(target, timeout, source_address, **_):
        if target != server.server_address:
            raise AssertionError("Unexpected destination in offline HTTP test")
        return server.connect(timeout)

    def cancellable_connect(cancellation, target, timeout, source_address):
        client = connect(target, timeout, source_address)
        cancellation.attach(client)
        return client

    for patcher in (
        patch.object(socket, "create_connection", connect),
        patch.object(_Cancellation, "connect", cancellable_connect),
    ):
        patcher.start()
        cleanup(patcher.stop)
    return server
