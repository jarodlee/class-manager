"""Bounded TLS setup for the Cheroot TCP listener used by the LAN agents."""
import logging
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from threading import BoundedSemaphore

from cheroot import errors

log = logging.getLogger(__name__)


class Handshakes:
    """Keep slow TLS peers off Cheroot's single accept and keep-alive selector.

    The original adapter still chooses the certificate and negotiates TLS.
    Only a completed TLS connection is handed to the HTTP worker pool.
    """

    def __init__(self, server, adapter, workers=12, limit=96, deadline=5):
        self.server = server
        self.adapter = adapter
        self.bind = adapter.bind
        self.makefile = adapter.makefile
        self.pool = ThreadPoolExecutor(workers, thread_name_prefix="lan-tls")
        self.slots = BoundedSemaphore(limit)
        self.deadline = deadline

    def wrap(self, sock):
        if not self.slots.acquire(blocking=False):
            sock.close()
            log.warning("TLS setup queue full")
            return None, {}
        try:
            self.pool.submit(self._accept, sock, time.monotonic())
        except Exception:
            self.slots.release()
            sock.close()
            raise
        # Cheroot will continue selecting other sockets. The worker owns this one.
        return None, {}

    def _accept(self, sock, start):
        peer = "unknown"
        wrapped = None
        try:
            address = sock.getpeername()
            peer = address[0]
            remaining = self.deadline - (time.monotonic() - start)
            if remaining <= 0 or not self.server.ready:
                return
            sock.settimeout(remaining)
            wrapped, env = self.adapter.wrap(sock)
            if not wrapped or not self.server.ready:
                return
            wrapped.settimeout(self.server.timeout)
            conn = self.server.ConnectionClass(self.server, wrapped, self.makefile)
            conn.remote_addr, conn.remote_port = address[:2]
            conn.ssl_env = env
            self.server.process_conn(conn)
            wrapped = None  # transferred to the HTTP pool
        except (ssl.SSLError, socket.timeout, ConnectionError, errors.NoSSLError, OSError) as exc:
            log.warning("TLS peer=%s reason=%s", peer, getattr(exc, "reason", type(exc).__name__))
        except Exception:
            log.exception("TLS setup failed for %s", peer)
        finally:
            self.slots.release()
            # Successful SSLContext.wrap_socket() detaches the original socket.
            sock.close()
            if wrapped is not None:
                wrapped.close()
            elapsed = time.monotonic() - start
            if elapsed >= 1:
                log.warning("TLS slow peer=%s elapsed=%.2fs", peer, elapsed)

    def shutdown(self):
        self.pool.shutdown(wait=True)


def enable_parallel_tls(server, adapter):
    # Leave headroom for both agent and desktop sessions, plus admin browsers.
    server.keep_alive_conn_limit = 192
    server.ssl_adapter = Handshakes(server, adapter)
