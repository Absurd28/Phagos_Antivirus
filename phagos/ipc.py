"""How the service and its users talk: JSON lines over a local channel that names the caller.

  Linux    a Unix socket; the caller's uid and pid from SO_PEERCRED
  macOS    a Unix socket; the caller's uid from LOCAL_PEERCRED and pid from LOCAL_PEERPID
  Windows  a named pipe; the caller's account and elevation from its token (the service briefly
           impersonates the caller to read it), pid from GetNamedPipeClientProcessId

A caller is an administrator when it runs as root, or (Windows) with an elevated token in the
Administrators group. Requests: {"method": ..., "params": {...}}; answers: {"ok": true, ...} or
{"ok": false, "error": ...}. {"method": "subscribe"} turns the connection into an event stream.
"""
from __future__ import annotations

import json
import os
import queue
import socket
import struct
import sys
import threading
import time
from typing import Callable, Iterator

from .platform.base import Peer

MAX_LINE = 1 << 20
# Windows pipe: SYSTEM and Administrators full control; signed-in users may read and write, but not
# create instances of the pipe (so no one can pose as the service)
PIPE_SDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019b;;;AU)"


def pipe_sddl() -> str:
    """PIPE_SDDL, plus full control for the account serving the pipe (it must create more instances
    of it; the service runs as SYSTEM, which already has it; tests run as the developer)."""
    import ctypes

    import win32con
    import win32security
    tok = win32security.OpenProcessToken(ctypes.windll.kernel32.GetCurrentProcess(), win32con.TOKEN_QUERY)
    sid = win32security.ConvertSidToStringSid(win32security.GetTokenInformation(tok, win32security.TokenUser)[0])
    return PIPE_SDDL if sid == "S-1-5-18" else PIPE_SDDL + f"(A;;GA;;;{sid})"


class PhagosError(Exception):
    pass


# ---------------------------------------------------------------------- connections
class Conn:
    def __init__(self):
        self._buf = b""

    def _recv(self) -> bytes:
        raise NotImplementedError

    def send(self, data: bytes) -> None:
        raise NotImplementedError

    def close(self) -> None:
        raise NotImplementedError

    def lines(self) -> Iterator[bytes]:
        while True:
            while b"\n" not in self._buf:
                chunk = self._recv()
                if not chunk:
                    return
                self._buf += chunk
                if len(self._buf) > MAX_LINE:
                    return
            line, _, self._buf = self._buf.partition(b"\n")
            yield line

    def peer(self) -> Peer:
        raise NotImplementedError


class SocketConn(Conn):
    def __init__(self, sock: socket.socket):
        super().__init__()
        self.sock = sock

    def _recv(self) -> bytes:
        try:
            return self.sock.recv(65536)
        except OSError:
            return b""

    def send(self, data: bytes) -> None:
        self.sock.sendall(data)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    def peer(self) -> Peer:
        if sys.platform == "darwin":
            # LOCAL_PEERCRED (struct xucred: version, uid, ngroups, groups) and LOCAL_PEERPID, at SOL_LOCAL (0)
            cred = self.sock.getsockopt(0, 0x001, 76)
            uid = struct.unpack_from("I", cred, 4)[0]
            try:
                pid = struct.unpack("i", self.sock.getsockopt(0, 0x002, 4))[0]
            except OSError:
                pid = None
        else:
            pid, uid, _gid = struct.unpack("3i", self.sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                                                                       struct.calcsize("3i")))
        return Peer(pid, str(uid), uid == 0)


class PipeConn(Conn):
    def __init__(self, handle):
        super().__init__()
        self.h = handle
        self._peer: Peer | None = None

    def _recv(self) -> bytes:
        import pywintypes
        import win32file
        try:
            _hr, data = win32file.ReadFile(self.h, 65536)
            return bytes(data)
        except pywintypes.error:
            return b""

    def send(self, data: bytes) -> None:
        import win32file
        win32file.WriteFile(self.h, data)

    def close(self) -> None:
        import pywintypes
        import win32file
        import win32pipe
        try:
            win32file.FlushFileBuffers(self.h)
            win32pipe.DisconnectNamedPipe(self.h)
        except pywintypes.error:
            pass
        try:
            win32file.CloseHandle(self.h)
        except pywintypes.error:
            pass

    def peer(self) -> Peer:
        """Who is on the other end. Windows lets the service impersonate a client only after reading
        from the pipe, so this is called after the first request arrived."""
        if self._peer is None:
            import ctypes

            import win32con
            import win32pipe
            import win32security
            from .platform.windows import ADMINS_SID, sid_name
            pid = win32pipe.GetNamedPipeClientProcessId(self.h)
            win32security.ImpersonateNamedPipeClient(self.h)
            try:
                # (win32api is avoided on purpose: Smart App Control blocks its DLL on some PCs)
                me = ctypes.windll.kernel32.GetCurrentThread()
                tok = win32security.OpenThreadToken(me, win32con.TOKEN_QUERY, True)
                sid = win32security.GetTokenInformation(tok, win32security.TokenUser)[0]
                admin = bool(win32security.CheckTokenMembership(tok, win32security.ConvertStringSidToSid(ADMINS_SID)))
            finally:
                win32security.RevertToSelf()
            text = win32security.ConvertSidToStringSid(sid)
            self._peer = Peer(pid, sid_name(sid), admin or text == "S-1-5-18", {"sid": text})
        return self._peer


# ---------------------------------------------------------------------- the server
Respond = Callable[[dict, Peer], dict]


class Server:
    """Serves one connection per thread. respond(req, peer) returns the whole answer; subscribe(peer)
    returns a queue of events for that caller (None in the queue ends the stream), unsubscribe(q)
    drops it."""

    def __init__(self, address: str, respond: Respond, subscribe: Callable[[Peer], queue.Queue],
                 unsubscribe: Callable[[queue.Queue], None], log: Callable[[str], None] = print):
        self.address, self.respond, self.subscribe, self.unsubscribe, self.log = \
            address, respond, subscribe, unsubscribe, log
        self.sock: socket.socket | None = None
        self.stopping = False

    def handle(self, conn: Conn) -> None:
        q = None
        try:
            for line in conn.lines():
                try:
                    req = json.loads(line)
                    if not isinstance(req, dict):
                        raise ValueError
                except ValueError:
                    conn.send(b'{"ok": false, "error": "bad json"}\n')
                    continue
                try:
                    peer = conn.peer()
                except Exception as exc:
                    conn.send((json.dumps({"ok": False, "error": f"cannot tell who is calling: {exc}"}) + "\n").encode())
                    return
                if req.get("method") == "subscribe":
                    q = self.subscribe(peer)
                    conn.send(b'{"ok": true, "subscribed": true}\n')
                    while not self.stopping:
                        ev = q.get()
                        if ev is None:
                            return
                        conn.send((json.dumps({"event": ev}, default=str) + "\n").encode())
                    return
                conn.send((json.dumps(self.respond(req, peer), default=str) + "\n").encode())
        except OSError:
            pass
        except Exception as exc:                    # never let one connection take the service down
            self.log(f"connection failed: {exc}")
        finally:
            if q is not None:
                self.unsubscribe(q)
            conn.close()

    def start(self) -> None:
        target = self._serve_pipe if sys.platform == "win32" else self._serve_socket
        if sys.platform != "win32":
            self._bind()
        threading.Thread(target=target, name="phagos-api", daemon=True).start()

    # -- Unix socket
    def _bind(self) -> None:
        d = os.path.dirname(self.address)
        if d and not os.path.isdir(d):
            os.makedirs(d)
            os.chmod(d, 0o755)
        try:
            os.unlink(self.address)
        except FileNotFoundError:
            pass
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(self.address)
        os.chmod(self.address, 0o666)          # anyone may connect; each request is judged by its caller
        self.sock.listen(16)

    def _serve_socket(self) -> None:
        while not self.stopping:
            try:
                c, _ = self.sock.accept()
            except OSError:
                if self.stopping:
                    return
                time.sleep(0.1)
                continue
            threading.Thread(target=self.handle, args=(SocketConn(c),), daemon=True).start()

    # -- Windows named pipe
    def _serve_pipe(self) -> None:
        import pywintypes
        import win32file
        import win32pipe
        import win32security
        sa = win32security.SECURITY_ATTRIBUTES()
        sa.SECURITY_DESCRIPTOR = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            pipe_sddl(), win32security.SDDL_REVISION_1)
        first = True
        while not self.stopping:
            flags = win32pipe.PIPE_ACCESS_DUPLEX | (0x00080000 if first else 0)     # FILE_FLAG_FIRST_PIPE_INSTANCE
            try:
                h = win32pipe.CreateNamedPipe(
                    self.address, flags,
                    win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT | 0x8,  # reject remote
                    win32pipe.PIPE_UNLIMITED_INSTANCES, 65536, 65536, 0, sa)
            except pywintypes.error as exc:
                self.log(f"cannot create the pipe {self.address}: {exc}")
                if first:
                    return                     # someone else holds the name: do not serve beside it
                time.sleep(1)
                continue
            first = False
            try:
                win32pipe.ConnectNamedPipe(h, None)
            except pywintypes.error as exc:
                if exc.winerror != 535:          # ERROR_PIPE_CONNECTED: the client was quicker; fine
                    win32file.CloseHandle(h)
                    continue
            threading.Thread(target=self.handle, args=(PipeConn(h),), daemon=True).start()

    def stop(self) -> None:
        self.stopping = True
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
        if sys.platform == "win32":
            try:                                 # wake the waiting ConnectNamedPipe
                with open(self.address, "r+b", buffering=0):
                    pass
            except OSError:
                pass


# ---------------------------------------------------------------------- the client
class Channel:
    def __init__(self, address: str, timeout: float | None):
        self._buf = b""
        if sys.platform == "win32":
            start = time.monotonic()
            deadline = start + (timeout or 30)
            while True:
                try:
                    self.f = open(address, "r+b", buffering=0)
                    break
                except OSError as exc:
                    # open() reports C errno values here: EINVAL when every instance of the pipe is
                    # busy (ERROR_PIPE_BUSY), ENOENT when no instance is waiting right now (the service
                    # is between two callers) or the service is not running: retry briefly
                    import errno
                    now = time.monotonic()
                    busy = exc.errno == errno.EINVAL or getattr(exc, "winerror", None) == 231
                    if (busy and now < deadline) or (exc.errno == errno.ENOENT and now < min(deadline, start + 2)):
                        time.sleep(0.02)
                        continue
                    raise PhagosError(f"Phagos is not running (the Phagos service): {exc.strerror or exc}") from exc
            self.sock = None
        else:
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.settimeout(timeout)
            try:
                self.sock.connect(address)
            except OSError as exc:
                self.sock.close()
                raise PhagosError("Phagos is not running (the phagos service)") from exc

    def send(self, data: bytes) -> None:
        if self.sock is not None:
            self.sock.sendall(data)
        else:
            self.f.write(data)

    def _recv(self) -> bytes:
        return self.sock.recv(65536) if self.sock is not None else self.f.read(65536)

    def readline(self) -> bytes:
        while b"\n" not in self._buf:
            try:
                chunk = self._recv()
            except OSError:
                chunk = b""
            if not chunk:
                line, self._buf = self._buf, b""
                return line
            self._buf += chunk
        line, _, self._buf = self._buf.partition(b"\n")
        return line + b"\n"

    def close(self) -> None:
        try:
            (self.sock or self.f).close()
        except OSError:
            pass


class Client:
    def __init__(self, address: str | None = None, timeout: float = 30):
        if address is None:
            from .platform import current
            address = current().ipc_address()
        self.address, self.timeout = address, timeout

    def call(self, method: str, timeout: float | None = None, **params) -> dict:
        ch = Channel(self.address, timeout or self.timeout)
        try:
            ch.send((json.dumps({"method": method, "params": params}) + "\n").encode())
            line = ch.readline()
        except OSError as exc:
            raise PhagosError(f"no answer from Phagos: {exc}") from exc
        finally:
            ch.close()
        if not line:
            raise PhagosError("Phagos closed the connection")
        out = json.loads(line)
        if not out.pop("ok", False):
            raise PhagosError(out.get("error", "unknown error"))
        return out

    def events(self) -> Iterator[dict]:
        """Live events for this user (threats, paused programs, decisions); blocks."""
        ch = Channel(self.address, None)
        try:
            ch.send(b'{"method": "subscribe"}\n')
            ch.readline()
            while True:
                line = ch.readline()
                if not line:
                    return
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                if "event" in msg:
                    yield msg["event"]
        finally:
            ch.close()
