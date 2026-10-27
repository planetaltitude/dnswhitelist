"""Termux-mode helper daemon: runs as root, serves the helper protocol
(helper_protocol.py) over a unix socket. This is the debug-mode counterpart
of the APK's Kotlin/libsu helper — same protocol, same grammar enforcement.

Start (as root, e.g. via su):
  su -c "python helper_daemon.py /data/data/com.termux/files/home/dnswhitelist/android/helper.sock"

The daemon (HELPER_MODE) connects to the socket path; the config key
HELPER_SOCKET points at it.
"""

import os
import socket
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helper_protocol as hp


def _handle_op(obj, conn, inherited=None):
    """Handle one request. Returns the reply dict; FD-passing ops write
    their reply (with ancillary FDs) themselves and return None."""
    op = obj.get("op")
    rid = obj.get("id")

    if op == hp.OP_PING:
        return {"id": rid, "ok": True}

    if op == hp.OP_IPT:
        family = obj.get("family")
        argv = obj.get("argv")
        ok, reason = hp.validate_iptables_argv(argv, family)
        if not ok:
            return {"id": rid, "rc": 1, "stderr": f"refused ({reason})"}
        rc, out, err = hp.run_iptables(family, argv,
                                       capture=bool(obj.get("capture")))
        reply = {"id": rid, "rc": rc}
        if obj.get("capture"):
            reply["stdout"] = out
        if err:
            reply["stderr"] = err
        return reply

    if op == hp.OP_MKSOCK_UDP:
        port = obj.get("port")
        mark = obj.get("mark", 0)
        if not isinstance(port, int) or not (0 <= port <= 65535) or \
                not isinstance(mark, int) or not (0 <= mark <= 0xFFFFFFFF):
            return {"id": rid, "error": "bad port/mark"}
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_RECVORIGDSTADDR, 1)
        except OSError:
            pass  # absence is handled daemon-side (recvfrom fallback)
        try:
            s.bind(("0.0.0.0", port))
        except OSError as e:
            s.close()
            return {"id": rid, "error": f"bind failed: {e}"}
        if mark:
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
            except OSError as e:
                s.close()
                return {"id": rid, "error": f"SO_MARK failed: {e}"}
        hp.send_frame(conn, {"id": rid, "fd": True}, fds=[s.fileno()])
        s.detach()  # ownership transferred to the daemon
        return None

    if op == hp.OP_NFLOGFD:
        group = obj.get("group", 1)
        if not isinstance(group, int) or not (1 <= group <= 32):
            return {"id": rid, "error": "bad group"}
        try:
            s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW,
                              hp.NETLINK_NETFILTER)
            s.bind((0, 1 << (group - 1)))
        except OSError as e:
            return {"id": rid, "error": f"nflog bind failed: {e}"}
        hp.send_frame(conn, {"id": rid, "fd": True}, fds=[s.fileno()])
        s.detach()
        return None

    if op == hp.OP_MARKFD:
        mark = obj.get("mark", 0)
        if not isinstance(mark, int) or not (0 <= mark <= 0xFFFFFFFF):
            return {"id": rid, "error": "bad mark"}
        fds = inherited or []
        if not fds:
            return {"id": rid, "error": "no fd received"}
        try:
            s = socket.socket(fileno=fds[0])
            s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, mark)
        except OSError as e:
            return {"id": rid, "error": f"SO_MARK failed: {e}"}
        return {"id": rid, "ok": True}

    raise hp.ProtocolError(f"unknown op: {op!r}")


def serve(sock_path, stop_check=None):
    if os.path.exists(sock_path):
        os.unlink(sock_path)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(sock_path)
    os.chmod(sock_path, 0o660)  # root + the daemon's group only
    # Termux debug mode: the unprivileged daemon lives under the app's home
    # dir — hand the socket to that uid/group so HELPER_MODE can connect.
    # The APK's libsu helper (§2.2) instead runs with the app's own uid
    # inherited plus root capabilities, so this dance is Termux-only.
    try:
        st = os.stat(os.path.dirname(sock_path))
        os.chown(sock_path, st.st_uid, st.st_gid)
    except (OSError, PermissionError):
        pass  # APK path: app-uid helper needs no chown
    server.listen(4)
    print(f"[*] helper listening on {sock_path}", flush=True)
    while True:
        if stop_check and stop_check():
            break
        try:
            conn, _ = server.accept()
        except OSError:
            continue
        try:
            while True:
                obj, _, inherited = hp.recv_frame(conn)
                reply = _handle_op(obj, conn, inherited)
                if reply is not None:
                    hp.send_frame(conn, reply)
        except (hp.ProtocolError, socket.timeout, OSError):
            pass
        finally:
            conn.close()


def send_frame(conn, obj, fds=()):
    frame = hp.encode_frame(obj)
    if fds:
        socket.send_fds(conn, [frame], fds)
    else:
        conn.sendall(frame)


def _unused_placeholder():  # keep module import-only; send_frame above is local
    pass


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <socket-path>")
    if os.geteuid() != 0:
        raise SystemExit("[!] helper must run as root")
    serve(sys.argv[1])