"""Minimal read-only SFTP server (paramiko) used to test the team server collector."""
from __future__ import annotations

import os
import socket
import threading

import paramiko
from paramiko import SFTPAttributes, SFTPHandle, SFTPServer, SFTPServerInterface
from paramiko.sftp import SFTP_NO_SUCH_FILE, SFTP_OK, SFTP_PERMISSION_DENIED


class _Server(paramiko.ServerInterface):
    def __init__(self, user, pubkey):
        self.user, self.pubkey = user, pubkey

    def check_auth_publickey(self, username, key):
        if username == self.user and key.asbytes() == self.pubkey.asbytes():
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "publickey"

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED


class _Handle(SFTPHandle):
    def stat(self):
        return SFTPAttributes.from_stat(os.fstat(self.readfile.fileno()))


class _SFTP(SFTPServerInterface):
    def _p(self, path):
        return os.path.realpath(path)

    def list_folder(self, path):
        try:
            out = []
            for name in os.listdir(path):
                a = SFTPAttributes.from_stat(os.stat(os.path.join(path, name)))
                a.filename = name
                out.append(a)
            return out
        except OSError:
            return SFTP_NO_SUCH_FILE

    def stat(self, path):
        try:
            return SFTPAttributes.from_stat(os.stat(path))
        except OSError:
            return SFTP_NO_SUCH_FILE

    lstat = stat

    def open(self, path, flags, attr):
        if flags & (os.O_WRONLY | os.O_RDWR):
            return SFTP_PERMISSION_DENIED
        try:
            f = open(path, "rb")
        except OSError:
            return SFTP_NO_SUCH_FILE
        h = _Handle(flags)
        h.readfile = f
        h.filename = path
        return h


def serve(port: int, user: str, pubkey: paramiko.PKey, hostkey: paramiko.PKey) -> threading.Thread:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", port))
    sock.listen(10)

    def loop():
        while True:
            conn, _ = sock.accept()
            t = paramiko.Transport(conn)
            t.add_server_key(hostkey)
            t.set_subsystem_handler("sftp", SFTPServer, _SFTP)
            t.start_server(server=_Server(user, pubkey))

    th = threading.Thread(target=loop, daemon=True)
    th.start()
    return th


_ = SFTP_OK
