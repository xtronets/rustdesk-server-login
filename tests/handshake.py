#!/usr/bin/env python3
"""Test gotowego hbbs: udaje klienta RustDesk na prawdziwych gniazdach.

Użycie: handshake.py ŚCIEŻKA_DO_HBBS KATALOG_ZE_ZRODLAMI

Sprawdza klienta zalogowanego (szyfruje sygnalizację), niezalogowanego
(pomija ofertę klucza) oraz to, że zła odpowiedź zrywa połączenie.
"""
import base64
import importlib
import os
import socket
import subprocess
import sys
import tempfile
import time

from nacl.bindings import crypto_box, crypto_secretbox, crypto_secretbox_open
from nacl.public import PrivateKey
from nacl.signing import VerifyKey

hbbs, src = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
work = tempfile.mkdtemp()
protos = os.path.join(src, "libs/hbb_common/protos")
subprocess.check_call([sys.executable, "-m", "grpc_tools.protoc", f"-I{protos}",
                       f"--python_out={work}", "rendezvous.proto"])
sys.path.insert(0, work)
pb = importlib.import_module("rendezvous_pb2")
PORT = 31116


class Conn:
    """Ramkowanie BytesCodec i szyfrowanie takie jak w hbb_common."""

    def __init__(self):
        self.s = socket.create_connection(("127.0.0.1", PORT), 5)
        self.s.settimeout(5)
        self.key, self.tx, self.rx = None, 0, 0

    def read(self, n):
        out = b""
        while len(out) < n:
            part = self.s.recv(n - len(out))
            if not part:
                raise EOFError
            out += part
        return out

    def send(self, msg):
        data = msg.SerializeToString()
        if self.key:
            self.tx += 1
            data = crypto_secretbox(data, self.tx.to_bytes(24, "little"), self.key)
        size = next(i for i in range(1, 5) if len(data) < 1 << (8 * i - 2))
        self.s.sendall((len(data) << 2 | size - 1).to_bytes(size, "little") + data)

    def recv(self):
        head = self.read(1)
        head += self.read(head[0] & 3)
        data = self.read(int.from_bytes(head, "little") >> 2)
        if self.key:
            self.rx += 1
            data = crypto_secretbox_open(data, self.rx.to_bytes(24, "little"), self.key)
        return pb.RendezvousMessage.FromString(data)

    def secure(self, server_pk, spoil=False):
        offer = self.recv()
        assert offer.WhichOneof("union") == "key_exchange", offer
        their_pk = VerifyKey(server_pk).verify(offer.key_exchange.keys[0])
        ours, key = PrivateKey.generate(), os.urandom(32)
        sealed = crypto_box(key, bytes(24), their_pk, bytes(ours))
        if spoil:
            sealed = bytes(len(sealed))
        reply = pb.RendezvousMessage()
        reply.key_exchange.keys.extend([bytes(ours.public_key), sealed])
        self.send(reply)
        self.key = key


def punch(key, nat=False):
    m = pb.RendezvousMessage()
    if nat:
        m.test_nat_request.serial = 0
    else:
        m.punch_hole_request.id = "nie-ma-takiego"
        m.punch_hole_request.licence_key = key
        m.punch_hole_request.token = "token-konta"
    return m


proc = subprocess.Popen([hbbs, "-p", str(PORT), "-r", "127.0.0.1"], cwd=work,
                        stdout=open(os.path.join(work, "log"), "w"), stderr=subprocess.STDOUT)
try:
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", PORT), 1).close()
            break
        except OSError:
            time.sleep(0.1)
    key = open(os.path.join(work, "id_ed25519.pub")).read().strip()
    pk = base64.b64decode(key)
    ID_NOT_EXIST = pb.PunchHoleResponse.ID_NOT_EXIST

    c = Conn()
    c.secure(pk)
    c.send(punch(key, nat=True))
    assert c.recv().test_nat_response.port == c.s.getsockname()[1]
    c = Conn()
    c.secure(pk)
    c.send(punch(key))
    r = c.recv()
    assert r.WhichOneof("union") == "punch_hole_response", r
    assert r.punch_hole_response.failure == ID_NOT_EXIST, r
    print("OK  klient zalogowany: szyfrowanie w obie strony")

    c = Conn()
    c.send(punch(key))
    r = c.recv()
    if r.WhichOneof("union") == "key_exchange":
        r = c.recv()
    assert r.WhichOneof("union") == "punch_hole_response", r
    assert r.punch_hole_response.failure == ID_NOT_EXIST, r
    print("OK  klient niezalogowany: działa jak dotąd")

    c = Conn()
    c.secure(pk, spoil=True)
    c.key = None
    closed = False
    try:
        c.send(punch(key))
        c.recv()
    except (EOFError, ConnectionError):
        closed = True
    assert closed, "serwer przyjął uszkodzoną wymianę kluczy"
    print("OK  uszkodzona wymiana kluczy: połączenie zerwane")
finally:
    proc.terminate()
