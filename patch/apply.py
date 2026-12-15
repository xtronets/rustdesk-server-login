#!/usr/bin/env python3
"""Dokłada wymianę kluczy do oficjalnego kodu rustdesk-server.

Użycie: apply.py KATALOG_ZE_ZRODLAMI

Każdy zaczep musi pasować dokładnie raz. Jeśli oficjalny kod zmieni się w tym
miejscu, skrypt kończy się błędem i nic nie zostaje zbudowane po cichu bez łatki.
"""
import re
import shutil
import sys
from pathlib import Path

src = Path(sys.argv[1]) / "src"
server = (src / "rendezvous_server.rs").read_text()
lib = (src / "lib.rs").read_text()

if "set_key_exchange" in server:
    sys.exit("Oficjalny hbbs sam obsługuje już wymianę kluczy: łatka jest zbędna.")


def hook(text, name, pattern, repl):
    text, n = re.subn(pattern, repl, text, flags=re.M)
    if n != 1:
        sys.exit(f"Zaczep '{name}' pasuje {n} razy zamiast 1: trzeba poprawić patch/apply.py.")
    return text


server = hook(server, "typ gniazda", r"^type TcpStreamSink = .*;$",
              "type TcpStreamSink = crate::kx::KxSink;")
server = hook(server, "nowe połączenie TCP", r"^( *)sink = Some\(Sink::TcpStream\(a\)\);$",
              r"\1let (a, mut b) = crate::kx::secure(a, b, self.inner.sk.as_ref()).await;"
              "\n" r"\1sink = Some(Sink::TcpStream(a));")
lib = hook(lib, "moduł", r"^mod rendezvous_server;$|^pub mod rendezvous_server;$",
           r"mod kx;\n\g<0>")

(src / "rendezvous_server.rs").write_text(server)
(src / "lib.rs").write_text(lib)
shutil.copy(Path(__file__).with_name("kx.rs"), src / "kx.rs")
print("Łatka nałożona.")
