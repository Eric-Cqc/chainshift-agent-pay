"""Deterministic serialization, SQLite transactions and detached signature checks."""

from contextlib import closing, contextmanager
from hashlib import sha256
import json
import re
import sqlite3
from subprocess import DEVNULL, TimeoutExpired, run


def canonical_json_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def report_fingerprint(value):
    return sha256(canonical_json_bytes(value)).hexdigest()


@contextmanager
def transaction(path):
    with closing(sqlite3.connect(path, timeout=5)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        yield db


def verify_issuer_signature(content, *, signature, trusted_signers, signer, namespace):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}", signer):
        raise ValueError("invalid trusted signer identity")
    command = ["ssh-keygen", "-Y", "verify", "-n", namespace, "-I", signer,
               "-f", str(trusted_signers.resolve()), "-s", str(signature.resolve())]
    try:
        result = run(command, input=content, stdout=DEVNULL, stderr=DEVNULL, timeout=10)
    except (OSError, TimeoutExpired) as exc:
        raise ValueError("OpenSSH signature verification is unavailable") from exc
    if result.returncode != 0:
        raise ValueError("packet signature does not match the content and trusted issuer")
    return {"packet_sha256": sha256(content).hexdigest()}
