"""Store immutable case evidence and advance its head under a SQLite write lock."""

from base64 import b64decode, b64encode
from hashlib import sha256
import json

from evidence_review import EvidenceSource
from primitives import canonical_json_bytes, report_fingerprint, transaction


class IntakeConflict(Exception):
    pass


class EvidenceInbox:
    def __init__(self, path):
        self.path = path
        with transaction(path) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS evidence_packets (
                case_id TEXT NOT NULL, sequence INTEGER NOT NULL, packet_id TEXT NOT NULL,
                metadata BLOB NOT NULL, originals BLOB NOT NULL,
                PRIMARY KEY (case_id, sequence), UNIQUE (case_id, packet_id)
            )""")

    @staticmethod
    def _head(db, case):
        return db.execute("""SELECT sequence, packet_id, metadata FROM evidence_packets
            WHERE case_id=? ORDER BY sequence DESC LIMIT 1""", (case,)).fetchone()

    def current(self, case, *, db=None):
        if db is None:
            with transaction(self.path) as connection:
                return self.current(case, db=connection)
        row = self._head(db, case)
        return row[1] if row else None

    def register(self, case, previous, sources, actor, received_at):
        files = sorted(({"name": source.name, "role": source.role, "bytes": len(source.content),
                         "sha256": sha256(source.content).hexdigest()} for source in sources),
                       key=lambda item: item["name"])
        packet_id = report_fingerprint({"case_id": case, "files": files})
        with transaction(self.path) as db:
            head = self._head(db, case)
            current = head[1] if head else None
            if current == packet_id:
                return json.loads(head[2])
            if previous != current or db.execute("SELECT 1 FROM evidence_packets WHERE case_id=? AND packet_id=?",
                                                 (case, packet_id)).fetchone():
                raise IntakeConflict("STALE_EVIDENCE_PACKET")
            revision = db.execute("SELECT MAX(revision) FROM payable_decisions WHERE case_id=?", (case,)).fetchone()[0]
            if revision != 1:
                raise IntakeConflict("EVIDENCE_ALREADY_SIGNED")
            sequence = head[0] + 1 if head else 1
            if sequence > 12:
                raise IntakeConflict("EVIDENCE_LIMIT")
            meta = {"packet_id": packet_id, "case_id": case, "sequence": sequence,
                    "previous_packet_id": current, "submitted_by": actor, "received_at": received_at, "files": files}
            originals = {source.name: b64encode(source.content).decode("ascii") for source in sources}
            db.execute("INSERT INTO evidence_packets VALUES (?, ?, ?, ?, ?)",
                       (case, sequence, packet_id, canonical_json_bytes(meta), canonical_json_bytes(originals)))
            return meta

    def history(self, case):
        with transaction(self.path) as db:
            return [json.loads(row[0]) for row in db.execute("""SELECT metadata FROM evidence_packets
                WHERE case_id=? ORDER BY sequence DESC""", (case,))]

    def sources(self, case, packet_id):
        with transaction(self.path) as db:
            saved = db.execute("SELECT metadata, originals FROM evidence_packets WHERE case_id=? AND packet_id=?",
                               (case, packet_id)).fetchone()
        if saved is None:
            return None
        meta, originals = map(json.loads, saved)
        if (meta["packet_id"] != packet_id or meta["case_id"] != case
                or report_fingerprint({"case_id": case, "files": meta["files"]}) != packet_id):
            raise ValueError("stored packet metadata changed")
        rows = [EvidenceSource(item["name"], item["role"], b64decode(originals[item["name"]], validate=True))
                for item in meta["files"]]
        if any(len(source.content) != item["bytes"] or sha256(source.content).hexdigest() != item["sha256"]
               for item, source in zip(meta["files"], rows, strict=True)):
            raise ValueError("stored original digest changed")
        return rows
