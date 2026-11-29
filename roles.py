"""Case-scoped one-time pairing for the loopback organization simulation."""

from hashlib import sha256
from pathlib import Path
import re
from secrets import token_urlsafe
from time import time

from primitives import transaction

COOKIENAME = "chainshift_session"
SESSION_SECONDS = 4 * 3600
CODE_SECONDS = 15 * 60
NORMAL, EXCEPTION = "SIM-PO-9201", "SIM-PO-9202"
TOKENS = re.compile(r"[A-Za-z0-9_-]{43}\Z")
ROSTER = {
    "buyer": ("buyer", "海岚采购", (EXCEPTION, NORMAL)),
    "warehouse": ("warehouse", "华岸仓储", (EXCEPTION,)),
    "finance": ("finance", "海岚采购", (EXCEPTION, NORMAL)),
    "agent": ("agent", "海岚采购", (EXCEPTION,)),
    "outside-audit": ("auditor", "试验组织乙", ()),
}
ACTION_ROLES = {
    "extract": ("buyer",),
    "evidence_upload": ("warehouse",),
    "evidence_read": ("buyer", "warehouse", "finance"),
    "issue": ("warehouse",),
    "warehouse_challenge": ("warehouse",),
    "warehouse_submit": ("warehouse",),
    "approve": ("finance",),
    "release": ("finance",),
    "inspection_read": ("buyer", "agent", "finance"),
    "inspection_authorize": ("buyer",),
    "inspection_execute": ("agent",),
    "inspection_reconcile": ("agent",),
    "inspection_report_submit": ("buyer",),
    "inspection_refund": ("finance",),
}


def digest(value):
    return sha256(value.encode("ascii")).hexdigest()


class RoleSessions:
    def __init__(self, root, *, enabled=True):
        root = Path(root)
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = root / "access.sqlite"
        self.enabled = enabled
        mode = "roles" if enabled else "demo"
        with transaction(self.path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS app_mode (id INTEGER PRIMARY KEY, mode TEXT NOT NULL)")
            previous = db.execute("SELECT mode FROM app_mode WHERE id=1").fetchone()
            if (previous and previous[0] != mode) or (not previous and enabled and (root / "journal.sqlite").exists()):
                raise ValueError("use a separate state directory for the selected access mode")
            db.execute("INSERT OR IGNORE INTO app_mode VALUES (1, ?)", (mode,))
            db.execute("CREATE TABLE IF NOT EXISTS role_invites (digest TEXT PRIMARY KEY, actor TEXT, expires REAL)")
            db.execute("CREATE TABLE IF NOT EXISTS role_sessions (digest TEXT PRIMARY KEY, actor TEXT, expires REAL)")

    def invite(self, actor):
        if not self.enabled or actor not in ROSTER:
            raise ValueError("unknown actor or role mode is disabled")
        code = token_urlsafe(32)
        with transaction(self.path) as db:
            db.execute("DELETE FROM role_invites WHERE expires<=?", (time(),))
            db.execute("INSERT INTO role_invites VALUES (?, ?, ?)", (digest(code), actor, time() + CODE_SECONDS))
        return code

    def redeem(self, code, old_session=None):
        if not self.enabled or not TOKENS.fullmatch(code):
            return None
        with transaction(self.path) as db:
            saved = db.execute("SELECT actor FROM role_invites WHERE digest=? AND expires>?",
                               (digest(code), time())).fetchone()
            if not saved:
                return None
            db.execute("DELETE FROM role_invites WHERE digest=?", (digest(code),))
            db.execute("DELETE FROM role_sessions WHERE expires<=?", (time(),))
            if old_session and TOKENS.fullmatch(old_session):
                db.execute("DELETE FROM role_sessions WHERE digest=?", (digest(old_session),))
            session = token_urlsafe(32)
            db.execute("INSERT INTO role_sessions VALUES (?, ?, ?)",
                       (digest(session), saved[0], time() + SESSION_SECONDS))
            return session, saved[0]

    def identity(self, session):
        if not self.enabled or not session or not TOKENS.fullmatch(session):
            return None
        with transaction(self.path) as db:
            row = db.execute("SELECT actor FROM role_sessions WHERE digest=? AND expires>?",
                             (digest(session), time())).fetchone()
        return row[0] if row and row[0] in ROSTER else None

    def revoke(self, session):
        if self.enabled and session and TOKENS.fullmatch(session):
            with transaction(self.path) as db:
                db.execute("DELETE FROM role_sessions WHERE digest=?", (digest(session),))

    def session_info(self, actor=None):
        if not self.enabled:
            return dict(mode="demo", actor=None, cases=[NORMAL, EXCEPTION])
        if not actor:
            return dict(mode="roles", actor=None, cases=[])
        role, organization, cases = ROSTER[actor]
        return dict(mode="roles", actor=dict(id=actor, role=role, organization=organization), cases=list(cases))


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Issue one local simulation login code")
    parser.add_argument("directory", type=Path)
    parser.add_argument("actor", choices=ROSTER)
    args = parser.parse_args()
    print(RoleSessions(args.directory).invite(args.actor))
