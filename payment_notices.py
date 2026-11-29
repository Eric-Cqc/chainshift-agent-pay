"""Verify and retain local rehearsals of RSA2 payment-result notifications."""

from base64 import b64decode
from hashlib import sha256
from pathlib import Path
import re
from subprocess import DEVNULL, PIPE, TimeoutExpired, run
from tempfile import TemporaryDirectory
from urllib.parse import parse_qsl

from demo import DemoError, now
from primitives import transaction


MAX_CALLBACK_BYTES = 8192
SIM_APP_ID = "SIM-CHAINSHIFT-APP"
SIM_PLATFORM_PID = "SIM-CHAINSHIFT-PLATFORM"
SIGNED_FIELDS = frozenset({
    "app_id", "platform_pid", "notify_id", "out_trade_no", "prepay_id", "trade_no", "total_fee",
    "trade_status", "trade_action", "notify_type", "charset", "gmt_create", "gmt_payment", "notify_time",
    "notify_action_type",
})


def parse_notice(body):
    try:
        decoded = body.decode("ascii")
        if re.search(r"%(?![0-9a-fA-F]{2})", decoded):
            raise ValueError("malformed URL encoding")
        pairs = parse_qsl(decoded, keep_blank_values=True, strict_parsing=True, encoding="utf-8",
                          errors="strict", max_num_fields=24)
        fields = dict(pairs)
        expected = SIGNED_FIELDS | {"sign", "sign_type"}
        if len(fields) != len(pairs) or not expected <= fields.keys() or fields.keys() - expected - {"version"}:
            raise ValueError("invalid or duplicate fields")
        if any(not value or len(value) > 1024 or re.search(r"[&\x00-\x1f\x7f]", value) for value in fields.values()):
            raise ValueError("invalid field value")
        if fields["sign_type"] != "RSA2" or fields["charset"].upper() != "UTF-8":
            raise ValueError("requires UTF-8 and RSA2")
        signature = b64decode(fields.pop("sign"), validate=True)
        fields.pop("sign_type")
    except ValueError as exc:
        raise DemoError("INVALID_PAYMENT_NOTICE", "通知字段、编码或签名格式无效", 422) from exc
    canonical = "&".join(f"{key}={fields[key]}" for key in sorted(fields)).encode("utf-8")
    return fields, canonical, signature


class ProviderNoticeVerifier:
    def __init__(self, public_key):
        with Path(public_key).open("rb") as key:
            self.pem = key.read(8193)
        if len(self.pem) > 8192 or not self.pem.startswith(b"-----BEGIN PUBLIC KEY-----"):
            raise ValueError("simulation notice key must be a PEM public key")
        result = run(["openssl", "rsa", "-pubin", "-text", "-noout"], input=self.pem,
                     stdout=PIPE, stderr=DEVNULL, check=True, timeout=5)
        bits = re.search(rb"\(([0-9]+) bit", result.stdout)
        if not bits or not 2048 <= int(bits.group(1)) <= 4096:
            raise ValueError("simulation RSA notice key must be 2048–4096 bits")
        self.signature_bytes = (int(bits.group(1)) + 7) // 8

    def verify(self, body):
        fields, canonical, signature = parse_notice(body)
        if len(signature) != self.signature_bytes:
            raise DemoError("INVALID_NOTICE_SIGNATURE", "通知签名与当前模拟公钥不匹配", 422)
        with TemporaryDirectory() as temporary:
            key = Path(temporary) / "provider.pem"
            detached = key.with_name("notice.sig")
            key.write_bytes(self.pem)
            detached.write_bytes(signature)
            try:
                result = run(["openssl", "dgst", "-sha256", "-verify", str(key), "-signature", str(detached)],
                             input=canonical, stdout=DEVNULL, stderr=DEVNULL, timeout=5)
            except (OSError, TimeoutExpired) as exc:
                raise DemoError("NOTICE_VERIFY_UNAVAILABLE", "通知验签暂不可用", 503) from exc
        if result.returncode:
            raise DemoError("INVALID_NOTICE_SIGNATURE", "通知签名与当前模拟公钥不匹配", 422)
        if (fields["app_id"] != SIM_APP_ID or fields["platform_pid"] != SIM_PLATFORM_PID
                or fields["trade_action"] != "PAY" or fields["trade_status"] != "TRADE_SUCCESS"
                or fields["notify_type"] != "trade_status_sync"
                or any(not re.fullmatch(r"SIM-[A-Za-z0-9_-]{1,96}", fields[key])
                       for key in ("notify_id", "prepay_id", "out_trade_no", "trade_no"))):
            raise DemoError("NOTICE_SCOPE_MISMATCH", "通知不属于当前模拟应用或扣款类型", 422)
        return fields, sha256(canonical).hexdigest()


class NoticeInbox:
    def __init__(self, path):
        with transaction(path) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS payment_notices (
                notice_id TEXT PRIMARY KEY, order_id TEXT NOT NULL, trade_no TEXT NOT NULL,
                digest TEXT NOT NULL, received_at TEXT NOT NULL
            )""")
            db.execute("CREATE INDEX IF NOT EXISTS payment_notices_order ON payment_notices(order_id)")
            db.execute("CREATE INDEX IF NOT EXISTS payment_notices_trade ON payment_notices(trade_no)")

    @staticmethod
    def record(db, fields, digest):
        notice_id, order_id, trade_no = (fields[key] for key in ("notify_id", "out_trade_no", "trade_no"))
        recorded = db.execute("SELECT digest FROM payment_notices WHERE notice_id=?", (notice_id,)).fetchone()
        if recorded is not None:
            if recorded[0] != digest:
                raise DemoError("NOTICE_ID_CONFLICT", "相同通知编号不能用于不同已签名内容", 409)
            return
        if db.execute("SELECT 1 FROM payment_notices WHERE trade_no=? AND order_id<>?", (trade_no, order_id)).fetchone():
            raise DemoError("NOTICE_TRADE_CONFLICT", "该交易号已绑定其他模拟订单", 409)
        db.execute("INSERT INTO payment_notices VALUES (?, ?, ?, ?, ?)", (notice_id, order_id, trade_no, digest, now()))

    @staticmethod
    def summary(db, order_id):
        count, low, high = db.execute("""SELECT COUNT(*), MIN(trade_no), MAX(trade_no)
            FROM payment_notices WHERE order_id=?""", (order_id,)).fetchone()
        return {"count": count, "trade_no": low if low == high else None, "conflicting_claims": low != high}

    @staticmethod
    def require_query_match(db, order_id, receipt):
        notice = NoticeInbox.summary(db, order_id)
        if notice["conflicting_claims"] or (notice["count"] and notice["trade_no"] != receipt.get("provider_trade_no")):
            raise DemoError("NOTICE_QUERY_CONFLICT", "已验签通知与独立查单结果不一致，暂停自动交付", 409)
