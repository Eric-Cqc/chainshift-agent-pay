"""Path-B diagnostic, immutable sealed evidence, idempotent orders, refunds, and Ed25519 audit ZIP export.

Integrates the full PB-01..PB-09 acceptance contract directly into chainshift-next:
- Raw intake diagnosis & deterministic result_fingerprint
- Per-case OS advisory lock (fcntl.flock) for cross-thread/process concurrency safety
- Immutable read-only sealed evidence directories (chmod 0444 files / 0555 dir)
- Strict non-replaceability on conflicting content (HTTP 409)
- Export-time byte-for-byte SHA-256 & exact member-set verification (HTTP 409 on tamper/missing/extra)
- Independent server-side payment gateway query (never trusts self-asserted paid fields)
- Partial refund preserves entitlement; full refund revokes entitlement & blocks export/checkout
- Cold-restart SQLite durability + detached OpenSSH Ed25519 signature + RFC 9530 Content-Digest
"""
from __future__ import annotations

from base64 import b64encode
from hashlib import sha256
import hmac
from io import BytesIO
import json
import os
from pathlib import Path
import re
import shutil
from subprocess import DEVNULL, TimeoutExpired, run
import tempfile
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen
from uuid import uuid4
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from demo import DemoError, now
from path_b_evidence import (
    PathBEvidenceError,
    artifact_reference,
    canonical_json_bytes,
    case_issue_lock,
    load_verified_artifact,
    prepare_staged_artifact,
    report_fingerprint,
    seal_staged_artifact,
)
from primitives import transaction

PATH_B_FEE_MINOR = 990
PATH_B_CURRENCY = "CNY"
PATH_B_SIGNATURE_NAMESPACE = "chainshift-audit-packet"
_CASE_ID_RE = re.compile(r"^SIM-PO-[0-9]{4,12}$")
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9_-]{3,64}$")


class SignedHttpPaymentGateway:
    """Signed HMAC-SHA256 HTTP payment gateway client (WeaveFox / Alipay local test contract)."""

    def __init__(self, *, base_url: str, secret: str, merchant_id: str, timeout: int = 10):
        self.base_url = base_url.rstrip("/")
        self.secret = secret.encode("utf-8") if isinstance(secret, str) else secret
        self.merchant_id = merchant_id
        self.timeout = timeout

    def _sign(self, raw: bytes) -> str:
        return hmac.new(self.secret, raw, sha256).hexdigest()

    def _verify_reply(self, headers: Any, raw: bytes) -> None:
        observed = headers.get("X-ChainShift-Signature", "")
        expected = self._sign(raw)
        if not observed or not hmac.compare_digest(expected, observed):
            raise DemoError("INVALID_GATEWAY_SIGNATURE", "支付网关签名校验失败", 502)

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        if method == "POST":
            raw = canonical_json_bytes(payload or {})
            sig = self._sign(raw)
            req = Request(
                f"{self.base_url}{path}",
                data=raw,
                method="POST",
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "X-ChainShift-Merchant": self.merchant_id,
                    "X-ChainShift-Signature": sig,
                },
            )
        else:
            sig = self._sign(b"{}")
            req = Request(
                f"{self.base_url}{path}",
                method="GET",
                headers={
                    "Accept": "application/json",
                    "X-ChainShift-Merchant": self.merchant_id,
                    "X-ChainShift-Signature": sig,
                },
            )
        try:
            with urlopen(req, timeout=self.timeout) as resp:
                body = resp.read()
                self._verify_reply(resp.headers, body)
                return resp.status, json.loads(body.decode("utf-8"))
        except HTTPError as exc:
            body = exc.read()
            if body:
                self._verify_reply(exc.headers, body)
                return exc.code, json.loads(body.decode("utf-8"))
            return exc.code, {"code": "gateway_error"}
        except (URLError, TimeoutError, OSError) as exc:
            raise DemoError("GATEWAY_UNAVAILABLE", "支付网关暂不可达", 502) from exc

    def checkout(self, order: dict[str, Any]) -> dict[str, Any]:
        status, data = self._request(
            "POST",
            "/v1/checkout",
            {
                "merchant_order_id": order["merchant_order_id"],
                "out_request_no": f"CHK-{order['merchant_order_id']}",
                "amount": order["amount_minor"],
                "currency": order["currency"],
                "subject": f"ChainShift Path-B Audit ({order['case_id']})",
            },
        )
        if status != 200 or not data.get("checkout_url"):
            raise DemoError("CHECKOUT_REJECTED", "网关拒绝创建收银台链接", 409)
        return {"checkout_url": data["checkout_url"], "out_request_no": data.get("out_request_no")}

    def query_payment(self, order: dict[str, Any]) -> dict[str, Any] | None:
        status, data = self._request("GET", f"/v1/payments/{quote(order['merchant_order_id'], safe='')}")
        if status == 409 and data.get("code") == "not_paid":
            return None
        if status == 404:
            return None
        if status != 200:
            raise DemoError("PAYMENT_QUERY_FAILED", "独立支付查单失败", 502)
        if (
            data.get("status") != "paid"
            or data.get("merchant_order_id") != order["merchant_order_id"]
            or data.get("merchant_id") != self.merchant_id
            or data.get("amount_minor") != order["amount_minor"]
            or data.get("currency") != order["currency"]
            or not data.get("trade_id")
        ):
            raise DemoError("PAYMENT_PROOF_MISMATCH", "查单回执与订单金额、币种或商户不匹配", 409)
        return data

    def refund(self, order: dict[str, Any], request_id: str, amount_minor: int) -> dict[str, Any]:
        out_request_no = request_id.replace("-", "_")
        status, data = self._request(
            "POST",
            "/v1/refunds",
            {
                "merchant_order_id": order["merchant_order_id"],
                "out_request_no": out_request_no,
                "amount_minor": amount_minor,
                "currency": order["currency"],
            },
        )
        if status != 200 or data.get("status") != "REFUND_SUCCESS":
            raise DemoError("REFUND_REJECTED", "支付网关拒绝退款请求", 409)
        if (
            data.get("merchant_order_id") != order["merchant_order_id"]
            or data.get("merchant_id") != self.merchant_id
            or data.get("amount_minor") != amount_minor
            or data.get("currency") != order["currency"]
        ):
            raise DemoError("REFUND_PROOF_MISMATCH", "退款回执与订单信息不一致", 409)
        return data


class LocalSimulatedPathBGateway:
    """In-process deterministic SQLite-backed fallback gateway when no external gateway is configured."""

    merchant_id = "SIM-CHAINSHIFT-PATHB"

    def __init__(self, db_path: Path):
        self.db_path = db_path
        with transaction(self.db_path) as db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS pathb_sim_gateway (
                    order_id TEXT PRIMARY KEY,
                    amount_minor INTEGER NOT NULL,
                    currency TEXT NOT NULL,
                    paid INTEGER NOT NULL DEFAULT 0,
                    trade_id TEXT,
                    refunds_json TEXT NOT NULL DEFAULT '{}'
                )"""
            )

    def checkout(self, order: dict[str, Any]) -> dict[str, Any]:
        oid = order["merchant_order_id"]
        with transaction(self.db_path) as db:
            db.execute(
                "INSERT OR IGNORE INTO pathb_sim_gateway (order_id, amount_minor, currency, paid) VALUES (?, ?, ?, 0)",
                (oid, order["amount_minor"], order["currency"]),
            )
        return {"checkout_url": f"http://127.0.0.1/sim-pay/{oid}", "out_request_no": f"CHK-{oid}"}

    def mark_paid(self, order_id: str) -> None:
        with transaction(self.db_path) as db:
            row = db.execute("SELECT order_id FROM pathb_sim_gateway WHERE order_id=?", (order_id,)).fetchone()
            if not row:
                raise DemoError("ORDER_NOT_FOUND", "未找到待支付模拟订单", 404)
            trade_id = "SIM-TRADE-" + order_id.rsplit("-", 1)[-1]
            db.execute("UPDATE pathb_sim_gateway SET paid=1, trade_id=? WHERE order_id=?", (trade_id, order_id))

    def query_payment(self, order: dict[str, Any]) -> dict[str, Any] | None:
        oid = order["merchant_order_id"]
        with transaction(self.db_path) as db:
            row = db.execute(
                "SELECT amount_minor, currency, paid, trade_id FROM pathb_sim_gateway WHERE order_id=?", (oid,)
            ).fetchone()
        if not row or not row[2]:
            return None
        return {
            "status": "paid",
            "merchant_order_id": oid,
            "merchant_id": self.merchant_id,
            "trade_id": row[3],
            "amount_minor": row[0],
            "currency": row[1],
        }

    def refund(self, order: dict[str, Any], request_id: str, amount_minor: int) -> dict[str, Any]:
        oid = order["merchant_order_id"]
        with transaction(self.db_path) as db:
            row = db.execute(
                "SELECT amount_minor, currency, paid, trade_id, refunds_json FROM pathb_sim_gateway WHERE order_id=?",
                (oid,),
            ).fetchone()
            if not row or not row[2]:
                raise DemoError("NOT_REFUNDABLE", "未付款订单不可退款", 409)
            refunds = json.loads(row[4])
            if request_id in refunds:
                prev = refunds[request_id]
                if prev["amount_minor"] != amount_minor:
                    raise DemoError("REFUND_CONFLICT", "同一退款请求号金额不一致", 409)
                return prev
            total_refunded = sum(item["amount_minor"] for item in refunds.values())
            if amount_minor <= 0 or amount_minor > row[0] - total_refunded:
                raise DemoError("REFUND_EXCEEDS_PAID", "退款金额超出可退余额", 409)
            record = {
                "status": "REFUND_SUCCESS",
                "merchant_order_id": oid,
                "merchant_id": self.merchant_id,
                "trade_id": row[3],
                "request_id": request_id,
                "amount_minor": amount_minor,
                "currency": row[1],
            }
            refunds[request_id] = record
            db.execute(
                "UPDATE pathb_sim_gateway SET refunds_json=? WHERE order_id=?",
                (json.dumps(refunds, sort_keys=True), oid),
            )
            return record


def _build_intake_artifacts(intake: dict[str, Any]) -> tuple[dict[str, Any], dict[str, bytes]]:
    """Build deterministic Path-B diagnostic report, shadow-case, and canonical input/evidence files."""
    if not isinstance(intake, dict):
        raise DemoError("INVALID_INTAKE", "Path-B 诊断输入必须为 JSON 对象", 422)
    case_id = intake.get("case_id")
    if not isinstance(case_id, str) or not _CASE_ID_RE.fullmatch(case_id):
        raise DemoError("INVALID_CASE_ID", "case_id 必须符合脱敏编号格式 SIM-PO-XXXX", 422)
    plants = intake.get("plants")
    if not isinstance(plants, dict) or not plants:
        raise DemoError("INVALID_PLANTS", "诊断输入缺少工厂与供货承诺字段 plants", 422)

    deadline_days = int(intake.get("deadline_days", 5))
    initial_cost = int(intake.get("initial_cost_cents", 0))

    # Deterministic CSV routes artifact + canonical intake JSON + authority evidence note
    route_lines = ["plant,original_quantity,capacity,moq,lead_time_days,unit_landed_cost_minor,currency,known_commitment"]
    total_qty = 0
    estimated_cost = 0
    conflicts = []
    allocations = []

    for plant_id in sorted(plants.keys()):
        p = plants[plant_id]
        if not isinstance(p, dict):
            raise DemoError("INVALID_PLANTS", f"工厂 {plant_id} 字段无效", 422)
        orig_q = int(p.get("original_quantity", 0))
        cap = int(p.get("capacity", 0))
        moq = int(p.get("moq", 0))
        lead = int(p.get("lead_time_days", 0))
        cost = int(p.get("unit_landed_cost_minor", 0))
        curr = str(p.get("currency", "CNY"))
        commit = str(p.get("known_commitment", "unknown"))
        if orig_q < 0 or cap < 0 or cost < 0:
            raise DemoError("INVALID_PLANTS", f"工厂 {plant_id} 存在非法负值", 422)
        route_lines.append(f"{plant_id},{orig_q},{cap},{moq},{lead},{cost},{curr},{commit}")
        total_qty += orig_q
        estimated_cost += orig_q * cost
        allocations.append({
            "plant": plant_id,
            "quantity": orig_q,
            "capacity": cap,
            "moq": moq,
            "lead_time_days": lead,
            "unit_landed_cost_minor": cost,
            "commitment": commit,
        })
        if commit != "confirmed":
            conflicts.append({
                "code": "UNCONFIRMED_COMMITMENT",
                "plant": plant_id,
                "detail": f"工厂 {plant_id} 承诺状态为 {commit}，不可自动放行订单写入",
            })
        if lead > deadline_days:
            conflicts.append({
                "code": "LEAD_TIME_EXCEEDS_DEADLINE",
                "plant": plant_id,
                "detail": f"工厂 {plant_id} 交期 {lead} 天超过截止 {deadline_days} 天",
            })
        if 0 < orig_q < moq:
            conflicts.append({
                "code": "BELOW_MOQ",
                "plant": plant_id,
                "detail": f"工厂 {plant_id} 分配数量 {orig_q} 低于最小起订量 {moq}",
            })

    routes_bytes = ("\n".join(route_lines) + "\n").encode("utf-8")
    intake_bytes = canonical_json_bytes(intake)
    authority_note = (
        f"ChainShift Path-B Authority Snapshot\n"
        f"case_id={case_id}\n"
        f"baseline_at={intake.get('baseline_at', '')}\n"
        f"decision_cutoff_at={intake.get('decision_cutoff_at', '')}\n"
        f"conflicts={len(conflicts)}\n"
    ).encode("utf-8")

    input_files = {
        "intake.json": intake_bytes,
        "routes.csv": routes_bytes,
    }
    evidence_files = {
        "authority-snapshot.txt": authority_note,
    }
    input_sha256 = {name: sha256(data).hexdigest() for name, data in sorted(input_files.items())}
    evidence_sha256 = {name: sha256(data).hexdigest() for name, data in sorted(evidence_files.items())}

    shadow_case = {
        "case_id": case_id,
        "total_quantity": total_qty,
        "estimated_cost_minor": estimated_cost,
        "initial_cost_cents": initial_cost,
        "deadline_days": deadline_days,
        "allocations": allocations,
        "conflicts": conflicts,
        "authorization": intake.get("authorization", {}),
    }

    report = {
        "schema": "chainshift_path_b_diagnostic_v1",
        "case_id": case_id,
        "mode": "simulation" if intake.get("demo_fixture", True) else "production_candidate",
        "may_write_order": False,
        "may_close": False,
        "conflict_count": len(conflicts),
        "conflicts": conflicts,
        "input_sha256": input_sha256,
        "evidence_sha256": evidence_sha256,
        "shadow_case": shadow_case,
    }

    md_lines = [
        f"# ChainShift Path-B Diagnostic Report — {case_id}",
        "",
        f"- **may_write_order**: `{report['may_write_order']}`",
        f"- **may_close**: `{report['may_close']}`",
        f"- **conflicts**: `{len(conflicts)}`",
        f"- **estimated_cost_minor**: `{estimated_cost}`",
        "",
        "## Frozen Inputs (SHA-256)",
        *[f"- `{k}`: `{v}`" for k, v in input_sha256.items()],
        "",
        "## Frozen Evidence (SHA-256)",
        *[f"- `{k}`: `{v}`" for k, v in evidence_sha256.items()],
        "",
    ]
    md_bytes = ("\n".join(md_lines)).encode("utf-8")

    staged_files = {
        **input_files,
        **evidence_files,
        "diagnostic-report.md": md_bytes,
    }
    return report, staged_files


def _sign_detached_openssh(content: bytes, out_sig: Path) -> bool:
    """Create a detached OpenSSH Ed25519 signature if CHAINSHIFT_AUDIT_SIGNING_KEY is configured."""
    key_path = os.environ.get("CHAINSHIFT_AUDIT_SIGNING_KEY", "").strip()
    if not key_path or not Path(key_path).is_file():
        return False
    out_sig.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=out_sig.parent, prefix=".audit-sign-", delete=False) as tmp:
        tmp.write(content)
        tmp_path = Path(tmp.name)
    try:
        proc = run(
            [
                "ssh-keygen",
                "-Y",
                "sign",
                "-f",
                key_path,
                "-n",
                PATH_B_SIGNATURE_NAMESPACE,
                str(tmp_path),
            ],
            stdout=DEVNULL,
            stderr=DEVNULL,
            timeout=15,
        )
        if proc.returncode != 0:
            raise DemoError("AUDIT_SIGNING_FAILED", "审计包 OpenSSH 签发失败", 500)
        sig_generated = Path(str(tmp_path) + ".sig")
        os.replace(sig_generated, out_sig)
        return True
    except (OSError, TimeoutExpired) as exc:
        raise DemoError("AUDIT_SIGNING_UNAVAILABLE", "OpenSSH 签名工具不可用", 500) from exc
    finally:
        tmp_path.unlink(missing_ok=True)
        Path(str(tmp_path) + ".sig").unlink(missing_ok=True)


def _deterministic_zip(members: dict[str, bytes]) -> bytes:
    buf = BytesIO()
    with ZipFile(buf, "w", compression=ZIP_DEFLATED) as zf:
        for name in sorted(members):
            info = ZipInfo(filename=name, date_time=(2026, 11, 29, 0, 0, 0))
            info.compress_type = ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            zf.writestr(info, members[name])
    return buf.getvalue()


class PathBService:
    """Path-B diagnostic order, immutable sealed evidence, payment verification, refund & audit export."""

    def __init__(self, state_dir: str | Path, *, gateway: Any | None = None):
        self.root = Path(state_dir).resolve()
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.db_path = self.root / "path_b.sqlite3"
        self.execution_dir = self.root / "execution"
        self.execution_dir.mkdir(parents=True, exist_ok=True)
        self.gateway = gateway or LocalSimulatedPathBGateway(self.db_path)
        with transaction(self.db_path) as db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS path_b_orders (
                    case_id TEXT PRIMARY KEY,
                    merchant_order_id TEXT UNIQUE NOT NULL,
                    result_fingerprint TEXT NOT NULL,
                    evidence_ref TEXT NOT NULL,
                    evidence_manifest_json BLOB NOT NULL,
                    diagnostic_json BLOB NOT NULL,
                    amount_minor INTEGER NOT NULL,
                    currency TEXT NOT NULL,
                    status TEXT NOT NULL,
                    trade_id TEXT,
                    entitlement_id TEXT,
                    refunded_amount_minor INTEGER NOT NULL DEFAULT 0,
                    refunds_json BLOB NOT NULL,
                    checkout_url TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )"""
            )

    def diagnose(self, intake: dict[str, Any]) -> dict[str, Any]:
        report, _ = _build_intake_artifacts(intake)
        return report

    @staticmethod
    def _row_to_order(row: tuple[Any, ...]) -> dict[str, Any]:
        return {
            "case_id": row[0],
            "merchant_order_id": row[1],
            "result_fingerprint": row[2],
            "evidence_ref": row[3],
            "evidence_manifest": json.loads(row[4]),
            "diagnostic": json.loads(row[5]),
            "amount_minor": row[6],
            "currency": row[7],
            "status": row[8],
            "trade_id": row[9],
            "entitlement_id": row[10],
            "refunded_amount_minor": row[11],
            "refunds": json.loads(row[12]),
            "checkout_url": row[13],
            "created_at": row[14],
            "updated_at": row[15],
        }

    def _public_order(self, order: dict[str, Any]) -> dict[str, Any]:
        return {
            "case_id": order["case_id"],
            "merchant_order_id": order["merchant_order_id"],
            "result_fingerprint": order["result_fingerprint"],
            "evidence_ref": order["evidence_ref"],
            "amount_minor": order["amount_minor"],
            "currency": order["currency"],
            "status": order["status"],
            "trade_id": order["trade_id"],
            "entitlement_id": order["entitlement_id"],
            "refunded_amount_minor": order["refunded_amount_minor"],
            "refunds": order["refunds"],
            "checkout_url": order["checkout_url"],
            "created_at": order["created_at"],
            "updated_at": order["updated_at"],
        }

    def _get_by_order_id(self, db: Any, order_id: str) -> dict[str, Any]:
        row = db.execute(
            """SELECT case_id, merchant_order_id, result_fingerprint, evidence_ref,
                      evidence_manifest_json, diagnostic_json, amount_minor, currency,
                      status, trade_id, entitlement_id, refunded_amount_minor,
                      refunds_json, checkout_url, created_at, updated_at
               FROM path_b_orders WHERE merchant_order_id=?""",
            (order_id,),
        ).fetchone()
        if not row:
            raise DemoError("ORDER_NOT_FOUND", "找不到对应的 Path-B 服务订单", 404)
        return self._row_to_order(row)

    def _get_by_case_id(self, db: Any, case_id: str) -> dict[str, Any] | None:
        row = db.execute(
            """SELECT case_id, merchant_order_id, result_fingerprint, evidence_ref,
                      evidence_manifest_json, diagnostic_json, amount_minor, currency,
                      status, trade_id, entitlement_id, refunded_amount_minor,
                      refunds_json, checkout_url, created_at, updated_at
               FROM path_b_orders WHERE case_id=?""",
            (case_id,),
        ).fetchone()
        return self._row_to_order(row) if row else None

    def issue_order(self, route_case_id: str, intake: dict[str, Any]) -> dict[str, Any]:
        report, staged_files = _build_intake_artifacts(intake)
        case_id = report["case_id"]
        fingerprint = report_fingerprint(report)

        try:
            with case_issue_lock(self.execution_dir, case_id):
                with transaction(self.db_path) as db:
                    existing = self._get_by_case_id(db, case_id)
                    if existing is not None:
                        if existing["result_fingerprint"] != fingerprint:
                            raise DemoError(
                                "EVIDENCE_CONTENT_CONFLICT",
                                "同一案卷已封存首版证据，拒绝替换或覆盖不同内容",
                                409,
                            )
                        return {"order": self._public_order(existing), "diagnostic": existing["diagnostic"]}

                # Publish sealed artifact strictly under the per-case OS advisory lock
                # inside execution_dir so os.rename stays atomic on the same filesystem.
                stage_root = self.execution_dir / ".staging"
                stage_root.mkdir(parents=True, exist_ok=True)
                stage_dir = Path(tempfile.mkdtemp(prefix=f"{case_id}-", dir=stage_root))
                try:
                    for name, content in staged_files.items():
                        (stage_dir / name).write_bytes(content)
                    manifest = prepare_staged_artifact(stage_dir, report)
                    evidence_ref = seal_staged_artifact(stage_dir, self.execution_dir, report, manifest)
                except Exception:
                    shutil.rmtree(stage_dir, ignore_errors=True)
                    raise
                else:
                    if stage_dir.exists():
                        shutil.rmtree(stage_dir, ignore_errors=True)

                order_id = "SIM-DIAG-FEE-" + uuid4().hex
                ts = now()
                with transaction(self.db_path) as db:
                    existing = self._get_by_case_id(db, case_id)
                    if existing is not None:
                        if existing["result_fingerprint"] != fingerprint:
                            raise DemoError("EVIDENCE_CONTENT_CONFLICT", "并发冲突：首版封存证据不可覆盖", 409)
                        return {"order": self._public_order(existing), "diagnostic": existing["diagnostic"]}
                    db.execute(
                        """INSERT INTO path_b_orders (
                               case_id, merchant_order_id, result_fingerprint, evidence_ref,
                               evidence_manifest_json, diagnostic_json, amount_minor, currency,
                               status, trade_id, entitlement_id, refunded_amount_minor,
                               refunds_json, checkout_url, created_at, updated_at
                           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (
                            case_id,
                            order_id,
                            fingerprint,
                            evidence_ref,
                            canonical_json_bytes(manifest),
                            canonical_json_bytes(report),
                            PATH_B_FEE_MINOR,
                            PATH_B_CURRENCY,
                            "awaiting_payment",
                            None,
                            None,
                            0,
                            canonical_json_bytes([]),
                            None,
                            ts,
                            ts,
                        ),
                    )
                    created = self._get_by_case_id(db, case_id)
                return {"order": self._public_order(created), "diagnostic": created["diagnostic"]}
        except PathBEvidenceError as exc:
            raise DemoError("PATH_B_EVIDENCE_ERROR", str(exc), 409) from exc

    def checkout(self, order_id: str) -> dict[str, Any]:
        with transaction(self.db_path) as db:
            order = self._get_by_order_id(db, order_id)
            if order["status"] in ("paid", "refunded"):
                raise DemoError("ORDER_NOT_PAYABLE", f"当前订单状态 {order['status']} 不可再次发起支付", 409)
        reply = self.gateway.checkout(order)
        with transaction(self.db_path) as db:
            current = self._get_by_order_id(db, order_id)
            if current["status"] == "refunded":
                raise DemoError("ORDER_REFUNDED", "已全额退款订单不可支付", 409)
            db.execute(
                "UPDATE path_b_orders SET checkout_url=?, updated_at=? WHERE merchant_order_id=?",
                (reply["checkout_url"], now(), order_id),
            )
            updated = self._get_by_order_id(db, order_id)
        return {"order": self._public_order(updated), "checkout_url": reply["checkout_url"]}

    def verify_payment(self, order_id: str) -> dict[str, Any]:
        # Intentionally ignores ANY client-supplied paid/status/trade_id fields!
        with transaction(self.db_path) as db:
            order = self._get_by_order_id(db, order_id)
        if order["status"] == "refunded":
            return {"order": self._public_order(order)}
        proof = self.gateway.query_payment(order)
        if proof is None:
            return {"order": self._public_order(order)}
        with transaction(self.db_path) as db:
            current = self._get_by_order_id(db, order_id)
            if current["status"] == "refunded":
                return {"order": self._public_order(current)}
            entitlement = current["entitlement_id"] or ("ENT-" + uuid4().hex[:16])
            db.execute(
                """UPDATE path_b_orders
                   SET status='paid', trade_id=?, entitlement_id=?, updated_at=?
                   WHERE merchant_order_id=?""",
                (proof["trade_id"], entitlement, now(), order_id),
            )
            updated = self._get_by_order_id(db, order_id)
        return {"order": self._public_order(updated), "payment_proof": proof}

    def refund(self, order_id: str, request_id: str, amount_minor: int) -> dict[str, Any]:
        if not isinstance(request_id, str) or not _REQUEST_ID_RE.fullmatch(request_id):
            raise DemoError("INVALID_REFUND_REQUEST", "退款请求号格式无效", 422)
        if type(amount_minor) is not int or amount_minor <= 0:
            raise DemoError("INVALID_REFUND_AMOUNT", "退款金额必须为正整数（分）", 422)
        with transaction(self.db_path) as db:
            order = self._get_by_order_id(db, order_id)
            if order["status"] != "paid" or not order["trade_id"]:
                raise DemoError("NOT_REFUNDABLE", "仅已确认收款的订单支持退款", 409)
            existing = next((r for r in order["refunds"] if r["request_id"] == request_id), None)
            if existing is not None:
                if existing["amount_minor"] != amount_minor:
                    raise DemoError("REFUND_CONFLICT", "同一退款单号金额不一致", 409)
                return {"order": self._public_order(order), "refund": existing}
            if amount_minor > order["amount_minor"] - order["refunded_amount_minor"]:
                raise DemoError("REFUND_EXCEEDS_BALANCE", "退款金额超过剩余可退金额", 409)

        receipt = self.gateway.refund(order, request_id, amount_minor)
        with transaction(self.db_path) as db:
            current = self._get_by_order_id(db, order_id)
            refunds = list(current["refunds"])
            if not any(r["request_id"] == request_id for r in refunds):
                refunds.append({
                    "request_id": request_id,
                    "amount_minor": receipt["amount_minor"],
                    "trade_id": receipt["trade_id"],
                    "status": receipt["status"],
                    "recorded_at": now(),
                })
            new_total = sum(r["amount_minor"] for r in refunds)
            if new_total >= current["amount_minor"]:
                new_status = "refunded"
                new_entitlement = None
            else:
                new_status = "paid"
                new_entitlement = current["entitlement_id"]
            db.execute(
                """UPDATE path_b_orders
                   SET status=?, refunded_amount_minor=?, entitlement_id=?, refunds_json=?, updated_at=?
                   WHERE merchant_order_id=?""",
                (new_status, new_total, new_entitlement, canonical_json_bytes(refunds), now(), order_id),
            )
            updated = self._get_by_order_id(db, order_id)
        return {"order": self._public_order(updated), "refund": receipt}

    def export_audit_zip(self, order_id: str) -> tuple[bytes, str]:
        with transaction(self.db_path) as db:
            order = self._get_by_order_id(db, order_id)
        if order["status"] != "paid" or not order["entitlement_id"]:
            raise DemoError("ENTITLEMENT_REQUIRED", "仅已付款且未全额退款的订单可导出封存审计包", 409)

        try:
            verified_files = load_verified_artifact(
                self.execution_dir,
                order["evidence_ref"],
                order["diagnostic"],
                order["evidence_manifest"],
            )
        except PathBEvidenceError as exc:
            raise DemoError("SEALED_EVIDENCE_TAMPERED", str(exc), 409) from exc

        payment_proof = {
            "merchant_order_id": order["merchant_order_id"],
            "case_id": order["case_id"],
            "trade_id": order["trade_id"],
            "amount_minor": order["amount_minor"],
            "refunded_amount_minor": order["refunded_amount_minor"],
            "currency": order["currency"],
            "status": order["status"],
            "entitlement_id": order["entitlement_id"],
            "result_fingerprint": order["result_fingerprint"],
        }
        payment_proof_bytes = canonical_json_bytes(payment_proof)

        members = dict(verified_files)
        members["payment-proof.json"] = payment_proof_bytes
        zip_manifest = {
            "format": "chainshift_path_b_delivery_v1",
            "merchant_order_id": order["merchant_order_id"],
            "case_id": order["case_id"],
            "result_fingerprint": order["result_fingerprint"],
            "source_evidence_binding": order["evidence_manifest"],
            "files_sha256": {name: sha256(data).hexdigest() for name, data in sorted(members.items())},
        }
        members["manifest.json"] = canonical_json_bytes(zip_manifest)
        packet = _deterministic_zip(members)
        content_digest = "sha-256=:" + b64encode(sha256(packet).digest()).decode("ascii") + ":"

        delivery_dir = self.execution_dir / "path-b-deliveries" / order_id
        delivery_dir.mkdir(parents=True, exist_ok=True)
        _sign_detached_openssh(packet, delivery_dir / "chainshift-audit.zip.sig")
        return packet, content_digest
