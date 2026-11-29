"""Supply-chain scenario orchestration over the signed payable journal."""

from base64 import b64decode
from binascii import Error as Base64Error
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
from secrets import token_hex
from time import perf_counter_ns

from evidence_inbox import EvidenceInbox, IntakeConflict
from evidence_review import DEMO_ROLES, EvidencePacket, EvidenceSource, identities, scoped_extract, select_draft
from intake import FIELDS, document_snapshot
from payable_exception import PayableAuthorizationError, PayableCaseJournal, PayableRevisionConflict
from primitives import canonical_json_bytes, report_fingerprint, transaction
from sandbox_signers import PARTNER_ISSUER, SandboxSigners


NORMAL, EXCEPTION = "SIM-PO-9201", "SIM-PO-9202"
IDS = (NORMAL, EXCEPTION)
BEFORE, AFTER = "2026-11-24T09:30:00+08:00", "2026-11-24T09:36:00+08:00"


class DemoError(Exception):
    def __init__(self, code, message, status=422, case=None):
        super().__init__(message)
        self.code, self.status, self.case = code, status, case


def now():
    return datetime.now(timezone.utc).isoformat()


def evidence(event_id, kind, minute, **facts):
    time = f"2026-11-24T09:{minute:02}:00+08:00"
    return dict(event_id=event_id, kind=kind, occurred_at=time, observed_at=time, facts=facts)


def review_order(case):
    return dict(case_id=case, receipt_id="GRN-9202", batch="WX7-24B", order_line="0010",
                accepted_quantity=40)


class Demo:
    def __init__(self, root, model, extractor=scoped_extract, *, bootstrap_approval=True, warehouse_pubkey=None):
        root = Path(root)
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.model = model
        self.extractor = extractor
        self.signers = SandboxSigners(root / "signers", warehouse_pubkey=warehouse_pubkey)
        self.path = root / "journal.sqlite"
        self.journal = PayableCaseJournal(self.path, trusted_signers=self.signers.trust_path,
                                         issuers=self.signers.issuers)
        self.inbox = EvidenceInbox(self.path)
        with transaction(self.path) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS demo_records (
                case_id TEXT NOT NULL, name TEXT NOT NULL, body BLOB NOT NULL, PRIMARY KEY(case_id, name)
            )""")
        for case in IDS:
            if self.read_record(case, "initial") is None:
                state = self.journal.record_signed(self.packet(case), expected_revision=0)
                amount = state["decision"]["verified_payable_minor"]
                fingerprint = state["decision"]["evidence_fingerprint"]
                initial = {"revision": state["revision"], "evidence_fingerprint": fingerprint, "amount_minor": amount}
                if bootstrap_approval:
                    initial = self.journal.approve_mock_review(case, fingerprint, amount_minor=amount)
                self.put_once(case, "initial", initial)

    def read_record(self, case, name):
        with transaction(self.path) as db:
            row = db.execute("SELECT body FROM demo_records WHERE case_id=? AND name=?", (case, name)).fetchone()
            return json.loads(row[0]) if row else None

    def put_once(self, case, name, value, *, before_commit=None):
        with transaction(self.path) as db:
            if before_commit is not None:
                before_commit(db)
            db.execute("INSERT OR IGNORE INTO demo_records VALUES (?, ?, ?)",
                       (case, name, canonical_json_bytes(value)))
            row = db.execute("SELECT body FROM demo_records WHERE case_id=? AND name=?", (case, name)).fetchone()
            return json.loads(row[0])

    @staticmethod
    def _draft_name(packet_id):
        return f"draft-{packet_id}" if packet_id else "draft"

    def _require_packet(self, case, packet_id, *, db=None):
        if self.inbox.current(case, db=db) != packet_id:
            raise DemoError("STALE_EVIDENCE_PACKET", "案卷已更新，请按新原件重新取证和签发", 409)

    def register_evidence(self, case, previous, sources, *, actor):
        if case != EXCEPTION or not actor or not self.signers.partner_key_id:
            raise DemoError("PARTNER_MODE_REQUIRED", "此操作需要开启独立仓库签发", 403)
        try:
            packet = EvidencePacket(sources)
            if "warehouse" not in packet.roles.values():
                raise ValueError("warehouse document required")
        except (ValueError, OSError) as exc:
            raise DemoError("INVALID_SOURCE", "需要有效的案卷及至少一份仓库原件", 422) from exc
        try:
            return self.inbox.register(case, previous, sources, actor, now())
        except IntakeConflict as exc:
            messages = {"STALE_EVIDENCE_PACKET": "案卷已更新，请重新读取当前案卷",
                        "EVIDENCE_ALREADY_SIGNED": "财务修订已签发，请使用后续独立案件流程",
                        "EVIDENCE_LIMIT": "该案件上传案卷数量已达上限"}
            raise DemoError(str(exc), messages[str(exc)], 409) from exc

    def _sources(self, case, packet_id):
        if packet_id is None:
            return [EvidenceSource(name, role, self._fixture(name)) for name, role in DEMO_ROLES.items()]
        sources = self.inbox.sources(case, packet_id)
        if sources is None:
            raise DemoError("EVIDENCE_NOT_FOUND", "找不到该案卷", 404)
        return sources

    def packet(self, case, correction=None):
        is_normal = case == NORMAL
        events = [
            evidence("PO", "purchase_order", 0, quantity=100, unit_price_minor=10_000_000, allow_partial=True),
            evidence("INV", "invoice", 1, quantity=100, unit_price_minor=10_000_000),
            evidence("BANK", "verified_prepayment", 2, amount_minor=300_000_000),
            evidence(f"GRN-{case[-4:]}", "accepted_receipt", 10, quantity=100 if is_normal else 40),
        ]
        if correction is not None:
            events.append(correction)
        return {"case_id": case, "currency": "CNY", "as_of": AFTER if correction else BEFORE,
                "events": [self.signers.sign(case, event) for event in events]}

    def _approval(self, case, initial):
        if initial.get("authorization_id"):
            return initial
        return self.read_record(case, "approval") or self.journal.stored_approval(case, initial["evidence_fingerprint"])

    def approve(self, case, requested, *, actor=None):
        state = self.read(case)
        if any(state[key] != requested[key] for key in ("revision", "evidence_fingerprint", "attestations_fingerprint")):
            raise DemoError("STALE_REVIEW", "审批稿与当前证据版本不一致，请重新核对", 409)
        if state["decision"]["reviewable_minor"] <= 0 or requested["amount_minor"] != state["decision"]["reviewable_minor"]:
            raise DemoError("INVALID_APPROVAL_AMOUNT", "请核对当前可送审金额", 422)
        try:
            approval = self.journal.approve_mock_review(case, requested["evidence_fingerprint"],
                                                        amount_minor=requested["amount_minor"], actor=actor)
        except PayableAuthorizationError as exc:
            raise DemoError("STALE_REVIEW", "当前凭证或审批状态已变更，请重新核对", 409) from exc
        self.put_once(case, "approval", {**approval, "at": approval.get("at") or now()})
        return self.read(case)

    def read(self, case, revision=None):
        if case not in IDS:
            raise DemoError("CASE_NOT_FOUND", "演示案件不存在", 404)
        head = self.journal.read(case)
        initial = self.read_record(case, "initial")
        approval = self._approval(case, initial)
        if revision not in (None, 1, head["revision"]):
            raise DemoError("REVISION_NOT_FOUND", "历史版本不存在", 404)
        state = (self.journal.read(case, initial["evidence_fingerprint"]) if revision == 1 else head)
        source = state["decision"]
        signature = source.get("warehouse_signature")
        blocked = source["evidence_fingerprint"] != initial["evidence_fingerprint"]
        packet_id = self.inbox.current(case)
        candidate = self.read_record(case, self._draft_name(packet_id)) if state["current"] else None
        receipt = self.read_record(case, "release") if state["current"] else None
        if state["current"] and receipt is None:
            receipt = self.journal.stored_release(case, f"RELEASE-{case[-4:]}")
        denied = self.read_record(case, "denied") if blocked else None
        timing = self.read_record(case, "issue_timing") if blocked else None
        revision = state["revision"]
        proof_by_event = {p["event_id"]: p for p in source["attestations"]}
        timeline = [dict(event_id=row["event_id"], kind=row["kind"], observed_at=row["observed_at"],
                         revision=2 if row["kind"] == "receipt_reversal" else 1,
                         issuer=proof_by_event[row["event_id"]]["issuer"], reason_code=None,
                         evidence_ref=row["event_sha256"], actor=source.get("reviewed_by")
                         if row["kind"] == "receipt_reversal" else None) for row in source["evidence"]]
        if approval:
            timeline.append(dict(event_id=approval["authorization_id"], kind="模拟审批", observed_at=approval.get("at") or BEFORE,
                                 revision=1, issuer="sim-finance", reason_code=None, actor=approval.get("actor"),
                                 evidence_ref=approval["evidence_fingerprint"]))
        if candidate:
            if blocked:
                reversal = next(item["event_id"] for item in source["evidence"] if item["kind"] == "receipt_reversal")
                candidate = {**candidate, "status": "signed", "signed_event_id": reversal}
            timeline.append(dict(event_id=candidate["candidate_id"], kind="Agent 取证",
                                 observed_at=candidate["created_at"], revision=1, issuer=self.model,
                                 actor=candidate.get("created_by"),
                                 reason_code=candidate["conflict_reason"], evidence_ref=candidate["source_sha256"]))
        if denied:
            timeline.append(dict(event_id="BLOCK-9202", kind="旧审批拦截", observed_at=denied["at"],
                                 revision=revision, issuer="付款门禁", reason_code="STALE_APPROVAL",
                                 actor=denied.get("actor"),
                                 evidence_ref=initial["evidence_fingerprint"]))
        if receipt:
            timeline.append(dict(event_id=receipt["request_id"], kind="模拟放行回执", observed_at=receipt.get("at", source["as_of"]),
                                 revision=receipt["revision"], issuer="模拟付款通道", reason_code=None,
                                 actor=receipt.get("actor"),
                                 evidence_ref=receipt["evidence_fingerprint"]))
        timeline.sort(key=lambda entry: datetime.fromisoformat(entry["observed_at"]))
        return {
            "case_id": case, "revision": revision, "is_current": state["current"], "mode": "simulation",
            "currency": "CNY", "as_of": source["as_of"], "evidence_fingerprint": source["evidence_fingerprint"],
            "attestations_fingerprint": source["attestations_fingerprint"], "timing": timing,
            "warehouse_signature": {key: value for key, value in signature.items()
                                    if key != "detached_signature"} if signature else None,
            "warehouse_signature_required": self.signers.partner_key_id is not None,
            "decision": {"status": source["status"], "invoice_minor": source["invoice_minor"],
                         "reviewable_minor": source["verified_payable_minor"],
                         "disputed_minor": source["disputed_invoice_minor"],
                         "verified_prepayment_minor": source["verified_prepayment_minor"],
                         "unapplied_prepayment_minor": source["unapplied_prepayment_minor"],
                         "blockers": source["blockers"]},
            "payout": {"status": "mock_released" if receipt else "blocked" if blocked else "approved" if approval else "not_requested",
                       "approval_id": approval["authorization_id"] if approval else None, "amount_minor": initial["amount_minor"],
                       "receipt_id": receipt["request_id"] if receipt else None,
                       "requires_reconciliation": bool(receipt and blocked)},
            "intake": [candidate] if candidate else [], "timeline": timeline,
        }

    def extract(self, case, *, actor=None):
        self.read(case)
        if case != EXCEPTION:
            raise DemoError("NO_CORRECTION", "此案没有质检更正材料", 409)
        packet_id = self.inbox.current(case)
        draft_name = self._draft_name(packet_id)
        if self.read_record(case, draft_name) is not None:
            return self.read(case)
        try:
            packet = EvidencePacket(self._sources(case, packet_id))
        except (ValueError, OSError) as exc:
            raise DemoError("INVALID_SOURCE", "无法读取当前模拟证据原件", 422) from exc
        order = review_order(case)
        received_at = now()
        try:
            guess, duration = self.extractor(order, packet, self.model)
        except (ValueError, TypeError, OSError, KeyError, TimeoutError) as exc:
            raise DemoError("MODEL_UNAVAILABLE", "本地取证服务暂不可用，可以重试", 503) from exc
        draft = select_draft(order, packet, guess)
        if draft is None:
            raise DemoError("NEEDS_REVIEW", "Agent 未找到可唯一定位的更正记录，请复核收货单、批次与数量", 422)
        name = draft["source_ref"]
        source_hash = draft["source_sha256"]
        other_batches = sorted({
            batch for source in packet.rows if packet.roles[source] == "supplier"
            for row in packet.rows[source] for batch in identities(row.text).get("batch", set())
            if batch != order["batch"]
        })
        binding = {"packet_id": packet_id} if packet_id is not None else {}
        candidate = {
            **binding,
            "candidate_id": "DRAFT-" + report_fingerprint({"case": case, "draft": draft,
                                                            "sources": packet.digests, **binding})[:16],
            "status": "draft", "source_ref": name, "source_sha256": source_hash,
            "locator": draft["locator"], "quote": draft["quote"], "signed_event_id": None,
            "conflict_reason": f"供应商邮件提到其他批次 {', '.join(other_batches)}，本次处理 {order['batch']}"
            if other_batches else None,
            "packet_digests": packet.digests,
            "created_by": actor,
            "receipt_id": draft["receipt_id"], "quantity": draft["quantity"], "order_line": order["order_line"],
            "batch": draft["batch"], "model_elapsed_ms": duration, "received_at": received_at, "created_at": now(),
        }
        self.put_once(case, draft_name, candidate, before_commit=lambda db: self._require_packet(case, packet_id, db=db))
        return self.read(case)

    @staticmethod
    def _fixture(name):
        return (Path(__file__).resolve().parent / "fixtures" / name).read_bytes()

    def _verify_draft_sources(self, case, candidate):
        pinned = candidate.get("packet_digests")
        if pinned is None:
            # Older fixed-template drafts used two individual hashes instead of a packet.
            sources = document_snapshot()
            if (sha256(sources[candidate["source_ref"]]).hexdigest() != candidate["source_sha256"]
                    or sha256(sources["supplier-email.txt"]).hexdigest() != candidate["related_source_sha256"]):
                raise DemoError("SOURCE_CHANGED", "原始报告已更改，请重新核对", 409)
            return
        try:
            sources = self._sources(case, candidate.get("packet_id"))
            if {source.name: sha256(source.content).hexdigest() for source in sources} != pinned:
                raise DemoError("SOURCE_CHANGED", "原始报告已更改，请重新核对", 409)
            packet = EvidencePacket(sources)
        except (ValueError, OSError) as exc:
            raise DemoError("INVALID_SOURCE", "无法读取当前模拟证据原件", 422) from exc
        rows = packet.rows.get(candidate["source_ref"], [])
        line = next((index for index, row in enumerate(rows, 1)
                     if row.locator == candidate.get("locator") and row.text == candidate.get("quote")), None)
        guess = {key: candidate.get(key) for key in FIELDS}
        guess["line"] = line
        if select_draft(review_order(case), packet, guess) is None:
            raise DemoError("NEEDS_REVIEW", "草稿未通过当前原件规则，请由仓库复核", 422)

    def _draft_for_issue(self, case, candidate_id):
        packet_id = self.inbox.current(case)
        candidate = self.read_record(case, self._draft_name(packet_id))
        if not candidate or candidate["candidate_id"] != candidate_id:
            raise DemoError("DRAFT_NOT_FOUND", "找不到待签发草稿", 404)
        self._verify_draft_sources(case, candidate)
        return candidate

    def _save_issue_timing(self, case, candidate, start, revision):
        self.put_once(case, "issue_timing", {"model_elapsed_ms": candidate["model_elapsed_ms"],
                      "signed_intake_to_commit_ms": (perf_counter_ns() - start) // 1_000_000,
                      "commit_at": now(), "revision": revision})

    def issue(self, case, candidate_id, *, actor=None):
        self.read(case)
        if self.signers.partner_key_id:
            raise DemoError("WAREHOUSE_SIGNATURE_REQUIRED", "请交由仓库在独立签发端完成签名", 409)
        candidate = self._draft_for_issue(case, candidate_id)
        correction = evidence("REV-9202", "receipt_reversal", 35, quantity=candidate["quantity"],
                              reverses=candidate["receipt_id"])
        signed = self.packet(case, correction)
        start = perf_counter_ns()
        state = self.journal.record_signed(signed, expected_revision=1, actor=actor,
                                           before_commit=lambda db: self._require_packet(case, candidate.get("packet_id"), db=db))
        self._save_issue_timing(case, candidate, start, state["revision"])
        return self.read(case)

    def warehouse_challenge(self, case, candidate_id, *, actor):
        view = self.read(case)
        if not actor or not self.signers.partner_key_id:
            raise DemoError("PARTNER_MODE_REQUIRED", "未配置独立仓库签发端", 409)
        if view["revision"] != 1:
            raise DemoError("STALE_CHALLENGE", "该证据版本已不再接受签发", 409)
        draft = self._draft_for_issue(case, candidate_id)
        timestamp = datetime.now(timezone.utc)
        context = {"case_id": case, "candidate_id": candidate_id, "actor": actor,
                   "revision": view["revision"], "evidence_fingerprint": view["evidence_fingerprint"],
                   "attestations_fingerprint": view["attestations_fingerprint"], "packet_digests": draft["packet_digests"],
                   "correction": {"quantity": draft["quantity"], "reverses": draft["receipt_id"]},
                   "key_id": self.signers.partner_key_id, "nonce": token_hex(16),
                   "issued_at": timestamp.isoformat(), "expires_at": (timestamp + timedelta(minutes=10)).isoformat()}
        if draft.get("packet_id") is not None:
            context["packet_id"] = draft["packet_id"]
        identifier = report_fingerprint(context)
        event = evidence("REV-" + identifier.upper()[:48], "receipt_reversal", 35, **context["correction"])
        event["observed_at"] = context["issued_at"]
        challenge = {"challenge_id": identifier, "context": context,
                     "claims": {"case_id": case, "currency": "CNY", "issuer": PARTNER_ISSUER, "event": event}}
        return self.put_once(case, f"warehouse-{identifier}", challenge)

    def warehouse_submit(self, case, response, *, actor):
        view = self.read(case)
        identifier = response["challenge_id"]
        challenge = self.read_record(case, f"warehouse-{identifier}")
        if not challenge or challenge["context"]["actor"] != actor:
            raise DemoError("CHALLENGE_NOT_FOUND", "该案件或身份下找不到签发申请", 404)
        context = challenge["context"]
        self._require_packet(case, context.get("packet_id"))
        try:
            signature = b64decode(response["signature_b64"], validate=True)
        except (Base64Error, ValueError) as exc:
            raise DemoError("INVALID_WAREHOUSE_SIGNATURE", "仓库回执签名编码无效", 422) from exc
        digest = sha256(signature).hexdigest()
        committed = view["warehouse_signature"]
        if committed and committed["challenge_id"] == identifier and committed["signature_sha256"] == digest:
            return view
        if (datetime.fromisoformat(context["expires_at"]) <= datetime.now(timezone.utc)
                or any(view[key] != context[key] for key in ("revision", "evidence_fingerprint", "attestations_fingerprint"))):
            raise DemoError("STALE_CHALLENGE", "证据版本已变更或签发申请已过期", 409)
        if context["key_id"] != self.signers.partner_key_id or report_fingerprint(context) != identifier:
            raise DemoError("STALE_CHALLENGE", "签发申请未绑定当前授权公钥", 409)
        draft = self._draft_for_issue(case, context["candidate_id"])
        if context["packet_digests"] != draft["packet_digests"]:
            raise DemoError("SOURCE_CHANGED", "原始报告已更改，请重新核对", 409)
        claims = challenge["claims"]
        packet = self.packet(case)
        packet["events"].append({"issuer": PARTNER_ISSUER, "event": claims["event"],
                                 "signature_b64": response["signature_b64"]})
        packet["as_of"] = claims["event"]["observed_at"]
        trace = {"challenge_id": identifier, "packet_digests": context["packet_digests"],
                 "issuer": PARTNER_ISSUER, "key_id": context["key_id"], "signature_sha256": digest,
                 "event_id": claims["event"]["event_id"], "source_revision": context["revision"],
                 "detached_signature": response["signature_b64"]}
        start = perf_counter_ns()
        try:
            state = self.journal.record_signed(packet, expected_revision=context["revision"], actor=actor,
                                               warehouse_signature=trace,
                                               before_commit=lambda db: self._require_packet(case, context.get("packet_id"), db=db))
        except PayableRevisionConflict as exc:
            raise DemoError("STALE_CHALLENGE", "证据版本在提交时已更新", 409) from exc
        except ValueError as exc:
            raise DemoError("INVALID_WAREHOUSE_SIGNATURE", "无法验证仓库签名与所申请的原始事实", 422) from exc
        self._save_issue_timing(case, draft, start, state["revision"])
        return self.read(case)

    def warehouse_proof(self, case):
        state = self.journal.read(case)
        trace = state["decision"].get("warehouse_signature")
        if not trace:
            raise DemoError("NO_PARTNER_PROOF", "此案暂无已验签的仓库证明", 404)
        challenge = self.read_record(case, f"warehouse-{trace['challenge_id']}")
        return {"challenge": challenge, "signature_b64": trace["detached_signature"],
                "audit": {key: value for key, value in trace.items() if key != "detached_signature"}}

    def release(self, case, *, actor=None):
        self.read(case)
        initial = self.read_record(case, "initial")
        approval = self._approval(case, initial)
        if approval is None:
            raise DemoError("APPROVAL_REQUIRED", "请先由财务明确审批原货款", 409)
        try:
            receipt = self.journal.record_mock_release(case, approval["authorization_id"],
                                                       request_id=f"RELEASE-{case[-4:]}", actor=actor)
        except PayableAuthorizationError as exc:
            if self.journal.read(case)["revision"] == initial["revision"]:
                raise
            self.put_once(case, "denied", {"at": now(), "actor": actor})
            raise DemoError("STALE_APPROVAL", "收货更正已入账，原付款审批失效", 409, self.read(case)) from exc
        self.put_once(case, "release", {**receipt, "at": receipt.get("at") or now()})
        return self.read(case)
