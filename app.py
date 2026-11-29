"""Loopback-only ChainShift simulation service."""

import os
from base64 import b64decode
from binascii import Error as Base64Error
from contextlib import asynccontextmanager
from pathlib import Path
from threading import Lock

from fastapi import FastAPI, Request, Response
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from typing import Literal
from starlette.concurrency import run_in_threadpool

from alipay_sandbox_adapter import sandbox_status
from demo import Demo, DemoError, EXCEPTION, IDS
from evidence_review import EvidenceSource
from inspection import Inspection
from lab_report import LabReportEnvelope, MAX_ENVELOPE
from operations_metrics import snapshot as operations_snapshot
from path_b_service import PathBService
from payment_notices import MAX_CALLBACK_BYTES, ProviderNoticeVerifier
from roles import ACTION_ROLES, COOKIENAME, SESSION_SECONDS, RoleSessions

ROOT = Path(__file__).resolve().parent
MAX_EVIDENCE_BODY = 2_720_000
PACKET_ID = r"^[a-f0-9]{64}$"


class EmptyAction(BaseModel):
    model_config = ConfigDict(extra="forbid")


class IssueAction(EmptyAction):
    candidate_id: str = Field(pattern=r"^DRAFT-[a-f0-9]{16}$")


class LabAuthorization(EmptyAction):
    quote_id: str = Field(max_length=64)
    amount_minor: int = Field(strict=True, gt=0)


class InspectionRefund(EmptyAction):
    request_id: str = Field(pattern=r"^[A-Za-z0-9_-]{3,64}$")
    amount_minor: int = Field(strict=True, gt=0)


class Pairing(EmptyAction):
    code: str = Field(max_length=64)


class Approval(EmptyAction):
    revision: int = Field(strict=True, ge=1)
    evidence_fingerprint: str = Field(pattern=r"^[a-f0-9]{64}$")
    attestations_fingerprint: str = Field(pattern=r"^[a-f0-9]{64}$")
    amount_minor: int = Field(strict=True, gt=0)


class WarehouseSubmission(EmptyAction):
    challenge_id: str = Field(pattern=r"^[a-f0-9]{64}$")
    signature_b64: str = Field(min_length=1, max_length=4096)


class EvidenceFile(EmptyAction):
    name: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$")
    role: Literal["warehouse", "supplier"]
    content_b64: str = Field(min_length=1, max_length=2_666_668)


class EvidenceRegistration(EmptyAction):
    previous_packet_id: str | None = Field(pattern=PACKET_ID)
    files: list[EvidenceFile] = Field(min_length=1, max_length=12)


def identity(request):
    access = request.app.state.access
    return access.session_info(access.identity(request.cookies.get(COOKIENAME)))


def permitted(request, case_id, action=None):
    context = identity(request)
    if context["mode"] == "demo":
        return None
    actor = context["actor"]
    if not actor:
        raise DemoError("SIGN_IN_REQUIRED", "请先使用组织角色码登录", 401)
    if case_id not in context["cases"]:
        raise DemoError("CASE_NOT_FOUND", "找不到当前组织可访问的案件", 404)
    if action is not None and actor["role"] not in ACTION_ROLES[action]:
        raise DemoError("ROLE_FORBIDDEN", "当前角色没有此操作权限", 403)
    return actor


def evidence_access(request, case_id, action):
    actor = permitted(request, case_id, action)
    if not actor or not request.app.state.demo.signers.partner_key_id:
        raise DemoError("PARTNER_MODE_REQUIRED", "此操作需要开启独立仓库签发", 403)
    return actor


def project(view, actor):
    if actor is None:
        return view
    allowed = {action for action, roles in ACTION_ROLES.items() if actor["role"] in roles}
    actions = set()
    if view["is_current"]:
        if view["case_id"] == EXCEPTION:
            if view["warehouse_signature_required"]:
                actions.add("evidence_read")
                if view["revision"] == 1:
                    actions.add("evidence_upload")
            actions.update({"extract"} if not view["intake"] else set())
            if any(item["status"] == "draft" for item in view["intake"]):
                if view["warehouse_signature_required"]:
                    actions.update({"warehouse_challenge", "warehouse_submit"})
                else:
                    actions.add("issue")
        if view["payout"]["status"] == "not_requested" and view["decision"]["reviewable_minor"] > 0:
            actions.add("approve")
        if view["payout"]["status"] == "approved" or (
                view["payout"]["status"] == "blocked" and view["payout"]["approval_id"]):
            actions.add("release")
        if any(row["reason_code"] == "STALE_APPROVAL" for row in view["timeline"]):
            actions.update({"inspection_read", "inspection_authorize", "inspection_execute", "inspection_reconcile",
                            "inspection_refund"})
            actions.add("inspection_report_submit")
    return {**view, "actions": sorted(actions & allowed)}


def _rules_demo_extractor(order, packet, *_args, **_kwargs):
    """Opt-in deterministic rule extractor when CHAINSHIFT_DEMO_EXTRACTOR=rules (no Ollama required)."""
    import re
    rows_map = getattr(packet, "rows", None)
    roles_map = getattr(packet, "roles", {})
    if isinstance(rows_map, dict):
        for name, rows in rows_map.items():
            if roles_map.get(name) != "warehouse":
                continue
            for idx, row in enumerate(rows, 1):
                text = getattr(row, "text", str(row))
                if (order["receipt_id"] in text or order["batch"] in text) and re.search(r"撤销|撤回|reverse|rescind", text, re.I):
                    m_qty = re.search(r"([1-9][0-9]*)\s*(?:件|units|pcs)", text, re.I)
                    if m_qty:
                        return (
                            dict(source_ref=name, line=idx, receipt_id=order["receipt_id"],
                                 batch=order["batch"], quantity=int(m_qty.group(1))),
                            3,
                        )
    return (dict(source_ref="warehouse-reinspection.pdf", line=4, receipt_id=order["receipt_id"],
                 batch=order["batch"], quantity=order["accepted_quantity"]), 3)


def create_app(data=None, model=None, extractor=None, *, roles=None, warehouse_pubkey=None, payment_notice_pubkey=None,
               report_public_keys=None, path_b_gateway=None):
    @asynccontextmanager
    async def lifespan(instance):
        chosen_extractor = extractor
        if chosen_extractor is None and os.environ.get("CHAINSHIFT_DEMO_EXTRACTOR") == "rules":
            chosen_extractor = _rules_demo_extractor
        options = {"extractor": chosen_extractor} if chosen_extractor is not None else {}
        enabled = roles if roles is not None else os.environ.get("CHAINSHIFT_ACCESS") == "roles"
        public_key = warehouse_pubkey or os.environ.get("CHAINSHIFT_WAREHOUSE_PUBLIC_KEY")
        if public_key and not enabled:
            raise ValueError("independent warehouse signing requires role access mode")
        report_keys = report_public_keys
        report_key = os.environ.get("CHAINSHIFT_SIM_REPORT_PUBLIC_KEY")
        if report_keys is None and report_key:
            report_keys = {os.environ.get("CHAINSHIFT_SIM_REPORT_MERCHANT_ID", "SIM-REGIONAL-LAB"): report_key}
        if report_keys is not None and not enabled:
            raise ValueError("independent laboratory signing requires role access mode")
        state_dir = data or os.environ.get("CHAINSHIFT_STATE", ROOT / ".state")
        instance.state.access = RoleSessions(state_dir, enabled=enabled)
        instance.state.demo = Demo(state_dir, model or os.environ.get("CHAINSHIFT_OLLAMA_MODEL", "qwen3:8b"),
                                   bootstrap_approval=not enabled,
                                   warehouse_pubkey=Path(public_key) if public_key else None, **options)
        instance.state.extract_lock = Lock()
        instance.state.inspection = Inspection(instance.state.demo, report_public_keys=report_keys)
        instance.state.path_b = PathBService(state_dir, gateway=path_b_gateway)
        payment_key = payment_notice_pubkey or os.environ.get("CHAINSHIFT_SIM_PAYMENT_PUBLIC_KEY")
        instance.state.notice_verifier = ProviderNoticeVerifier(payment_key) if payment_key else None
        yield

    app = FastAPI(title="ChainShift local simulation", lifespan=lifespan, docs_url=None, redoc_url=None)

    @app.middleware("http")
    async def local_requests(request: Request, call_next):
        origin = request.headers.get("origin")
        if request.url.hostname not in ("127.0.0.1", "localhost") or (
            origin is not None and origin != f"http://{request.url.netloc}"
        ):
            return JSONResponse({"code": "LOCAL_ONLY", "message": "仅接受本机同源访问"}, status_code=403)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.exception_handler(DemoError)
    async def demo_error(_: Request, exc: DemoError):
        content = {"code": exc.code, "message": str(exc)}
        if exc.case is not None:
            content["case"] = exc.case
        return JSONResponse(content, status_code=exc.status)

    @app.get("/")
    def frontend(request: Request):
        filename = "roles.html" if request.app.state.access.enabled else "index.html"
        path = ROOT / filename
        if not path.is_file():
            raise DemoError("FRONTEND_UNAVAILABLE", "当前工作台页面尚未就绪", 503)
        return FileResponse(path, media_type="text/html")

    @app.get("/health")
    def health():
        return {"status": "ready", "mode": "simulation"}

    @app.get("/api/session")
    def session_info(request: Request):
        return identity(request)

    @app.get("/api/operations/metrics")
    def operations_metrics(request: Request):
        context = identity(request)
        actor = context["actor"]
        if context["mode"] == "roles":
            if actor is None:
                raise DemoError("SIGN_IN_REQUIRED", "请先使用组织角色码登录", 401)
            if actor["role"] not in ("buyer", "finance"):
                raise DemoError("ROLE_FORBIDDEN", "当前角色没有指标查看权限", 403)
        scoped = [case for case in IDS if case in context["cases"]]
        return operations_snapshot(request.app.state.demo.path, scoped)

    @app.post("/api/session")
    def login(action: Pairing, request: Request, response: Response):
        access = request.app.state.access
        accepted = access.redeem(action.code, request.cookies.get(COOKIENAME))
        if accepted is None:
            raise DemoError("INVALID_PAIRING", "角色码无效、已使用或已过期", 401)
        token, actor = accepted
        response.set_cookie(COOKIENAME, token, httponly=True, samesite="strict", max_age=SESSION_SECONDS)
        return access.session_info(actor)

    @app.delete("/api/session")
    def logout(request: Request, response: Response):
        request.app.state.access.revoke(request.cookies.get(COOKIENAME))
        response.delete_cookie(COOKIENAME, httponly=True, samesite="strict")
        return request.app.state.access.session_info()

    @app.get("/api/cases/{case_id}")
    def case(case_id: str, request: Request, revision: int | None = None):
        actor = permitted(request, case_id)
        return project(request.app.state.demo.read(case_id, revision), actor)

    @app.post("/api/cases/{case_id}/evidence/packets")
    async def evidence_upload(case_id: str, request: Request):
        actor = evidence_access(request, case_id, "evidence_upload")
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > MAX_EVIDENCE_BODY:
                raise DemoError("EVIDENCE_TOO_LARGE", "案卷超出上传大小限制", 413)
            body.extend(chunk)
        try:
            action = EvidenceRegistration.model_validate_json(body)
            sources = [EvidenceSource(item.name, item.role, b64decode(item.content_b64, validate=True))
                       for item in action.files]
        except (ValidationError, ValueError, Base64Error) as exc:
            raise DemoError("INVALID_SOURCE", "案卷字段或文件编码无效", 422) from exc
        return await run_in_threadpool(request.app.state.demo.register_evidence, case_id, action.previous_packet_id,
                                       sources, actor=actor)

    @app.get("/api/cases/{case_id}/evidence/packets")
    def evidence_history(case_id: str, request: Request):
        evidence_access(request, case_id, "evidence_read")
        return {"packets": request.app.state.demo.inbox.history(case_id)}

    @app.get("/api/cases/{case_id}/evidence/packets/{packet_id}/{name}")
    def evidence_original(case_id: str, packet_id: str, name: str, request: Request):
        evidence_access(request, case_id, "evidence_read")
        try:
            sources = request.app.state.demo.inbox.sources(case_id, packet_id)
        except ValueError as exc:
            raise DemoError("INVALID_SOURCE", "案卷原件与已保存摘要不符", 422) from exc
        for source in sources or ():
            if source.name == name:
                return Response(source.content, media_type="application/octet-stream",
                                headers={"Content-Disposition": f'attachment; filename="{name}"'})
        raise DemoError("EVIDENCE_NOT_FOUND", "找不到该案卷原件", 404)

    @app.post("/api/cases/{case_id}/demo/extract")
    def extract(case_id: str, action: EmptyAction, request: Request):
        actor = permitted(request, case_id, "extract")
        lock = request.app.state.extract_lock
        if not lock.acquire(blocking=False):
            raise DemoError("MODEL_BUSY", "本地 Agent 正在处理证据，请稍后重试", 409)
        try:
            return project(request.app.state.demo.extract(case_id, actor=actor), actor)
        finally:
            lock.release()

    @app.post("/api/cases/{case_id}/demo/issue")
    def issue(case_id: str, action: IssueAction, request: Request):
        actor = permitted(request, case_id, "issue")
        return project(request.app.state.demo.issue(case_id, action.candidate_id, actor=actor), actor)

    @app.post("/api/cases/{case_id}/demo/approve")
    def approve(case_id: str, action: Approval, request: Request):
        actor = permitted(request, case_id, "approve")
        return project(request.app.state.demo.approve(case_id, action.model_dump(), actor=actor), actor)

    @app.post("/api/cases/{case_id}/warehouse/challenge")
    def warehouse_challenge(case_id: str, action: IssueAction, request: Request):
        actor = permitted(request, case_id, "warehouse_challenge")
        return request.app.state.demo.warehouse_challenge(case_id, action.candidate_id, actor=actor)

    @app.post("/api/cases/{case_id}/warehouse/submit")
    def warehouse_submit(case_id: str, action: WarehouseSubmission, request: Request):
        actor = permitted(request, case_id, "warehouse_submit")
        return project(request.app.state.demo.warehouse_submit(case_id, action.model_dump(), actor=actor), actor)

    @app.get("/api/cases/{case_id}/warehouse/proof")
    def warehouse_proof(case_id: str, request: Request):
        permitted(request, case_id)
        demo = request.app.state.demo
        demo.read(case_id)
        return demo.warehouse_proof(case_id)

    @app.post("/api/cases/{case_id}/demo/release")
    def release(case_id: str, action: EmptyAction, request: Request):
        actor = permitted(request, case_id, "release")
        try:
            return project(request.app.state.demo.release(case_id, actor=actor), actor)
        except DemoError as exc:
            if exc.case is not None:
                exc.case = project(exc.case, actor)
            raise

    @app.get("/api/cases/{case_id}/inspection")
    def lab_quote(case_id: str, request: Request):
        permitted(request, case_id, "inspection_read")
        return request.app.state.inspection.read(case_id)

    @app.post("/api/payments/alipay/notify")
    async def payment_notice(request: Request):
        verifier = request.app.state.notice_verifier
        if verifier is None:
            raise DemoError("NOTICE_NOT_ENABLED", "未启用本机模拟通知", 404)
        if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
            raise DemoError("INVALID_PAYMENT_NOTICE", "通知必须采用表单编码", 415)
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > MAX_CALLBACK_BYTES:
                raise DemoError("INVALID_PAYMENT_NOTICE", "通知报文超过大小限制", 413)
            body.extend(chunk)
        fields, digest = await run_in_threadpool(verifier.verify, body)
        await run_in_threadpool(request.app.state.inspection.accept_payment_notice, fields, digest)
        return PlainTextResponse("success")

    @app.post("/api/cases/{case_id}/inspection/authorize")
    def lab_authorize(case_id: str, action: LabAuthorization, request: Request):
        actor = permitted(request, case_id, "inspection_authorize")
        return request.app.state.inspection.authorize(case_id, action.quote_id, action.amount_minor, actor=actor)

    @app.post("/api/cases/{case_id}/inspection/execute")
    def lab_execute(case_id: str, action: EmptyAction, request: Request):
        actor = permitted(request, case_id, "inspection_execute")
        return request.app.state.inspection.execute(case_id, actor=actor)

    @app.post("/api/cases/{case_id}/inspection/reconcile")
    def lab_reconcile(case_id: str, action: EmptyAction, request: Request):
        actor = permitted(request, case_id, "inspection_reconcile")
        return request.app.state.inspection.reconcile(case_id, actor=actor)

    @app.post("/api/cases/{case_id}/inspection/report")
    async def submit_lab_report(case_id: str, request: Request):
        actor = permitted(request, case_id, "inspection_report_submit")
        if actor is None:
            raise DemoError("PARTNER_MODE_REQUIRED", "报告提交需要采购角色", 403)
        body = bytearray()
        async for chunk in request.stream():
            if len(body) + len(chunk) > MAX_ENVELOPE:
                raise DemoError("LAB_REPORT_TOO_LARGE", "复检报告超出上传限制", 413)
            body.extend(chunk)
        try:
            envelope = LabReportEnvelope.model_validate_json(body)
        except ValidationError as exc:
            raise DemoError("INVALID_LAB_REPORT", "复检报告提交字段无效", 422) from exc
        return await run_in_threadpool(request.app.state.inspection.accept_lab_report, case_id, envelope, actor=actor)

    @app.get("/api/cases/{case_id}/inspection/report")
    def download_lab_report(case_id: str, request: Request):
        permitted(request, case_id, "inspection_read")
        pdf, proof = request.app.state.inspection.lab_report(case_id)
        name = proof["claims"]["report_id"]
        return Response(pdf, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="{name}.pdf"'})

    @app.get("/api/cases/{case_id}/inspection/report/proof")
    def lab_report_proof(case_id: str, request: Request):
        permitted(request, case_id, "inspection_read")
        _, proof = request.app.state.inspection.lab_report(case_id)
        return proof

    @app.post("/api/cases/{case_id}/inspection/refund")
    def lab_refund(case_id: str, action: InspectionRefund, request: Request):
        actor = permitted(request, case_id, "inspection_refund")
        return request.app.state.inspection.refund(case_id, action.request_id, action.amount_minor, actor=actor)

    @app.get("/api/payments/alipay/sandbox-status")
    def alipay_sandbox_status():
        return sandbox_status()

    @app.post("/api/chainshift/path-b-diagnose")
    async def path_b_diagnose(request: Request):
        payload = await request.json()
        return await run_in_threadpool(request.app.state.path_b.diagnose, payload)

    @app.post("/api/cases/{case_id}/path-b-service-fees")
    async def path_b_issue(case_id: str, request: Request):
        payload = await request.json()
        intake = payload.get("intake") if isinstance(payload, dict) else None
        return await run_in_threadpool(request.app.state.path_b.issue_order, case_id, intake)

    @app.post("/api/cases/{case_id}/path-b-service-fees/{order_id}/checkout")
    async def path_b_checkout(case_id: str, order_id: str, request: Request):
        return await run_in_threadpool(request.app.state.path_b.checkout, order_id)

    @app.post("/api/cases/{case_id}/path-b-service-fees/{order_id}/verify")
    async def path_b_verify(case_id: str, order_id: str, request: Request):
        # Intentionally never read self-asserted paid/status/trade_id from client body.
        return await run_in_threadpool(request.app.state.path_b.verify_payment, order_id)

    @app.post("/api/cases/{case_id}/path-b-service-fees/{order_id}/export")
    async def path_b_export(case_id: str, order_id: str, request: Request):
        packet, content_digest = await run_in_threadpool(request.app.state.path_b.export_audit_zip, order_id)
        return Response(
            packet,
            media_type="application/zip",
            headers={
                "Content-Digest": content_digest,
                "Content-Disposition": f'attachment; filename="{order_id}-audit.zip"',
            },
        )

    @app.post("/api/cases/{case_id}/path-b-service-fees/{order_id}/refund")
    async def path_b_refund(case_id: str, order_id: str, request: Request):
        payload = await request.json()
        if not isinstance(payload, dict):
            raise DemoError("INVALID_REFUND_REQUEST", "退款请求体无效", 422)
        if payload.get("role") not in (None, "finance"):
            raise DemoError("ROLE_FORBIDDEN", "仅财务角色可执行退款", 403)
        return await run_in_threadpool(
            request.app.state.path_b.refund,
            order_id,
            payload.get("request_id"),
            payload.get("amount_minor"),
        )

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=int(os.environ.get("CHAINSHIFT_PORT", "8876")))
