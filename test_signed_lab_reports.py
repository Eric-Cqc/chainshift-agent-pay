from datetime import datetime, timezone
import json
from pathlib import Path
from subprocess import DEVNULL, run
from tempfile import TemporaryDirectory
import unittest

from fastapi.testclient import TestClient

from app import create_app
from demo import EXCEPTION
from roles import RoleSessions
from test_demo_api import valid_extract


CASE = f"/api/cases/{EXCEPTION}"
INSPECTION = CASE + "/inspection"
REPORT = INSPECTION + "/report"
MERCHANT = "SIM-REGIONAL-LAB"


def make_key(directory, name):
    key = directory / name
    run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
        stdout=DEVNULL, stderr=DEVNULL, check=True, timeout=10)
    return key


def synthetic_pdf(label="Synthetic lab report"):
    stream = f"BT /F1 14 Tf 40 160 Td ({label}) Tj ET\n".encode()
    objects = (
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 450 200] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"endstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    )
    raw = bytearray(b"%PDF-1.4\n")
    positions = []
    for number, entry in enumerate(objects, start=1):
        positions.append(len(raw))
        raw.extend(f"{number} 0 obj\n".encode() + entry + b"\nendobj\n")
    xref = len(raw)
    raw.extend(b"xref\n0 6\n0000000000 65535 f \n")
    raw.extend("".join(f"{position:010} 00000 n \n" for position in positions).encode())
    raw.extend(f"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    return bytes(raw)


class SignedLabReportTest(unittest.TestCase):
    def setUp(self):
        holder = TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        directory = Path(holder.name)
        self.state = directory / "buyer"
        self.key = make_key(directory, "lab-key")
        self.wrong_key = make_key(directory, "other-key")

    def app(self, *, trusted=True):
        keys = {MERCHANT: self.key.with_suffix(".pub")} if trusted else None
        return create_app(self.state, "qwen3:8b", valid_extract, roles=True, report_public_keys=keys)

    def login(self, app, actor):
        client = TestClient(app, base_url="http://127.0.0.1")
        result = client.post("/api/session", json={"code": RoleSessions(self.state).invite(actor)})
        self.assertEqual(result.status_code, 200)
        return client

    def prepare(self, app):
        buyer, warehouse, finance, agent = (self.login(app, actor) for actor in ("buyer", "warehouse", "finance", "agent"))
        view = finance.get(CASE).json()
        approval = {key: view[key] for key in ("revision", "evidence_fingerprint", "attestations_fingerprint")}
        approval["amount_minor"] = view["decision"]["reviewable_minor"]
        self.assertEqual(finance.post(CASE + "/demo/approve", json=approval).status_code, 200)
        proposal = buyer.post(CASE + "/demo/extract", json={}).json()["intake"][0]
        self.assertEqual(warehouse.post(CASE + "/demo/issue", json={"candidate_id": proposal["candidate_id"]}).status_code, 200)
        self.assertEqual(finance.post(CASE + "/demo/release", json={}).status_code, 409)
        discovery = buyer.get(INSPECTION).json()["discovery"]
        self.assertEqual([item["merchant_id"] for item in discovery["offers"]], [MERCHANT])
        quote = discovery["offers"][0]
        self.assertEqual(buyer.post(INSPECTION + "/authorize",
                                   json={key: quote[key] for key in ("quote_id", "amount_minor")}).status_code, 200)
        self.assertEqual(agent.post(INSPECTION + "/execute", json={}).json()["order"]["status"], "payment_unknown")
        return buyer, finance, agent

    @staticmethod
    def claims(order):
        return {"case_id": EXCEPTION, "order_id": order["order_id"], "merchant_id": MERCHANT,
                "quote_fingerprint": order["quote_fingerprint"],
                "linked_trade_no": "SIM-TRADE-" + order["order_id"], "batch": "WX7-24B",
                "report_id": "SIM-XRAY-2026", "sample_ids": ["SIM-SAMPLE-01", "SIM-SAMPLE-02"],
                "finding": "合成样品仅用于演练，报告结论限于两件样品",
                "issued_at": datetime.now(timezone.utc).isoformat()}

    def test_signed_report_must_match_confirmed_payment_and_original_bytes(self):
        from lab_report import sign_lab_report

        app = self.app()
        with TestClient(app):
            buyer, finance, agent = self.prepare(app)
            initial = buyer.get(INSPECTION).json()["order"]
            claims, pdf = self.claims(initial), synthetic_pdf()
            # A valid laboratory signature is not proof these samples came from
            # the buyer's goods: no buyer-owned sample list exists in the order.
            claims["sample_ids"] = ["SIM-UNLINKED-SAMPLE"]
            envelope = sign_lab_report(claims, pdf, self.key)
            self.assertEqual(buyer.post(REPORT, json=envelope).json()["code"], "REPORT_AWAITING_PAYMENT")
            self.assertEqual(agent.post(INSPECTION + "/reconcile", json={}).json()["order"]["status"], "paid_awaiting_delivery")
            waiting_metrics = finance.get("/api/operations/metrics").json()
            self.assertEqual(waiting_metrics["inspection"]["confirmed_minor"], 79_000)
            self.assertEqual(waiting_metrics["recovery"]["closed_with_signed_pdf"], 0)
            self.assertEqual(finance.get(REPORT).status_code, 404)
            self.assertEqual(finance.post(REPORT, json=envelope).status_code, 403)
            other = sign_lab_report(claims, pdf, self.wrong_key)
            self.assertEqual(buyer.post(REPORT, json=other).json()["code"], "INVALID_LAB_REPORT")
            tampered = {**envelope, "pdf_b64": sign_lab_report(claims, synthetic_pdf("Other"), self.key)["pdf_b64"]}
            self.assertEqual(buyer.post(REPORT, json=tampered).json()["code"], "INVALID_LAB_REPORT")
            mismatched = sign_lab_report({**claims, "linked_trade_no": "SIM-OTHER-TRADE"}, pdf, self.key)
            self.assertEqual(buyer.post(REPORT, json=mismatched).json()["code"], "LAB_REPORT_SCOPE_MISMATCH")
            response = buyer.post(REPORT, json=envelope).json()
            booked = response["order"]
            verification = response["report_verification"]
            self.assertTrue(verification["report_signature_verified_at_acceptance"])
            self.assertEqual(verification["sample_identity"], "unverified")
            self.assertEqual(verification["sample_custody"], "unverified")
            self.assertIn("订单未绑定买方样本", verification["explanation"])
            self.assertEqual(booked["status"], "delivered")
            self.assertEqual(booked["report"]["sample_ids"], claims["sample_ids"])
            finished_metrics = finance.get("/api/operations/metrics").json()
            self.assertEqual(finished_metrics["recovery"], {"eligible_cases": 1, "closed_with_signed_pdf": 1})
            self.assertEqual(finished_metrics["inspection"]["audited_trade_references"], 1)
            self.assertEqual(buyer.post(REPORT, json=envelope).json()["order"], booked)
            self.assertEqual(finance.get(REPORT).content, pdf)
            other_report = sign_lab_report({**claims, "report_id": "SIM-XRAY-NEW"}, pdf, self.key)
            self.assertEqual(buyer.post(REPORT, json=other_report).json()["code"], "LAB_REPORT_ALREADY_DELIVERED")
        reopened = self.app(trusted=False)
        with TestClient(reopened):
            finance = self.login(reopened, "finance")
            self.assertEqual(finance.get(REPORT).content, pdf)
            proof = finance.get(REPORT + "/proof").json()
            self.assertEqual(proof["claims"], envelope["claims"])

    def test_missing_config_after_restart_does_not_downgrade_to_generated_report(self):
        app = self.app()
        with TestClient(app):
            _, _, agent = self.prepare(app)
            self.assertEqual(agent.post(INSPECTION + "/reconcile", json={}).json()["order"]["status"], "paid_awaiting_delivery")
        restarted = self.app(trusted=False)
        with TestClient(restarted):
            agent = self.login(restarted, "agent")
            result = agent.post(INSPECTION + "/reconcile", json={}).json()["order"]
            self.assertEqual(result["status"], "paid_awaiting_delivery")
            self.assertIsNone(result["report"])
