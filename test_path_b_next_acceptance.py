"""9-item Black-Box HTTP Path-B Special Acceptance Suite (PB-01..PB-09) against chainshift-next.

Tests real HTTP transport (uvicorn FastAPI server on 127.0.0.1) + signed HMAC payment gateway +
real OpenSSH Ed25519 detached signatures + OS-locked concurrency + byte-level tamper rejection.
"""
from __future__ import annotations

from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
import hmac
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from urllib.error import HTTPError
from urllib.parse import unquote
from urllib.request import Request, urlopen
from zipfile import ZipFile

import uvicorn

from app import create_app
from path_b_service import PATH_B_FEE_MINOR, PATH_B_SIGNATURE_NAMESPACE, SignedHttpPaymentGateway
from primitives import verify_issuer_signature


HERE = Path(__file__).resolve().parent
FIXTURE = HERE / "fixtures" / "path_b" / "path_b_fixture.json"
FAKE_SECRET = b"chainshift-next-path-b-acceptance-secret"
FAKE_MERCHANT = "SIM-MERCHANT"
SIGNER = "chainshift-next-path-b-test"


class FakeProviderState:
    def __init__(self):
        self.lock = threading.RLock()
        self.reset()

    def reset(self):
        with self.lock:
            self.orders = {}
            self.paid = set()
            self.payment_queries = {}
            self.refunds = {}

    def mark_paid(self, order_id):
        with self.lock:
            if order_id not in self.orders:
                raise AssertionError("cannot pay an order without checkout")
            self.paid.add(order_id)

    def query_count(self, order_id):
        with self.lock:
            return self.payment_queries.get(order_id, 0)


FAKE_STATE = FakeProviderState()


class FakeProviderHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _reply(self, status, payload):
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        signature = hmac.new(FAKE_SECRET, raw, sha256).hexdigest()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-ChainShift-Signature", signature)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _valid_request(self, raw):
        expected = hmac.new(FAKE_SECRET, raw if self.command == "POST" else b"{}", sha256).hexdigest()
        observed = self.headers.get("X-ChainShift-Signature", "")
        return (
            hmac.compare_digest(expected, observed)
            and self.headers.get("X-ChainShift-Merchant") == FAKE_MERCHANT
        )

    def do_POST(self):
        size = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(size) if size else b""
        if not self._valid_request(raw):
            return self._reply(401, {"code": "bad_signature"})
        payload = json.loads(raw or b"{}")
        if self.path == "/v1/checkout":
            order_id = payload["merchant_order_id"]
            amount = payload["amount"]
            if amount != PATH_B_FEE_MINOR:
                return self._reply(409, {"code": "amount_mismatch"})
            with FAKE_STATE.lock:
                FAKE_STATE.orders[order_id] = {
                    "amount_minor": amount,
                    "currency": payload.get("currency", "CNY"),
                    "merchant_id": FAKE_MERCHANT,
                }
            return self._reply(200, {
                "checkout_url": "http://127.0.0.1/fake-pay/" + order_id,
                "out_request_no": payload["out_request_no"],
            })
        if self.path == "/v1/refunds":
            order_id = payload["merchant_order_id"]
            request_id = payload["out_request_no"].replace("_", "-")
            amount = payload["amount_minor"]
            with FAKE_STATE.lock:
                order = FAKE_STATE.orders.get(order_id)
                if order is None or order_id not in FAKE_STATE.paid:
                    return self._reply(409, {"code": "not_refundable"})
                trade_id = "SIM-TRADE-" + order_id.rsplit("-", 1)[-1]
                key = (order_id, request_id)
                previous = FAKE_STATE.refunds.get(key)
                if previous is not None:
                    if previous["amount_minor"] != amount:
                        return self._reply(409, {"code": "not_refundable"})
                    result = dict(previous)
                else:
                    refunded = sum(
                        item["amount_minor"] for (oid, _), item in FAKE_STATE.refunds.items() if oid == order_id
                    )
                    if type(amount) is not int or amount <= 0 or amount > order["amount_minor"] - refunded:
                        return self._reply(409, {"code": "not_refundable"})
                    result = {
                        "status": "REFUND_SUCCESS",
                        "merchant_order_id": order_id,
                        "merchant_id": FAKE_MERCHANT,
                        "trade_id": trade_id,
                        "request_id": request_id,
                        "amount_minor": amount,
                        "currency": order["currency"],
                    }
                    FAKE_STATE.refunds[key] = dict(result)
            return self._reply(200, result)
        return self._reply(404, {"code": "not_found"})

    def do_GET(self):
        if not self._valid_request(b""):
            return self._reply(401, {"code": "bad_signature"})
        prefix = "/v1/payments/"
        if not self.path.startswith(prefix):
            return self._reply(404, {"code": "not_found"})
        order_id = unquote(self.path[len(prefix):])
        with FAKE_STATE.lock:
            FAKE_STATE.payment_queries[order_id] = FAKE_STATE.payment_queries.get(order_id, 0) + 1
            order = FAKE_STATE.orders.get(order_id)
            paid = order_id in FAKE_STATE.paid
        if order is None:
            return self._reply(404, {"code": "unknown_order"})
        if not paid:
            return self._reply(409, {"code": "not_paid", "status": "pending"})
        trade_id = "SIM-TRADE-" + order_id.rsplit("-", 1)[-1]
        return self._reply(200, {
            "status": "paid",
            "merchant_order_id": order_id,
            "merchant_id": FAKE_MERCHANT,
            "trade_id": trade_id,
            "amount_minor": order["amount_minor"],
            "currency": order["currency"],
        })

    def log_message(self, *_args):
        pass


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def post_json(url, payload, timeout=15):
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    req = Request(url, data=raw, headers={"Content-Type": "application/json", "Accept": "application/json"}, method="POST")
    try:
        with urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.headers, resp.read()
    except HTTPError as exc:
        return exc.code, exc.headers, exc.read()


def digest(data: bytes) -> str:
    return sha256(data).hexdigest()


def load_fixture(case_id: str) -> dict:
    value = json.loads(FIXTURE.read_text(encoding="utf-8"))
    value["case_id"] = case_id
    return value


class ChainShiftNextPathBAcceptance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fake_server = ThreadingHTTPServer(("127.0.0.1", 0), FakeProviderHandler)
        cls.fake_thread = threading.Thread(target=cls.fake_server.serve_forever, daemon=True)
        cls.fake_thread.start()
        cls.fake_url = f"http://127.0.0.1:{cls.fake_server.server_port}"

        cls.key_tmp = tempfile.TemporaryDirectory(prefix="cs-next-pathb-key-")
        cls.signing_key = Path(cls.key_tmp.name) / "issuer_ed25519"
        ssh = shutil.which("ssh-keygen")
        assert ssh, "ssh-keygen must be available"
        subprocess.run([ssh, "-q", "-t", "ed25519", "-N", "", "-f", str(cls.signing_key)], check=True, timeout=15)
        cls.trusted_signers = Path(cls.key_tmp.name) / "trusted-signers"
        pub_parts = cls.signing_key.with_suffix(".pub").read_text().split()
        cls.trusted_signers.write_text(f"{SIGNER} {' '.join(pub_parts[:2])}\n")
        cls._old_key = os.environ.get("CHAINSHIFT_AUDIT_SIGNING_KEY")
        os.environ["CHAINSHIFT_AUDIT_SIGNING_KEY"] = str(cls.signing_key)

    @classmethod
    def tearDownClass(cls):
        if cls._old_key is None:
            os.environ.pop("CHAINSHIFT_AUDIT_SIGNING_KEY", None)
        else:
            os.environ["CHAINSHIFT_AUDIT_SIGNING_KEY"] = cls._old_key
        cls.fake_server.shutdown()
        cls.fake_thread.join(timeout=5)
        cls.fake_server.server_close()
        cls.key_tmp.cleanup()

    def setUp(self):
        FAKE_STATE.reset()
        self.tmp = tempfile.TemporaryDirectory(prefix="cs-next-pathb-")
        self.state_dir = Path(self.tmp.name)
        self.execution_dir = self.state_dir / "execution"
        self.gateway = SignedHttpPaymentGateway(
            base_url=self.fake_url,
            secret=FAKE_SECRET.decode("ascii"),
            merchant_id=FAKE_MERCHANT,
        )
        self.start_api()

    def tearDown(self):
        self.stop_api()
        self.tmp.cleanup()

    def start_api(self):
        self.port = free_port()
        app = create_app(data=self.state_dir, roles=False, path_b_gateway=self.gateway)
        config = uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="error")
        self.server = uvicorn.Server(config)
        self.server_thread = threading.Thread(target=self.server.run, daemon=True)
        self.server_thread.start()
        self.api_origin = f"http://127.0.0.1:{self.port}"
        self.case_prefix = f"{self.api_origin}/api/cases/SIM-PO-9202/path-b-service-fees"
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                with urlopen(f"{self.api_origin}/health", timeout=1) as r:
                    if r.status == 200:
                        return
            except Exception:
                time.sleep(0.05)
        raise RuntimeError("uvicorn test server did not become ready")

    def stop_api(self):
        if getattr(self, "server", None) is not None:
            self.server.should_exit = True
            self.server_thread.join(timeout=5)
            self.server = None

    def restart_api_process_state(self):
        self.stop_api()
        self.start_api()

    def issue(self, intake):
        status, headers, body = post_json(self.case_prefix, {"role": "buyer", "intake": intake})
        return status, headers, body, json.loads(body) if body.startswith(b"{") else {}

    def create_order(self, intake):
        status, _h, body, obj = self.issue(intake)
        self.assertEqual(status, 200, body.decode("utf-8", "replace"))
        self.assertEqual(obj["order"]["amount_minor"], PATH_B_FEE_MINOR)
        self.assertEqual(obj["order"]["currency"], "CNY")
        self.assertEqual(obj["order"]["case_id"], intake["case_id"])
        return obj

    def checkout(self, order_id):
        status, _h, body = post_json(f"{self.case_prefix}/{order_id}/checkout", {"role": "buyer"})
        self.assertEqual(status, 200, body.decode("utf-8", "replace"))

    def verify(self, order_id, payload=None):
        status, headers, body = post_json(f"{self.case_prefix}/{order_id}/verify", payload or {"role": "buyer"})
        return status, headers, body, json.loads(body) if body.startswith(b"{") else {}

    def export(self, order_id):
        return post_json(f"{self.case_prefix}/{order_id}/export", {"role": "buyer"})

    def refund(self, order_id, request_id, amount_minor):
        return post_json(
            f"{self.case_prefix}/{order_id}/refund",
            {"role": "finance", "request_id": request_id, "amount_minor": amount_minor},
        )

    def pay(self, order_id):
        self.checkout(order_id)
        FAKE_STATE.mark_paid(order_id)
        status, _h, body, obj = self.verify(order_id)
        self.assertEqual(status, 200, body.decode("utf-8", "replace"))
        self.assertEqual(obj["order"]["status"], "paid")
        return obj

    def case_root(self, case_id, fingerprint):
        return self.execution_dir / "path-b-cases" / case_id / fingerprint

    def assert_archive_is_bound_to_original_report(self, order_id, response):
        status, headers, packet = response
        self.assertEqual(status, 200, packet.decode("utf-8", "replace") if packet[:1] == b"{" else "")
        expected_digest = "sha-256=:" + b64encode(sha256(packet).digest()).decode("ascii") + ":"
        self.assertEqual(headers.get("Content-Digest"), expected_digest)

        with ZipFile(BytesIO(packet), "r") as archive:
            names = set(archive.namelist())
            report = json.loads(archive.read("diagnostic-report.json"))
            manifest = json.loads(archive.read("manifest.json"))
            self.assertEqual(json.loads(archive.read("shadow-case.json")), report["shadow_case"])
            binding = manifest["source_evidence_binding"]
            report_digest = digest(archive.read("diagnostic-report.json"))
            self.assertEqual(binding["result_fingerprint"], report_digest)
            case_root = self.case_root(report["case_id"], report_digest)
            source_manifest = json.loads((case_root / "manifest.json").read_bytes())
            self.assertEqual(binding, source_manifest)
            expected_names = set(source_manifest["files_sha256"]) | {"payment-proof.json", "manifest.json"}
            self.assertEqual(names, expected_names)
            for name, expected in manifest["files_sha256"].items():
                self.assertEqual(digest(archive.read(name)), expected, name)
            for field in ("input_sha256", "evidence_sha256"):
                for name, expected in report[field].items():
                    self.assertEqual(digest(archive.read(name)), expected, name)

        sig = self.execution_dir / "path-b-deliveries" / order_id / "chainshift-audit.zip.sig"
        self.assertTrue(sig.is_file(), "detached OpenSSH signature missing")
        verified = verify_issuer_signature(
            packet, signature=sig, trusted_signers=self.trusted_signers, signer=SIGNER,
            namespace=PATH_B_SIGNATURE_NAMESPACE,
        )
        self.assertEqual(verified["packet_sha256"], digest(packet))
        return report

    def test_pb_01_raw_intake_diagnose_and_same_case_same_version_are_idempotent(self):
        intake = load_fixture("SIM-PO-9101")
        status, _h, body = post_json(f"{self.api_origin}/api/chainshift/path-b-diagnose", intake)
        self.assertEqual(status, 200, body.decode("utf-8", "replace"))
        diagnostic = json.loads(body)
        self.assertEqual(diagnostic["case_id"], intake["case_id"])
        self.assertFalse(diagnostic["may_write_order"])
        self.assertFalse(diagnostic["may_close"])
        self.assertTrue(diagnostic["input_sha256"])
        self.assertTrue(diagnostic["evidence_sha256"])

        first = self.create_order(intake)
        second = self.create_order(deepcopy(intake))
        self.assertEqual(first["order"]["merchant_order_id"], second["order"]["merchant_order_id"])
        self.assertEqual(first["order"]["result_fingerprint"], second["order"]["result_fingerprint"])
        self.assertEqual(first["diagnostic"], second["diagnostic"])

    def test_pb_02_rejected_changed_content_must_not_replace_original_evidence(self):
        intake = load_fixture("SIM-PO-9102")
        first = self.create_order(intake)
        order_id = first["order"]["merchant_order_id"]
        original_report = first["diagnostic"]

        changed = deepcopy(intake)
        changed["plants"]["P"]["unit_landed_cost_minor"] += 1
        status, _h, body, _obj = self.issue(changed)
        self.assertEqual(status, 409, body.decode("utf-8", "replace"))

        self.pay(order_id)
        report = self.assert_archive_is_bound_to_original_report(order_id, self.export(order_id))
        self.assertEqual(report, original_report)

    def test_pb_03_export_rejects_changed_original_file_bytes(self):
        intake = load_fixture("SIM-PO-9103")
        order = self.create_order(intake)["order"]
        self.pay(order["merchant_order_id"])
        self.assert_archive_is_bound_to_original_report(order["merchant_order_id"], self.export(order["merchant_order_id"]))

        routes = self.case_root(intake["case_id"], order["result_fingerprint"]) / "routes.csv"
        routes.chmod(0o644)
        routes.write_bytes(routes.read_bytes() + b"# post-issue tamper\n")
        status, _h, _body = self.export(order["merchant_order_id"])
        self.assertEqual(status, 409)

    def test_pb_04_export_rejects_unexpected_or_missing_evidence_file_set(self):
        intake = load_fixture("SIM-PO-9104")
        order = self.create_order(intake)["order"]
        self.pay(order["merchant_order_id"])
        root = self.case_root(intake["case_id"], order["result_fingerprint"])
        root.chmod(0o755)
        required = root / "routes.csv"
        saved = required.read_bytes()
        required.unlink()
        self.assertEqual(self.export(order["merchant_order_id"])[0], 409)
        required.write_bytes(saved)
        (root / "unexpected-extra.bin").write_bytes(b"rogue")
        self.assertEqual(self.export(order["merchant_order_id"])[0], 409)

    def test_pb_05_self_asserted_paid_fields_never_skip_gateway_query(self):
        intake = load_fixture("SIM-PO-9106")
        order_id = self.create_order(intake)["order"]["merchant_order_id"]
        self.checkout(order_id)
        before = FAKE_STATE.query_count(order_id)
        forged = {
            "role": "buyer",
            "paid": True,
            "status": "paid",
            "trade_id": "ATTACKER-FAKE-TRADE",
            "amount_minor": PATH_B_FEE_MINOR,
        }
        status, _h, _b, result = self.verify(order_id, forged)
        self.assertEqual(status, 200)
        self.assertEqual(result["order"]["status"], "awaiting_payment")
        self.assertGreater(FAKE_STATE.query_count(order_id), before)
        self.assertEqual(self.export(order_id)[0], 409)

        FAKE_STATE.mark_paid(order_id)
        status, _h, _b, result = self.verify(order_id, forged)
        self.assertEqual(status, 200)
        self.assertEqual(result["order"]["status"], "paid")
        self.assertEqual(result["order"]["trade_id"], "SIM-TRADE-" + order_id.rsplit("-", 1)[-1])

    def test_pb_06_unpaid_partial_refund_and_full_refund_entitlements(self):
        intake = load_fixture("SIM-PO-9107")
        order_id = self.create_order(intake)["order"]["merchant_order_id"]
        self.checkout(order_id)
        self.assertEqual(self.export(order_id)[0], 409)

        self.pay(order_id)
        self.assert_archive_is_bound_to_original_report(order_id, self.export(order_id))

        status, _h, body = self.refund(order_id, "SIM-REFUND-390", 390)
        self.assertEqual(status, 200, body.decode("utf-8", "replace"))
        partial = json.loads(body)["order"]
        self.assertEqual(partial["refunded_amount_minor"], 390)
        self.assertEqual(partial["status"], "paid")
        self.assertTrue(partial["entitlement_id"])
        self.assertEqual(self.export(order_id)[0], 200)

        status, _h, body = self.refund(order_id, "SIM-REFUND-600", 600)
        self.assertEqual(status, 200, body.decode("utf-8", "replace"))
        full = json.loads(body)["order"]
        self.assertEqual(full["refunded_amount_minor"], 990)
        self.assertEqual(full["status"], "refunded")
        self.assertIsNone(full["entitlement_id"])
        self.assertEqual(self.export(order_id)[0], 409)

    def test_pb_07_cold_restart_preserves_order_payment_refund_and_entitlement(self):
        intake = load_fixture("SIM-PO-9108")
        first = self.create_order(intake)
        order_id = first["order"]["merchant_order_id"]
        self.pay(order_id)
        self.assertEqual(self.refund(order_id, "SIM-REFUND-390", 390)[0], 200)

        self.restart_api_process_state()
        after = self.create_order(intake)
        self.assertEqual(after["order"]["merchant_order_id"], order_id)
        status, _h, _b, verified = self.verify(order_id)
        self.assertEqual(status, 200)
        self.assertEqual(verified["order"]["status"], "paid")
        self.assertEqual(verified["order"]["refunded_amount_minor"], 390)
        self.assertTrue(verified["order"]["entitlement_id"])
        self.assert_archive_is_bound_to_original_report(order_id, self.export(order_id))

    def test_pb_08_concurrent_identical_issue_requests_share_one_order(self):
        intake = load_fixture("SIM-PO-9109")
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: self.issue(deepcopy(intake)), range(8)))
        self.assertTrue(all(s == 200 for s, *_ in results), [(s, b[:200]) for s, _h, b, _o in results])
        self.assertEqual(len({o["order"]["merchant_order_id"] for _s, _h, _b, o in results}), 1)
        self.assertEqual(len({o["order"]["result_fingerprint"] for _s, _h, _b, o in results}), 1)

    def test_pb_09_concurrent_different_content_has_one_binding_and_no_mixed_evidence(self):
        case_id = "SIM-PO-9110"
        variants = []
        for cost in (1200, 1201, 1202, 1203, 1204, 1205):
            item = load_fixture(case_id)
            item["plants"]["P"]["unit_landed_cost_minor"] = cost
            variants.append(item)

        with ThreadPoolExecutor(max_workers=len(variants)) as pool:
            results = list(pool.map(self.issue, variants))
        statuses = [s for s, *_ in results]
        self.assertEqual([s for s in statuses if s not in (200, 409)], [])
        successes = [o for s, _h, _b, o in results if s == 200]
        self.assertEqual(len(successes), 1, f"got statuses {statuses}")
        accepted = successes[0]["diagnostic"]
        root = self.case_root(case_id, successes[0]["order"]["result_fingerprint"])
        for field in ("input_sha256", "evidence_sha256"):
            for name, expected in accepted[field].items():
                self.assertEqual(digest((root / name).read_bytes()), expected)


if __name__ == "__main__":
    unittest.main(verbosity=2)
