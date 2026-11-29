from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from fastapi.testclient import TestClient

from app import create_app
from demo import EXCEPTION, NORMAL
from primitives import transaction
from roles import RoleSessions
from test_demo_api import valid_extract

CASE = f"/api/cases/{EXCEPTION}"


class RoleWorkflowTest(unittest.TestCase):
    def setUp(self):
        state = TemporaryDirectory()
        self.addCleanup(state.cleanup)
        self.path = Path(state.name)
        self.app = create_app(self.path, "qwen3:8b", valid_extract, roles=True)
        self.session = self.client()
        self.session.__enter__()
        self.addCleanup(self.session.__exit__, None, None, None)

    def client(self):
        return TestClient(self.app, base_url="http://127.0.0.1")

    def login(self, actor):
        code = RoleSessions(self.path).invite(actor)
        client = self.client()
        accepted = client.post("/api/session", json={"code": code})
        self.assertEqual(accepted.status_code, 200)
        self.assertIn("HttpOnly", accepted.headers["set-cookie"])
        self.assertEqual(accepted.json()["actor"]["id"], actor)
        denied = self.client().post("/api/session", json={"code": code})
        self.assertEqual(denied.status_code, 401)
        return client

    def test_protected_routes_ignore_role_headers_and_mask_other_organizations(self):
        client = self.client()
        self.assertEqual(client.get(CASE).status_code, 401)
        self.assertEqual(client.post(CASE + "/demo/release", json={}, headers={"X-Role": "finance"}).status_code, 401)
        outsider = self.login("outside-audit")
        self.assertEqual(outsider.get(CASE).status_code, 404)
        self.assertEqual(outsider.post(CASE + "/demo/extract", json={}).status_code, 404)

    def test_buyer_warehouse_finance_and_agent_complete_one_case(self):
        buyer, warehouse, finance, agent = [self.login(actor) for actor in ("buyer", "warehouse", "finance", "agent")]
        view = finance.get(CASE).json()
        self.assertEqual(view["payout"]["status"], "not_requested")
        self.assertEqual(finance.post(CASE + "/demo/release", json={}).status_code, 409)
        approval = {name: view[name] for name in ("revision", "evidence_fingerprint", "attestations_fingerprint")}
        approval["amount_minor"] = view["decision"]["reviewable_minor"]
        self.assertEqual(buyer.post(CASE + "/demo/approve", json=approval).status_code, 403)
        self.assertEqual(finance.post(CASE + "/demo/approve", json=approval).status_code, 200)
        draft = buyer.post(CASE + "/demo/extract", json={}).json()["intake"][0]
        args = {"candidate_id": draft["candidate_id"]}
        self.assertEqual(buyer.post(CASE + "/demo/issue", json=args).status_code, 403)
        self.assertEqual(warehouse.get(f"/api/cases/{NORMAL}").status_code, 404)
        changed = warehouse.post(CASE + "/demo/issue", json=args).json()
        self.assertEqual(changed["revision"], 2)
        self.assertTrue(any(row.get("actor", {}).get("id") == "warehouse"
                            for row in changed["timeline"] if row.get("actor")))
        self.assertEqual(finance.post(CASE + "/demo/approve", json=approval).status_code, 409)
        self.assertEqual(warehouse.post(CASE + "/demo/release", json={}).status_code, 403)
        denied = finance.post(CASE + "/demo/release", json={})
        self.assertEqual(denied.json()["code"], "STALE_APPROVAL")
        lab = CASE + "/inspection"
        quote = buyer.get(lab).json()["quote"]
        order = {key: quote[key] for key in ("quote_id", "amount_minor")}
        self.assertEqual(agent.post(lab + "/authorize", json=order).status_code, 403)
        self.assertEqual(buyer.post(lab + "/authorize", json=order).status_code, 200)
        self.assertEqual(buyer.post(lab + "/execute", json={}).status_code, 403)
        self.assertEqual(agent.post(lab + "/execute", json={}).json()["order"]["status"], "payment_unknown")
        delivered = agent.post(lab + "/reconcile", json={}).json()["order"]
        self.assertEqual(delivered["status"], "delivered")
        self.assertEqual(delivered["authorized_by"]["id"], "buyer")
        self.assertEqual(delivered["executed_by"]["id"], "agent")
        self.assertEqual(finance.get(CASE).json()["payout"]["status"], "blocked")

    def test_logout_invalidates_session_and_state_mode_cannot_downgrade(self):
        buyer = self.login("buyer")
        old = buyer.cookies.get("chainshift_session")
        buyer.delete("/api/session")
        self.assertEqual(buyer.get(CASE, headers={"Cookie": f"chainshift_session={old}"}).status_code, 401)
        with self.assertRaises(ValueError):
            with TestClient(create_app(self.path, "qwen3:8b", valid_extract), base_url="http://127.0.0.1"):
                pass

    def test_approval_and_release_actor_survive_interrupted_projection(self):
        finance = self.login("finance")
        case = f"/api/cases/{NORMAL}"
        view = finance.get(case).json()
        body = {key: view[key] for key in ("revision", "evidence_fingerprint", "attestations_fingerprint")}
        body["amount_minor"] = view["decision"]["reviewable_minor"]
        self.assertEqual(finance.post(case + "/demo/approve", json=body).status_code, 200)
        with transaction(self.path / "journal.sqlite") as db:
            db.execute("DELETE FROM demo_records WHERE case_id=? AND name='approval'", (NORMAL,))
        restored = finance.get(case).json()
        self.assertEqual(restored["payout"]["status"], "approved")
        self.assertTrue(any(row.get("actor", {}).get("id") == "finance"
                            for row in restored["timeline"] if row.get("actor")))
        released = finance.post(case + "/demo/release", json={}).json()
        with transaction(self.path / "journal.sqlite") as db:
            db.execute("DELETE FROM demo_records WHERE case_id=? AND name='release'", (NORMAL,))
        observed = finance.get(case).json()
        self.assertEqual(observed["payout"], released["payout"])
        self.assertEqual(observed["timeline"], released["timeline"])
