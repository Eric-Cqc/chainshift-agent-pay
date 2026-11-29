from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from fastapi.testclient import TestClient

from app import create_app
from demo import EXCEPTION, NORMAL
from roles import RoleSessions
from test_demo_api import valid_extract


METRICS = "/api/operations/metrics"


class OperationsMetricsTest(unittest.TestCase):
    def setUp(self):
        holder = TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name)

    def test_scoped_simulation_counts_and_unmeasured_production_result(self):
        with TestClient(create_app(self.root, "qwen3:8b", valid_extract), base_url="http://127.0.0.1") as client:
            start = client.get(METRICS).json()
            self.assertEqual(start["mode"], "simulation")
            self.assertEqual(start["north_star"]["status"], "not_measured")
            self.assertIsNone(start["north_star"]["value"])
            self.assertEqual(start["stale_approval"]["attempted_cases"], 0)
            self.assertIsNone(start["stale_approval"]["coverage"])
            self.assertEqual(start["recovery"]["eligible_cases"], 1)
            self.assertEqual(start["recovery"]["closed_with_signed_pdf"], 0)
            normal, abnormal = (f"/api/cases/{case}" for case in (NORMAL, EXCEPTION))
            self.assertEqual(client.post(normal + "/demo/release", json={}).status_code, 200)
            self.assertEqual(client.post(normal + "/demo/release", json={}).status_code, 200)
            draft = client.post(abnormal + "/demo/extract", json={}).json()["intake"][0]
            client.post(abnormal + "/demo/issue", json={"candidate_id": draft["candidate_id"]}).raise_for_status()
            for _ in range(2):
                self.assertEqual(client.post(abnormal + "/demo/release", json={}).status_code, 409)
            result = client.get(METRICS).json()
            self.assertEqual(result["stale_approval"]["attempted_cases"], 1)
            self.assertEqual(result["stale_approval"]["blocked_minor"], 100_000_000)
            self.assertEqual(result["stale_approval"]["coverage"], 1.0)
            self.assertEqual(result["normal_release"]["released_cases"], 1)
            self.assertEqual(result["recovery"]["closed_with_signed_pdf"], 0)
            self.assertEqual(result["reconciliation"]["cases"], 0)

    def test_prior_valid_release_requires_reconciliation_and_is_not_blocked_amount(self):
        with TestClient(create_app(self.root, "qwen3:8b", valid_extract), base_url="http://127.0.0.1") as client:
            route = f"/api/cases/{EXCEPTION}/demo"
            self.assertEqual(client.post(route + "/release", json={}).status_code, 200)
            draft = client.post(route + "/extract", json={}).json()["intake"][0]
            client.post(route + "/issue", json={"candidate_id": draft["candidate_id"]}).raise_for_status()
            result = client.get(METRICS).json()
            self.assertEqual(result["stale_approval"]["blocked_minor"], 0)
            self.assertEqual(result["reconciliation"], {"cases": 1, "released_minor": 100_000_000})

    def test_only_authorized_role_can_read_metrics(self):
        with TestClient(create_app(self.root, "qwen3:8b", valid_extract, roles=True), base_url="http://127.0.0.1") as client:
            self.assertEqual(client.get(METRICS).status_code, 401)
            state = RoleSessions(self.root)
            for role, expected in (("outside-audit", 403), ("warehouse", 403), ("finance", 200)):
                client.post("/api/session", json={"code": state.invite(role)}).raise_for_status()
                response = client.get(METRICS)
                self.assertEqual(response.status_code, expected)
            self.assertEqual(response.json()["case_count"], 2)
