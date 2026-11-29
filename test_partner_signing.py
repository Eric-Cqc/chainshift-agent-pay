from pathlib import Path
from base64 import b64encode
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from subprocess import DEVNULL, PIPE, run
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app import create_app
from demo import EXCEPTION
from evidence_review import EvidenceSource
from partner_signer import sign_challenge
from partner_verify import verify_proof
from payable_sources import SIGNED_PAYABLE_NAMESPACE
from primitives import canonical_json_bytes
from roles import RoleSessions
from test_demo_api import valid_extract

CASE = f"/api/cases/{EXCEPTION}"


class PartnerSigningTest(unittest.TestCase):
    def setUp(self):
        holder = TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        root = Path(holder.name)
        self.state = root / "buyer"
        self.key = root / "warehouse-key"
        self.wrong_key = root / "other-key"
        for path in (self.key, self.wrong_key):
            run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(path)],
                check=True, stdout=DEVNULL, stderr=DEVNULL, timeout=10)
        self.app = create_app(self.state, "qwen3:8b", valid_extract, roles=True,
                              warehouse_pubkey=self.key.with_suffix(".pub"))
        self.scope = self.client()
        self.scope.__enter__()
        self.addCleanup(self.scope.__exit__, None, None, None)

    def client(self):
        return TestClient(self.app, base_url="http://127.0.0.1")

    def login(self, actor):
        code = RoleSessions(self.state).invite(actor)
        client = self.client()
        self.assertEqual(client.post("/api/session", json={"code": code}).status_code, 200)
        return client

    def test_uploaded_evidence_replaces_an_unsigned_draft_and_preserves_originals(self):
        buyer, warehouse, finance = (self.login(actor) for actor in ("buyer", "warehouse", "finance"))
        endpoint = CASE + "/evidence/packets"
        header = "PO SIM-PO-9202 | Line 0010 | Receipt GRN-9202 | Lot WX7-24B\n"
        def packet(quantity, previous=None):
            content = (header + f"Final warehouse decision: reverse acceptance of {quantity} units.").encode()
            return {"previous_packet_id": previous, "files": [
                {"name": "determination.txt", "role": "warehouse", "content_b64": b64encode(content).decode()}]}, content

        order = finance.get(CASE).json()
        approval = {key: order[key] for key in ("revision", "evidence_fingerprint", "attestations_fingerprint")}
        approval["amount_minor"] = order["decision"]["reviewable_minor"]
        self.assertEqual(finance.post(CASE + "/demo/approve", json=approval).status_code, 200)
        first, original = packet(20)
        self.assertEqual(buyer.post(endpoint, json=first).status_code, 403)
        self.assertEqual(self.login("agent").get(endpoint).status_code, 403)
        self.assertEqual(warehouse.post(endpoint, content=b" " * 2_720_001).status_code, 413)
        accepted = warehouse.post(endpoint, json=first)
        self.assertEqual(accepted.status_code, 200, accepted.text)
        previous = accepted.json()["packet_id"]
        self.assertEqual(warehouse.post(endpoint, json=first).json()["packet_id"], previous)

        def extract_uploaded(order, sources, model):
            quantity = int(sources.rows["determination.txt"][1].text.split()[-2])
            return ({**valid_extract()[0], "source_ref": "determination.txt", "line": 2, "quantity": quantity}, 1)

        with patch.object(self.app.state.demo, "extractor", extract_uploaded):
            draft = buyer.post(CASE + "/demo/extract", json={}).json()["intake"][0]
            challenge = warehouse.post(CASE + "/warehouse/challenge",
                                       json={"candidate_id": draft["candidate_id"]}).json()
            old_signature = sign_challenge(challenge, self.key)
            later, new_original = packet(40, previous)
            update = warehouse.post(endpoint, json=later)
            self.assertEqual(update.status_code, 200, update.text)
            current = update.json()["packet_id"]
            self.assertNotEqual(current, previous)
            self.assertEqual(warehouse.post(endpoint, json=first).status_code, 409)
            stale = warehouse.post(CASE + "/warehouse/submit", json=old_signature)
            self.assertEqual((stale.status_code, stale.json()["code"]), (409, "STALE_EVIDENCE_PACKET"))
            self.assertEqual(finance.get(CASE).json()["revision"], 1)
            self.assertEqual(finance.get(endpoint + f"/{previous}/determination.txt").content, original)
            self.assertEqual([entry["packet_id"] for entry in finance.get(endpoint).json()["packets"]],
                             [current, previous])
            new_draft = buyer.post(CASE + "/demo/extract", json={}).json()["intake"][0]
            self.assertEqual(new_draft["packet_id"], current)
            fresh = warehouse.post(CASE + "/warehouse/challenge",
                                    json={"candidate_id": new_draft["candidate_id"]}).json()
            self.assertEqual(fresh["context"]["packet_digests"]["determination.txt"], sha256(new_original).hexdigest())
            committed = warehouse.post(CASE + "/warehouse/submit", json=sign_challenge(fresh, self.key))
            self.assertEqual(committed.status_code, 200, committed.text)
            self.assertEqual(finance.post(CASE + "/demo/release", json={}).json()["code"], "STALE_APPROVAL")
            self.assertEqual(warehouse.post(endpoint, json=packet(37, current)[0]).json()["code"], "EVIDENCE_ALREADY_SIGNED")
            original_dir = self.state.parent / "verification"
            original_dir.mkdir()
            signed_file = finance.get(endpoint + f"/{current}/determination.txt")
            (original_dir / "determination.txt").write_bytes(signed_file.content)
            proof = finance.get(CASE + "/warehouse/proof").json()
            self.assertTrue(verify_proof(proof, self.key.with_suffix(".pub"), original_dir)["source_files_verified"])

    def test_packet_commit_and_warehouse_signature_race_is_checked_inside_the_write(self):
        buyer, warehouse = self.login("buyer"), self.login("warehouse")
        draft = buyer.post(CASE + "/demo/extract", json={}).json()["intake"][0]
        challenge = warehouse.post(CASE + "/warehouse/challenge",
                                   json={"candidate_id": draft["candidate_id"]}).json()
        signature = sign_challenge(challenge, self.key)
        demo = self.app.state.demo
        record = demo.journal._record
        original = EvidenceSource("notice.txt", "warehouse", b"Later warehouse original")

        def register_during_signature(*args, **kwargs):
            demo.register_evidence(EXCEPTION, None, [original], actor=challenge["context"]["actor"])
            return record(*args, **kwargs)

        with patch.object(demo.journal, "_record", side_effect=register_during_signature):
            stale = warehouse.post(CASE + "/warehouse/submit", json=signature)
        self.assertEqual((stale.status_code, stale.json()["code"]), (409, "STALE_EVIDENCE_PACKET"))
        current = warehouse.get(CASE).json()
        self.assertEqual(current["revision"], 1)
        self.assertEqual(current["intake"], [])

    def test_independent_signature_required_and_linked_to_financial_revision(self):
        buyer, warehouse, finance = (self.login(actor) for actor in ("buyer", "warehouse", "finance"))
        view = finance.get(CASE).json()
        approval = {key: view[key] for key in ("revision", "evidence_fingerprint", "attestations_fingerprint")}
        approval["amount_minor"] = view["decision"]["reviewable_minor"]
        self.assertEqual(finance.post(CASE + "/demo/approve", json=approval).status_code, 200)
        draft = buyer.post(CASE + "/demo/extract", json={}).json()["intake"][0]
        request = {"candidate_id": draft["candidate_id"]}
        self.assertEqual(warehouse.post(CASE + "/demo/issue", json=request).status_code, 409)
        self.assertEqual(buyer.post(CASE + "/warehouse/challenge", json=request).status_code, 403)
        result = warehouse.post(CASE + "/warehouse/challenge", json=request)
        self.assertEqual(result.status_code, 200)
        challenge = result.json()
        wrong = sign_challenge(challenge, self.wrong_key)
        self.assertEqual(warehouse.post(CASE + "/warehouse/submit", json=wrong).status_code, 422)
        self.assertEqual(warehouse.get(CASE).json()["revision"], 1)
        response = sign_challenge(challenge, self.key)
        another = warehouse.post(CASE + "/warehouse/challenge", json=request).json()
        self.assertNotEqual(another["challenge_id"], response["challenge_id"])
        replay = {**response, "challenge_id": another["challenge_id"]}
        self.assertEqual(warehouse.post(CASE + "/warehouse/submit", json=replay).status_code, 422)
        self.assertEqual(warehouse.post("/api/cases/SIM-PO-9201/warehouse/submit", json=response).status_code, 404)
        changed_claims = {**challenge["claims"], "event": {**challenge["claims"]["event"],
                          "facts": {**challenge["context"]["correction"], "quantity": 39}}}
        modified = run(["ssh-keygen", "-Y", "sign", "-f", str(self.key), "-n", SIGNED_PAYABLE_NAMESPACE],
                       input=canonical_json_bytes(changed_claims), stdout=PIPE, stderr=DEVNULL, timeout=10, check=True)
        forged_amount = {**response, "signature_b64": b64encode(modified.stdout).decode()}
        self.assertEqual(warehouse.post(CASE + "/warehouse/submit", json=forged_amount).status_code, 422)
        self.assertEqual(buyer.post(CASE + "/warehouse/submit", json=response).status_code, 403)
        committed = warehouse.post(CASE + "/warehouse/submit", json=response)
        self.assertEqual(committed.status_code, 200)
        v2 = committed.json()
        self.assertEqual(v2["revision"], 2)
        self.assertEqual(v2["decision"]["reviewable_minor"], 0)
        self.assertEqual(v2["warehouse_signature"]["challenge_id"], challenge["challenge_id"])
        self.assertEqual(v2["warehouse_signature"]["packet_digests"], draft["packet_digests"])
        self.assertEqual(warehouse.post(CASE + "/warehouse/submit", json=response).json()["revision"], 2)
        proof = finance.get(CASE + "/warehouse/proof").json()
        self.assertTrue(verify_proof(proof, self.key.with_suffix(".pub"), Path(__file__).parent / "fixtures")
                        ["source_files_verified"])
        with self.assertRaises(ValueError):
            verify_proof(proof, self.wrong_key.with_suffix(".pub"))
        self.assertEqual(warehouse.post(CASE + "/warehouse/submit", json=sign_challenge(another, self.key)).status_code, 409)
        self.assertEqual(finance.post(CASE + "/demo/release", json={}).json()["code"], "STALE_APPROVAL")
        self.assertFalse((self.state / "signers/partner-warehouse").exists())

    def test_expired_signing_challenge_cannot_advance_the_ledger(self):
        buyer, warehouse = self.login("buyer"), self.login("warehouse")
        draft = buyer.post(CASE + "/demo/extract", json={}).json()["intake"][0]
        challenge = warehouse.post(CASE + "/warehouse/challenge", json={"candidate_id": draft["candidate_id"]}).json()
        response = sign_challenge(challenge, self.key)
        cutoff = datetime.fromisoformat(challenge["context"]["expires_at"])

        class Later(datetime):
            @classmethod
            def now(cls, tz=None):
                return (cutoff + timedelta(seconds=1)).astimezone(tz or timezone.utc)

        with patch("demo.datetime", Later):
            expired = warehouse.post(CASE + "/warehouse/submit", json=response)
        self.assertEqual(expired.json()["code"], "STALE_CHALLENGE")
        self.assertEqual(warehouse.get(CASE).json()["revision"], 1)
