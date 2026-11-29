"""Verify an exported warehouse signature using an independently obtained public key."""

from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from payable_sources import SIGNED_PAYABLE_NAMESPACE
from primitives import canonical_json_bytes, report_fingerprint, verify_issuer_signature
from sandbox_signers import PARTNER_ISSUER, read_partner_key


def verify_proof(proof, key, source_dir=None):
    challenge, audit = proof["challenge"], proof["audit"]
    context, claims = challenge["context"], challenge["claims"]
    event = claims["event"]
    identifier = report_fingerprint(context)
    public_text, key_id = read_partner_key(key)
    signature = b64decode(proof["signature_b64"], validate=True)
    expected = {
        "challenge_id": identifier, "packet_digests": context["packet_digests"],
        "issuer": PARTNER_ISSUER, "key_id": key_id, "signature_sha256": sha256(signature).hexdigest(),
        "event_id": "REV-" + identifier.upper()[:48], "source_revision": context["revision"],
    }
    if (audit != expected or challenge["challenge_id"] != identifier or context["key_id"] != key_id
            or claims["issuer"] != PARTNER_ISSUER or claims["currency"] != "CNY"
            or claims["case_id"] != context["case_id"] or event["event_id"] != expected["event_id"]
            or event["kind"] != "receipt_reversal" or event["facts"] != context["correction"]
            or event["observed_at"] != context["issued_at"]):
        raise ValueError("export does not match the pinned key and signed correction")
    with TemporaryDirectory() as directory:
        allowed = Path(directory) / "trusted_signers"
        allowed.write_text(f"{PARTNER_ISSUER} {public_text}\n")
        detached = Path(directory) / "event.sig"
        detached.write_bytes(signature)
        verify_issuer_signature(canonical_json_bytes(claims), signature=detached, trusted_signers=allowed,
                                signer=PARTNER_ISSUER, namespace=SIGNED_PAYABLE_NAMESPACE)
    if source_dir:
        for name, digest in context["packet_digests"].items():
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", name):
                raise ValueError("invalid source name")
            if sha256((source_dir / name).read_bytes()).hexdigest() != digest:
                raise ValueError(f"source digest does not match: {name}")
    return {"signature_verified": True, "source_files_verified": source_dir is not None,
            "case_id": claims["case_id"], "receipt_id": event["facts"]["reverses"],
            "quantity": event["facts"]["quantity"], "key_id": key_id}


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("proof", type=Path)
    parser.add_argument("warehouse_public_key", type=Path)
    parser.add_argument("--source-dir", type=Path)
    args = parser.parse_args()
    print(json.dumps(verify_proof(json.loads(args.proof.read_text()), args.warehouse_public_key, args.source_dir),
                     ensure_ascii=False, indent=2))
